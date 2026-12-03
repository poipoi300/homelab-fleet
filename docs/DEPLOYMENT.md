# Brain Server Deployment & Auto-Update Pattern

`homelab-fleet` runs on `brain-1` (`192.168.2.2`, Docker Compose stack `/srv/homelab/docker-compose.yml`) behind the existing Caddy reverse proxy and auto-updates whenever `main` changes.

## Access & Security Model

- **URL:** `http://brain-1.home.arpa` (or `http://192.168.2.2`)
- **Exposure:** Restricted in `/srv/homelab/Caddy/Caddyfile` to LAN (`192.168.2.0/24`) and WireGuard (`10.0.0.0/24`) only; all other source IPs receive `403`.
- **Trusted proxy isolation:** `caddy` (`172.29.0.2`) and `homelab-fleet` (`172.29.0.3`) share a dedicated internal bridge network (`fleet_edge`, `172.29.0.0/29`). `homelab-fleet` runs with `--trusted-proxy 172.29.0.2 --no-local-operator`, so sibling containers on `custom_network` cannot spoof proxy headers.
- **Persistent state:** Bind-mounted at `/srv/homelab/HomelabFleet/data:/data` (UID `1000:1000`, `0700`).

## Reusable Auto-Update Pattern (for Future Services)

A 2-minute system timer (`homelab-autoupdate.timer`) on `brain-1` runs `/srv/homelab/bin/homelab-autoupdate.sh`. It inspects `/srv/homelab/docker-compose.yml` and only touches running services carrying an explicit `homelab.autoupdate` label (never `caddy`, `authelia`, `vaultwarden`, or manually-managed containers).

### Mode A — Git-Backed Auto-Build (`homelab.autoupdate=git`)

Works for any private or public GitHub repo at $0 GitHub Actions cost; rebuilds only when `origin/<branch>` advances:

1. Add a `Dockerfile` to the repo.
2. On `brain-1`, create a read-only deploy key (`ssh-keygen -t ed25519 -N "" -f ~/.ssh/deploy_<repo>`), register its `.pub` key on GitHub as a read-only deploy key (`gh repo deploy-key add`), and clone into `/srv/homelab/repos/<repo>` with `core.sshCommand` pinned to that key.
3. Add the service to `/srv/homelab/docker-compose.yml`:
   ```yaml
   my-service:
     build:
       context: ./repos/<repo>
       dockerfile: Dockerfile
     image: local/<repo>:main
     container_name: my-service
     restart: unless-stopped
     labels:
       - "homelab.autoupdate=git"
       - "homelab.autoupdate.branch=main"
     networks:
       - custom_network
   ```
4. Add a Caddy route in `/srv/homelab/Caddy/Caddyfile`, validate and reload Caddy (`docker exec caddy caddy validate --config /etc/caddy/Caddyfile && docker exec caddy caddy reload --config /etc/caddy/Caddyfile`), and start the new service with `docker compose up -d --no-deps --build my-service`.

### Mode B — Registry Image Auto-Pull (`homelab.autoupdate=true`)

For public repos (or repos with GitHub Actions billing enabled) publishing `ghcr.io/poipoi300/<repo>:main` via `.github/workflows/publish-image.yml`:

```yaml
my-service:
  image: ghcr.io/poipoi300/<repo>:main
  container_name: my-service
  restart: unless-stopped
  labels:
    - "homelab.autoupdate=true"
  networks:
    - custom_network
```

## Operations

- After any update, `/srv/homelab/bin/homelab-autoupdate.sh` prunes dangling images and build cache older than 24h (`--filter "until=24h"`) so disk usage stays bounded while keeping recent layers/images for quick rollback.
- If a git rebuild fails, the prior running container is left untouched.
- Check update logs or trigger an immediate check:

```bash
journalctl -u homelab-autoupdate.service -n 50 --no-pager
/srv/homelab/bin/homelab-autoupdate.sh
```

## Rolling Out Prometheus Monitoring

Prometheus is a fleet-managed `prometheus_server` node (`docs/SPEC.md` §4.4), so it ships through the same draft → `fleet plan` → apply → rollback path as every other change. Examples below use documentation addresses (`192.0.2.0/24`, `.home.arpa`).

1. **Enable node_exporter per host.** In a draft, set `node_exporter: true` on each `linux_host` to scrape (port `node_exporter_port`, default `9100`). New Ubuntu/Debian hosts provisioned from a USB bundle get `prometheus-node-exporter` through the arcus bootstrap. For hosts already enrolled, add `prometheus-node-exporter` to their arcus profile's `[packages].apt` (Arch: `prometheus-node-exporter` under `pacman`) and run the reviewed `arcus apply`. TrueNAS SCALE blades are not scraped in v1 because their immutable roots take no host packages; scrape the Ubuntu/Debian VMs on them instead.
2. **Store the scrape credential.** Only needed when Prometheus reaches `/metrics` through the proxy. The control plane trusts loopback peers (unless `--no-local-operator`) or identity headers from its trusted proxy, so a remote scrape must authenticate at the ingress (for example an Authelia user accepted through header authorization). Store the value Prometheus should send after the scheme (a bearer token, or base64 `user:password` for `Basic`) in your secret store and reference it as a `SecretRef`, e.g. `{"provider": "env", "ref": "FLEET_METRICS_TOKEN"}`.
3. **Add the server.** Stage a `prometheus_server` node with `host_node_id` set to the control-plane host (in v1, live apply only deploys on the host the control plane runs on), plus a `hosts_workload` edge for the canvas. Keep `bind_host: 127.0.0.1`. Use `control_plane_url: http://127.0.0.1:8780` when co-located with local-operator access, or `https://fleet.home.arpa` with `control_plane_credentials` when going through Caddy. Leave `config_dir` at its default `/srv/homelab-fleet/prometheus` or pick another directory below `/srv/homelab-fleet`. `config_dir` must be owned by the user running the control plane and not writable by anyone else: the driver refuses symlinked managed files when an apply starts, but it does not defend against a hostile writer swapping paths there during the apply. Set `run_as_user` to the control plane's `UID:GID` (or run the control plane as root so it can chown the `0600` credentials file); the default `65534:65534` is refused when credentials are set.
4. **Plan and apply.** Plan & Apply in the WebUI (or `homelab-fleet plan --format json`) shows the `rendered:prometheus.yml` and `rendered:compose.yaml` diffs and any `PROMETHEUS_*` diagnostics; an unreachable scrape target blocks the draft. Adding the server, or changing its `image`, `config_dir`, `run_as_user` or `compose_project`, plans as `high` risk and needs a human approval token. With `execution_mode: live_driver_apply`, apply writes `config_dir`, checks it with the image's `promtool`, runs `docker compose up -d`, and reloads with `SIGHUP`; any failure restores the previous files. If a monitoring step fails while the rest of the draft applies, plan any draft again (an empty one will do): the plan carries the pending `prometheus.yml` re-render until it deploys. If the control plane cannot read a deployed `prometheus.yml`, plans warn with `PROMETHEUS_DEPLOYED_CONFIG_UNREADABLE` and diff against the committed render instead. If a failed apply cannot restart the previous stack either, the run ends `failed` with the previous files back in place and the node left as it was, and Prometheus may be down until you fix the cause and apply again: the next plan carries the change again. Discarding the draft does not restart Prometheus (the plan is then empty); retry the change, or edit any field of the node, to plan a fresh deploy.
5. **Expose the UI (optional).** Add an `http_upstream` edge from Caddy to the Prometheus node with an Authelia `auth_policy`. Do not widen `bind_host`: that plans as `high` risk and warns `PROMETHEUS_UNAUTHENTICATED_BIND`.
6. **Watch it.** The Dashboard shows a `Monitoring` card driven by `/-/ready`, and `GET /api/services/monitoring/state` lists every scrape target with its last-scrape health.
