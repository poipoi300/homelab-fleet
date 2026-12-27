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

### Deployed-Revision Metadata Contract (`homelab.autoupdate=git`)

To compare running containers against recorded upstream commits without mixing revision lag into HTTP probe health, `/srv/homelab/bin/homelab-autoupdate.sh` can atomically write a read-only JSON metadata file (temp file + `rename(2)`, mode `0644`, never world-writable) inside a dedicated directory and bind-mount that **directory** read-only (`:ro`) into the `homelab-fleet` container (for example `/srv/homelab/HomelabFleet/revisions:/data/revisions:ro`), then point `inventory.config.deployed_revisions_path` at `/data/revisions/deployed-revisions.json`. Do not single-file bind-mount the JSON file directly: Linux single-file bind mounts pin the original inode, so atomic host renames are invisible inside the container until restart.

```json
{
  "schema_version": 1,
  "host_node_id": "brain-1",
  "generated_at": "2026-12-16T12:00:00Z",
  "services": {
    "sillytavern": {
      "compose_service": "sillytavern",
      "deployed_sha": "0123456789abcdef0123456789abcdef01234567",
      "upstream_sha": "fedcba9876543210fedcba9876543210fedcba98",
      "commits_behind": 2,
      "branch": "main",
      "built_at": "2026-12-16T11:58:00Z",
      "last_checked_at": "2026-12-16T12:00:00Z",
      "last_build_ok": true,
      "repo": "SillyTavern/SillyTavern"
    }
  }
}
```

- **Schema rules (`extra="forbid"`):** Unknown keys at the top level or inside a service record reject the entire document and record a warning in `inventory.state.scan_warnings`.
  - Top-level keys: `schema_version` (optional, defaults to integer `1`), `services` (map keyed by Compose service name), optional `host_node_id` (scopes matching to live Docker apps on that host), and optional `generated_at`.
  - Per-service keys: required `deployed_sha` (7–40 hex characters) and `built_at`; optional `compose_service` (defaults to the map key and must match if present), `node_id` (explicit target `app_service` node ID), `upstream_sha`, `commits_behind` (non-negative integer), `branch`, `last_checked_at`, `last_build_ok` (boolean), and `repo` (canonical `owner/name` string — URLs containing `://` are rejected).
- **Status semantics:** `deployed_sha` is the commit SHA currently running in the container (updated only after `docker compose up -d --no-deps --build` succeeds). `deployed_revision.status` (`"current"`, `"stale"`, or `"recorded"` when neither `upstream_sha` nor `commits_behind` is supplied) is computed strictly from SHA and `commits_behind` lag, completely independent of HTTP probe health (`online`, `degraded`, `offline`) and `last_build_ok`. When `last_build_ok` is `false`, the Dashboard renders a separate `build failed` badge alongside the revision status.
- **Validation & security:** Timestamps accept UTC Unix epoch numbers or timezone-aware ISO-8601 strings (`Z` or explicit offset). Never write credentials or secrets into this file; `homelab-fleet` refuses symlinks, world-writable files (on POSIX), oversized files (>256 KiB), and secret-shaped values.

Use a Fleet CLI build that includes `record-deployed-revision` in the updater's host environment. Call it from the updater's existing serialized success path. Keep that serialization in force through publication so overlapping builds cannot replace each other's records. Pass the SHA confirmed for the running container and the build completion time. Leave the previous record in place if the build or rollout fails. `--upstream-sha` is optional and should come from the same update attempt when available.

This comment-only example shows where the invocation belongs. Its variables represent values the updater has already established.

```sh
# After the updater confirms that the successful build is running:
# homelab-fleet record-deployed-revision \
#   --output "$revisions_dir/deployed-revisions.json" \
#   --host-node-id brain-1 --compose-service sillytavern \
#   --deployed-sha "$confirmed_running_sha" --built-at "$build_completed_at_utc" \
#   --upstream-sha "$checked_upstream_sha"
```

Use an existing directory writable only by the updater's trusted users. The command creates a host-scoped document or updates an existing document with the same host. It preserves other services and the updated service's optional `node_id`, `branch`, and `repo`. It records the confirmed build and replaces previous comparison data. Omit the `--upstream-sha` option when no current comparison is available. A publication error returns nonzero and leaves the previous file in place. Handle it in the updater as a metadata publication failure after a successful deployment.

## Rolling Out Prometheus Monitoring

Prometheus is a fleet-managed `prometheus_server` node (`docs/SPEC.md` §4.4), so it ships through the same draft → `fleet plan` → apply → rollback path as every other change. Examples below use documentation addresses (`192.0.2.0/24`, `.home.arpa`).

1. **Enable node_exporter per host.** In a draft, set `node_exporter: true` on each `linux_host` to scrape (port `node_exporter_port`, default `9100`). New Ubuntu/Debian hosts provisioned from a USB bundle get `prometheus-node-exporter` through the arcus bootstrap. For hosts already enrolled, add `prometheus-node-exporter` to their arcus profile's `[packages].apt` (Arch: `prometheus-node-exporter` under `pacman`) and run the reviewed `arcus apply`. TrueNAS SCALE blades are not scraped in v1 because their immutable roots take no host packages; scrape the Ubuntu/Debian VMs on them instead.
2. **Store the scrape credential.** Only needed when Prometheus reaches `/metrics` through the proxy. The control plane trusts loopback peers (unless `--no-local-operator`) or identity headers from its trusted proxy, so a remote scrape must authenticate at the ingress (for example an Authelia user accepted through header authorization). Store the value Prometheus should send after the scheme (a bearer token, or base64 `user:password` for `Basic`) in your secret store and reference it as a `SecretRef`, e.g. `{"provider": "env", "ref": "FLEET_METRICS_TOKEN"}`.
3. **Add the server.** Stage a `prometheus_server` node with `host_node_id` set to the control-plane host (in v1, live apply only deploys on the host the control plane runs on), plus a `hosts_workload` edge for the canvas. Keep `bind_host: 127.0.0.1`. Use `control_plane_url: http://127.0.0.1:8780` when co-located with local-operator access, or `https://fleet.home.arpa` with `control_plane_credentials` when going through Caddy. Leave `config_dir` at its default `/srv/homelab-fleet/prometheus` or pick another directory below `/srv/homelab-fleet`. `config_dir` must be owned by the user running the control plane and not writable by anyone else: the driver refuses symlinked managed files when an apply starts, but it does not defend against a hostile writer swapping paths there during the apply. Set `run_as_user` to the control plane's `UID:GID` (or run the control plane as root so it can chown the `0600` credentials file); the default `65534:65534` is refused when credentials are set.
4. **Plan and apply.** Plan & Apply in the WebUI (or `homelab-fleet plan --format json`) shows the `rendered:prometheus.yml` and `rendered:compose.yaml` diffs and any `PROMETHEUS_*` diagnostics; an unreachable scrape target blocks the draft. Adding the server, or changing its `image`, `config_dir`, `run_as_user` or `compose_project`, plans as `high` risk and needs a human approval token. With `execution_mode: live_driver_apply`, apply writes `config_dir`, checks it with the image's `promtool`, runs `docker compose up -d`, and reloads with `SIGHUP`; any failure restores the previous files. If a monitoring step fails while the rest of the draft applies, plan any draft again (an empty one will do): the plan carries the pending `prometheus.yml` re-render until it deploys. If the control plane cannot read a deployed `prometheus.yml`, plans warn with `PROMETHEUS_DEPLOYED_CONFIG_UNREADABLE` and diff against the committed render instead. If a failed apply cannot restart the previous stack either, the run ends `failed` with the previous files back in place and the node left as it was, and Prometheus may be down until you fix the cause and apply again: the next plan carries the change again. Discarding the draft does not restart Prometheus (the plan is then empty); retry the change, or edit any field of the node, to plan a fresh deploy.
5. **Expose the UI (optional).** Add an `http_upstream` edge from Caddy to the Prometheus node with an Authelia `auth_policy`. Do not widen `bind_host`: that plans as `high` risk and warns `PROMETHEUS_UNAUTHENTICATED_BIND`.
6. **Watch it.** The Dashboard shows a `Monitoring` card driven by `/-/ready`, and `GET /api/services/monitoring/state` lists every scrape target with its last-scrape health.

## Managing brain-1's Caddy Routes

brain-1's Caddy runs from `/srv/homelab/Caddy/Caddyfile`, so the Caddy node uses `management: caddyfile_snippet`. homelab-fleet then writes its modeled routes to one snippet file that the Caddyfile imports. It never edits the Caddyfile itself. Caddy adapts the whole Caddyfile through its Admin API, and homelab-fleet checks the result before loading exactly that (see `CaddyDriver` in `docs/SPEC.md`).

1. **Create the snippet directory.** Create `/srv/homelab/Caddy/fleet.d`, owned by the user the control plane runs as (`1000:1000`), with mode `0755`. homelab-fleet refuses a directory that is group- or world-writable, or that is a symlink. Mount it into the `homelab-fleet` container at the same path, `/srv/homelab/Caddy/fleet.d`, and into the `caddy` container. If Caddy already mounts `/srv/homelab/Caddy` at `/etc/caddy`, it already sees the directory as `/etc/caddy/fleet.d`. homelab-fleet does not defend against another writer swapping files in that directory during an apply, so keep it and its parent directories owned by and writable only by the control plane's user (and root). A group- or world-writable snippet file is refused; homelab-fleet checks those mode bits, not who owns the file, so do not hand the file to another user.
2. **Import it.** Add `import /etc/caddy/fleet.d/*.caddy` to the Caddyfile at top level, after the global options block. Then validate and reload as usual (`docker exec caddy caddy validate --config /etc/caddy/Caddyfile && docker exec caddy caddy reload --config /etc/caddy/Caddyfile`). The glob lets Caddy start before the first apply writes the file. Keep only homelab-fleet's file in that directory: an apply refuses while Caddy imports homelab-fleet sites other than the ones it just wrote, such as a leftover copy, or a stale one Caddy reads because the two mounts point at different directories. Start Caddy from the Caddyfile (`caddy run --config /etc/caddy/Caddyfile --adapter caddyfile`, the image's default), not with `--resume`, which would restart it from its last autosaved config instead of the files. Without the import, an apply with routes refuses with "does not import". An apply with no routes cannot tell, and need not, since it serves nothing.
3. **Let the control plane reach Caddy's Admin API.** Apply reads the running config, adapts the Caddyfile (`POST /adapt`), and loads the result (`POST /config/`) through the Admin API, so no Docker socket is needed. Caddy's Admin API listens on `localhost:2019` inside its container by default. Bind it to the `fleet_edge` address instead (`admin 172.29.0.2:2019` in the global options), which only `homelab-fleet` shares, and set the Caddy node's `admin_url` override to `http://172.29.0.2:2019`, the same address: Caddy answers `403` to a request for any other host name, such as `http://caddy:2019`. Never publish that port on the host: anyone who reaches it controls Caddy. Even unpublished, processes on brain-1 itself can normally reach a bridge address, and Caddy's default origin checks let through clients that send no `Origin` header, so treat local access to brain-1 as control of Caddy. If brain-1 runs untrusted workloads, restrict the port to the `homelab-fleet` container with a host firewall rule, or move those workloads to another host. homelab-fleet refuses a Caddyfile that changes Caddy's `admin` settings, since its rollback would lose that connection: change the admin address by hand, then update `admin_url`. Snippet mode applies only on the host the control plane runs on. Set the inventory's `local_host_node_id` to `brain-1`, and give the container the hostname `brain-1` (`hostname: brain-1` in compose) so the host identity check passes.
4. **Switch the node.** In a draft, set the Caddy node's `management: caddyfile_snippet`, `caddyfile_snippet_path: /srv/homelab/Caddy/fleet.d/homelab-fleet.caddy` (the path as the control plane sees it), and `caddyfile_path: /etc/caddy/Caddyfile` (the path as Caddy sees it). Keep the node's `http_port` and `https_port` aligned with the Caddyfile's global `http_port`/`https_port` (default `80`/`443`): an apply refuses a port mismatch so snippet sites cannot silently open on different ports than hand-written sites. Plan and apply.
5. **Move a site from the Caddyfile.** Model the site as an `http_upstream` edge. Then delete its hand-written block from the Caddyfile without reloading Caddy, and apply: the single load swaps the hand-written block for the snippet's, so the site stays up. While both still serve the same host on the same port, the apply refuses, keeping the previous snippet and the running config. That holds even when their addresses differ as text (`vault.internal` and `http://vault.internal:80`), which Caddy would otherwise accept and resolve by letting one silently win. An apply also refuses when another server overlaps a snippet server's port across split listeners (for example, a hand-written site with `bind <addr>` or `bind 0.0.0.0` on one of the snippet's ports while the snippet listens on every address, or vice versa with `default_bind`), which can send requests to a server without the snippet's routes. If the apply fails, put the block back before Caddy next restarts. `.internal` names use `entrypoint: lan_http`, which answers `403` outside private ranges, as the hand-written blocks do.

Keep in mind what an apply does not check:

- It loads the whole Caddyfile, so an edit you saved but did not reload goes live with it. Rollback goes back to the config Caddy ran before, and that edit comes back at the next restart or reload.
- Caddy obtains certificates for new hosts after the load returns. Check that a new HTTPS site answers before you confirm the run.

**How this compares to `caddy validate` and `caddy reload`.** `caddy reload` adapts the Caddyfile and posts the result to the Admin API. homelab-fleet does the same, through the Admin API alone, and the differences only make it stricter. It asks the running Caddy to adapt the Caddyfile (`POST /adapt`), which gives the same JSON as `caddy adapt` for the same files, and then loads exactly the JSON it checked; `caddy validate` followed by `caddy reload` reads the files twice. It runs no separate validation, because Caddy loads a config atomically: one that fails to provision (what `caddy validate` checks) or to start (a port already in use, which `caddy validate` misses) is refused while the previous config keeps running. Either way, homelab-fleet puts the previous snippet back. A restart reads the same files, so it runs the config homelab-fleet loaded. These properties were checked against Caddy v2.11.9 (restarting the process, not the container); after upgrading Caddy, run the real-Caddy tests listed in `AGENTS.md`.

A refused apply puts the previous snippet back, and Caddy keeps running its previous config. Rollback, including the dead-man rollback, loads back the exact config Caddy ran before the apply and then restores the previous snippet, unless someone loaded a different config or edited the snippet since (then it leaves Caddy and the files alone and fails); if the load back is cut off or the files cannot be restored, the snippet on disk is matched to whatever Caddy then runs, so a site whose hand-written block you removed is served again until Caddy next restarts. If you roll back a migration, put the block back in the Caddyfile. When an apply load is cut off after leaving the client (a dropped connection, timeout, gateway `502`–`504`, or a cancelled apply), `CaddyDriver` keeps its rollback record (`InFlightRollbackDriver`), restores the previous snippet, and settles Caddy on a fresh client: if the cut-off load already landed it loads the previous config back; if Caddy still runs the previous config it triggers one extra graceful reload carrying a root `"@id": "homelab-fleet-fence-<nonce>"` marker (or `"homelab-fleet-fence-null-<nonce>"` over an empty config), changing Caddy's `Etag` so any delayed `If-Match` request receives `412` instead of going live afterwards (and retrying on `412` if the stray landed in between). If the fence cannot be placed (for example Caddy is transiently returning `500`, or the config root already carries a custom operator `"@id"`, which homelab-fleet never overwrites), the step still fails and keeps its record so the planner's in-flight rollback (or a retry) can restore or fence it. A rollback load cut off after leaving the client whose write has not landed yet similarly fences the config Caddy is still running so Caddy and the snippet files on disk stay consistent until rollback is retried. Trade-offs of the fence marker: it stays in Caddy's running config until the next successful homelab-fleet apply or manual Caddyfile reload (so it persists in `autosave.json` across restarts if `--resume`/autosave is enabled, and in `admin_api` mode until the next apply); Caddy indexes root `@id` under `/id/<marker>`, so never `DELETE /id/homelab-fleet-fence-...` (that targets the root config and empties Caddy); and loading an identical unfenced copy of the pre-fence config while an old stray request is still pending would restore the pre-fence `Etag`. homelab-fleet refuses to overwrite a snippet path holding a file it did not write (no `# Managed by homelab-fleet.` first line), or a symlink.

## GitHub access on T3 workers

**Worker access** shows whether the worker account can reach GitHub with an authenticated `gh` request. With the WebUI open, Fleet refreshes about once a minute and every four seconds during sign-in. The dashboard warning opens the affected rows. A healthy login can come from the worker’s own GitHub CLI store or an existing vault-managed credential. This check covers authentication only. Repository permissions and organization SSO still apply.

### Connect a worker once

1. Commit the worker in Fleet through the usual draft and plan flow. Fleet selects live Linux nodes with the `ubuntu-t3-worker` profile or `server-worker` Arcus profile. It also includes live Linux workload hosts of live T3 environments. Planned and retired nodes are excluded.
2. On the worker, use the same non-root Linux account, home directory and GitHub CLI configuration as the T3 process. Ensure the noninteractive SSH shell has `gh` and GNU `timeout`. Use a dedicated SSH identity restricted to the control plane, with forwarding disabled. Verify the worker’s SSH host key through a trusted channel before pinning it.
3. On the control plane, mount a private, operator-managed directory read-only, for example `/srv/homelab/HomelabFleet/worker-ssh:/run/fleet-workers:ro`. Set `HOMELAB_FLEET_WORKER_SSH_DIR=/run/fleet-workers` in the Fleet container. The image includes the OpenSSH client. Keep SSH material separate from Fleet data, version control, drafts and provisioning bundles. The Fleet UID (1000 in the image) needs read access. Protect private keys with mode `0600`.
4. For each enabled node, provide a file named `<node_id>.conf` there. For example, the file `worker-1.conf` can contain the following settings.

```sshconfig
Host fleet-worker-1
    HostName worker-1.home.arpa
    User worker
    IdentityFile /run/fleet-workers/worker-1.key
    IdentitiesOnly yes
    UserKnownHostsFile /run/fleet-workers/known_hosts
```

Treat these files as trusted server configuration. OpenSSH configuration can execute commands. Only administrators should be able to write this directory. Fleet uses a fixed alias derived from the committed node ID, ignores topology network addresses for this connection and requires a known host key. Without a matching file it displays **Worker SSH not configured** and makes no connection. Run a single Fleet API process so pending sign-ins remain local to that process.

### Approve a login

The plain HTTP LAN address above supports status checks only. For device sign-in use authenticated HTTPS through Caddy (for example, `https://fleet.home.arpa` with your trusted certificate, an allowed host and Caddy setting `X-Forwarded-Proto`), or a direct local loopback connection with local operator access enabled. As a full operator, select **Worker access**, confirm the worker ID, and choose **Sign in to GitHub**. Use **Open GitHub** to enter the one-time code on [GitHub’s device page](https://github.com/login/device). Verify the GitHub account and requested permissions before approving. Fleet checks the account again in a fresh worker session. A working login normally survives a reboot. If the worker’s credential store locks or the credential expires, Fleet shows the new status on its next check.

- **GitHub CLI missing** means the SSH account cannot find `gh`. **Check unavailable** can mean SSH or GitHub is unreachable, host verification failed, or an environment token override needs repair. The CLI cannot replace an invalid `GH_TOKEN` or `GITHUB_TOKEN` from the environment.
- Leaving the view clears the displayed code. The initiating operator can cancel a pending sign-in and start another. Discard any canceled code. Cancellation closes the SSH input stream to stop the worker login. A network outage can delay this signal until the 15-minute timeout. Cancellation cannot revoke an approval already made on GitHub.
- [GitHub CLI](https://cli.github.com/manual/gh_auth_login) stores the credential on the worker. On servers without a usable system credential store, it can fall back to its local configuration file. Protect the worker account accordingly. Fleet never requests a vault password, copies a GitHub token across machines or writes a device code to its audit log. Avoid logging HTTP response bodies at the proxy.
