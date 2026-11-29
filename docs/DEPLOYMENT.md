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
