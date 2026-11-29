# Brain Server Deployment & Auto-Update Pattern

`homelab-fleet` runs on `brain-1` (`192.168.2.2`, Docker Compose stack `/srv/homelab/docker-compose.yml`) behind the existing Caddy reverse proxy and auto-updates whenever `main` changes.

## Access & Security Model

- **URL:** `http://brain-1.home.arpa` (or `http://192.168.2.2`)
- **Exposure:** Restricted in `/srv/homelab/Caddy/Caddyfile` to LAN (`192.168.2.0/24`) and WireGuard (`10.0.0.0/24`) only; all other source IPs receive `403`.
- **Trusted proxy isolation:** `caddy` (`172.29.0.2`) and `homelab-fleet` (`172.29.0.3`) share a dedicated internal bridge network (`fleet_edge`, `172.29.0.0/29`). `homelab-fleet` runs with `--trusted-proxy 172.29.0.2 --no-local-operator`, so sibling containers on `custom_network` cannot spoof proxy headers.
- **Persistent state:** Bind-mounted at `/srv/homelab/HomelabFleet/data:/data` (UID `1000:1000`, `0700`).

## Reusable Git-Repo Auto-Update Pattern (for Future Services)

Instead of cloning repos or running compilers on `brain-1`, every git-backed service follows the same lightweight pipeline:

1. **Containerize the repo** with a multi-stage `Dockerfile`.
2. **Publish on push to `main`** via `.github/workflows/publish-image.yml` (copy from this repo), pushing `ghcr.io/poipoi300/<repo>:main` after lint/tests pass.
3. **Add the service to `/srv/homelab/docker-compose.yml`** with the opt-in label:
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
4. **Add a Caddy route** in `/srv/homelab/Caddy/Caddyfile` and reload without recreating Caddy:
   ```bash
   docker exec caddy caddy validate --config /etc/caddy/Caddyfile
   docker exec caddy caddy reload --config /etc/caddy/Caddyfile
   ```
5. **Start the new service** without touching unrelated containers:
   ```bash
   docker compose up -d --no-deps my-service
   ```

## How Auto-Updates Run on `brain-1`

A system timer (`homelab-autoupdate.timer`, every 2 minutes) runs `/srv/homelab/bin/homelab-autoupdate.sh`:

- Discovers only services in `/srv/homelab/docker-compose.yml` carrying `homelab.autoupdate=true` (never touches `caddy`, `authelia`, `vaultwarden`, or manually-managed containers).
- Runs `docker compose pull` for each opted-in service and compares the pulled image ID with the running container's image ID.
- Recreates only running services whose image digest changed (`docker compose up -d --no-deps <service>`) and prunes dangling images older than 24h (`docker image prune -f --filter "until=24h"`).

Check update history or run an immediate check:

```bash
journalctl -u homelab-autoupdate.service -n 50 --no-pager
/srv/homelab/bin/homelab-autoupdate.sh
```
