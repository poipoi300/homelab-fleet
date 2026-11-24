# Standardized Offline Service Capability Contract (`fleet.service.json` v1)

Services opt in to control by `homelab-fleet` by placing a static, read-only `fleet.service.json` file in their repository root (inside configured `inventory.forge_scan_roots`).

- **Offline by design:** A stopped service does **not** need to be running to advertise its capabilities.
- **Single standardized endpoint:** `GET /api/services/capabilities/state` lists every discovered/managed service's contract, verification state (`verified`, `unpinned`, `hash_mismatch`, `missing`, `unimported`), root-relative source path, current exposure mode, `<SchemaForm>` exposure schema, and the canonical JSON Schema for `fleet.service.json` v1.
- **Zero arbitrary execution (B1):** Contracts may only declare structured metadata, a strictly validated `systemd-user` unit name (`^[A-Za-z0-9][A-Za-z0-9@._-]{0,127}\.service$`, rejecting `..` and empty templates like `foo@.service`), opt-in exposure modes (`loopback`, `lan`, `reverse_proxy`), and allowlisted action kinds (`systemctl_restart`, `systemctl_reload`). Arbitrary shell commands, arguments, environment maps, working directories, or executable paths are rejected (`extra="forbid"`).
- **Exposure auth invariant:** Direct unauthenticated `lan` exposure cannot be combined with `auth_required: true`; when `auth_required: true`, operators may expose only via `loopback` or Authelia-protected `reverse_proxy` (and cannot disable `auth_required` at draft-staging time). Any loopback-to-non-loopback widening requires high-risk Plan & Apply approval.
- **Containment & SHA-256 hash pinning (B2):** The loader refuses symlinks, paths escaping the scan root, files larger than 64 KiB, foreign-owned files, group/world-writable files or ancestor directories up to the scan root, inline secrets, and duplicate contract IDs. Canonical SHA-256 digests are computed over the file's validated JSON fields and must be pinned via a `high`-risk Plan & Apply draft (`AppServiceConfig.descriptor_sha256`) before live execution; any post-pin edit fails closed as `hash_mismatch`.
- **Single-owner lifecycle (S4 / S6 / S7):** On-demand services (`lifecycle.policy: "on_demand"`) run `systemctl --user start|stop --no-block <unit>` under `PlannerService._apply_lock` without bumping `committed.revision`, honoring `startup_timeout_s` while transitioning (`starting`/`stopping`) and showing neutral `stopped` when deliberately down. Live systemd control fails closed if the local systemd user session bus (`XDG_RUNTIME_DIR/bus` or `DBUS_SESSION_BUS_ADDRESS`) is unavailable.

## Example (`SillyTavern-local/fleet.service.json`)

```json
{
  "schema_version": 1,
  "id": "sillytavern",
  "name": "SillyTavern",
  "summary": "Local LLM chat frontend managed on demand via systemd user unit.",
  "category": "AI & Creative",
  "port": 8000,
  "protocol": "tcp",
  "bind_host": "127.0.0.1",
  "open_path": "/",
  "health_path": "/",
  "capabilities": {
    "lifecycle": {
      "enabled": true,
      "policy": "on_demand",
      "supervisor": {
        "kind": "systemd-user",
        "unit": "sillytavern.service"
      },
      "startup_timeout_s": 180
    },
    "exposure": {
      "enabled": true,
      "supported_modes": ["loopback", "reverse_proxy"],
      "default_mode": "loopback",
      "lan_bind_host": "0.0.0.0",
      "reverse_proxy_hostname": "sillytavern.home.arpa",
      "auth_required": true
    },
    "actions": [
      {
        "id": "restart",
        "title": "Restart SillyTavern",
        "description": "Restart the local sillytavern.service systemd user unit.",
        "kind": "systemctl_restart",
        "confirm": true
      }
    ]
  }
}
```
