# homelab-fleet

API-first homelab and fleet control plane for managing machines, racks, network topology, hosted apps, layered profiles, unattended USB provisioning, and MCP-driven agent automation from one interface.

- **Default dashboard:** calm service card grid with live status badges and direct links to every service across your machines (SillyTavern, Bitwarden, Pi-hole, TrueNAS SCALE, `forge` projects, and more).
- **Expandable operator sidebar (collapsed by default):** Dashboard, physical Rack Map (`truenas-r{row}-c{col}` bays + UniFi switch faceplate), ComfyUI + Packet Tracer-inspired layered Node Canvas, `fleet plan` preflight simulator with control-plane reachability safety, layered Profiles & USB provisioning bundle builder with field provenance, live Audit Log, and schema-driven Settings.
- **API & MCP native:** every UI panel and action—plus read-only host/forge inventory discovery—runs through the same self-describing FastAPI service registry and policy-gated MCP server.

See [docs/SPEC.md](docs/SPEC.md) for the full specification and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for module boundaries and design decisions.

## Setup

Prerequisites: [uv](https://docs.astral.sh/uv/) (`>=0.8`), [Bun](https://bun.sh/) (`>=1.2`), and Git.

```sh
uv sync --group dev
bun install --cwd web --frozen-lockfile
uv run --locked pre-commit install --install-hooks -t pre-commit -t pre-push
```

## Run

Build the WebUI once and launch the API + UI on loopback (`http://127.0.0.1:8780` by default):

```sh
bun run --cwd web build
uv run homelab-fleet serve --host 127.0.0.1 --port 8780
```

For live frontend development with HMR proxied to the API:

```sh
# Terminal 1: API
uv run homelab-fleet serve --host 127.0.0.1 --port 8780
# Terminal 2: WebUI dev server
API_URL=http://127.0.0.1:8780 bun run --cwd web dev
```

Other CLI entrypoints:

```sh
uv run homelab-fleet plan --format text                      # Run preflight simulator on current draft
uv run homelab-fleet approve --draft-id <id> --topology-hash <sha256>
HOMELAB_FLEET_APPROVAL_TOKEN=apr_... uv run homelab-fleet apply --draft-id <id> --topology-hash <sha256>
uv run homelab-fleet mcp --tier plan_only                    # Start MCP stdio server for coding agents
uv run homelab-fleet openapi --output web/openapi.json
```

### Forge worker snapshots

The Inventory config accepts an optional `forge_workers` map keyed by stable worker ID. Each entry has a `base_url` for the HTTPS origin serving Forge Dashboard's isolated snapshot endpoint and a `bearer_token` SecretRef. For example, the following is the `forge_workers` field of a config submitted to `PUT /api/services/inventory/config`.

```json
{
  "forge_workers": {
    "worker-synth": {
      "base_url": "https://forge-worker.example.test",
      "bearer_token": { "provider": "env", "ref": "FORGE_WORKER_TOKEN" }
    }
  }
}
```

Inventory scans and the background sampler fetch complete v1 snapshots. The running server keeps the last successful observation in memory and shows it as stale after a failed poll or two sampling intervals. The worker ID and Forge project ID identify a checkout. The snapshot contract omits checkout paths. Observed projects appear in Inventory state and on Dashboard without changing topology or draft contents.

## Verify

| Task | Command |
| --- | --- |
| Python tests | `uv run pytest -q` |
| Python commit-stage gates | `uv run --locked pre-commit run --all-files` |
| Push-stage security scans and coverage gate (needs `gitleaks`, `osv-scanner`, `semgrep`) | `uv run --locked pre-commit run --hook-stage pre-push --all-files` |
| Frontend lint & format (Biome) | `bun run --cwd web lint` |
| Frontend typecheck (`tsc`) | `bun run --cwd web typecheck` |
| Frontend tests | `bun test --cwd web` |
| Frontend build | `bun run --cwd web build` |
| Regenerate OpenAPI + TS types | `bun run --cwd web gen:api` |

## License

MIT. See [LICENSE](LICENSE).
