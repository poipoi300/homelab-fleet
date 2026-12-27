# homelab-fleet

`homelab-fleet` is an API-first homelab and fleet control plane for managing machines, racks, network topology, hosted apps, layered profiles, unattended USB provisioning, and MCP-driven agent automation.

This file is the project contract for coding agents. `CLAUDE.md` imports it. General engineering rules come from `forge` at the commit pinned by `.pre-commit-config.yaml` and `.github/workflows/ci.yml`.

## What makes homelab-fleet special?

### 1. Real home infrastructure is live and fragile
`homelab-fleet` manages real network spine gear (`.1` gateway, `.2` Caddy/Authelia/WireGuard brain, `.3` Pi-hole DNS, UniFi switch, TrueNAS SCALE blades + IPMI). A bad apply order can cut off the network or lock out the operator. Every mutation must flow through a staged draft, deterministic preflight validation, control-plane reachability analysis, and explicit rollback planning.

### 2. Schema-driven everywhere
Every backend service and node driver describes its own `Config`, `State`, actions, and `x-ui` display hints in Pydantic v2. The WebUI renders forms, tables, dialogs, and inspectors generically from those schemas, and the MCP server projects its tool catalog from the exact same descriptors. One source of truth, zero parallel definitions.

### 3. Secrets never leak into state, drafts, or USB media
Credentials are modeled exclusively via `SecretRef` pointers. Resolved secret values must never enter topology graphs, drafts, WebSocket patches, OpenAPI responses, audit logs, or generated USB provisioning bundles.

## Glossary

- **fleet node** — one typed infrastructure entity (`gateway`, `unifi_switch`, `linux_host`, `truenas_blade`, `ipmi_bmc`, `pihole_dns`, `caddy_proxy`, `authelia_auth`, `wireguard_vpn`, `docker_stack`, `app_service`, `t3_environment`).
- **socket / edge** — typed connection points between nodes enforcing valid wiring across physical, network, ingress, auth, and workload layers.
- **layered profile** — `default -> profile extends chain -> ordered mixins -> node overrides`, resolved deterministically with per-field provenance.
- **draft** — versioned desired-state mutation pinned to `base_revision`, validated by `fleet plan` before any live change.
- **control-plane-critical step** — any plan step modifying a cut-vertex or network spine node; requires expand-before-contract ordering and a dead-man rollback spec.
- **enrollment token** — short-lived, single-use, node-bound bootstrap credential placed on USB media in place of long-lived secrets.

## The ways to hurt yourself

1. **Weakening a gate to make your change pass.** Never lower coverage thresholds (<90%), add excludes, blanket-`noqa`, or `# type: ignore` without a specific error code. If a gate is wrong, stop and raise it with the maintainer.
2. **Violating inward module boundaries.** `homelab_fleet.domain` must remain pure Python + Pydantic with zero I/O or framework imports. `test/test_dependencies.py` fails immediately on illegal imports.
3. **Letting schemas or gate registries drift.** Whenever a service model, action, `.pre-commit-config.yaml`, `forge.project.toml`, or `.github/workflows/ci.yml` changes, run `bun run --cwd web gen:api` and keep `test/test_registry.py` and `test/test_api_schema_drift.py` green in the same commit.
4. **Putting secrets into graphs, logs, or USB bundles.** Never store plaintext credentials in models, state snapshots, audit logs, or provisioning templates. Always use `SecretRef` or ephemeral enrollment tokens.
5. **Running host `apt` on TrueNAS SCALE blades.** TrueNAS SCALE host roots are immutable appliances managed via WebSocket JSON-RPC + IPMI; `arcus` (`apt`) manages only standard Ubuntu/Debian hosts and VMs.

## Commands

Run Python tools through `uv` and frontend tools through `bun`.

| Task | Command |
| --- | --- |
| Install Python deps | `uv sync --group dev` |
| Install WebUI deps | `bun install --cwd web --frozen-lockfile` |
| Python tests | `uv run pytest -q` |
| Python tests against a real Caddy (loopback only; skipped without it) | `HOMELAB_FLEET_TEST_CADDY=/path/to/caddy uv run pytest -q test/test_caddyfile_snippet.py` |
| Re-record `test/fixtures/caddy_adapt.json` after a Caddy upgrade or snippet renderer change | `HOMELAB_FLEET_RECORD_CADDY_ADAPT=1 HOMELAB_FLEET_TEST_CADDY=/path/to/caddy uv run pytest -q test/test_caddyfile_snippet.py -k recorded_adapter` |
| Python format | `uv run ruff format .` |
| Python lint | `uv run ruff check .` |
| Python types | `uv run mypy .` |
| All Python/forge commit gates | `uv run --locked pre-commit run --all-files` |
| Python push coverage gate | `uv run --locked pre-commit run --hook-stage pre-push --all-files` |
| Security scans (part of the push gates) | needs `gitleaks`, `osv-scanner` and `semgrep` on `PATH` |
| WebUI lint (Biome) | `bun run --cwd web lint` |
| WebUI types (`tsc`) | `bun run --cwd web typecheck` |
| WebUI tests | `bun test --cwd web` |
| WebUI build | `bun run --cwd web build` |
| Regenerate OpenAPI + TS types | `bun run --cwd web gen:api` |
| Validate `forge.project.toml` | `uv run --project ~/src/forge-dashboard forge-dashboard manifest validate .` |

## Gate registry and CI

`forge.project.toml`'s `[[checks]]` is the machine-readable gate registry. `.pre-commit-config.yaml` and `.github/workflows/ci.yml` both pin `poipoi300/forge` at commit `1e295c2b47d65a2274388cd154866626ec6f404a` and must always move together. `test/test_registry.py` enforces parity across all three files.

Python hygiene, lint, type, policy, security-scan, and ≥90% diff-coverage gates run through `poipoi300/forge/.github/workflows/gates.yml` across Linux, macOS, and Windows. TypeScript/Bun gates (`biome`, `tsc`, `bun test` with ≥90% diff-coverage, and `bun run build`) run in the companion `web-gates` job across all three platforms until that job moves to forge's `--bun` coverage gate.

## Where code lives

- `PRODUCT.md` — durable product context for `impeccable` Operate-mode UI work (`impeccable:product-schema 1`).
- `docs/SPEC.md` — product and protocol specification.
- `docs/ARCHITECTURE.md` — design decisions and enforced module boundaries.
- `src/homelab_fleet/domain/` — pure core models, profile resolver, `fleet plan` preflight/reachability planner, USB bundle compiler, default seed topology.
- `src/homelab_fleet/core/` — self-describing service framework, `x-ui` schema hints, SQLite WAL storage, RFC 6902 state hub, event bus, audit store.
- `src/homelab_fleet/drivers/` — `NodeDriver` protocol, driver descriptor catalog, local host & `forge` bridge observers.
- `src/homelab_fleet/services/` — mounted services (`dashboard`, `topology`, `rack`, `profiles`, `planner`, `inventory`, `drivers`, `audit`).
- `src/homelab_fleet/api/` — FastAPI app factory, loopback/trusted-proxy access guard, WebSocket event stream, OpenAPI generator.
- `src/homelab_fleet/mcp_server/` — MCP server projecting service actions with capability tiers and audit logging.
- `web/` — React 19 + TypeScript + Bun + Tailwind v4 WebUI (Service Card Grid, default-hidden sidebar, Rack Map, Layered Node Canvas, Plan & Apply, generic schema renderer).
- `test/` — Python pytest suite (domain, services, API, MCP, dependency boundaries, gate registry mirror, OpenAPI schema drift).

## Working rules from forge

`homelab-fleet` follows forge's working rules at the commit pinned by its gates:

- [A note from the maintainer](https://github.com/poipoi300/forge/blob/1e295c2b47d65a2274388cd154866626ec6f404a/AGENTS.md#a-note-from-the-maintainer)
- [Verifying](https://github.com/poipoi300/forge/blob/1e295c2b47d65a2274388cd154866626ec6f404a/AGENTS.md#verifying)
- [Commits](https://github.com/poipoi300/forge/blob/1e295c2b47d65a2274388cd154866626ec6f404a/AGENTS.md#commits)
- [Taste](https://github.com/poipoi300/forge/blob/1e295c2b47d65a2274388cd154866626ec6f404a/AGENTS.md#taste)
