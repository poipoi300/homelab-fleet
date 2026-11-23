# Architecture and decisions

`docs/SPEC.md` specifies what `homelab-fleet` builds. This document records repository structure, AST-enforced module boundaries, and core design decisions.

## Module boundaries

`test/test_dependencies.py` parses every Python module under `src/homelab_fleet/` and enforces inward-only dependencies. Pure domain models carry zero I/O, web, or database imports, while adapters sit at the edges.

| Package | Owns | Allowed internal imports | Forbidden third-party imports |
| --- | --- | --- | --- |
| `homelab_fleet.domain` | Typed nodes/sockets/edges, rack geometry, layered profile resolver with provenance, `fleet plan` preflight & cut-vertex reachability planner, USB provisioning bundle compiler, default homelab seed | *(none)* | `fastapi`, `starlette`, `uvicorn`, `aiosqlite`, `httpx`, `psutil`, `websockets` |
| `homelab_fleet.core` | Self-describing `Service` base, `x-ui` hints, `ServiceDescriptor`, `EventBus`, `StateHub` (RFC 6902 patches), `Runtime`, SQLite WAL `Database`, `DataPaths`, `AuditStore` | `domain` | `fastapi`, `starlette`, `uvicorn` |
| `homelab_fleet.drivers` | `NodeDriver` protocol, driver catalog registry, read-only & apply hardware/service adapters (`local_host`, `forge_bridge`, and typed driver descriptors for TrueNAS, IPMI, UniFi, Caddy, Authelia, WireGuard, Pi-hole, Docker Compose, T3) | `domain`, `core` | `fastapi`, `starlette`, `uvicorn` |
| `homelab_fleet.services` | Concrete self-describing services (`dashboard`, `topology`, `rack`, `profiles`, `planner`, `inventory`, `drivers`, `audit`) | `domain`, `core`, `drivers` | `fastapi`, `starlette`, `uvicorn` |
| `homelab_fleet.api` | FastAPI app factory, `OriginGuard` + `TrustedHostMiddleware` + trusted-proxy SSO guard, `/api/events` WebSocket stream, OpenAPI schema post-processing, static SPA hosting | `domain`, `core`, `drivers`, `services` | *(none)* |
| `homelab_fleet.mcp_server` | MCP tool projection from `ServiceDescriptor`, capability-tier policy enforcement (`read_only`, `plan_only`, `apply_safe`, `full_operator`), human approval token check, JSON-RPC stdio transport | `domain`, `core`, `services` | `uvicorn` |
| `homelab_fleet.cli` / `homelab_fleet.server` | Thin CLI & uvicorn server entrypoints (`serve`, `openapi`, `descriptors`, `plan`, `mcp`) | all | *(none)* |

## Key decisions

### 1. Reusing `forge-dashboard`'s schema-driven UI pattern

Every backend service and node driver emits JSON Schema annotated with `x-ui` display hints (`widget`, `group`, `order`, `advanced`, `hidden`, `format`, `tones`, `columns`, `visible_if`, `slot`, `bind`). Generic React components under `web/src/schema/` (`schema.ts`, `SchemaForm.tsx`, `SchemaView.tsx`) render settings forms and node inspectors straight from those descriptors.

`require_output_fields` marks every property required on response-only OpenAPI schemas because Pydantic always serializes defaulted fields. Input and request schemas keep optional fields intact. `bun run --cwd web gen:api` regenerates `web/openapi.json`, `web/test/fixtures/services.json`, and `web/src/api/schema.d.ts` from the live app, and `test/test_api_schema_drift.py` fails on any mismatch.

### 2. Splitting TrueNAS SCALE blades into appliance and VM layers

TrueNAS SCALE boots an immutable appliance root filesystem where running `apt` on the host is unsupported and upgrades wipe local packages. `homelab-fleet` therefore models `truenas-r{r}-c{c}` as a `truenas_blade` node managed over the TrueNAS WebSocket JSON-RPC API alongside its `ipmi_bmc` node (`.5`). Ubuntu or Debian compute guests running `arcus` and headless T3 workers appear as `linux_host` nodes linked to the blade through `hosts_workload` edges.

### 3. Layered profiles with provenance instead of text patches

Raw text patches over config files break during schema updates and obscure where values originated. `domain/profiles.py` instead merges `default -> profile extends chain (DAG) -> ordered mixins -> node overrides + template params`. Lists of named objects merge by `id`, and an object with `{"id": "...", "$remove": true}` drops an inherited entry cleanly.

Every resolved field carries a `ProvenanceEntry` recording the winning layer. Operators inspect field origins directly and reset single overrides back to inherited defaults when a blade receives upgraded hardware (such as adding `mixin-10gbe-nic` to `truenas-r1-c2`).

### 4. Control-plane safety and reachability analysis

`domain/planner.py` constructs the connectivity graph from `ethernet`, `wireguard_peer`, `hosts_workload`, and `dns_record` edges starting at `control_plane_role in {"hub", "operator"}`. The planner computes articulation points (cut vertices) and marks any step touching a cut vertex or mutating `gateway`, `unifi_switch`, `pihole_dns`, `caddy_proxy`, `authelia_auth`, or `wireguard_vpn` as `control_plane_critical`.

Create and update steps run in dependency order (`physical/l2 -> network/vpn -> host/storage -> workloads -> ingress/auth -> dns`). Delete steps run in exact reverse order. Every `control_plane_critical` step requires a `RollbackSpec` with a bounded dead-man timer (`30..600` seconds) unless explicitly overridden via break-glass.

### 5. Zero long-lived secrets on USB provisioning media

`domain/provisioning.py` builds a pure `ProvisioningBundle` (`files: dict[str, str]` plus SHA-256 manifest) containing only public keys, pinned hub TLS fingerprints, OS and `arcus` bootstrap files, and a single-use, TTL-bounded enrollment token. Before returning any bundle, `scan_bundle_for_secrets` inspects every file for private-key headers or inline secret markers and raises `BundleSecurityError` on any match.

### 6. Forge-linked CI and the `poipoi300/forge#15` TypeScript bridge

Both `.pre-commit-config.yaml` and `.github/workflows/ci.yml` pin `poipoi300/forge` at the exact 40-character commit SHA `a47512d3105319c5521e6a657ec31c1db6cbd80d`. All 11 forge hygiene hooks, `no-todo`, Python commit hooks (`ruff-format`, `ruff-check`, `mypy`), policy tests (`gate-registry`, `dependency-boundaries`, `api-schema-drift`), and Python push coverage (`tests-and-diff-coverage --python`, enforcing >= 90% merged diff coverage across Linux, macOS, and Windows) execute through `poipoi300/forge/.github/workflows/gates.yml@<sha>`.

Because `poipoi300/forge#15` (Coverage gate for Bun and TypeScript) has not merged upstream yet, `gates.yml` does not install `bun` or run `web/` hooks. Until `#15` lands, `.github/workflows/ci.yml` runs a companion `web-gates` matrix (`ubuntu-24.04`, `macos-15`, `windows-2025`) using SHA-pinned `oven-sh/setup-bun` and `astral-sh/setup-uv` to enforce `biome check .`, `tsc --noEmit -p .`, `bun run build`, and `bun test --coverage` with `diff-cover >= 90%` over `web/`. `forge.project.toml` registers both Python and TypeScript checks for `forge-dashboard`, and `test/test_registry.py` enforces exact parity across `.pre-commit-config.yaml`, `forge.project.toml`, and `.github/workflows/ci.yml`.
