# Architecture and decisions

`docs/SPEC.md` specifies what `homelab-fleet` builds. This document records repository structure, AST-enforced module boundaries, and core design decisions.

## Module boundaries

`test/test_dependencies.py` parses every Python module under `src/homelab_fleet/`, resolves both absolute and relative imports, and enforces inward-only dependencies. Pure domain models carry zero I/O, network, database, or web framework imports.

| Package | Owns | Allowed internal imports | Forbidden third-party / I/O imports |
| --- | --- | --- | --- |
| `homelab_fleet.domain` | Secret hygiene, typed nodes/sockets/edges, rack geometry, layered profile resolver with provenance, `fleet plan` preflight & reachability planner, USB provisioning bundle compiler, default homelab seed | *(none)* | `fastapi`, `starlette`, `uvicorn`, `aiosqlite`, `httpx`, `psutil`, `websockets`, `subprocess`, `socket`, `sqlite3`, `urllib`, `http`, `requests`, `shutil`, `tempfile` |
| `homelab_fleet.core` | Self-describing `Service` base, `ServiceDescriptor`, `EventBus`, `StateHub` (RFC 6902 patches), `Runtime` with invocation context and audit hooks, SQLite WAL `Database`, `DataPaths` | `domain` | `fastapi`, `starlette`, `uvicorn` |
| `homelab_fleet.drivers` | `NodeDriver` descriptors, live local `psutil` observer (CPU, RAM, listening ports), read-only `forge.project.toml` discovery | `domain`, `core` | `fastapi`, `starlette`, `uvicorn` |
| `homelab_fleet.services` | Concrete self-describing services (`dashboard`, `topology`, `rack`, `profiles`, `planner`, `inventory`, `drivers`, `audit`) | `domain`, `core`, `drivers` | `fastapi`, `starlette`, `uvicorn` |
| `homelab_fleet.api` | FastAPI app factory, `OriginGuard`, `TrustedHostMiddleware`, `resolve_http_identity`, `/api/events` WebSocket stream, OpenAPI post-processing, static SPA hosting | `domain`, `core`, `drivers`, `services` | *(none)* |
| `homelab_fleet.mcp_server` | MCP tool projection excluding `interactive_only` actions, capability-tier policy enforcement, resilient JSON-RPC 2.0 stdio transport | `domain`, `core`, `services` | `uvicorn` |
| `homelab_fleet.cli` / `homelab_fleet.server` | Thin CLI (`serve`, `openapi`, `descriptors`, `plan`, `approve`, `apply`, `mcp`) and uvicorn assembly | all | *(none)* |

## Key decisions

### 1. Reusing `forge-dashboard`'s schema-driven UI pattern

Every backend service and node driver emits JSON Schema annotated with `x-ui` display hints. Generic React components under `web/src/schema/` (`schema.ts`, `SchemaForm.tsx`, `SchemaView.tsx`) render settings forms and draft node editors directly from those descriptors.

`require_output_fields` marks every property required on response-only OpenAPI schemas because Pydantic always serializes defaulted fields. Input schemas keep optional fields intact. `bun run --cwd web gen:api` regenerates `web/openapi.json`, `web/test/fixtures/services.json`, and `web/src/api/schema.d.ts` from the live app. `web/src/api/client.ts` imports generated types straight from `schema.d.ts`, and both `test/test_api_schema_drift.py` and CI `web-gates` fail on drift.

### 2. Splitting TrueNAS SCALE blades into appliance and VM layers

TrueNAS SCALE boots an immutable appliance root filesystem where host `apt` is unsupported and upgrades wipe local packages. `homelab-fleet` therefore models `truenas-r{r}-c{c}` as a `truenas_blade` node managed over TrueNAS WebSocket JSON-RPC alongside its `ipmi_bmc` node (`.5`). Ubuntu or Debian compute guests running `arcus` and headless T3 workers appear as `linux_host` nodes linked to the blade through `hosts_workload` edges.

### 3. Layered profiles with provenance instead of text patches

Raw text patches break during schema updates and hide value origins. `domain/profiles.py` merges Layer 0 schema defaults (`node_kind_defaults`), profile `extends` chains, ordered hardware mixins, and per-node overrides with template parameters. Named-item lists merge by `id`, and `{"id": "...", "$remove": true}` drops inherited entries while pruning stale child provenance entries.

### 4. Control-plane safety, reachability, and human-only approvals

`domain/planner.py` builds the undirected live connectivity graph strictly from `lifecycle == "live"` nodes across `ethernet`, `wireguard_peer`, `hosts_workload`, and `manages_bmc` edges (excluding planned switches and logical `dns_record` edges). BFS from live hub roots emits `CONTROL_PLANE_STRANDED` (`error`) whenever a draft strands live nodes or removes the last hub. Articulation points cover the union of `current` and `draft.graph`, and risk classification inspects both `before` and `after` node snapshots so drafts cannot downgrade critical nodes.

Kahn topological sort orders steps by real graph dependencies (`hosts_workload`, `ethernet`, `manages_bmc`, `depends_on`, `dns_record`) and enforces expand-before-contract ordering. Critical actions (`planner.mint-approval`, `topology.reset-seed`, `profiles.revoke-enrollment`) carry `interactive_only=True` so MCP agents can never self-approve plans, and approval tokens consume atomically via `UPDATE ... WHERE consumed_at IS NULL`.

### 5. Zero-secret, injection-hardened USB provisioning

`domain/provisioning.py` compiles bundles from resolved profile values using `yaml.safe_dump` for `user-data`/`meta-data`/`network-config` and `shlex.quote` for every shell variable. `BundleRequest` pins a semver `arcus_version` tag matching `arcus_sha256` and rejects multiline SSH keys. `scan_bundle_for_secrets` checks every output file before persisting any enrollment token hash in SQLite, and `profiles.redeem-enrollment` burns tokens atomically on first boot.

### 6. Forge-linked CI and the `poipoi300/forge#15` TypeScript bridge

Both `.pre-commit-config.yaml` and `.github/workflows/ci.yml` pin `poipoi300/forge` at the exact 40-character commit SHA `a47512d3105319c5521e6a657ec31c1db6cbd80d`. All 11 forge hygiene hooks, `no-todo`, Python lint/type hooks, policy tests, and Python push coverage (`>= 90%` merged across Linux, macOS, and Windows) execute through `poipoi300/forge/.github/workflows/gates.yml@<sha>`.

Until `poipoi300/forge#15` adds native Bun/TypeScript coverage to `forge`, `.github/workflows/ci.yml` runs companion `web-gates` (3-OS matrix checking `schema.d.ts` drift, Biome, `tsc`, production build, and LCOV tests) and `web-coverage` (`diff-cover --fail-under=90` across all three OS reports). `test/test_registry.py` enforces exact parity across `.pre-commit-config.yaml`, `forge.project.toml`, and both CI jobs.
