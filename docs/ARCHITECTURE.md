# Architecture and decisions

`docs/SPEC.md` specifies what `homelab-fleet` builds. This document records repository structure, AST-enforced module boundaries, and core design decisions.

## Module boundaries

`test/test_dependencies.py` parses every Python module under `src/homelab_fleet/`, resolves both absolute and relative imports, bans builtin `open(...)` calls inside `domain`, and enforces inward-only dependencies. Pure domain models carry zero I/O, filesystem, network, database, or web framework imports.

| Package | Owns | Allowed internal imports | Forbidden third-party / I/O imports |
| --- | --- | --- | --- |
| `homelab_fleet.domain` | Secret hygiene, typed nodes/sockets/edges, rack geometry, layered profile resolver with provenance, `fleet plan` preflight & reachability planner, USB provisioning bundle compiler, default homelab seed | *(none)* | `fastapi`, `starlette`, `uvicorn`, `aiosqlite`, `httpx`, `psutil`, `websockets`, `subprocess`, `socket`, `sqlite3`, `urllib`, `http`, `requests`, `shutil`, `tempfile`, `os`, `pathlib`, `io` (plus builtin `open()`) |
| `homelab_fleet.core` | Self-describing `Service` base, `ServiceDescriptor`, `EventBus`, `StateHub` (RFC 6902 patches), `Runtime` with invocation context and audit hooks, SQLite WAL `Database` with `BEGIN IMMEDIATE` atomic transactions, `DataPaths` | `domain` | `fastapi`, `starlette`, `uvicorn` |
| `homelab_fleet.drivers` | `NodeDriver` descriptors, live local `psutil` observer (CPU, RAM, listening ports), read-only `forge.project.toml` discovery | `domain`, `core` | `fastapi`, `starlette`, `uvicorn` |
| `homelab_fleet.services` | Concrete self-describing services (`dashboard`, `topology`, `rack`, `profiles`, `planner`, `inventory`, `drivers`, `audit`) | `domain`, `core`, `drivers` | `fastapi`, `starlette`, `uvicorn` |
| `homelab_fleet.api` | FastAPI app factory, `OriginGuard`, `TrustedHostMiddleware`, fail-closed `resolve_http_identity`, rate-limited `/api/enroll`, `/api/events` WebSocket stream, OpenAPI post-processing, static SPA hosting | `domain`, `core`, `drivers`, `services` | *(none)* |
| `homelab_fleet.mcp_server` | MCP tool projection excluding `interactive_only` actions, capability-tier policy enforcement, resilient JSON-RPC 2.0 stdio transport | `domain`, `core`, `services` | `uvicorn` |
| `homelab_fleet.cli` / `homelab_fleet.server` | Thin CLI (`serve`, `openapi`, `descriptors`, `plan`, `approve`, `apply`, `mcp`) and uvicorn assembly | all | *(none)* |

## Key decisions

### 1. Reusing `forge-dashboard`'s schema-driven UI pattern with `impeccable` Operate mode

Every backend service and node driver emits JSON Schema annotated with `x-ui` display hints. Generic React components under `web/src/schema/` (`schema.ts`, `SchemaForm.tsx`, `SchemaView.tsx`) render settings forms and draft node editors directly from those descriptors.

`require_output_fields` marks every property required on response-only OpenAPI schemas because Pydantic always serializes defaulted fields. Input schemas keep optional fields intact. `bun run --cwd web gen:api` regenerates `web/openapi.json`, `web/test/fixtures/services.json`, and `web/src/api/schema.d.ts` from the live app. `web/src/api/client.ts` imports generated types straight from `schema.d.ts`, and both `test/test_api_schema_drift.py` and CI `web-gates` fail on drift.

UI/UX craft follows `impeccable` in **Operate** mode: `PRODUCT.md` captures durable product truth, `web/src/index.html` and `web/src/styles.css` deliver flash-free dark/light parity and themed browser surfaces, `impeccable detect` checks mechanical craft rules on edits, and Phase 2 captures `DESIGN.md` with live-browser `/impeccable polish` and `/impeccable audit`.

### 2. Splitting TrueNAS SCALE blades into appliance and VM layers

TrueNAS SCALE boots an immutable appliance root filesystem where host `apt` is unsupported and upgrades wipe local packages. `homelab-fleet` therefore models `truenas-r{r}-c{c}` as a `truenas_blade` node managed over TrueNAS WebSocket JSON-RPC alongside its `ipmi_bmc` node (`.5`, `.7`, `.9`, `.11`). Ubuntu or Debian compute guests running `arcus` and headless T3 workers appear as `linux_host` nodes carrying `host_node_id` and a `hosted-on` input socket wired to the blade through `hosts_workload` edges.

### 3. Layered profiles with provenance instead of text patches

Raw text patches break during schema updates and hide value origins. `domain/profiles.py` merges Layer 0 schema defaults (`node_kind_defaults`), profile `extends` chains, ordered hardware mixins, and per-node overrides with template parameters, checking both raw parameters and resolved outputs against `assert_no_inline_secrets`. Named-item lists merge by `id`, and `{"id": "...", "$remove": true}` drops inherited entries while pruning stale child provenance entries without leaving tombstones.

### 4. Control-plane safety, atomic commits, cross-process sync, and human-only approvals

`domain/planner.py` builds the undirected live physical underlay strictly from `lifecycle == "live"` nodes across explicit `ethernet` and `hosts_workload` edges (excluding planned switches, implicit `host_node_id` shortcuts, logical `dns_record`, overlay `wireguard_peer`, and sideband `manages_bmc` links). BFS from the primary live hub root emits `CONTROL_PLANE_STRANDED` (`error`) whenever a draft isolates any live node, splits live hubs into disconnected islands, or removes the last hub. Cut vertices are computed as the union of the cut-vertex sets of `current` and `draft.graph`, and risk classification inspects both `before` and `after` node snapshots plus before/after edge endpoint risk floors so edge-ID rebinding or node demotion cannot downgrade critical changes.

Kahn topological sort orders steps across all real dependency edges with stage-consistent `dns_record` orientation and transitive reachability checks on expand-before-contract rules, while preflight verifies global `depends_on` acyclicity across the entire draft graph (`DEPENDENCY_CYCLE`) and checks explicit node overrides/mixins against typed `node.config` fields (`PROFILE_CONFIG_MISMATCH`). Full-graph diffing covers nodes, every edge kind, and rack definitions, and `ExecutionPlan.plan_id` hashes both `topology_hash` and referenced profile/mixin contents so post-approval profile edits invalidate existing approval tokens. `Database.read_planning_snapshot` fetches `(committed, drafts, profiles, mixins, profile_version)` in one SQLite WAL `BEGIN` read transaction so planning, quick toggles, and profile preflight never read torn snapshots; `Database.put_profile_or_mixin_atomic` verifies topology revision, profile version, and open drafts hash CAS inside `BEGIN IMMEDIATE` (returning HTTP 409 on race), and `Database.commit_topology_atomic` verifies revision CAS, stored draft `topology_hash`, and `profiles_meta.version`, burns any `(token_hash, plan_id, topology_hash)` approval atomically, writes the topology, and deletes the draft in one transaction. `Runtime` polls SQLite `PRAGMA data_version` and syncs before WebSocket `hello`/`resync` so CLI and MCP writes push live topology and audit patches over WebSocket. Critical actions (`planner.mint-approval`, `topology.reset-seed`, `profiles.revoke-enrollment`) carry `interactive_only=True`, and `PlannerService.apply` enforces the positive `apply_safe` single-step toggle predicate across all channels.

### 5. Zero-secret, injection-hardened USB provisioning and `/api/enroll`

`domain/provisioning.py` compiles bundles from resolved profile values using `yaml.safe_dump` for `user-data`/`meta-data`/`network-config`, strictly typed and allowlisted `profile.resolved.json` and `truenas-seed.json` (narrowing `hardware` to `nics`/`fan_policy` and validating `zfs_pools`), strict RFC 3986 URL validation, `shlex.quote` for every shell variable, and positional arguments for `su - ... -c` (never interpolating URLs into command strings). `BundleRequest` pins a semver `arcus_version` tag matching `arcus_sha256`, rejects multiline SSH keys, and rejects `raspbian` and `ssh_user="root"` for unattended Linux bundles. Ubuntu bundles emit Subiquity `autoinstall` with `user-data.users` (`lock_passwd: true`, `NOPASSWD:ALL`), `/proc/mounts`-aware label-based `CIDATA` mounting with octal unescaping, and an enabled user-space `~/.agents` sync timer; Debian bundles emit native cloud-init `#cloud-config`; TLS verification pins either leaf cert/SPKI (`curl --cacert <chain> --capath <empty> --pinnedpubkey <leaf>`) or a presented CA cert/SPKI (including Caddy `tls internal` / ACME intermediate CAs) verified via `openssl verify -no-CApath -no-CAstore -partial_chain` (`-verify_ip`/`-verify_hostname`) and `curl --cacert <pinned-ca> --capath <empty> --pinnedpubkey <verified-leaf>` alone. `build-usb-bundle` rejects the all-zero preview placeholder `hub_cert_sha256` on HTTPS hubs (`422`), and `scan_bundle_for_secrets` checks every text and JSON output file before persisting any enrollment token hash in SQLite. Booting machines call the dedicated rate-limited `POST /api/enroll` endpoint (normalizing IPv6 clients to `/64`), which atomically validates and burns the token and stores any submitted WireGuard public key in SQLite.

### 6. Forge-linked CI and the `poipoi300/forge#15` TypeScript bridge

Both `.pre-commit-config.yaml` and `.github/workflows/ci.yml` pin `poipoi300/forge` at the exact 40-character commit SHA `a47512d3105319c5521e6a657ec31c1db6cbd80d`. All 11 forge hygiene hooks, `no-todo`, Python lint/type hooks, policy tests, and Python push coverage (`>= 90%` merged across Linux, macOS, and Windows) execute through `poipoi300/forge/.github/workflows/gates.yml@<sha>`.

Until `poipoi300/forge#15` adds native Bun/TypeScript coverage to `forge`, `.github/workflows/ci.yml` runs companion `web-gates` (3-OS matrix checking `schema.d.ts` drift, Biome, `tsc`, production build, and LCOV tests) and `web-coverage` (`diff-cover --fail-under=90` across all three OS reports). `test/test_registry.py` enforces exact parity across `.pre-commit-config.yaml`, `forge.project.toml`, and both CI jobs.
