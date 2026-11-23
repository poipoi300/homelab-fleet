# homelab-fleet: specification

## 1. Product

`homelab-fleet` is an API-first homelab and fleet control plane for a personal home network. It unifies three operator workflows in one system.

The default landing screen is a calm grid of service cards. Each card shows status, provenance (`observed` or `modeled`), and direct links to each service (SillyTavern on the workstation, Bitwarden, Pi-hole, TrueNAS SCALE, Caddy-exposed apps, and `forge` projects on any host). A default-hidden, expandable sidebar reveals deep operator views without cluttering daily use.

Every machine, switch, gateway, DNS server, reverse proxy, auth provider, VPN, storage blade, and hosted app lives as a typed node in one desired-state graph. Two synchronized views render that graph. The physical rack map tracks exact `U` positions, `truenas-r{row}-c{col}` blade bays (1-indexed), switch faceplate ports, IPMI telemetry, and planned slots. The layered node canvas pairs ComfyUI-style typed nodes and sockets with Cisco Packet Tracer-style network simulation under toggleable lenses (Physical/L2, Network/DNS/VPN, Ingress/Auth/Apps).

Edits write to a versioned draft, never straight to live hardware. Running `fleet plan` validates wiring, checks IP/port/VLAN/DNS/auth invariants, computes live control-plane reachability so changes cannot strand the network, emits a topologically ordered execution DAG with redacted per-node diffs, and attaches dead-man rollback policy on control-plane-critical steps. Profiles compose through inheritance, mixins, and typed node overrides, and compile into zero-secret USB provisioning bundles.

The UI, CLI, and MCP server all call the same typed HTTP and WebSocket service registry.

## 2. Target home network topology

The initial seed model and Phase 1 observers target this real home network layout:

| Address | Role / Node ID | Hardware / OS | Management Boundary |
| --- | --- | --- | --- |
| `192.168.2.1` | `gateway-1` | Network gateway / router | Gateway driver (static leases, routes, WAN/LAN health) |
| `192.168.2.2` | `brain-1` | Ubuntu server ("brain & interconnect") | Docker Compose stack (Caddy, Authelia, Bitwarden with native client auth bypass, core services) plus native bare-metal WireGuard for low-latency game streaming. Stays free of heavy compute workloads. `arcus` (`apt`) and driver adapters manage it. |
| `192.168.2.3` | `pihole-1` | Raspberry Pi (Raspbian / Debian) | Pi-hole local DNS records, CNAMEs, upstream/adlists via Pi-hole API and `arcus` (`apt`). |
| `192.168.2.4` | `truenas-r1-c1` | Rack blade row 1, col 1 (TrueNAS SCALE) | Appliance OS managed strictly over TrueNAS SCALE WebSocket JSON-RPC API (never host `apt`). Hosts ZFS pools, Docker apps, and Ubuntu/Debian compute VMs running `arcus` + `t3 up --lan`. |
| `192.168.2.5` | `truenas-r1-c1-ipmi` | Blade `r1-c1` BMC / IPMI | IPMI / Redfish driver (power, fan curves, thermal/wattage telemetry, UID LED). |
| `truenas-r1-c2`, `r2-c1`, `r2-c2` | Planned blade clones | Identical chassis blades (offline until fans/power tuned) | Pre-modeled in Rack Map inheriting `blade-truenas-scale` profile with per-blade coordinates, IPs, and optional hardware mixins. |
| Managed L2/L3 switch | `unifi-sw-1` | UniFi switch | UniFi Network Controller API (ports, VLANs, trunks, PoE, link speed/MAC table). Never mutated via direct SSH that controller reprovisioning would wipe. |
| Off-rack workstation | `workstation-1` | Arch Linux (`workstation-1.home.arpa`, multi-core CPU, 64 GiB RAM, GPU) | Local host driver plus `forge-dashboard` / `forge.project.toml` bridge (SillyTavern, ComfyUI, local `forge` projects, T3 Code desktop environment set to `Manual only` in T3 load balancing). |

### Boundaries with companion tools

T3 Code remains the coding and distributed agent execution plane (`t3 up --lan`, `t3 service protect`, `/etc/t3code/policy.json`, Auto-balance routing threads off `workstation-1` onto blade compute VMs). `homelab-fleet` supervises T3 instances, checks provider auth health, tracks version drift, and deep-links into T3 threads without duplicating T3's editor or thread UI.

`forge` and `forge-dashboard` remain the repository quality-gate and per-project control room. `homelab-fleet` reads `forge-dashboard`'s API and `forge.project.toml` manifests so `forge` projects appear as service cards and app nodes across machines.

`arcus` owns OS package, dotfile, and unit convergence on Arch (`pacman`) and, in Phase 3, Ubuntu/Debian (`apt`) hosts and blade VMs. It never touches immutable TrueNAS SCALE host roots. Unattended `~/.agents` sync runs on a user-space timer without `sudo`, while OS-level `arcus apply` requires plan review.

Grok Bot never receives write credentials to `homelab-fleet`. At most it consumes read-only health digests.

## 3. Core data model

All domain objects live in `homelab_fleet.domain` as pure Pydantic v2 models with zero I/O. Model validators reject invalid states, malformed hostnames, control characters, dangling cross-node references, and inline secrets before any state hits disk.

### 3.1 Stable identifiers and secret references

Every entity ID must match `^[a-z0-9][a-z0-9-]{0,62}$` and remain unique within its collection. Hostnames follow RFC 1123 single-line syntax.

Topology graphs, profiles, mixins, drafts, snapshots, WebSocket patches, and USB provisioning bundles never store inline secrets. Credential fields accept a `SecretRef` with `provider` (`"bitwarden" | "onepassword" | "keyring" | "env"`) and `ref` (an opaque lookup key such as `bw://homelab/unifi-api/token`). Validators reject plaintext passwords, private keys, WireGuard `PrivateKey` lines, and API tokens in `overrides`, `params`, `tags`, and profile values. Serialized diffs and audit logs also pass through `redact_sensitive`.

### 3.2 Typed nodes (discriminated union)

Each `FleetNode` carries common identity and placement fields (`id`, `label`, `kind`, `lifecycle: "live" | "planned" | "decommissioned"`, `profile_id`, `mixins`, `overrides`, `params`, `rack_placement`, `canvas_pos`, `tags`, `control_plane_role: "hub" | "operator" | "critical_path" | "workload"`) plus kind-specific typed configuration:

| Kind | Models |
| --- | --- |
| `gateway` | Management IP, LAN CIDR, DHCP range, upstream gateway settings |
| `unifi_switch` | Management IP, controller URL/site, `SecretRef`, port count, VLAN catalog |
| `linux_host` | RFC 1123 hostname, OS family (`arch | ubuntu | debian | raspbian`), management IP, SSH user/port, `arcus` profile slug, `keep_lightweight` policy |
| `truenas_blade` | Hostname (`truenas-r{row}-c{col}` or `custom_hostname=true`), management IP, API URL, `SecretRef`, `bmc_node_id`, ZFS pool expectations |
| `ipmi_bmc` | BMC IP, `target_node_id`, protocol (`ipmi | redfish`), `SecretRef`, thermal ceiling (C), fan policy (`quiet | balanced | performance`) |
| `pihole_dns` | `host_node_id`, management IP, local domain suffix, `web_port`, `SecretRef` |
| `caddy_proxy` | `host_node_id`, compose stack or systemd unit, listen ports, TLS mode (`internal | acme`) |
| `authelia_auth` | `host_node_id`, compose stack or systemd unit, listen port, default policy (`deny | one_factor | two_factor`) |
| `wireguard_vpn` | `host_node_id`, deployment (`bare_metal | container`), interface (`wg0`), listen port, tunnel CIDR |
| `docker_stack` | `host_node_id`, compose project name, compose file path, published ports |
| `app_service` | `host_node_id`, category, runtime (`forge_project | systemd | docker | truenas_app | external`), bind host, port, protocol (`tcp | udp`), launch URL, health check path, controllable flag, enabled flag, optional `forge_project_id` |
| `t3_environment` | `host_node_id`, environment label, transport (`lan | tailscale | connect`), port, load-balance weight (`prefer | normal | less_often | manual_only`) |

`TopologyGraph` validates every `host_node_id`, `bmc_node_id`, and `target_node_id` reference and requires `hosts_workload` edges to match `host_node_id`.

### 3.3 Typed sockets and edges

Every node kind declares its allowed input and output `SocketSpec`s. A `TopologyEdge` connects `(source_node, source_socket) -> (target_node, target_socket)` and carries typed edge metadata. `TopologyGraph` rejects mismatched socket directions, unknown nodes, and self-loops (`source_node == target_node`).

| Socket kind | Allowed direction | Typed metadata |
| --- | --- | --- |
| `ethernet` | `unifi_switch` port -> NIC/BMC/gateway | `switch_port: int`, `vlan_id: int`, `trunk_vlans: list[int]`, `poe: bool`, `speed_mbps: int | None` |
| `manages_bmc` | `ipmi_bmc` -> `truenas_blade` / `linux_host` | `channel: str` |
| `dns_record` | `pihole_dns` -> `caddy_proxy` / host / app | `fqdn: str`, `record_type: "A" | "AAAA" | "CNAME"`, `target_ip: str | None` |
| `http_upstream` | `caddy_proxy` -> `app_service` / `docker_stack` / `truenas_blade` / `pihole_dns` / `authelia_auth` / `t3_environment` | `hostname: str`, `upstream_port: int`, `tls_upstream: bool`, `websocket: bool`, `auth_required: bool` |
| `auth_policy` | `authelia_auth` -> `caddy_proxy` | `domain_pattern: str`, `policy: "bypass" | "one_factor" | "two_factor" | "deny"`, `justification: str | None` |
| `wireguard_peer` | `wireguard_vpn` -> `linux_host` | `allowed_ips: list[str]`, `keepalive_s: int | None` |
| `hosts_workload` | `linux_host` / `truenas_blade` -> workload node | `isolation: "native" | "docker" | "vm" | "lxc"` |
| `depends_on` | Any workload -> Any workload/infra service | `hard: bool` |

### 3.4 Physical rack geometry

A `RackDefinition` defines `id`, `name`, `total_u`, optional blade chassis grid (`chassis_id`, `blade_rows`, `blade_cols`), and node placements. A `u_unit` placement pins a `node_id` to `u_start` and `u_height` without overlaps. A `blade_bay` placement pins a `node_id` to `(chassis_id, row, col)` with `row >= 1` and `col >= 1` without collisions. When `node.kind == "truenas_blade"`, the validator checks that its hostname matches `truenas-r{row}-c{col}` unless the operator sets `custom_hostname = true`.

### 3.5 Layered profile composition and provenance

Raw text patches on configs break silently during upgrades. `homelab-fleet` replaces them with deterministic layered profile composition across four layers:

1. Layer 0 supplies kind defaults from `node_kind_defaults(node_kind)`.
2. Layer 1 walks the base profile `extends` chain (rejecting cycles and mismatched kinds), letting child keys override parent keys.
3. Layer 2 applies ordered hardware or role mixins (`mixin-10gbe-nic`, `mixin-nvme-cache`, `mixin-quiet-fans`) in declaration order.
4. Layer 3 applies per-node typed `overrides` and substitutes template `params` (`{row}`, `{col}`, `{mgmt_ip}`).

Merge rules stay predictable across every type. Later layers replace scalars. Dicts merge recursively by key. Lists of named dicts carrying an `id` field merge by `id`, and an entry with `{"id": "<x>", "$remove": true}` drops the inherited item and prunes stale child provenance entries. Plain scalar lists replace unless the layer uses `{"$append": [...]}`.

`resolve_profile(...)` returns both the concrete `values` dict and sorted `provenance: list[ProvenanceEntry]` mapping every leaf path to `default`, `profile`, `mixin`, or `override`.

## 4. `fleet plan` simulator, preflight, and safe apply

### 4.1 Draft lifecycle and concurrency

Committed desired state carries a strictly monotonic `revision: int` (including on `reset-seed`). Every UI, CLI, or MCP edit mutates a named `Draft` pinned to `base_revision`. Applying a draft verifies `draft.base_revision == current.revision` and rejects stale drafts with HTTP 409. Quick dashboard toggles (`dashboard.toggle-service`) also execute `build_plan` and refuse blocked or non-low-risk changes.

### 4.2 Deterministic preflight checks

`build_plan` evaluates a staged draft against static invariants with zero network I/O.

Addressing and VLAN checks detect duplicate IPs (`error`), management IPs outside declared gateway LAN CIDRs (`error`), double-booked `(switch_id, switch_port)` edges (`error`), and switch port references beyond `port_count` or referencing undeclared VLANs (`error`).

Host port collision checks flag active listeners on the same host claiming the same `(protocol, port)` on overlapping bind addresses (`error`).

Ingress, DNS, and auth checks validate upstream ports across all target kinds (`app_service`, `docker_stack`, `pihole_dns`, `authelia_auth`, `t3_environment`, `truenas_blade`) as `error`, flag `planned` or disabled targets (`warning`), flag routes missing Pi-hole `dns_record` entries (`warning`), flag `auth_required=true` routes missing Authelia policies (`error`), and flag `policy="bypass"` lacking a justification (`warning`).

Control-plane reachability analysis builds the undirected connectivity graph strictly over `lifecycle == "live"` nodes connected by `ethernet`, `wireguard_peer`, `hosts_workload`, and `manages_bmc` edges (excluding planned hardware and logical `dns_record` edges). Running BFS from live `hub` roots emits `CONTROL_PLANE_STRANDED` (`error`) whenever a draft removes the last live hub or strands any live node. Articulation points (cut vertices) are computed on the union of `current` and `draft.graph` so drafts cannot hide critical nodes by deleting or demoting them.

Risk classification inspects both `before` and `after` node snapshots. Pure start/stop toggles of controllable non-critical `app_service` nodes classify as `low`. Non-controllable `app_service` edits classify as `high`. Spine nodes, `hub`/`operator`/`critical_path` roles, and cut vertices classify as `control_plane_critical`.

Step ordering uses Kahn's topological sort over real `hosts_workload`, `ethernet`, `manages_bmc`, `depends_on`, and `dns_record` edges, combined with expand-before-contract rules so creates complete before critical spine updates and teardowns execute in reverse dependency order. Every `control_plane_critical` step attaches a `RollbackSpec` (`deadman_revert`, `120s` default timeout). In Phase 1, apply commits desired state and records the required rollback policy; Phase 2 live hardware drivers execute the live revert timer.

### 4.3 Plan output contract

`ExecutionPlan` carries `plan_id`, `draft_id`, `base_revision`, `committed_revision`, `generated_at`, `topology_hash`, `diagnostics`, `blocked`, `cut_vertices`, `highest_risk`, and ordered `phases`. Each `PlanStep` specifies `step_id`, `node_id`, `node_kind`, `driver`, `operation`, `risk`, `summary`, `changes` (redacted `FieldChange` items including edge diffs), `depends_on`, `rollback`, `verification`, and `requires_break_glass`.

## 5. Inventory and discovery

Existing servers `.2` and `.3` hold live hand-tuned configs, so onboarding starts with read-only inventory ingestion. `InventoryService` samples live local host telemetry and listening TCP ports via `psutil`, scans configured roots for `forge.project.toml` manifests, feeds live port observations into `DashboardService`, and imports discovered services into reviewable staged drafts.

## 6. USB provisioning bundles and enrollment lifecycle

`profiles.preview-usb-bundle` and `profiles.build-usb-bundle` compile resolved profile values (including mixins and node params) into deterministic payloads plus `SHA256SUMS`. All YAML files emit through `yaml.safe_dump` and all shell variables quote through `shlex.quote` to block injection.

For Ubuntu and Debian `linux_host` targets, the builder emits `user-data` (Ubuntu `autoinstall` with `late-commands` copying files from `/cdrom/nocloud` and enabling a first-boot systemd oneshot), `meta-data`, `network-config` (Netplan v2), `bootstrap/homelab-fleet-bootstrap.service`, and `bootstrap/install.sh`. The bootstrap script verifies a pinned semver `arcus` release SHA-256 (never `releases/latest`), generates a local WireGuard keypair, installs the user-space `~/.agents` sync timer, pins the hub TLS certificate SHA-256, and redeems the one-time enrollment token via `POST /api/services/profiles/actions/redeem-enrollment`.

TrueNAS SCALE does not ship an official unattended installer ISO. For `truenas_blade` targets, the builder therefore emits a post-install seed and enrollment bundle (`truenas-seed.json`, `enrollment.json`, `profile.resolved.json`, `bootstrap/register-blade.sh`, `SHA256SUMS`) run once on first boot after installing the official TrueNAS SCALE ISO.

USB media never hold long-lived secrets. `scan_bundle_for_secrets` inspects every file for private keys, WireGuard `PrivateKey` lines, passwords, and API tokens and aborts on any hit. `build-usb-bundle` validates the bundle before storing the SHA-256 hash of its single-use enrollment token in SQLite. `redeem-enrollment` burns tokens atomically on first use, and `revoke-enrollment` revokes unused tokens interactively.

## 7. Schema-driven architecture, API, and MCP server

### 7.1 Self-describing services

The backend reuses `forge-dashboard`'s `Service[ConfigT, StateT]` framework with `x-ui` JSON Schema hints, `require_output_fields` OpenAPI post-processing, RFC 6902 WebSocket state patches, and generated TypeScript types (`web/src/api/schema.d.ts`) imported directly by the frontend and verified against drift in CI.

### 7.2 Backend service inventory

| Service ID | Responsibility |
| --- | --- |
| `dashboard` | Derives the Service Card Grid with live observed vs modeled status and preflight-gated toggles |
| `topology` | Owns committed desired graph, staged drafts, node/edge CRUD, monotonic revisions |
| `rack` | Physical rack layouts, U-unit and blade-bay geometry, switch port bindings |
| `profiles` | Layered profiles with Layer 0 defaults and provenance, USB bundle compiler, enrollment redeem/revoke |
| `planner` | `fleet plan` preflight simulator, live reachability and cut-vertex analyzer, Kahn toposort DAG, gated apply |
| `inventory` | Read-only live local observation, `forge.project.toml` discovery, staged draft import |
| `drivers` | Self-describing catalog of all 12 node drivers and declared sockets |
| `audit` | Live-updating append-only audit log of UI, API, CLI, and MCP operations |

### 7.3 MCP server and agent capability tiers

`homelab-fleet mcp` projects `ServiceDescriptor` actions into MCP tools over resilient JSON-RPC 2.0 stdio (catching parse and internal errors and staying silent on id-less notifications). Actions marked `interactive_only=true` (`planner.mint-approval`, `topology.reset-seed`, `profiles.revoke-enrollment`) never appear in MCP and fail with HTTP 403 if called over MCP.

| Tier | Allowed operations | Blocked operations |
| --- | --- | --- |
| `read_only` | `fleet_state`, `query=true` actions, preflight simulation, profile resolution | All state mutations, drafts, apply, provisioning |
| `plan_only` (default) | `read_only` plus draft CRUD, `fleet plan`, USB bundle preview, `inventory.scan` | `apply`, toggling live services, minting enrollment tokens |
| `apply_safe` | `plan_only` plus `low`-risk plans (pure start/stop toggles of controllable non-critical apps) | `medium`/`high`/`control_plane_critical` plans, non-controllable apps, spine edits |
| `full_operator` | Non-interactive actions; `high` and `control_plane_critical` plans still require a single-use human approval token minted from UI or CLI by a distinct actor | Self-minting approvals, interactive-only actions, unapproved critical plans |

`audit` records every MCP call (including reads, queries, and denied attempts), every API mutation, and every config update, pushing updates live over WebSocket.

## 8. UI and visual architecture

Opening `/` displays the service card grid with dark and light theme support (`prefers-color-scheme` plus a header toggle). Each card shows title, host, category, status badge (icon plus label plus tone), observed/modeled indicator, launch link, and quick Start/Stop button when `controllable=true`.

The operator sidebar starts hidden (`sidebarOpen = false`) and toggles via the Menu button (`aria-controls="operator-sidebar"`) or `[` shortcut. It reveals Dashboard, Rack Map (semantic ARIA lists on blade bays and switch ports), Node Canvas (declared sockets rendered per node, layer lenses, Committed vs Draft editing via `SchemaForm`), Plan & Apply (Create Draft, Run `fleet plan`, per-step diffs and rollback specs, Mint Approval Token, Apply Plan), Profiles & USB (field provenance inspector and USB bundle preview), and schema-driven Settings with inline error alerts. WebSockets reconnect with exponential backoff and request `resync` on any revision gap.

## 9. Security and access model

`OriginGuard` and `TrustedHostMiddleware` restrict requests to loopback (`127.0.0.1`, `localhost`, `::1`) unless `--allow-host` explicitly authorizes additional hostnames.

`resolve_http_identity` enforces strict HTTP peer authentication. Loopback peers operate as `("local", "full_operator")`. Direct peers in `trusted_proxies` must send `Remote-User` (else HTTP 401) and map `Remote-Groups` (`fleet-readonly` -> `read_only`, `fleet-planner` -> `plan_only`, otherwise `full_operator`). Untrusted non-loopback peers always receive HTTP 403.

Drivers invoke typed APIs or strict `argv` lists with validated inputs, never `shell=True`. No `SecretRef` resolution ever enters API payloads, WebSocket patches, audit logs, or USB bundles.

## 10. Delivery phases

Phase 1 (this scaffold) delivers the specification, architecture doc, `forge`-linked CI and gates (`poipoi300/forge@a47512d`), pure domain core, schema-driven FastAPI + WebSocket runtime, local host and `forge.project.toml` observers, tier-enforced MCP server with live audit log, CLI (`serve`, `plan --format text|json`, `approve`, `apply`, `mcp`), and React 19 / Bun / Tailwind v4 WebUI.

Phase 2 adds live hardware drivers and safe writes for `.2` (Docker Compose, Caddy, Authelia, WireGuard), `.3` (Pi-hole), `.4/.5` (TrueNAS SCALE WebSocket JSON-RPC and IPMI/Redfish), and the UniFi Controller API, plus the live dead-man rollback daemon and real blade cloning from `truenas-r1-c1` to `r1-c2`, `r2-c1`, and `r2-c2`.

Phase 3 adds the `[packages].apt` backend to `arcus`, publishes the `server-worker` profile with unattended `~/.agents` sync, stamps out Ubuntu compute VMs on each TrueNAS blade running `t3 up --lan` and `t3 service protect`, and wires VictoriaMetrics and T3 OTLP telemetry.

Phase 4 adds live packet-trace simulation (`Client -> DNS -> Caddy/Authelia -> Backend`), hardware thermal/fan automation rules, and optional read-only health digests for Grok Bot.
