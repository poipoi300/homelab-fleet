# homelab-fleet: specification

## 1. Product

`homelab-fleet` is an API-first homelab and fleet control plane for a personal home network. It unifies three operator workflows in one system.

The default landing screen is a calm grid of service cards with live status badges and direct links to each service (SillyTavern on the workstation, Bitwarden, Pi-hole, TrueNAS SCALE, Caddy-exposed apps, and `forge` projects on any host). A default-hidden, expandable sidebar reveals deep operator views without cluttering daily use.

Every machine, switch, gateway, DNS server, reverse proxy, auth provider, VPN, storage blade, and hosted app lives as a typed node in one desired-state graph. Two synchronized views render that graph. The physical rack map tracks exact `U` positions, `truenas-r{row}-c{col}` blade bays (1-indexed), switch faceplate ports, IPMI telemetry, and planned slots. The layered node canvas pairs ComfyUI-style typed nodes and sockets with Cisco Packet Tracer-style network simulation under toggleable lenses (Physical/L2, Network/DNS/VPN, Ingress/Auth/Apps).

Edits write to a versioned draft, never straight to live hardware. Running `fleet plan` validates wiring, checks IP/port/VLAN/DNS/auth invariants, computes control-plane reachability so changes cannot strand the network, emits a topologically ordered execution DAG with per-node diffs, and enforces dead-man rollback on control-plane-critical steps. Profiles compose through inheritance, mixins, and typed node overrides, and compile into unattended USB provisioning bundles with zero long-lived secrets.

The UI, CLI, and MCP server all call the same typed HTTP and WebSocket service registry.

## 2. Target home network topology

The initial seed model and Phase 1 observers target this real home network layout:

| Address | Role / Node ID | Hardware / OS | Management Boundary |
| --- | --- | --- | --- |
| `192.168.2.1` | `gateway-1` | Network gateway / router | Gateway driver (static leases, routes, WAN/LAN health) |
| `192.168.2.2` | `brain-1` | Ubuntu server ("brain & interconnect") | Docker Compose stack (Caddy, Authelia, Bitwarden, core services) plus native bare-metal WireGuard for low-latency game streaming. Stays free of heavy compute workloads. `arcus` (`apt`) and driver adapters manage it. |
| `192.168.2.3` | `pihole-1` | Raspberry Pi (Raspbian / Debian) | Pi-hole local DNS records, CNAMEs, upstream/adlists via Pi-hole API and `arcus` (`apt`). |
| `192.168.2.4` | `truenas-r1-c1` | Rack blade row 1, col 1 (TrueNAS SCALE) | Appliance OS managed strictly over TrueNAS SCALE WebSocket JSON-RPC API (never host `apt`). Hosts ZFS pools, Docker apps, and Ubuntu/Debian compute VMs running `arcus` + `t3 up --lan`. |
| `192.168.2.5` | `truenas-r1-c1-ipmi` | Blade `r1-c1` BMC / IPMI | IPMI / Redfish driver (power, fan curves, thermal/wattage telemetry, UID LED). |
| `truenas-r1-c2`, `r2-c1`, `r2-c2` | Planned blade clones | Identical chassis blades (offline until fans/power tuned) | Pre-modeled in Rack Map inheriting `blade-truenas-scale` profile with per-blade coordinates, IPs, and optional hardware mixins. |
| Managed L2/L3 switch | `unifi-sw-1` | UniFi switch | UniFi Network Controller API (ports, VLANs, trunks, PoE, link speed/MAC table). Never mutated via direct SSH that controller reprovisioning would wipe. |
| Off-rack workstation | `workstation-1` | Arch Linux (`workstation-1.home.arpa`, multi-core CPU, 64 GiB RAM, GPU) | Local host driver plus `forge-dashboard` / `forge.project.toml` bridge (SillyTavern, ComfyUI, local `forge` projects, T3 Code desktop environment set to `Manual only` in T3 load balancing). |

### Boundaries with companion tools

T3 Code remains the coding and distributed agent execution plane (`t3 up --lan`, `t3 service protect`, `/etc/t3code/policy.json`, Auto-balance routing threads off `workstation-1` onto compute VMs on the blades). `homelab-fleet` supervises T3 instances, checks provider auth health, tracks version drift, and deep-links into T3 threads without duplicating T3's editor or thread UI.

`forge` and `forge-dashboard` remain the repository quality-gate and per-project control room. `homelab-fleet` reads `forge-dashboard`'s API and `forge.project.toml` manifests so `forge` projects appear as service cards and app nodes across machines.

`arcus` owns OS package, dotfile, and unit convergence on Arch (`pacman`) and, in Phase 3, Ubuntu/Debian (`apt`) hosts and blade VMs. It never touches immutable TrueNAS SCALE host roots. Unattended `~/.agents` sync runs on a user-space timer without `sudo`, while OS-level `arcus apply` requires plan review.

Grok Bot never receives write credentials to `homelab-fleet`. At most it consumes read-only health digests.

## 3. Core data model

All domain objects live in `homelab_fleet.domain` as pure Pydantic v2 models with zero I/O. Model validators reject invalid states before any state hits disk.

### 3.1 Stable identifiers and secret references

Every entity ID must match `^[a-z0-9][a-z0-9-]{0,62}$` and remain unique within its collection.

Topology graphs, profiles, drafts, snapshots, WebSocket patches, and USB provisioning bundles never store inline secrets. Credential fields accept a `SecretRef` with two keys: `provider` (`"bitwarden" | "onepassword" | "keyring" | "env"`) and `ref` (an opaque lookup key such as `bw://homelab/unifi-api/token` or `env://TRUENAS_API_KEY`). Serialized responses and diffs expose only `SecretRef` metadata, never resolved secret values.

### 3.2 Typed nodes (discriminated union)

Each `FleetNode` carries common identity and placement fields (`id`, `label`, `kind`, `lifecycle: "live" | "planned" | "decommissioned"`, `profile_id`, `mixins`, `overrides`, `rack_placement`, `canvas_pos`, `tags`, `control_plane_role: "hub" | "operator" | "critical_path" | "workload"`) plus kind-specific typed configuration:

| Kind | Models |
| --- | --- |
| `gateway` | Management IP, LAN CIDR, DHCP range, static leases, upstream WAN interface |
| `unifi_switch` | Management IP, controller URL/site, `SecretRef`, port count, VLAN catalog, port assignments (access/trunk/PoE/native VLAN) |
| `linux_host` | Hostname, OS family (`arch | ubuntu | debian | raspbian`), management IP, SSH user/port, `arcus` profile name, managed systemd units |
| `truenas_blade` | Hostname (`truenas-r{row}-c{col}`), management IP, API URL, `SecretRef`, BMC node ID, ZFS pool expectations, hosted VM/app specs |
| `ipmi_bmc` | BMC IP, target node ID, protocol (`ipmi | redfish`), `SecretRef`, thermal ceiling (C), fan policy (`quiet | balanced | performance`) |
| `pihole_dns` | Host node ID, management IP, API URL, `SecretRef`, local domain suffix, static A/AAAA/CNAME records |
| `caddy_proxy` | Host node ID, compose stack or systemd unit, listen ports, TLS mode (`internal | acme`), virtual host route table |
| `authelia_auth` | Host node ID, compose stack, default policy (`deny | one_factor | two_factor`), per-domain access rules |
| `wireguard_vpn` | Host node ID, deployment (`bare_metal | container`), interface (`wg0`), listen port, tunnel CIDR, peer list (public keys only) |
| `docker_stack` | Host node ID, compose project name, compose file path, service list, published ports |
| `app_service` | Host node ID, display title, category, icon, runtime (`forge_project | systemd | docker | truenas_app | external`), bind host, port, protocol (`tcp | udp`), launch URL, health check path, controllable flag, optional `forge_project_id` |
| `t3_environment` | Host node ID, environment label, transport (`lan | tailscale | connect`), port, load-balance weight (`prefer | normal | less_often | manual_only`), managed policy hash |

### 3.3 Typed sockets and edges

Every node kind declares its allowed input and output `SocketSpec`s. A `TopologyEdge` connects `(source_node, source_socket) -> (target_node, target_socket)` and carries typed edge metadata. `TopologyGraph` validation rejects mismatched socket directions, unknown nodes, and self-loops (`source_node == target_node`).

| Socket kind | Allowed direction | Typed metadata |
| --- | --- | --- |
| `ethernet` | `unifi_switch` port -> NIC/BMC/gateway | `switch_port: int`, `vlan_id: int`, `trunk_vlans: list[int]`, `poe: bool`, `speed_mbps: int | None` |
| `manages_bmc` | `ipmi_bmc` -> `truenas_blade` / `linux_host` | `channel: str` |
| `dns_record` | `pihole_dns` -> `caddy_proxy` / host / app | `fqdn: str`, `record_type: "A" | "AAAA" | "CNAME"`, `target_ip: str | None` |
| `http_upstream` | `caddy_proxy` -> `app_service` / `docker_stack` / `truenas_blade` / `pihole_dns` | `hostname: str`, `upstream_port: int`, `tls_upstream: bool`, `websocket: bool`, `auth_required: bool` |
| `auth_policy` | `authelia_auth` -> `caddy_proxy` / `http_upstream` edge target | `domain_pattern: str`, `policy: "bypass" | "one_factor" | "two_factor" | "deny"`, `justification: str | None` |
| `wireguard_peer` | `wireguard_vpn` -> `linux_host` / external client | `allowed_ips: list[str]`, `keepalive_s: int | None` |
| `hosts_workload` | `linux_host` / `truenas_blade` -> `app_service` / `docker_stack` / `caddy_proxy` / `authelia_auth` / `wireguard_vpn` / `pihole_dns` / `t3_environment` | `isolation: "native" | "docker" | "vm" | "lxc"` |
| `depends_on` | Any workload -> Any workload/infra service | `hard: bool` |

### 3.4 Physical rack geometry

A `Rack` defines `id`, `name`, `total_u` (for example 42 or 12), optional blade chassis grid (`blade_rows`, `blade_cols`), and `placements`.

A `u_unit` placement pins a `node_id` to `u_start` (`1 <= u_start <= total_u`) and `u_height` (`u_start + u_height - 1 <= total_u`). Two U-units in the same rack must never overlap.

A `blade_bay` placement pins a `node_id` to `(chassis_id, row, col)` with `row >= 1` and `col >= 1`. Two blades must never occupy the same bay. When `node.kind == "truenas_blade"`, the validator checks that its hostname matches `truenas-r{row}-c{col}` unless the operator sets `custom_hostname = true`.

### 3.5 Layered profile composition and provenance

Raw text patches on configs break silently during upgrades. `homelab-fleet` replaces them with deterministic layered profile composition across four layers:

1. Layer 0 supplies kind defaults from the node schema.
2. Layer 1 walks the base profile `extends` chain (the resolver rejects cycles and mismatched node kinds), letting child keys override parent keys.
3. Layer 2 applies ordered hardware or role mixins (`mixin-10gbe-nic`, `mixin-nvme-slog`, `mixin-quiet-fans`, `mixin-t3-worker`) in declaration order.
4. Layer 3 applies per-node typed `overrides` and substitutes template `params` (`{row}`, `{col}`, `{mgmt_ip}`, `{ipmi_ip}`, `{switch_port}`).

Merge rules stay predictable across every type. Later layers replace scalars. Dicts merge recursively by key. Lists of named dicts carrying an `id` field (such as `nics`, `disks`, `mounts`, `ports`) merge by `id`, and an entry with `{"id": "<x>", "$remove": true}` deletes the inherited item. Plain scalar lists replace unless the layer uses `{"$append": [...]}`.

`resolve_profile(...)` returns both the concrete `resolved` config and `provenance: dict[str, ProvenanceEntry]`. Each provenance entry records the exact layer (`default`, `profile:<id>`, `mixin:<id>`, `override:<node_id>`) that supplied the winning value, so the UI can show field origins and reset individual overrides back to inherited defaults.

## 4. `fleet plan` simulator, preflight, and safe apply

### 4.1 Draft lifecycle and concurrency

Committed desired state carries a monotonic `revision: int`. Every UI, CLI, or MCP edit mutates a named `Draft` pinned to `base_revision`. Promoting or applying a draft verifies `draft.base_revision == current.revision` and rejects stale drafts with HTTP 409 so concurrent edits never clobber each other.

### 4.2 Deterministic preflight checks

`build_plan` evaluates a staged draft against static invariants with zero network I/O.

Addressing and VLAN checks detect duplicate IPv4/IPv6 addresses across all nodes and BMCs (`error`), management IPs outside the gateway's LAN CIDR (`error`), double-booked `(switch_id, switch_port)` assignments (`error`), and switch port references beyond `port_count` or referencing undeclared VLAN IDs (`error`).

Host port collision checks flag two active services, stacks, or apps on the same host claiming the same `(protocol, port)` on overlapping bind addresses (`0.0.0.0` overlaps any specific IP) as `error`.

Ingress, DNS, and auth checks flag an `http_upstream` targeting a missing or mismatched port (`error`), a `planned` upstream target (`warning`), an `http_upstream` hostname lacking a matching Pi-hole `dns_record` (`warning`), an `auth_required=true` route lacking an Authelia `auth_policy` (`error`), and an `auth_policy` with `policy="bypass"` lacking a `justification` (`warning`).

Control-plane reachability analysis builds the undirected connectivity graph from `ethernet`, `wireguard_peer`, `hosts_workload`, and `dns_record` edges starting at `control_plane_role in {"hub", "operator"}`. The planner computes articulation points (cut vertices) and tags any step that touches a cut vertex or mutates `gateway`, `unifi_switch`, `pihole_dns`, `caddy_proxy`, `authelia_auth`, or `wireguard_vpn` as `risk = "control_plane_critical"`.

Critical plans enforce three execution constraints. First, expand-before-contract rules create and verify new routes, DNS records, VLAN tags, and upstreams before removing old ones. Second, create and update phases run in topological dependency order (`physical/l2 -> network/vpn -> host/storage -> workloads -> ingress/auth -> dns`), while deletes run in exact reverse order. Third, every `control_plane_critical` step carries a `RollbackSpec` with a dead-man timer (`30..600` seconds, default `120`) that reverts the target if hub verification fails before the timer expires.

### 4.3 Plan output contract

`ExecutionPlan` is a typed JSON document shared by UI, CLI, and MCP. It carries `plan_id`, `draft_id`, `base_revision`, `generated_at`, `topology_hash`, `diagnostics` (`error`, `warning`, `info`), `blocked` (true whenever any `error` exists), `cut_vertices`, `highest_risk`, and ordered `phases`. Each `PlanStep` specifies `step_id`, `node_id`, `driver`, `operation`, `risk`, `summary`, `diff` (redacted of secrets), `depends_on`, `rollback`, and `verification`.

## 5. Inventory and discovery

Existing servers `.2` (Ubuntu Docker plus bare-metal WireGuard) and `.3` (Raspberry Pi Pi-hole) already hold live hand-tuned configs, so onboarding begins with read-only inventory ingestion.

Each driver implements `observe(node) -> ObservedSnapshot` and `discover(target) -> list[DiscoveredEntity]`. Running `inventory.scan` executes read-only probes (local ports and `forge.project.toml` manifests on `workstation-1`, plus SSH/API reads of `.2`, `.3`, `.4/.5`, and the UniFi controller in Phase 2). Discovered entities enter a staged draft (`source="inventory_import"`) so the operator inspects diffs before anything changes desired state.

## 6. Unattended USB provisioning bundles

`profiles.build-usb-bundle` compiles a resolved node into a deterministic directory or `CIDATA` payload with a `SHA256SUMS` manifest.

For Ubuntu and Debian `linux_host` targets, the builder emits `user-data` (Ubuntu Autoinstall / `cloud-init` NoCloud), `meta-data`, `network-config` (Netplan v2), and `bootstrap/install.sh`. The first-boot script verifies the pinned `arcus` binary SHA-256, enables the resolved profile, installs the user-space `~/.agents` sync timer, and calls the hub's enrollment endpoint.

For `truenas_blade` targets, the builder emits an unattended installer config plus `bootstrap/register-blade.sh` to set `truenas-r{row}-c{col}`, the management IP, and admin SSH public keys, then enroll with the hub so the hub configures pools, apps, and VMs over TrueNAS JSON-RPC.

USB media never hold long-lived secrets. Bundles must not contain SSH private keys, WireGuard private keys, OAuth tokens, passwords, or permanent API keys. `scan_bundle_for_secrets` scans every generated file and aborts on any private-key header or secret marker. Instead, the hub mints a single-use, node-bound, TTL-bounded enrollment token (default 24 hours, stored as a SHA-256 hash in SQLite) and writes `enrollment.json` alongside the hub TLS certificate pin. On first boot, the target generates its own host keys and WireGuard keypair locally, redeems the one-time token over pinned TLS, and the hub burns the token immediately.

## 7. Schema-driven architecture, API, and MCP server

### 7.1 Self-describing services

The backend reuses `forge-dashboard`'s `Service[ConfigT, StateT]` framework. Every service declares `id`, `title`, `description`, `Config` (persisted in SQLite), `State` (streamed over WebSocket as RFC 6902 JSON patches), typed `@action` methods, and typed `Event` classes.

`x-ui` JSON Schema metadata (`widget`, `group`, `order`, `advanced`, `hidden`, `format`, `tones`, `columns`, `visible_if`, `slot`, `bind`) drives generic React components (`SchemaForm`, `SchemaView`, `StatusBadge`). Adding a field to a backend model or driver schema surfaces automatically in the UI without manual form wiring.

FastAPI exposes `GET /api/health`, `GET /api/services`, `GET/PUT /api/services/{id}/config`, `GET /api/services/{id}/state`, `POST /api/services/{id}/actions/{action}`, and `WS /api/events`. `bun run --cwd web gen:api` generates `web/openapi.json`, `web/test/fixtures/services.json`, and `web/src/api/schema.d.ts` from the live app, and `test/test_api_schema_drift.py` fails on drift.

### 7.2 Backend service inventory

| Service ID | Responsibility |
| --- | --- |
| `dashboard` | Derives the default Service Card Grid (cards, status, direct URLs, groups, toggle actions) from topology and observed state |
| `topology` | Owns committed desired graph, staged drafts, node/edge CRUD, seed/reset, revision history |
| `rack` | Physical rack layouts, U-unit and blade-bay geometry, chassis telemetry overlay |
| `profiles` | Layered profiles, mixins, node override resolution with provenance, USB bundle generation, enrollment token lifecycle |
| `planner` | `fleet plan` preflight simulator, reachability analyzer, topological DAG, dry-run diffs, phased apply, rollback |
| `inventory` | Read-only live discovery probes and staged draft import |
| `drivers` | Self-describing catalog of all node drivers (desired/observed schemas, sockets, capabilities) |
| `audit` | Append-only audit log of all UI, API, CLI, and MCP operations |

### 7.3 MCP server and agent capability tiers

`homelab-fleet mcp` projects `ServiceDescriptor` actions directly into MCP tools over JSON-RPC stdio (and optional authenticated Streamable HTTP in Phase 2) so the UI, CLI, and MCP share one source of truth. Every MCP session runs under one explicit capability tier:

| Tier | Allowed operations | Blocked operations |
| --- | --- | --- |
| `read_only` | All `query=true` actions, state snapshots, descriptors, audit reads, preflight simulation | All state mutations, draft writes, apply, provisioning |
| `plan_only` (default) | Everything in `read_only` plus creating/editing drafts, running `fleet plan`, previewing USB bundles, running read-only `inventory.scan` | `apply`, `rollback`, toggling live services, minting enrollment tokens, power actions |
| `apply_safe` | Everything in `plan_only` plus applying `low`-risk plans and toggling controllable non-critical `app_service` nodes (SillyTavern, `forge` dev services) | `medium`/`high`/`control_plane_critical` plans, IPMI power/BMC writes, UniFi switch writes, Authelia/Caddy/WireGuard/Pi-hole mutations |
| `full_operator` | All actions, except `high` and `control_plane_critical` plans still require an interactive Human Approval Token minted from UI/CLI and bound to `plan_id` and `topology_hash` | Unapproved `high`/`control_plane_critical` changes, break-glass without explicit confirmation |

`audit` records every MCP call with caller identity, tier, tool name, summary, and outcome (including denied attempts).

## 8. UI and visual architecture

Opening `/` displays the service card grid. Each card shows the service title, host label, category chip, status badge (icon plus label plus tone, never color alone), direct launch link, and a quick Start/Stop control when `controllable=true`. A compact header holds search and category filters.

The operator sidebar starts hidden (`sidebarOpen = false`) so the launchpad stays clean. Clicking the Menu toggle or pressing `[` opens navigation to Dashboard, Rack Map (`truenas-r{r}-c{c}` blade grid plus U-slots and switch faceplate), Node Canvas (typed graph with `all | physical | network | apps` lenses and schema inspector), Plan & Apply (staged drafts, diagnostics, cut vertices, ordered phases), Profiles & USB, and schema-driven Settings.

Visual styling inherits `forge-dashboard`'s restrained technical aesthetic: dark/light color scheme support, tabular figures (`font-variant-numeric: tabular-nums`) for IPs and ports, WCAG AA contrast, and zero decorative gauge clutter.

## 9. Security and access model

`OriginGuard` and `TrustedHostMiddleware` restrict requests to loopback (`127.0.0.1`, `localhost`, `::1`) unless `--allow-host` explicitly authorizes additional hostnames.

When deployed behind `.2` Caddy and Authelia, `resolve_actor` trusts `Remote-User` only if the direct TCP peer IP matches the configured `trusted_proxies` allow-list. Untrusted peers always resolve to `local` or fail auth.

Drivers call typed HTTP, WebSocket, or JSON-RPC APIs or strict `argv` lists with validated inputs. No driver executes shell strings (`shell=True`).

No `SecretRef` resolution ever enters API payloads, WebSocket patches, OpenAPI schemas, audit logs, or generated USB files.

## 10. Delivery phases

Phase 1 (this scaffold) delivers the specification, architecture doc, `forge`-linked CI and gates (`poipoi300/forge@a47512d`), pure domain core (typed nodes/sockets/edges, rack geometry, layered profiles with provenance, `fleet plan` preflight + cut-vertex reachability + topological DAG, zero-secret USB bundle compiler), FastAPI + WebSocket runtime, driver catalog with local host and `forge.project.toml` read-only observers, tier-enforced MCP server with SQLite audit log, and React 19 / Bun / Tailwind v4 WebUI.

Phase 2 adds live hardware drivers and safe writes for `.2` (Docker Compose, Caddy, Authelia, WireGuard), `.3` (Pi-hole), `.4/.5` (TrueNAS SCALE WebSocket JSON-RPC and IPMI/Redfish), and the UniFi Controller API, along with the live dead-man rollback daemon and real blade cloning from `truenas-r1-c1` to `r1-c2`, `r2-c1`, and `r2-c2`.

Phase 3 adds the `[packages].apt` backend to `arcus`, publishes the `server-worker` profile with unattended `~/.agents` sync, stamps out Ubuntu compute VMs on each TrueNAS blade running `t3 up --lan` and `t3 service protect`, and wires VictoriaMetrics and T3 OTLP telemetry.

Phase 4 adds live packet-trace simulation (`Client -> DNS -> Caddy/Authelia -> Backend`), hardware thermal/fan automation rules, and optional read-only health digests for Grok Bot.
