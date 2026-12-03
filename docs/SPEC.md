# homelab-fleet: specification

## 1. Product

`homelab-fleet` is an API-first homelab and fleet control plane for a personal home network. It unifies three operator workflows in one system.

The default landing screen is a calm grid of service cards. Each card shows status, provenance (`observed` or `modeled`), and direct links to each service (SillyTavern on the workstation, Bitwarden, Pi-hole, TrueNAS SCALE, Caddy-exposed apps, and `forge` projects on any host). A default-hidden, expandable sidebar reveals deep operator views without cluttering daily use.

Every machine, switch, gateway, DNS server, reverse proxy, auth provider, VPN, storage blade, and hosted app lives as a typed node in one desired-state graph. Two synchronized views render that graph. The physical rack map tracks exact `U` positions, `truenas-r{row}-c{col}` blade bays (1-indexed), switch faceplate ports, IPMI telemetry, and planned slots. The layered node canvas pairs ComfyUI-style typed nodes and sockets with Cisco Packet Tracer-style network simulation under toggleable lenses (Physical/L2, Network/DNS/VPN, Ingress/Auth/Apps).

Edits write to a versioned draft, never straight to live hardware. Running `fleet plan` validates wiring, checks IP/port/VLAN/DNS/auth invariants, computes physical underlay reachability so changes cannot strand the network, emits a topologically ordered execution DAG with redacted per-node diffs, and attaches dead-man rollback policy on control-plane-critical steps. Profiles compose through inheritance, mixins, and typed node overrides, and compile into zero-secret USB provisioning bundles.

The UI, CLI, and MCP server all share the same typed service registry and SQLite WAL state store, with `PRAGMA data_version` change polling pushing cross-process CLI and MCP mutations and audit entries live over WebSocket.

## 2. Target home network topology

The initial seed model and Phase 1 observers target this real home network layout:

| Address | Role / Node ID | Hardware / OS | Management Boundary |
| --- | --- | --- | --- |
| `192.168.2.1` | `gateway-1` | Network gateway / router | Gateway driver (static leases, routes, WAN/LAN health) |
| `192.168.2.2` | `brain-1` | Ubuntu server ("brain & interconnect") | Docker Compose stack (Caddy, Authelia, Bitwarden with native client auth bypass, core services) plus native bare-metal WireGuard for low-latency game streaming. Stays free of heavy compute workloads. `arcus` (`apt`) and driver adapters manage it. |
| `192.168.2.3` | `pihole-1` (`pihole-host`) | Raspberry Pi (Raspbian / Debian) | Pi-hole local DNS records (`.home.arpa` LAN suffix), CNAMEs, upstream/adlists via Pi-hole API and `arcus` (`apt`). |
| `192.168.2.4` | `truenas-r1-c1` | Rack blade row 1, col 1 (TrueNAS SCALE) | Appliance OS managed strictly over TrueNAS SCALE WebSocket JSON-RPC API (never host `apt`). Hosts ZFS pools, Docker apps, and Ubuntu/Debian compute VMs running `arcus` + `t3 up --lan`. |
| `192.168.2.5` | `truenas-r1-c1-ipmi` | Blade `r1-c1` BMC / IPMI | IPMI / Redfish driver (power, fan curves, thermal/wattage telemetry, UID LED). |
| `.6`/`.7`, `.8`/`.9`, `.10`/`.11` | `truenas-r1-c2`, `r2-c1`, `r2-c2` + paired planned BMCs | Identical chassis blades (offline until fans/power tuned) | Pre-modeled in Rack Map inheriting `blade-truenas-scale` profile with contiguous host/IPMI IP pairs and optional hardware mixins. |
| `192.168.2.20` | `unifi-sw-1` | UniFi managed L2/L3 switch | UniFi Network Controller API (ports, VLANs, trunks, PoE, link speed/MAC table). Never mutated via direct SSH that controller reprovisioning would wipe. |
| `192.168.2.50` | `workstation-1` | Arch Linux workstation (local hostname `workstation-1.home.arpa`, multi-core CPU, 64 GiB RAM, GPU) | Local host driver plus `forge-dashboard` / `forge.project.toml` bridge (SillyTavern, ComfyUI, local `forge` projects, T3 Code desktop environment set to `Manual only` in T3 load balancing). |

### Boundaries with companion tools

T3 Code remains the coding and distributed agent execution plane (`t3 up --lan`, `t3 service protect`, `/etc/t3code/policy.json`, Auto-balance routing threads off `workstation-1` onto blade compute VMs). `homelab-fleet` supervises T3 instances, checks provider auth health, tracks version drift, and deep-links into T3 threads without duplicating T3's editor or thread UI.

`forge` and `forge-dashboard` remain the repository quality-gate and per-project control room. `homelab-fleet` reads `forge-dashboard`'s API and `forge.project.toml` manifests so `forge` projects appear as service cards and app nodes across machines.

`arcus` owns OS package, dotfile, and unit convergence on Arch (`pacman`) and, in Phase 3, Ubuntu/Debian (`apt`) hosts and blade VMs. It never touches immutable TrueNAS SCALE host roots. Unattended `~/.agents` sync runs on a user-space timer without `sudo`, while OS-level `arcus apply` requires plan review.

Grok Bot never receives write credentials to `homelab-fleet`. At most it consumes read-only health digests.

## 3. Core data model

All domain objects live in `homelab_fleet.domain` as pure Pydantic v2 models with zero I/O or filesystem imports. Model validators reject invalid states, malformed hostnames, control characters, dangling or asymmetric cross-node references, hosting cycles, and inline secrets before any state hits disk.

### 3.1 Stable identifiers and secret references

Every entity ID must match `^[a-z0-9][a-z0-9-]{0,62}$` and remain unique within its collection. Hostnames follow RFC 1123 single-line syntax.

Topology graphs, profiles, mixins, drafts, snapshots, WebSocket patches, and USB provisioning bundles never store inline secrets. Credential fields accept a `SecretRef` with `provider` (`"bitwarden" | "onepassword" | "keyring" | "env"`) and `ref` (an opaque lookup key such as `bw://homelab/unifi-api/token`). Normalized key, segment, and value scanners reject plaintext passwords, secret-bearing dictionary keys (even with `null` values), private keys (including PGP private key blocks, `AGE-SECRET-KEY-1...`, and standalone 32-byte base64 cryptographic keys such as WireGuard keys across fields, keys, `SecretRef.ref`, and SSH key comments), WireGuard `PrivateKey` and `PresharedKey` lines, bcrypt/crypt/yescrypt (`$y$`)/md5-crypt (`$1$`)/PHC (`$argon2id$`, `$scrypt$`, `pbkdf2`) password hashes, TrueNAS API keys (`1-...`), URL userinfo credentials (`http://user:pass@...`), bearer and HTTP Basic auth headers (including short credentials such as `ADMIN:ADMIN`), inline CLI password flags (`ipmitool -P`, `mysql -p`, `sshpass -p`, `curl -u`, `wg set ... private-key`, `smbclient -U user%pass`, `pihole setpassword` / `-a -p`, `redis-cli -a`, `docker login -p`, `htpasswd -b`, `chpasswd`, `snmpwalk -c`), JSON-escaped and NFKC-normalized secret assignments, JWTs, Slack (`xox*`), Telegram bot tokens, Slack/Discord webhook secret URLs, and sensitive keys (`authorization`, `cookie`, `psk`, `auth`, `pass`, `pwd`, `pw`, `pin`, `passphrase`, `privkey`, `community`, `api_token`, `apiToken`, `pihole_token`, `WEBPASSWORD`, `credentials`, `*_secret`, query-string and `#` fragment secrets) across profile/mixin `title`/`description`/`values`, `overrides`, `params`, `tags`, URL fields, token-metadata fields (`token_id`/`enrollment_token_id`/`approval_token_id`), resolved template outputs, and `forge.project.toml` discovery metadata (including `suggested_id` and `source_path`). Serialized diffs, validation errors returned over MCP, approval `issued_by` receipts, and audit logs (including `actor`, `action`, and `summary`) also pass through secret scrubbing/redaction.

### 3.2 Typed nodes (discriminated union)

Each `FleetNode` carries common identity and placement fields (`id`, `label`, `kind`, `lifecycle: "live" | "planned" | "decommissioned"`, `profile_id`, `mixins`, `overrides`, `params`, `rack_placement`, `canvas_pos`, `tags`, `control_plane_role: "hub" | "operator" | "critical_path" | "workload"`) plus kind-specific typed configuration:

| Kind | Models |
| --- | --- |
| `gateway` | Management IP, LAN CIDR, DHCP range, upstream gateway settings |
| `unifi_switch` | Management IP, controller URL/site, `SecretRef`, port count, VLAN catalog |
| `linux_host` | RFC 1123 hostname, OS family (`arch | ubuntu | debian | raspbian`), management IP, SSH user/port, `arcus` profile slug, `keep_lightweight` policy, `node_exporter` toggle + `node_exporter_port` (default `9100`), optional `host_node_id` for compute VMs hosted on a `truenas_blade` |
| `truenas_blade` | Hostname (`truenas-r{row}-c{col}` or `custom_hostname=true`), management IP, API URL, `SecretRef`, `bmc_node_id`, ZFS pool expectations |
| `ipmi_bmc` | BMC IP, `target_node_id`, protocol (`ipmi | redfish`), `SecretRef`, thermal ceiling (C), fan policy (`quiet | balanced | performance`) |
| `pihole_dns` | `host_node_id`, management IP, local domain suffix, `web_port`, `SecretRef` |
| `caddy_proxy` | `host_node_id`, compose stack or systemd unit, listen ports, TLS mode (`internal | acme`) |
| `authelia_auth` | `host_node_id`, compose stack or systemd unit, listen port, default policy (`deny | one_factor | two_factor`) |
| `wireguard_vpn` | `host_node_id`, deployment (`bare_metal | container`), interface (`wg0`), listen port, tunnel CIDR |
| `docker_stack` | `host_node_id`, compose project name, compose file path, published ports |
| `app_service` | `host_node_id`, category, runtime (`forge_project | systemd | docker | truenas_app | external`), bind host, port, protocol (`tcp | udp`), launch URL, health check path, controllable flag, enabled flag, optional `forge_project_id` |
| `t3_environment` | `host_node_id`, environment label, transport (`lan | tailscale | connect`), port, load-balance weight (`prefer | normal | less_often | manual_only`) |
| `cloudflare_edge` | Read-only Cloudflare zone (`zone_name`, optional `zone_id`, `observer_api_secret`) |
| `client_device` | Personal/roaming client (`device_class: phone | tablet | laptop | handheld`, `os_family`, `device_name`, optional static `management_ip`, `access_routes`, `t3_client`); excluded from Ethernet underlay stranding |
| `prometheus_server` | `host_node_id` (a `linux_host`), pinned `image`, `bind_host` (loopback by default), `port`, `retention_days`, `scrape_interval_s`, `config_dir`, `compose_project`, `run_as_user`, optional `control_plane_url` + `control_plane_auth_scheme` (`Bearer | Basic`) + `control_plane_credentials` `SecretRef`; always `control_plane_role: workload` and kept off the physical underlay (see §4.4) |

`TopologyGraph` validates every `host_node_id`, `bmc_node_id`, and `target_node_id` reference, rejects `host_node_id` self-hosting or cycles, enforces strict one-to-one bidirectional `bmc_node_id <-> target_node_id` symmetry, and requires every `hosts_workload` edge to match a non-null `host_node_id` on its target.

### 3.3 Typed sockets and edges

Every node kind declares its allowed input and output `SocketSpec`s. A `TopologyEdge` connects `(source_node, source_socket) -> (target_node, target_socket)` and carries typed edge metadata. `TopologyGraph` rejects mismatched socket directions, unknown nodes, and self-loops (`source_node == target_node`).

| Socket kind | Allowed direction | Typed metadata |
| --- | --- | --- |
| `ethernet` | `unifi_switch` port -> NIC/BMC/gateway | `switch_port: int`, `vlan_id: int`, `trunk_vlans: list[int]`, `poe: bool`, `speed_mbps: int | None` |
| `manages_bmc` | `ipmi_bmc` -> `truenas_blade` / `linux_host` | `channel: str` |
| `dns_record` | `pihole_dns` -> `caddy_proxy` / host / app | `fqdn: str`, `record_type: "A" | "AAAA" | "CNAME"`, `target_ip: str | None` |
| `http_upstream` | `caddy_proxy` -> `app_service` / `docker_stack` / `truenas_blade` / `pihole_dns` / `authelia_auth` / `t3_environment` | `hostname: str`, `upstream_port: int`, `tls_upstream: bool`, `websocket: bool`, `auth_required: bool` |
| `auth_policy` | `authelia_auth` -> `caddy_proxy` | `domain_pattern: str`, `policy: "bypass" | "one_factor" | "two_factor" | "deny"`, `justification: str | None` |
| `wireguard_peer` | `wireguard_vpn` -> `linux_host` / `client_device` | `allowed_ips: list[str]`, `keepalive_s: int | None` |
| `hosts_workload` | `linux_host` / `truenas_blade` -> workload node or `linux_host` VM (`hosted-on`) | `isolation: "native" | "docker" | "vm" | "lxc"` |
| `depends_on` | Any workload -> Any workload/infra service | `hard: bool` |

### 3.4 Physical rack geometry

A `RackDefinition` defines `id`, `name`, `total_u`, optional blade chassis grid (`chassis_id`, `blade_rows`, `blade_cols`), and node placements. A `u_unit` placement pins a `node_id` to `u_start` and `u_height` without overlaps. A `blade_bay` placement pins a `node_id` to `(chassis_id, row, col)` with `row >= 1` and `col >= 1` without collisions. When `node.kind == "truenas_blade"`, the validator checks that its hostname matches `truenas-r{row}-c{col}` unless the operator sets `custom_hostname = true`.

### 3.5 Layered profile composition and provenance

Raw text patches on configs break silently during upgrades. `homelab-fleet` replaces them with deterministic layered profile composition across four layers:

1. Layer 0 supplies kind defaults from `node_kind_defaults(node_kind)`.
2. Layer 1 walks the base profile `extends` chain (rejecting cycles and mismatched kinds), letting child keys override parent keys.
3. Layer 2 applies ordered hardware or role mixins (`mixin-10gbe-nic`, `mixin-nvme-cache`, `mixin-quiet-fans`) in declaration order.
4. Layer 3 applies per-node typed `overrides` and substitutes template `params` (`{row}`, `{col}`, `{mgmt_ip}`). Both raw `params` and post-substitution resolved values pass through `assert_no_inline_secrets`.

Merge rules stay predictable across every type. Later layers replace scalars. Dicts merge recursively by key. Lists of named dicts carrying an `id` field merge by `id`, and an entry with `{"id": "<x>", "$remove": true}` drops the inherited item, prunes stale child provenance entries, and attributes the list mutation to the removing layer without leaving ghost tombstones. Plain scalar lists replace unless the layer uses `{"$append": [...]}`.

`resolve_profile(...)` returns both the concrete `values` dict and sorted `provenance: list[ProvenanceEntry]` mapping every leaf path to `default`, `profile`, `mixin`, or `override`.

## 4. `fleet plan` simulator, preflight, and safe apply

### 4.1 Draft lifecycle and cross-process concurrency

- **Monotonic WAL snapshots:** Committed desired state carries a strictly monotonic `revision: int` (including on `reset-seed`). SQLite opens separate WAL writer and `PRAGMA query_only=ON` reader connections (with owner-only `0700`/`0600` directory and database permissions). `read_planning_snapshot` fetches `(committed, drafts, profiles, mixins, profile_version)` inside a single WAL `BEGIN` read transaction so planning, quick toggles, and profile preflight never observe torn reads across tables or versions. Cold-start auto-seeding uses `INSERT`-only writes so concurrent startups never overwrite committed state.
- **Draft creation and atomic edits:** Creating a draft uses `INSERT`-only semantics (concurrent duplicates return HTTP 409). `Draft.source` is derived authoritatively from the invocation channel (`mcp`, `cli`, `ui`; `"inventory_import"` is reserved for `InventoryService`). Every node or edge mutation runs read-validate-write inside SQLite `BEGIN IMMEDIATE` so concurrent edits never lose updates or resurrect committed drafts.
- **Shared profile/mixin CAS:** `put_profile_or_mixin_atomic` preflights edits against both committed nodes and open staged drafts, verifying `committed.revision`, `profiles_meta.version`, and the open drafts hash inside `BEGIN IMMEDIATE` (returning HTTP 409 on race).
- **Hash-bound approval and apply:** `ExecutionPlan.plan_id` hashes both `topology_hash` and the referenced profiles/mixins, invalidating prior approvals on any profile mutation. `planner.mint-approval` and `planner.apply` (including CLI `homelab-fleet approve` and `homelab-fleet apply`, which accepts approval tokens via `HOMELAB_FLEET_APPROVAL_TOKEN` or `--approval-token -` stdin and derives operator identity via `getpass.getuser()`) require the reviewed 64-hex `expected_topology_hash`. Applying executes inside one `BEGIN IMMEDIATE` transaction verifying `plan.committed_revision`, `draft.base_revision`, the stored draft hash, and `profiles_meta.version`, burning any required approval token atomically, writing the exact planned graph, and deleting the applied draft.
- **Preflight-gated quick toggles:** `dashboard.toggle-service` reads one `read_planning_snapshot()`, rejects non-live (`planned` / `decommissioned`) apps, skips no-op toggles, runs `build_plan`, refuses blocked or non-low-risk changes, and commits atomically via revision + profile-version CAS without creating a temporary draft row.

### 4.2 Deterministic preflight checks

`build_plan` evaluates a staged draft against static invariants with zero network I/O.

Addressing and VLAN checks detect duplicate IPs (`error`, enforcing unique management IPs across all L3 hosts including blade-hosted `linux_host` compute VMs while allowing hosted workloads to share their host IP), management IPs outside live declared gateway LAN CIDRs (`error`; `/0` default routes are rejected on `GatewayConfig`), double-booked `(switch_id, switch_port)` edges (`error`), and switch port references beyond `port_count` or referencing undeclared VLANs (`error`). Preflight also validates resolved profile values and node overrides (`management_ip`, `hostname`, blade bay conventions, and unknown `profile_id` references), and `profiles.upsert-profile`/`upsert-mixin` run preflight against committed nodes so shared profile edits cannot break live infrastructure.

Host port collision checks flag active listeners on the same host claiming the same `(protocol, port)` on overlapping bind addresses (`error`, normalizing `localhost` to `127.0.0.1`).

Ingress, DNS, and auth checks validate upstream ports across all target kinds (`app_service`, `docker_stack`, `pihole_dns`, `authelia_auth`, `t3_environment`, `truenas_blade`, including IPv6 bracket URLs) as `error`, flag `planned` or disabled targets (`warning`), flag routes missing Pi-hole `dns_record` entries (`warning`), flag `auth_required=true` routes missing an enforcing Authelia policy wired to that `caddy_proxy` from an active `authelia_auth` node (with specificity-aware bypass precedence so deeper wildcard bypasses like `*.sub.home.arpa` override `*.home.arpa`; Phase 2's Authelia driver must render `access_control` rules sorted most-specific first so first-match live evaluation matches preflight) as `error`, and flag `policy="bypass"` lacking a justification (`warning`).

Control-plane reachability analysis builds the undirected physical underlay strictly over `lifecycle == "live"` nodes connected by explicit `ethernet` and `hosts_workload` edges (excluding planned hardware, implicit `host_node_id` shortcuts, logical `dns_record` edges, overlay `wireguard_peer` tunnels, and out-of-band `manages_bmc` links). Running BFS from the primary live `hub` root verifies that every live node—including all live hubs—remains in one connected underlay component, emitting `CONTROL_PLANE_STRANDED` (`error`) on any isolated node or split-brain multi-hub partition. Cut vertices are computed across every live underlay component as the union of `current` and `draft.graph` so drafts cannot hide critical nodes by deleting, partitioning, or demoting them.

Full-graph diffing covers every node field, every edge kind (`ethernet`, `manages_bmc`, `dns_record`, `http_upstream`, `auth_policy`, `wireguard_peer`, `hosts_workload`, `depends_on`), and every `RackDefinition` so no topology mutation silently yields an empty plan. Edge edits attach diffs and endpoint risk floors to create, update, and delete steps across before and after owners so rebinding an edge ID onto a non-critical app can never downgrade a spine or auth edge mutation. Risk classification inspects both `before` and `after` node snapshots. Pure start/stop toggles of controllable non-critical `app_service` nodes classify as `low`. Non-controllable `app_service` edits, live `truenas_blade` mutations, removing or relaxing a `t3_environment`'s `manual_only` balance policy, node kind changes (`before.kind != after.kind`), and any lifecycle transition removing a node from `live` (`live` -> `planned` or `decommissioned`) classify as `high`. Spine nodes, `hub`/`operator`/`critical_path` roles, and cut vertices classify as `control_plane_critical`. Profile resolution enforces `profile.node_kind == node.kind` so incompatible profiles (such as a `linux_host` profile on a `truenas_blade`) block preflight and bundle compilation, and enforces a canonical TrueNAS SCALE appliance allowlist (`hostname`, `custom_hostname`, `management_ip`, `api_url`, `bmc_node_id`, `zfs_pools`, `hardware`, `timezone`, `slog_device`) across `truenas_blade` profiles, mixins, node overrides, and USB bundles so immutable TrueNAS SCALE appliances never carry `apt`/`arcus` or non-appliance payloads. Deleting an `ipmi_bmc` node atomically unlinks `bmc_node_id` on its paired blade, and `topology.delete-node` supports `cascade_paired_bmc=true` to remove a planned blade and its paired BMC together.

Step ordering uses Kahn's topological sort over real `hosts_workload`, `ethernet`, `manages_bmc`, `depends_on`, stage-consistent `dns_record` (IP-bearing underlay hosts -> Pi-hole -> apps/proxies), `http_upstream`, `auth_policy`, and `wireguard_peer` edges, with transitive reachability checks on expand-before-contract rules so creates finish before critical spine updates without introducing synthetic cycles. Preflight also validates global execution-dependency acyclicity across all edges in the draft graph (catching cross-edge and cross-draft cycles) and emits `DEPENDENCY_CYCLE` (`error`, blocking apply) for any cycle. Every `control_plane_critical` step attaches a `RollbackSpec` (`deadman_revert`, `120s` default timeout). In Phase 1, apply commits desired state (`execution_mode: "desired_state_commit_only"`) and records the required rollback policy; Phase 2 live hardware drivers execute the live revert timer.

### 4.3 Plan output contract

`ExecutionPlan` carries `plan_id`, `draft_id`, `base_revision`, `committed_revision`, `generated_at`, `topology_hash`, `diagnostics`, `blocked`, `cut_vertices`, `highest_risk`, and ordered `phases`. Each `PlanStep` specifies `step_id`, `node_id`, `node_kind`, `driver`, `operation`, `risk`, `summary`, `changes` (redacted `FieldChange` items including edge and rack diffs), `depends_on`, `rollback`, `verification`, and `requires_break_glass`.

### 4.4 Fleet-managed monitoring (Prometheus)

A `prometheus_server` node runs Prometheus through Docker Compose on its `linux_host`. `domain/monitoring.py` renders two artifacts purely from topology, byte-identical for identical graphs regardless of node order:

- `prometheus.yml`: a `homelab-fleet` job scraping `<control_plane_url>/metrics` (omitted when unset) and a `node` job with one static target per **live** `linux_host` whose `node_exporter` is enabled (`<management_ip>:<node_exporter_port>`, labelled `fleet_node_id`, sorted by node ID).
- `compose.yaml`: the pinned image on host networking, `--storage.tsdb.retention.time=<retention_days>d`, `--web.listen-address=<bind_host>:<port>`, and `config_dir` mounted read-only at `/etc/prometheus`.

**Secrets.** Control plane credentials are a `SecretRef`. The rendered config only carries `authorization: {type: <scheme>, credentials_file: /etc/prometheus/secrets/control-plane.credentials}`. The live driver resolves the reference at apply time and writes it to `<config_dir>/secrets/control-plane.credentials` (`0600`, directory `0700`, chowned to `run_as_user` when running as root, otherwise refusing to write a file the container UID could not read). Resolved values never enter topology, drafts, plans, snapshots, audit rows, WebSocket patches, OpenAPI, or USB bundles.

**Plan.** Every step whose generated files change carries `rendered:prometheus.yml` / `rendered:compose.yaml` `FieldChange`s (full before/after text, shown as a line diff in Plan & Apply), including when only scrape inputs changed (for example a host's `node_exporter` toggle). Preflight adds:

| Code | Severity | Meaning |
| --- | --- | --- |
| `PROMETHEUS_TARGET_UNREACHABLE` | `error`* | A scrape target's owner (node_exporter host, or the node owning the control plane URL's IP / Pi-hole `dns_record` FQDN) is unmodeled or not on the Prometheus host's live physical underlay. Loopback control plane URLs are on-host. |
| `PROMETHEUS_HOST_UNSUPPORTED` / `PROMETHEUS_HOST_NOT_LIVE` | `error`* | Prometheus must run on a `linux_host` (never a TrueNAS SCALE appliance); a live server needs a live host. |
| `PROMETHEUS_UNAUTHENTICATED_BIND` | `warning` | Non-loopback bind; Prometheus has no auth, so publish it through Caddy + Authelia instead. |
| `PROMETHEUS_CLEARTEXT_CREDENTIALS` | `warning` | Credentials would be sent over plain HTTP to a non-loopback control plane URL. |
| `PROMETHEUS_PROMTOOL_FAILED` / `PROMETHEUS_PROMTOOL_UNAVAILABLE` | `error` / `info` | `planner` runs `promtool check config` on the rendered file (placeholder credentials) when `promtool` is on the control plane's `PATH`. |

\* `error` only when the draft changes that server's node or generated files; otherwise `warning`, so an existing monitoring problem never blocks an unrelated apply.

**Safety.** Monitoring is never control-plane-critical: `prometheus_server` nodes must keep `control_plane_role: workload`, are excluded from the physical underlay (so they can neither be stranded nor turn their host into a cut vertex), their creates are exempt from expand-before-contract, and their steps sort after critical spine updates. Moving the listener off loopback classifies as `high`. Steps carry `restore_previous_config` rollback specs.

**Live apply** (`live_driver_apply`, local host only in v1, fail-closed on host identity): back up existing files to `*.fleet-rollback`, write the artifacts atomically, run `promtool check config` from the pinned image, `docker compose up -d`, then `kill -s SIGHUP` to reload. Any failure restores the backups before the error propagates; rollback restores the previous files and reloads (creates are stopped with `docker compose down` and their files removed; deletes stop the stack and keep the data volume).

**Visibility.** `PrometheusDriver.observe` probes `/-/ready` and `/api/v1/targets?state=active` (scrubbed `job`, `instance`, `health`, `last_scrape`, `last_error`). The Dashboard shows a `Monitoring` card per server, and the read-only `monitoring` service (`GET /api/services/monitoring/state`, `monitoring.refresh`) joins the topology-derived target list with the last observed scrape health.

**node_exporter.** Ubuntu/Debian USB bundles for hosts with `node_exporter` enabled install `prometheus-node-exporter` through the arcus bootstrap. TrueNAS SCALE blades are out of scope in v1: their immutable roots cannot take host packages; Ubuntu/Debian VMs on blades are `linux_host` nodes and are scraped normally.

## 5. Inventory and discovery

Existing servers `.2` and `.3` hold live hand-tuned configs, so onboarding starts with read-only inventory ingestion. `InventoryService` samples live local host telemetry and listening TCP ports via `psutil`, scans configured roots for `forge.project.toml` manifests, feeds live port observations into `DashboardService`, and imports discovered services into reviewable staged drafts.

## 6. USB provisioning bundles and enrollment lifecycle

- **Deterministic compilation:** `profiles.preview-usb-bundle` and `profiles.build-usb-bundle` compile resolved profile values (including mixins and node params) into deterministic payloads plus `SHA256SUMS`. All YAML files emit via `yaml.safe_dump`; shell scripts validate RFC 3986 HTTPS URLs, quote every variable via `shlex.quote`, and pass positional arguments to `su - ... -c`.
- **Ubuntu and Debian `linux_host` targets:** Rejects `raspbian` (Raspberry Pi OS images) and `ssh_user="root"`. Validates Debian package names, always includes bootstrap dependencies (`ca-certificates`, `curl`, `git`, `openssl`, `wireguard-tools`), and emits `meta-data`, `network-config` (Network Config v2), `bootstrap/homelab-fleet-bootstrap.service`, `bootstrap/install.sh`, allowlisted `profile.resolved.json`, and OS-appropriate `user-data` (Subiquity `autoinstall` with `CIDATA` mount + `/proc/mounts` octal unescaping for Ubuntu; native cloud-init `#cloud-config` for Debian). `install.sh` verifies a pinned semver `arcus` SHA-256, generates a local WireGuard keypair, resolves the admin user's home via `getent passwd`, enables `~/.agents` timer + linger, verifies hub TLS pinning (leaf or presented CA cert/SPKI via `openssl verify -no-CApath -no-CAstore -partial_chain` and `curl --capath <empty> --pinnedpubkey`), and posts enrollment JSON over `curl --data-binary @-` stdin.
- **TrueNAS SCALE `truenas_blade` targets:** Because TrueNAS SCALE has no official unattended installer ISO, the builder emits a post-install seed bundle (`truenas-seed.json`, `enrollment.json`, allowlisted `profile.resolved.json`, `bootstrap/register-blade.sh`, `SHA256SUMS`; note `SHA256SUMS` detects media corruption on the stick, not offline tampering by someone with write access to the stick). `register-blade.sh` verifies `SHA256SUMS` and hub TLS pinning first, resolves `truenas_admin` (falling back to `admin`) via `midclt user.query`, applies hostname/gateway/DNS via `midclt network.configuration.update` and merges admin SSH keys without overwriting existing keys via `midclt user.update` (leaving static NIC IP changes to TrueNAS console/UI or Phase 2 interface commit so unknown NIC names are never misconfigured blindly), and only then redeems the one-time token via `curl --data-binary @-` and deletes `enrollment.json` (so any `midclt` failure stays safely retryable without burning the token).
- **Zero-secret media and enrollment redemption:** `scan_bundle_for_secrets` inspects every generated file (emitting the short-lived `enr_tok_*` value strictly inside `enrollment.json`, while allowlisting only the `"one_time_token"` JSON field name in `bootstrap/install.sh` and `bootstrap/register-blade.sh` — actual `enr_tok_*` values in those scripts are rejected). `build-usb-bundle` normalizes `hub_url`, rejects the all-zero `hub_cert_sha256` placeholder for HTTPS (`422`), refuses `decommissioned` nodes (`409`), refuses `live`/enrolled nodes over MCP (`403`), and atomically verifies node kind/revision/profile version while superseding prior unused tokens and storing only the SHA-256 hash. Deleting, decommissioning, kind-swapping, or resetting revokes active tokens. `POST /api/enroll` (body capped at 16 KiB with HTTP `413` before JSON decoding, rate-limited per client before body validation, honoring `X-Forwarded-For` only from trusted proxies) atomically burns the token, records `enrolled_nodes`, persists canonical WireGuard public keys without silent overwrite or cross-node collision (`409`), and returns the allowlisted resolved profile. Interactive operators can revoke tokens (`profiles.revoke-enrollment`) or clear reinstall identity (`profiles.reset-enrollment`).

## 7. Schema-driven architecture, API, and MCP server

### 7.1 Self-describing services

The backend reuses `forge-dashboard`'s `Service[ConfigT, StateT]` framework with `x-ui` JSON Schema hints, `require_output_fields` OpenAPI post-processing, RFC 6902 WebSocket state patches, and generated TypeScript types (`web/src/api/schema.d.ts`) imported directly by the frontend and verified against drift in CI.

### 7.2 Backend service inventory

| Service ID | Responsibility |
| --- | --- |
| `dashboard` | Derives the Service Card Grid with live observed vs modeled status and preflight-gated toggles |
| `topology` | Owns committed desired graph, staged drafts, node/edge CRUD, atomic monotonic revisions |
| `rack` | Physical rack layouts, U-unit and blade-bay geometry, switch port bindings |
| `profiles` | Layered profiles with Layer 0 defaults and provenance, USB bundle compiler, enrollment revoke and reinstall reset (redemption mounted at `POST /api/enroll`) |
| `planner` | `fleet plan` preflight simulator, underlay reachability and cut-vertex analyzer, Kahn toposort DAG, atomic gated apply |
| `inventory` | Read-only live local observation, `forge.project.toml` discovery with `scan_warnings` diagnostics, staged draft import |
| `drivers` | Self-describing catalog of all 15 node drivers and declared sockets |
| `monitoring` | Read-only Prometheus servers, topology-derived scrape targets, and last-scrape health |
| `audit` | Live-updating append-only audit log of UI, API, CLI, enroll, and MCP operations |

### 7.3 MCP server and agent capability tiers

`homelab-fleet mcp` projects `ServiceDescriptor` actions into MCP tools over resilient JSON-RPC 2.0 stdio (requiring `"jsonrpc": "2.0"`, handling `ping`, `initialize`, `tools/list`, and `tools/call`, preserving HTTP status codes on `ActionError` tool results, returning sanitized `-32603` internal errors without raw trace details, and staying silent on id-less notifications). Actions marked `interactive_only=true` (`planner.mint-approval`, `topology.reset-seed`, `profiles.revoke-enrollment`, `profiles.reset-enrollment`) never appear in MCP and fail with HTTP 403 if called over MCP.

Interactive human operators using the WebUI or CLI confirm critical changes in two steps (`planner.mint-approval` followed by `planner.apply`, with `issued_by` derived strictly from the authenticated caller context; interactive UI/CLI operators may approve their own plans as an explicit two-step confirmation, whereas non-interactive MCP actors are strictly blocked from spending any token whose `issued_by` matches the MCP actor). MCP agents follow strict capability tiers:

| MCP Tier | Allowed operations | Blocked operations |
| --- | --- | --- |
| `read_only` | `fleet_state`, `query=true` actions, preflight simulation, profile resolution | All state mutations, drafts, apply, profile writes, provisioning |
| `plan_only` (default) | `read_only` plus draft CRUD, `fleet plan`, USB bundle preview, `inventory.scan` | `apply`, toggling live services, editing shared profiles/mixins, minting enrollment tokens |
| `apply_safe` | `plan_only` plus single-step `low`-risk `app_service` start/stop plans (`PlannerService.apply` enforces the exact positive predicate across both API and MCP) | Multi-step plans, empty/no-op drafts, `medium`/`high`/`control_plane_critical` plans, non-controllable apps, rack/edge/spine edits |
| `full_operator` | Non-interactive actions including `upsert_profile`, `upsert_mixin` (when not altering live control-plane, live storage blade, or cut-vertex nodes in committed state or open drafts), `build_usb_bundle` (for `planned` nodes), and unattended `low`/`medium`-risk applies (e.g., planned blades, planned BMCs, or non-critical workloads); `high` and `control_plane_critical` plans still require a single-use human approval token minted interactively from UI or CLI by a distinct actor | Self-minting approvals, spending a token whose `issued_by` matches the MCP actor, interactive-only actions, unapproved `high`/`control_plane_critical` plans, minting USB enrollment bundles for `live` nodes, modifying shared profiles/mixins that alter live control-plane, live storage blade, or cut-vertex nodes |

`audit` records every MCP call (including reads, queries, unknown tool lookups, and denied attempts), every enrollment attempt, every API mutation, and every config update, pushing updates live over WebSocket.

## 8. UI, Impeccable Operate-mode craft, and visual architecture

The frontend follows `impeccable`'s **Operate** design mode alongside `forge-dashboard`'s schema-driven UI architecture. Durable product context lives in `PRODUCT.md` (`<!-- impeccable:product-schema 1 -->`), with `impeccable detect` checking mechanical craft rules (contrast, focus visibility, browser surfaces, restraint, semantic tokens) and Phase 2 capturing a live-verified `DESIGN.md` via `/impeccable document`, `/impeccable polish`, and `/impeccable audit`.

Opening `/` displays the service card grid with flash-free, persisted dark and light theme styling (pre-paint theme initialization in `index.html`, `localStorage` persistence, `prefers-color-scheme` fallback, Tailwind v4 `@custom-variant dark` bound to `[data-theme="dark"]`, themed browser selection/caret/focus surfaces, and a header toggle). Each card shows title, host, category, status badge (icon plus label plus tone), observed/modeled indicator, launch link, and quick Start/Stop button when `controllable=true`.

The operator sidebar starts hidden (`sidebarOpen = false`), opens as an off-canvas drawer with backdrop on mobile viewports, and toggles via the Menu button (`aria-controls="operator-sidebar"`) or `[` shortcut. It reveals Dashboard (semantic `role="group"` filter chips with `aria-pressed`), Rack Map (semantic ARIA lists on blade bays and switch ports), Node Canvas (declared sockets rendered per node, layer lenses, aligned SVG curves, Committed vs Draft editing for nodes via `SchemaForm` with composite `SecretRef` and nullable-string support, all 8 typed edge kinds with socket-filtered node pickers and dynamic socket lookup, and edge removal), Plan & Apply (Create Draft, strict per-draft `fleet plan` isolation that never shows a ghost Apply button after draft removal, automatic plan invalidation on draft edits, profile/mixin updates, or external `committed.revision` bumps, wrapped mobile-safe field diffs, inline error alerts, per-step rollback specs, Mint Approval Token, Apply Plan reporting `execution_mode`), Profiles & USB (field provenance with per-profile node selection, distinct provenance tones, resolved values, and inspectable USB bundle file contents), Audit Log (live WebSocket-fed append-only history of UI, API, CLI, enrollment, and MCP operations), and schema-driven Settings (syncing async config loads cleanly with inline error alerts). Styles honor `@media (prefers-reduced-motion: reduce)` and consistent `--fleet-*` tokens with AA contrast in both themes. WebSockets guard JSON parsing, apply patches synchronously against a ref snapshot, safely ignore stale/duplicate patches (`rev <= current`), request `resync` immediately on forward revision gaps, retry metadata fetches on reconnect, and reconnect with exponential backoff.

## 9. Security and access model

`homelab-fleet serve` runs `uvicorn` with `proxy_headers=False` so `scope["client"]` always reflects the true TCP peer address rather than an overwritten `X-Forwarded-For` value, and disables unauthenticated FastAPI `/docs`, `/redoc`, and `/openapi.json` routes (OpenAPI is exported offline via `homelab-fleet openapi`). `OriginGuard` and `TrustedHostMiddleware` restrict requests to loopback (`127.0.0.1`, `localhost`, `::1`) unless `--allow-host` explicitly authorizes additional hostnames. `OriginGuard` verifies allowed hostname, exact effective host match (against `X-Forwarded-Host` when proxied or `Host` on direct requests), scheme, exact effective port, and clean origin syntax (rejecting whitespace, control characters, userinfo, path, `?`, and `#`) on HTTP and WebSocket upgrades (closing forbidden WebSocket upgrades via clean ASGI `websocket.close` and failing closed on malformed `Host`/`X-Forwarded-Host` headers), deriving effective scheme and port from `X-Forwarded-Proto`/`X-Forwarded-Host`/`X-Forwarded-Port` strictly when the direct TCP peer matches `trusted_proxies`. Local dev proxying (`web/dev.ts`) refuses non-loopback `HOST` bindings at startup, strips client-supplied `Remote-*`/`X-Forwarded-*` headers, validates both `Host` (returning HTTP 400 on DNS-rebinding hosts) and `Origin` (HTTP 403) against its exact loopback host/port on both `/api/*` and `/api/events`, preserves binary WebSocket frames, and closes client sockets on upstream errors.

`resolve_http_identity` normalizes IPv4, IPv6, and IPv4-mapped IPv6 (`::ffff:127.0.0.1`) peers and enforces fail-closed HTTP peer authentication (with no test-client bypasses). Direct peers in `trusted_proxies` must send a single non-empty `Remote-User` header and at most one `Remote-Groups` header (rejecting missing `Remote-User` or duplicate `Remote-User`/`Remote-Groups` headers with HTTP 401): `fleet-operator` or `admins` -> `full_operator`, `fleet-apply-safe` -> `apply_safe`, `fleet-planner` -> `plan_only`, and missing or unrecognized groups -> `read_only`. When Caddy runs on the same host over loopback, operators pass `--trusted-proxy 127.0.0.1`; whenever any loopback address is trusted as a proxy, ALL loopback peers (`127.0.0.1`, `::1`, `127.0.0.2`, `::ffff:127.0.0.1`) require Authelia headers instead of falling through to local operator access. Note the host-trust boundary: on a machine where untrusted local processes or shell-capable agents share the loopback interface with `homelab-fleet`, MCP tiers and loopback proxy headers are advisory because any local process can speak directly to loopback or invoke the local CLI; isolate untrusted agents onto separate compute VMs or run `homelab-fleet` behind a dedicated non-loopback static proxy IP with `--no-local-operator` (`--trusted-proxy <static_caddy_ip>`, with Phase 2 adding proxy mTLS / Unix-socket auth). Caddy deployments must run Caddy >= 2.11.4 (addressing CVE-2026-30851 and CVE-2026-52845) and strip client-supplied identity headers with `request_header -Remote-User -Remote-Groups` before `forward_auth`. Direct loopback peers with no loopback proxy configured and `--no-local-operator` unset operate as `("local", "full_operator")`, and `homelab-fleet approve`/`apply` derive operator identity strictly from the OS user via `getpass.getuser()`. Untrusted non-loopback peers always receive HTTP 403. The single exception is `POST /api/enroll`, which authenticates booting machines strictly by their single-use enrollment token under bounded per-client rate limiting (normalizing IPv4-mapped peers, honoring `X-Forwarded-For` only from trusted proxies, and refusing to evict actively blocked buckets).

Drivers invoke typed APIs or strict `argv` lists with validated inputs, never `shell=True`. Node URL fields restrict schemes to `http://` and `https://` on the backend and in the React UI (`safeHttpUrl`), blocking `javascript:` and `data:` URIs. Every model string field, registered service configuration model, observation record, plan step summary, audit action/summary, and USB bundle file is scanned for raw secret material so no `SecretRef` resolution ever enters API payloads, WebSocket patches, audit logs, or USB bundles.

## 10. Delivery phases

Phase 1 delivered the specification, architecture doc, `PRODUCT.md` for `impeccable` Operate-mode UI work, `forge`-linked CI and gates (`poipoi300/forge@a47512d`), pure domain core, schema-driven FastAPI + WebSocket runtime with `PRAGMA data_version` cross-process live sync, dedicated `POST /api/enroll`, local host and `forge.project.toml` observers, tier-enforced MCP server with live audit log, CLI (`serve`, `plan --format text|json`, `approve`, `apply`, `mcp`), and React 19 / Bun / Tailwind v4 WebUI.

Phase 2 (shipped) adds:
- **Live hardware drivers and runtime `SecretRef` resolution** (`drivers/secret_resolver.py`, `drivers/protocol.py`, `drivers/registry.py`): `.2` `brain-1` (`CaddyDriver` Admin JSON with explicit `vault.home.arpa` Bitwarden bypass, `AutheliaDriver` deterministic exact-before-wildcard `access_control` YAML, `WireGuardDriver` bare-metal `wg show dump` private-key stripping + peer sync, `AppServiceDriver` HTTP probe + systemd/Docker Compose toggle), `.3` `pihole-1` (`PiholeDriver` v6 REST API A/AAAA/CNAME reconcile), `.4`/`.5` `truenas-r1-c1` (`TrueNasDriver` WebSocket JSON-RPC 2.0 strictly immutable appliance API with zero SSH/apt + `IpmiBmcDriver` Redfish HTTPS and env-only `ipmitool -E`), and `.20` `unifi-sw-1` (`UniFiSwitchDriver` HTTPS `port_overrides` sync).
- **Live execution engine and dead-man rollback daemon** (`services/planner.py`, `core/db.py`): opt-in `PlannerConfig.execution_mode="live_driver_apply"` (keeping safe default `"desired_state_commit_only"`), atomic single-use approval token consumption before hardware mutation (`Database.consume_approval_atomic`), pre-change driver snapshots, immediate reverse-order rollback on mid-run failure or SQLite commit conflict, armed dead-man watchdog timer for `control_plane_critical` steps with `interactive_only` `planner.confirm-run` and `planner.rollback-run`, and live `ExecutionRun` telemetry.
- **Opt-in live fleet observation & real TrueNAS blade cloning**: `InventoryService.probe_fleet` (`enable_remote_probes=False` default) feeding real observed statuses into `DashboardService`; `domain/profiles.py:plan_blade_clone_graph`, `ProfilesService.clone_blade`, and `homelab-fleet clone-blade` staging reviewable drafts cloning `truenas-r1-c1` into planned or fresh rack bays with paired BMCs and free UniFi switch ports.
- **Phase 2 WebUI & durable `DESIGN.md`**: backend-exported `drivers.edge_schemas` driving `<SchemaForm>` edge editors in `NodeCanvasView`, 20px grid-snapped drag-and-drop node repositioning and interactive socket-to-socket click-to-wire, live dead-man countdown and confirm/rollback controls in `PlanView`, one-click blade cloning in `RackMapView`, live USB enrollment minting/revocation/reinstall reset in `ProfilesView`, opt-in `Probe fleet` in `DashboardView`, and `DESIGN.md` + `.impeccable/design.json` verified via live isolated Chromium CDP and `impeccable detect`.

- **Phase 2.4 (shipped):**
  - **Honest status & Pi-hole v6 probing:** `CardStatus` distinguishes `online`, `offline`, `degraded`, `stopped`, `starting`, `stopping`, `planned`, and `unknown`; local workstation apps probe via `psutil` listening sockets; Pi-hole probes UDP `:53` (`pi.hole`) + v6 `:8080` API with `X-FTL-SID` reuse; clean display labels (`Vaultwarden`, `Forge Dashboard`, planned `ComfyUI`, DHCP `.20`–`.254`, `unifi-sw-1` `.19`, `workstation-1` `.10`) and `topology.stage-seed-corrections` for existing DBs.
  - **Execution & security hardening:** `high` risk floor on runtime/contract execution fields, fail-closed local `host_identity_matches` guard, ownership-scoped Pi-hole DNS reconciliation, and single-lock shielded-rollback toggle execution in `PlannerService`.
  - **Offline `fleet.service.json` capability contracts (`capabilities` service):** SHA-256 pinned, root-contained offline descriptors (`docs/SERVICE_CONTRACT.md`) powering on-demand `systemd-user` Start/Stop without bumping committed revisions, opt-in exposure staging, and curated service actions via the Dashboard `Capabilities` drawer.
  - **Shared NC-SI ports & UniFi flavors:** `IpmiBmcConfig.lan_mode` (`dedicated` / `shared_ncsi` / `failover`) with direct BMC-to-switch underlay connectivity, shared VLAN preflight, `BMC_OOB_NOT_INDEPENDENT` warnings, Rack Map shared-port badges, and `UniFiSwitchConfig.controller_flavor` (`unifi_os` / `standalone` / `none`).
  - **Dual Local/Public URLs & read-only Cloudflare observation:** validated `public_url` fields (`vault.homelab.example`, `auth.homelab.example`), strictly read-only `CloudflareDriver` (`Zone:Read` + `DNS:Read`, `GET`-only, `verify_tls=True`, `zone_id`/`zone_name` verification, AAAA canonicalization, pagination truncation signaling, grey-cloud preservation), private-target/UDP-proxy/zone-mismatch/CNAME-conflict preflight (modeling one canonical record per `(zone, hostname, record_type)` rather than round-robin duplicates), and dual `Local` + `Public` buttons in `DashboardView`.
  - **Time-series telemetry & versioned node specs (`metrics.sqlite`, `/metrics`, `MetricsView`):** isolated SQLite WAL `metrics.sqlite` (`WITHOUT ROWID`, `0600` permissions, batched writes, bounded chunk pruning, SQL bucket downsampling, `bool`/non-finite/static-capacity exclusion, explicit `gauge`/`counter` metadata), durable `node_specs_history` recording dated content-hashed neofetch-style hardware/OS specs (`os`, `kernel`, `cpu`, `gpu`, `memory`, `disk`, plus remote appliance capacities) and exact field diffs only on change (preserved across metric pruning), serve-only background sampler with tiered per-kind intervals and zero `audit_log` spam, `inventory.query-metrics` read-only query action, authenticated Prometheus `GET /metrics` endpoint, `MetricsView` neofetch specs cards with expandable revision history plus Grafana-style SVG charts, and compact Dashboard sparklines.

Phase 3 adds the `[packages].apt` backend to `arcus`, publishes the `server-worker` profile with unattended `~/.agents` sync, stamps out Ubuntu compute VMs on each TrueNAS blade running `t3 up --lan` and `t3 service protect`, and wires VictoriaMetrics and T3 OTLP telemetry.

Phase 4 adds live packet-trace simulation (`Client -> DNS -> Caddy/Authelia -> Backend`), hardware thermal/fan automation rules, and optional read-only health digests for Grok Bot.
