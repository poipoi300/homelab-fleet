"""`fleet plan` preflight simulator, control-plane reachability analysis, and DAG ordering."""

from __future__ import annotations

import hashlib
import heapq
import ipaddress
import time
from collections import defaultdict, deque
from collections.abc import Iterable, Mapping
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue

from homelab_fleet.domain.monitoring import (
    PROMETHEUS_COMPOSE_FILENAME,
    PROMETHEUS_CONFIG_FILENAME,
    prometheus_scrape_targets,
    render_prometheus_compose,
    render_prometheus_config,
)
from homelab_fleet.domain.profiles import HardwareMixin, NodeProfile, ProfileError, resolve_profile
from homelab_fleet.domain.rack import gateway_dhcp_ranges, ip_in_dhcp_pool, management_ip_of
from homelab_fleet.domain.secrets import redact_sensitive
from homelab_fleet.domain.topology import (
    HOST_NODE_KINDS,
    AppServiceConfig,
    AutheliaAuthConfig,
    AuthPolicyEdgeData,
    BladeBayPlacement,
    CaddyProxyConfig,
    CloudflareEdgeConfig,
    CloudflareRouteEdgeData,
    DependsOnEdgeData,
    DnsRecordEdgeData,
    DockerStackConfig,
    Draft,
    EthernetEdgeData,
    FleetNode,
    GatewayConfig,
    HostsWorkloadEdgeData,
    HttpUpstreamEdgeData,
    IpmiBmcConfig,
    LinuxHostConfig,
    ManagesBmcEdgeData,
    NodeKind,
    PiholeDnsConfig,
    PrometheusServerConfig,
    T3EnvironmentConfig,
    TopologyEdge,
    TopologyGraph,
    TrueNasBladeConfig,
    UniFiSwitchConfig,
    WireGuardPeerEdgeData,
    WireGuardVpnConfig,
    node_kind_defaults,
    parse_http_url,
    validate_hostname,
    validate_ip,
)
from homelab_fleet.domain.topology import canonical_topology_hash as canonical_topology_hash
from homelab_fleet.domain.ui import ui

DiagnosticSeverity = Literal["error", "warning", "info"]
RiskLevel = Literal["low", "medium", "high", "control_plane_critical"]
StepOperation = Literal["create", "update", "delete", "start", "stop", "restart"]
StepKind = NodeKind | Literal["rack"]

_RISK_RANK: dict[RiskLevel, int] = {
    "low": 0,
    "medium": 1,
    "high": 2,
    "control_plane_critical": 3,
}

_SPINE_KINDS: frozenset[NodeKind] = frozenset(
    {"gateway", "unifi_switch", "pihole_dns", "caddy_proxy", "authelia_auth", "wireguard_vpn"}
)

# Hosts come before network services hosted on them; DNS records expand before Caddy ingress cutover.
_CREATE_STAGE_ORDER: dict[StepKind, tuple[int, str]] = {
    "rack": (0, "physical-rack"),
    "gateway": (1, "physical-l2"),
    "unifi_switch": (1, "physical-l2"),
    "ipmi_bmc": (1, "physical-l2"),
    "linux_host": (2, "host-storage"),
    "truenas_blade": (2, "host-storage"),
    "wireguard_vpn": (3, "network-vpn"),
    "docker_stack": (4, "workloads"),
    "app_service": (4, "workloads"),
    "t3_environment": (4, "workloads"),
    "pihole_dns": (5, "dns"),
    "authelia_auth": (6, "ingress-auth"),
    "caddy_proxy": (6, "ingress-auth"),
    "cloudflare_edge": (7, "public-edge"),
    "client_device": (8, "clients"),
    # Monitoring runs last so spine and workload changes land before scrape config follows them.
    "prometheus_server": (9, "monitoring"),
}

MONITORING_KINDS: frozenset[StepKind] = frozenset({"prometheus_server"})

# Monitoring containers never forward traffic: keeping them off the underlay means they can neither be stranded
# nor turn their host into a cut vertex, so monitoring edits stay non-control-plane-critical.
_NON_UNDERLAY_KINDS: frozenset[NodeKind] = frozenset({"cloudflare_edge", "client_device", "prometheus_server"})

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_PRIVATE_CNAME_SUFFIXES = (
    ".local",
    ".home.arpa",
    ".internal",
    ".lan",
    ".localdomain",
    ".localhost",
    ".test",
    ".example",
    ".invalid",
    ".onion",
)


def _is_non_public_ip(raw_ip: str) -> bool:
    addr = ipaddress.ip_address(raw_ip)
    if (
        (not addr.is_global)
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_unspecified
        or addr.is_multicast
        or addr.is_reserved
    ):
        return True
    return isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NET


def _is_private_cname_target(target: str) -> bool:
    lowered = target.strip().rstrip(".").lower()
    if not lowered or lowered == "localhost" or any(lowered.endswith(suffix) for suffix in _PRIVATE_CNAME_SUFFIXES):
        return True
    try:
        return _is_non_public_ip(lowered)
    except ValueError:
        pass
    labels = lowered.split(".")
    if len(labels) < 2:
        return True
    tld = labels[-1]
    return not ((tld.isalpha() and len(tld) >= 2) or (tld.startswith("xn--") and len(tld) > 4))


# Physical underlay connectivity ONLY (excludes logical DNS, WireGuard overlay, and sideband BMC).
_UNDERLAY_EDGE_KINDS: frozenset[str] = frozenset({"ethernet", "hosts_workload"})


class PreflightDiagnostic(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(json_schema_extra=ui(format="code"))
    severity: DiagnosticSeverity = Field(
        json_schema_extra=ui(
            format="badge",
            tones={"error": "bad", "warning": "warn", "info": "info"},
        )
    )
    message: str
    node_ids: list[str] = Field(default_factory=list)
    edge_ids: list[str] = Field(default_factory=list)


class RollbackSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    strategy: Literal["deadman_revert", "restore_previous_config", "reverse_toggle"]
    deadman_timeout_s: int | None = Field(default=None, ge=30, le=600)
    notes: str = ""


class VerificationSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    check_kind: Literal["reachability", "http_health", "dns_resolve", "port_listen", "driver_observe"]
    target: str
    timeout_s: int = Field(default=30, ge=5, le=300)


class FieldChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    field: str
    before: JsonValue = None
    after: JsonValue = None


class PlanStep(BaseModel):
    model_config = ConfigDict(extra="forbid")

    step_id: str = Field(json_schema_extra=ui(format="code"))
    node_id: str = Field(json_schema_extra=ui(format="code"))
    node_kind: StepKind
    driver: str = Field(json_schema_extra=ui(format="code"))
    operation: StepOperation = Field(json_schema_extra=ui(format="badge"))
    risk: RiskLevel = Field(
        json_schema_extra=ui(
            format="badge",
            tones={"low": "good", "medium": "info", "high": "warn", "control_plane_critical": "bad"},
        )
    )
    summary: str
    changes: list[FieldChange] = Field(default_factory=list)
    depends_on: list[str] = Field(default_factory=list)
    rollback: RollbackSpec | None = None
    verification: VerificationSpec
    requires_break_glass: bool = False


class ExecutionPhase(BaseModel):
    model_config = ConfigDict(extra="forbid")

    phase_id: str
    title: str
    order: int
    parallel_safe: bool
    steps: list[PlanStep]


class ExecutionPlan(BaseModel):
    model_config = ConfigDict(extra="forbid")

    plan_id: str = Field(json_schema_extra=ui(format="code"))
    draft_id: str
    base_revision: int
    committed_revision: int
    generated_at: float = Field(json_schema_extra=ui(format="relative-time"))
    topology_hash: str = Field(json_schema_extra=ui(format="code"))
    blocked: bool
    highest_risk: RiskLevel
    cut_vertices: list[str] = Field(default_factory=list)
    diagnostics: list[PreflightDiagnostic] = Field(default_factory=list)
    phases: list[ExecutionPhase] = Field(default_factory=list)

    def all_steps(self) -> list[PlanStep]:
        return [step for phase in self.phases for step in phase.steps]


def _host_ports_claimed(graph: TopologyGraph) -> list[tuple[str, str, str, int, str]]:
    """Return `(host_node_id, bind_host, protocol, port, owner_node_id)` for active services."""
    claims: list[tuple[str, str, str, int, str]] = []
    for node in graph.nodes:
        if node.lifecycle == "decommissioned":
            continue
        cfg = node.config
        if isinstance(cfg, AppServiceConfig):
            if cfg.enabled:
                claims.append((cfg.host_node_id, cfg.bind_host, cfg.protocol, cfg.port, node.id))
        elif isinstance(cfg, CaddyProxyConfig):
            claims.append((cfg.host_node_id, "0.0.0.0", "tcp", cfg.http_port, node.id))
            claims.append((cfg.host_node_id, "0.0.0.0", "tcp", cfg.https_port, node.id))
        elif isinstance(cfg, AutheliaAuthConfig):
            claims.append((cfg.host_node_id, "0.0.0.0", "tcp", cfg.port, node.id))
        elif isinstance(cfg, PiholeDnsConfig):
            claims.append((cfg.host_node_id, "0.0.0.0", "tcp", cfg.web_port, node.id))
            claims.append((cfg.host_node_id, "0.0.0.0", "udp", 53, node.id))
            claims.append((cfg.host_node_id, "0.0.0.0", "tcp", 53, node.id))
        elif isinstance(cfg, WireGuardVpnConfig):
            claims.append((cfg.host_node_id, "0.0.0.0", "udp", cfg.listen_port, node.id))
        elif isinstance(cfg, T3EnvironmentConfig):
            claims.append((cfg.host_node_id, "0.0.0.0", "tcp", cfg.port, node.id))
        elif isinstance(cfg, DockerStackConfig):
            claims.extend((cfg.host_node_id, "0.0.0.0", "tcp", port, node.id) for port in cfg.published_ports)
        elif isinstance(cfg, PrometheusServerConfig):
            claims.append((cfg.host_node_id, cfg.bind_host, "tcp", cfg.port, node.id))
        elif isinstance(cfg, LinuxHostConfig) and cfg.node_exporter:
            claims.append((node.id, "0.0.0.0", "tcp", cfg.node_exporter_port, node.id))
    return claims


def _normalize_bind_host(host: str) -> str:
    cleaned = host.strip().lower()
    if cleaned == "localhost":
        return "127.0.0.1"
    return cleaned


def _binds_overlap(first: str, second: str) -> bool:
    wildcards = {"0.0.0.0", "::", "*"}
    norm_a = _normalize_bind_host(first)
    norm_b = _normalize_bind_host(second)
    return norm_a == norm_b or norm_a in wildcards or norm_b in wildcards


def _upstream_ports_of(node: FleetNode) -> set[int] | None:
    """Return the TCP port(s) exposed by an HTTP upstream target, or None if unbounded."""
    cfg = node.config
    if isinstance(cfg, AppServiceConfig):
        return {cfg.port}
    if isinstance(cfg, PiholeDnsConfig):
        return {cfg.web_port}
    if isinstance(cfg, AutheliaAuthConfig):
        return {cfg.port}
    if isinstance(cfg, T3EnvironmentConfig):
        return {cfg.port}
    if isinstance(cfg, DockerStackConfig):
        return set(cfg.published_ports)
    if isinstance(cfg, PrometheusServerConfig):
        return {cfg.port}
    if isinstance(cfg, TrueNasBladeConfig):
        scheme, _host, port, _path, _query, _fragment = parse_http_url(cfg.api_url, "api_url")
        if port is not None:
            return {port}
        return {443} if scheme == "https" else {80}
    return None


def _live_connectivity(graph: TopologyGraph) -> tuple[set[str], dict[str, set[str]], list[str]]:
    """Build the undirected physical underlay strictly over live nodes.

    Includes `ethernet` and `hosts_workload` edges. For live `shared_ncsi` / `failover` BMCs, connects
    the BMC directly to the live switch(es) carrying its `target_node_id` host's `ethernet` link(s)
    regardless of the host's OS lifecycle (NC-SI runs independently of host OS state; the switch,
    not the blade, is the articulation point). Dedicated BMCs still require their own `ethernet` edge.
    """
    live_ids = {node.id for node in graph.nodes if node.lifecycle == "live" and node.kind not in MONITORING_KINDS}
    adjacency: dict[str, set[str]] = {node_id: set() for node_id in live_ids}
    eth_sources_by_target: dict[str, set[str]] = defaultdict(set)
    for edge in graph.edges:
        if isinstance(edge.data, EthernetEdgeData):
            eth_sources_by_target[edge.target_node].add(edge.source_node)
        if edge.data.kind not in _UNDERLAY_EDGE_KINDS:
            continue
        if edge.source_node in live_ids and edge.target_node in live_ids:
            adjacency[edge.source_node].add(edge.target_node)
            adjacency[edge.target_node].add(edge.source_node)

    for node in graph.nodes:
        if node.id not in live_ids or not isinstance(node.config, IpmiBmcConfig):
            continue
        if node.config.lan_mode not in {"shared_ncsi", "failover"}:
            continue
        for switch_id in eth_sources_by_target.get(node.config.target_node_id, ()):
            if switch_id in live_ids:
                adjacency[node.id].add(switch_id)
                adjacency[switch_id].add(node.id)

    roots = sorted(
        node.id
        for node in graph.nodes
        if node.id in live_ids and node.kind not in _NON_UNDERLAY_KINDS and node.control_plane_role == "hub"
    )
    if not roots:
        roots = sorted(
            node.id
            for node in graph.nodes
            if node.id in live_ids and node.kind not in _NON_UNDERLAY_KINDS and node.control_plane_role == "operator"
        )
    return live_ids, adjacency, roots


def reachable_live_nodes(graph: TopologyGraph) -> set[str]:
    """Return live nodes reachable from the primary live hub root (detecting multi-hub split-brain islands)."""
    _live_ids, adjacency, roots = _live_connectivity(graph)
    if not roots:
        return set()
    visited: set[str] = set()
    queue: deque[str] = deque([roots[0]])
    while queue:
        node_id = queue.popleft()
        if node_id in visited:
            continue
        visited.add(node_id)
        for neighbor in sorted(adjacency.get(node_id, ())):
            if neighbor not in visited:
                queue.append(neighbor)
    return visited


def find_cut_vertices(graph: TopologyGraph) -> list[str]:
    """Identify articulation points (single points of failure) across every component of the live underlay."""
    _live_ids, adjacency, roots = _live_connectivity(graph)
    root_set = set(roots)
    start_nodes = [*roots, *(node_id for node_id in sorted(adjacency) if node_id not in root_set)]

    disc: dict[str, int] = {}
    low: dict[str, int] = {}
    parent: dict[str, str | None] = {}
    articulation: set[str] = set()
    timer = 0

    def dfs(u: str) -> None:
        nonlocal timer
        timer += 1
        disc[u] = low[u] = timer
        children = 0
        for v in sorted(adjacency[u]):
            if v not in disc:
                parent[v] = u
                children += 1
                dfs(v)
                low[u] = min(low[u], low[v])
                if parent.get(u) is None and children > 1:
                    articulation.add(u)
                if parent.get(u) is not None and low[v] >= disc[u]:
                    articulation.add(u)
            elif v != parent.get(u):
                low[u] = min(low[u], disc[v])

    for root in start_nodes:
        if root in adjacency and root not in disc:
            parent[root] = None
            dfs(root)

    return sorted(articulation)


def _underlay_component(graph: TopologyGraph, start: str) -> set[str]:
    """Return live nodes sharing a physical underlay component with `start` (empty when `start` is not live)."""
    _live_ids, adjacency, _roots = _live_connectivity(graph)
    if start not in adjacency:
        return set()
    seen: set[str] = set()
    queue: deque[str] = deque([start])
    while queue:
        current_id = queue.popleft()
        if current_id in seen:
            continue
        seen.add(current_id)
        queue.extend(sorted(adjacency[current_id] - seen))
    return seen


def revert_nodes(graph: TopologyGraph, before: TopologyGraph, node_ids: Iterable[str]) -> TopologyGraph:
    """Return `graph` with `node_ids` (and the edges touching them) reset to their state in `before`.

    Nodes absent from `before` are dropped; restored edges whose other endpoint no longer exists are dropped too.
    """
    reverted = set(node_ids)
    before_nodes = before.node_map()
    nodes = [node for node in graph.nodes if node.id not in reverted]
    nodes.extend(before_nodes[node_id] for node_id in sorted(reverted) if node_id in before_nodes)
    present = {node.id for node in nodes}
    edges = [edge for edge in graph.edges if reverted.isdisjoint((edge.source_node, edge.target_node))]
    edges.extend(
        edge
        for edge in before.edges
        if not reverted.isdisjoint((edge.source_node, edge.target_node))
        and {edge.source_node, edge.target_node} <= present
    )
    return graph.model_copy(update={"nodes": nodes, "edges": edges})


def monitoring_artifacts(node: FleetNode, graph: TopologyGraph) -> dict[str, str]:
    """Return the generated files a `prometheus_server` node deploys, keyed by plan diff field name."""
    return {
        f"rendered:{PROMETHEUS_CONFIG_FILENAME}": render_prometheus_config(node, graph),
        f"rendered:{PROMETHEUS_COMPOSE_FILENAME}": render_prometheus_compose(node),
    }


def _monitoring_artifact_changes(
    before: FleetNode | None,
    current: TopologyGraph,
    after: FleetNode,
    graph: TopologyGraph,
    deployed: Mapping[str, str | None],
) -> list[FieldChange]:
    before_files: dict[str, str | None] = {}
    if before is not None and isinstance(before.config, PrometheusServerConfig):
        before_files.update(monitoring_artifacts(before, current))
    after_files = monitoring_artifacts(after, graph)
    config_key = f"rendered:{PROMETHEUS_CONFIG_FILENAME}"
    if after.id in deployed:
        # Diff against the config that actually runs: a failed re-render leaves it behind the committed render.
        digest = deployed[after.id]
        if hashlib.sha256(after_files[config_key].encode("utf-8")).hexdigest() == digest:
            before_files[config_key] = after_files[config_key]
        elif hashlib.sha256((before_files.get(config_key) or "").encode("utf-8")).hexdigest() != digest:
            before_files[config_key] = (
                f"# deployed {PROMETHEUS_CONFIG_FILENAME} (sha256 {digest}) differs from the committed render\n"
                if digest is not None
                else None
            )
    return [
        FieldChange(field=name, before=before_files.get(name), after=text)
        for name, text in after_files.items()
        if before_files.get(name) != text
    ]


def _monitoring_touched(node: FleetNode, current: TopologyGraph) -> bool:
    """Return True when the draft creates or edits this Prometheus node itself (not a derived re-render)."""
    return current.node_map().get(node.id) != node


def _prometheus_stack_conflicts(current: TopologyGraph, graph: TopologyGraph) -> list[PreflightDiagnostic]:
    """Reject Prometheus nodes on one host that share a compose project or an equal or nested config_dir.

    Either would let one node's deploy, rollback, or cleanup overwrite or stop the other's stack. A node claims its
    committed stack as well as its draft one, because a move or rename keeps (then deletes or stops) the old one.
    """
    dirs: dict[str, set[tuple[str, str]]] = defaultdict(set)
    projects: dict[str, set[tuple[str, str]]] = defaultdict(set)
    for source in (current, graph):
        for node in source.nodes:
            cfg = node.config
            if isinstance(cfg, PrometheusServerConfig) and node.lifecycle != "decommissioned":
                # Validated config_dir values are normalized absolute paths, so a prefix test finds nesting.
                dirs[node.id].add((cfg.host_node_id, cfg.config_dir + "/"))
                projects[node.id].add((cfg.host_node_id, cfg.compose_project))
    before_nodes, after_nodes = current.node_map(), graph.node_map()
    node_ids = sorted(dirs)
    diagnostics: list[PreflightDiagnostic] = []
    for index, first in enumerate(node_ids):
        for second in node_ids[index + 1 :]:
            shared = [
                *(
                    ["config_dir"]
                    if any(
                        host_a == host_b and (dir_a.startswith(dir_b) or dir_b.startswith(dir_a))
                        for host_a, dir_a in dirs[first]
                        for host_b, dir_b in dirs[second]
                    )
                    else []
                ),
                *(["compose_project"] if projects[first] & projects[second] else []),
            ]
            if not shared:
                continue
            touched = any(before_nodes.get(node_id) != after_nodes.get(node_id) for node_id in (first, second))
            diagnostics.append(
                PreflightDiagnostic(
                    code="PROMETHEUS_STACK_CONFLICT",
                    severity="error" if touched else "warning",
                    message=(
                        f"Prometheus {first!r} and {second!r} share {' and '.join(shared)} on one host; give each "
                        "its own compose_project and a config_dir outside the other's (including any they move from)."
                    ),
                    node_ids=[first, second],
                )
            )
    return diagnostics


def _monitoring_diagnostics(current: TopologyGraph, graph: TopologyGraph) -> list[PreflightDiagnostic]:
    """Validate fleet-managed Prometheus placement, exposure, and scrape-target reachability.

    Findings block only drafts that create or edit the Prometheus node itself; findings reached only through a
    re-rendered scrape config downgrade to warnings, so an existing monitoring problem never blocks an unrelated
    (e.g. network-spine) apply.
    """
    diagnostics = _prometheus_stack_conflicts(current, graph)
    nodes = graph.node_map()
    for node in sorted(graph.nodes, key=lambda item: item.id):
        cfg = node.config
        if not isinstance(cfg, PrometheusServerConfig) or node.lifecycle == "decommissioned":
            continue
        severity: DiagnosticSeverity = "error" if _monitoring_touched(node, current) else "warning"
        host = nodes.get(cfg.host_node_id)
        if host is None or not isinstance(host.config, LinuxHostConfig):
            diagnostics.append(
                PreflightDiagnostic(
                    code="PROMETHEUS_HOST_UNSUPPORTED",
                    severity=severity,
                    message=(
                        f"Prometheus {node.id!r} must run on a linux_host (Docker Compose); "
                        f"{cfg.host_node_id!r} is not one. TrueNAS SCALE appliances are not managed this way."
                    ),
                    node_ids=[node.id, cfg.host_node_id],
                )
            )
            continue
        if _normalize_bind_host(cfg.bind_host) not in {"127.0.0.1", "::1"}:
            diagnostics.append(
                PreflightDiagnostic(
                    code="PROMETHEUS_UNAUTHENTICATED_BIND",
                    severity="warning",
                    message=(
                        f"Prometheus {node.id!r} binds {cfg.bind_host!r}; it has no built-in auth. "
                        "Prefer loopback and publish through Caddy with an Authelia policy."
                    ),
                    node_ids=[node.id],
                )
            )
        if node.lifecycle != "live":
            continue
        if host.lifecycle != "live":
            diagnostics.append(
                PreflightDiagnostic(
                    code="PROMETHEUS_HOST_NOT_LIVE",
                    severity=severity,
                    message=f"Live Prometheus {node.id!r} is placed on non-live host {host.id!r}.",
                    node_ids=[node.id, host.id],
                )
            )
        reachable = _underlay_component(graph, host.id)
        for target in prometheus_scrape_targets(node, graph):
            if target.loopback:
                continue
            if target.node_id is None or target.node_id not in reachable:
                reason = (
                    "does not resolve to a modeled node"
                    if target.node_id is None
                    else f"owner {target.node_id!r} is not on {host.id!r}'s live underlay"
                )
                diagnostics.append(
                    PreflightDiagnostic(
                        code="PROMETHEUS_TARGET_UNREACHABLE",
                        severity=severity,
                        message=(
                            f"Prometheus {node.id!r} job {target.job!r} target {target.address} is unreachable "
                            f"from {host.id!r}: {reason}."
                        ),
                        node_ids=sorted({node.id, *([target.node_id] if target.node_id else [])}),
                    )
                )
        if cfg.control_plane_credentials is not None and cfg.control_plane_url is not None:
            control = prometheus_scrape_targets(node, graph)[0]
            if control.scheme == "http" and not control.loopback:
                diagnostics.append(
                    PreflightDiagnostic(
                        code="PROMETHEUS_CLEARTEXT_CREDENTIALS",
                        severity="warning",
                        message=(
                            f"Prometheus {node.id!r} sends control plane credentials over plain HTTP to "
                            f"{control.address}; use https or a loopback URL."
                        ),
                        node_ids=[node.id],
                    )
                )
    return diagnostics


_IDENTITY_PROFILE_SYNC_FIELDS: frozenset[str] = frozenset({"management_ip", "hostname", "os_family", "ssh_user"})
_LAYER_RANK: dict[str, int] = {"default": 0, "profile": 1, "mixin": 2, "override": 3}


def _effective_profile_values(
    node: FleetNode,
    profiles: Mapping[str, NodeProfile] | None,
    mixins: Mapping[str, HardwareMixin] | None,
) -> tuple[dict[str, JsonValue], dict[str, str], str | None]:
    """Resolve effective profile + override + param values and highest non-default layer kind per top-level key."""
    if node.profile_id and profiles is not None:
        try:
            resolved = resolve_profile(
                node.profile_id,
                profiles,
                mixins or {},
                mixin_ids=node.mixins,
                overrides=node.overrides,
                params=node.params,
                node_id=node.id,
                defaults=node_kind_defaults(node.kind),
                expected_kind=node.kind,
            )
            layer_by_key: dict[str, str] = {}
            for entry in resolved.provenance:
                if entry.layer_kind == "default":
                    continue
                top_key = entry.path.split(".", 1)[0].split("[", 1)[0]
                prev = layer_by_key.get(top_key)
                if prev is None or _LAYER_RANK[entry.layer_kind] >= _LAYER_RANK[prev]:
                    layer_by_key[top_key] = entry.layer_kind
            return resolved.values, layer_by_key, None
        except (ProfileError, ValueError) as error:
            return {}, {}, str(error)

    merged: dict[str, JsonValue] = dict(node.overrides)
    if "mgmt_ip" in node.params and "management_ip" not in merged:
        merged["management_ip"] = node.params["mgmt_ip"]
    if "management_ip" in node.params and "management_ip" not in merged:
        merged["management_ip"] = node.params["management_ip"]
    if "hostname" in node.params and "hostname" not in merged:
        merged["hostname"] = node.params["hostname"]
    return merged, dict.fromkeys(merged, "override"), None


def _preflight(
    current: TopologyGraph,
    draft: Draft,
    *,
    caddy_render_ids: set[str],
    profiles: Mapping[str, NodeProfile] | None = None,
    mixins: Mapping[str, HardwareMixin] | None = None,
) -> list[PreflightDiagnostic]:
    graph = draft.graph
    nodes = graph.node_map()
    diagnostics: list[PreflightDiagnostic] = []

    if draft.base_revision != current.revision:
        diagnostics.append(
            PreflightDiagnostic(
                code="STALE_DRAFT",
                severity="error",
                message=(
                    f"Draft {draft.draft_id!r} targets revision {draft.base_revision}, "
                    f"but committed state is at revision {current.revision}; rebase before apply."
                ),
            )
        )

    # 1. IP collisions, live gateway LAN CIDR checks, and resolved profile/override/param consistency
    lan_networks = [
        ipaddress.ip_network(node.config.lan_cidr, strict=False)
        for node in graph.nodes
        if isinstance(node.config, GatewayConfig) and node.lifecycle == "live"
    ]
    ip_owners: dict[str, list[str]] = defaultdict(list)
    for node in graph.nodes:
        if node.lifecycle == "decommissioned":
            continue
        effective_values, explicit_layers, prof_error = _effective_profile_values(node, profiles, mixins)
        if prof_error is not None:
            diagnostics.append(
                PreflightDiagnostic(
                    code="PROFILE_RESOLUTION_ERROR",
                    severity="error",
                    message=f"Node {node.id!r} profile resolution failed: {prof_error}",
                    node_ids=[node.id],
                )
            )
        else:
            for sync_field in sorted(type(node.config).model_fields):
                if sync_field == "kind":
                    continue
                layer = explicit_layers.get(sync_field)
                if layer is None or not hasattr(node.config, sync_field):
                    continue
                if sync_field not in _IDENTITY_PROFILE_SYNC_FIELDS and layer not in {"override", "mixin"}:
                    continue
                resolved_val = effective_values.get(sync_field)
                typed_val = getattr(node.config, sync_field)
                # Preserve backward compatibility for pre-#14 graphs using overrides["compose_service"] with
                # config.compose_service omitted (None).
                if (
                    sync_field == "compose_service"
                    and isinstance(node.config, AppServiceConfig)
                    and typed_val is None
                    and layer == "override"
                ):
                    continue
                if resolved_val != typed_val:
                    diagnostics.append(
                        PreflightDiagnostic(
                            code="PROFILE_CONFIG_MISMATCH",
                            severity="error",
                            message=(
                                f"Node {node.id!r} resolved profile field {sync_field!r} ({resolved_val!r}) "
                                f"disagrees with node.config.{sync_field} ({typed_val!r})."
                            ),
                            node_ids=[node.id],
                        )
                    )

        ip_candidates: list[str] = []
        cfg_ip = management_ip_of(node)
        if cfg_ip is not None:
            ip_candidates.append(cfg_ip)
        prof_ip_raw = effective_values.get("management_ip")
        if isinstance(prof_ip_raw, str) and prof_ip_raw.strip():
            try:
                prof_ip = validate_ip(prof_ip_raw)
                if prof_ip not in ip_candidates:
                    ip_candidates.append(prof_ip)
            except ValueError:
                diagnostics.append(
                    PreflightDiagnostic(
                        code="INVALID_PROFILE_VALUE",
                        severity="error",
                        message=f"Node {node.id!r} resolved profile management_ip {prof_ip_raw!r} is not a valid IP.",
                        node_ids=[node.id],
                    )
                )

        prof_host = effective_values.get("hostname")
        if isinstance(prof_host, str) and prof_host.strip():
            try:
                clean_host = validate_hostname(prof_host)
            except ValueError as error:
                diagnostics.append(
                    PreflightDiagnostic(
                        code="INVALID_PROFILE_VALUE",
                        severity="error",
                        message=f"Node {node.id!r} resolved profile hostname invalid: {error}",
                        node_ids=[node.id],
                    )
                )
            else:
                if (
                    isinstance(node.config, TrueNasBladeConfig)
                    and not node.config.custom_hostname
                    and isinstance(node.rack_placement, BladeBayPlacement)
                ):
                    expected = f"truenas-r{node.rack_placement.row}-c{node.rack_placement.col}"
                    if clean_host != expected:
                        diagnostics.append(
                            PreflightDiagnostic(
                                code="BLADE_HOSTNAME_MISMATCH",
                                severity="error",
                                message=(
                                    f"Node {node.id!r} resolved profile hostname {clean_host!r} "
                                    f"does not match bay convention {expected!r}."
                                ),
                                node_ids=[node.id],
                            )
                        )

        for ip_text in ip_candidates:
            ip_owners[ip_text].append(node.id)
            if lan_networks:
                addr = ipaddress.ip_address(ip_text)
                if not any(addr in net for net in lan_networks):
                    diagnostics.append(
                        PreflightDiagnostic(
                            code="IP_OUTSIDE_LAN_CIDR",
                            severity="error",
                            message=f"Node {node.id!r} IP {ip_text} is outside declared gateway LAN CIDR(s).",
                            node_ids=[node.id],
                        )
                    )

    dhcp_ranges = gateway_dhcp_ranges(graph)
    independent_ip_kinds: frozenset[NodeKind] = HOST_NODE_KINDS | {
        "gateway",
        "unifi_switch",
        "ipmi_bmc",
        "client_device",
    }
    for ip_text, owners in sorted(ip_owners.items()):
        independent: list[str] = []
        for owner_id in sorted(set(owners)):
            owner_node = nodes[owner_id]
            host_ref = getattr(owner_node.config, "host_node_id", None)
            if owner_node.kind not in independent_ip_kinds and isinstance(host_ref, str) and host_ref in owners:
                continue
            independent.append(owner_id)
        if len(independent) > 1:
            diagnostics.append(
                PreflightDiagnostic(
                    code="DUPLICATE_IP",
                    severity="error",
                    message=f"IP address {ip_text} is claimed by multiple nodes: {', '.join(independent)}.",
                    node_ids=independent,
                )
            )
        if dhcp_ranges and (gw_id := ip_in_dhcp_pool(ip_text, dhcp_ranges)) is not None:
            diagnostics.extend(
                PreflightDiagnostic(
                    code="IP_INSIDE_DHCP_POOL",
                    severity="warning",
                    message=(
                        f"Node {owner_id!r} static IP {ip_text} falls inside gateway {gw_id!r} DHCP pool; "
                        "ensure a DHCP reservation exists or pick an IP outside the pool."
                    ),
                    node_ids=[owner_id, gw_id],
                )
                for owner_id in independent
                if nodes[owner_id].kind != "gateway"
            )

    # 2. Switch ports and VLAN consistency
    switch_port_edges: dict[tuple[str, int], list[TopologyEdge]] = defaultdict(list)
    for edge in graph.edges:
        if not isinstance(edge.data, EthernetEdgeData):
            continue
        src = nodes[edge.source_node]
        if not isinstance(src.config, UniFiSwitchConfig):
            continue
        if edge.data.switch_port > src.config.port_count:
            diagnostics.append(
                PreflightDiagnostic(
                    code="SWITCH_PORT_OUT_OF_RANGE",
                    severity="error",
                    message=(
                        f"Edge {edge.id!r} uses port {edge.data.switch_port} on switch {src.id!r} "
                        f"which only has {src.config.port_count} ports."
                    ),
                    node_ids=[src.id, edge.target_node],
                    edge_ids=[edge.id],
                )
            )
        declared_vlans = set(src.config.vlans)
        used_vlans = {edge.data.vlan_id, *edge.data.trunk_vlans}
        missing_vlans = sorted(used_vlans - declared_vlans)
        if missing_vlans:
            diagnostics.append(
                PreflightDiagnostic(
                    code="UNDECLARED_VLAN",
                    severity="error",
                    message=f"Edge {edge.id!r} uses undeclared VLAN(s) {missing_vlans} on switch {src.id!r}.",
                    node_ids=[src.id, edge.target_node],
                    edge_ids=[edge.id],
                )
            )
        switch_port_edges[(src.id, edge.data.switch_port)].append(edge)

    for (switch_id, port), port_edges in sorted(switch_port_edges.items()):
        if len(port_edges) > 1:
            diagnostics.append(
                PreflightDiagnostic(
                    code="SWITCH_PORT_CONFLICT",
                    severity="error",
                    message=f"Switch {switch_id!r} port {port} is wired to multiple edges.",
                    node_ids=[switch_id, *[edge.target_node for edge in port_edges]],
                    edge_ids=[edge.id for edge in port_edges],
                )
            )

    # 2b. Shared NC-SI / failover BMC VLAN consistency & OOB independence warnings
    eth_edges_by_target: dict[str, list[TopologyEdge]] = defaultdict(list)
    for edge in graph.edges:
        if isinstance(edge.data, EthernetEdgeData):
            eth_edges_by_target[edge.target_node].append(edge)
    cur_nodes_map = current.node_map()
    cur_edges_map = current.edge_map()
    for node in graph.nodes:
        if node.lifecycle == "decommissioned" or not isinstance(node.config, IpmiBmcConfig):
            continue
        if node.config.lan_mode not in {"shared_ncsi", "failover"}:
            continue
        host_id = node.config.target_node_id
        host_eth_edges = eth_edges_by_target.get(host_id, [])
        if node.config.vlan_id is not None and host_eth_edges:
            matching: list[TopologyEdge] = []
            mismatched: list[TopologyEdge] = []
            for eth in host_eth_edges:
                assert isinstance(eth.data, EthernetEdgeData)
                allowed_vlans = {eth.data.vlan_id, *eth.data.trunk_vlans}
                if node.config.vlan_id in allowed_vlans:
                    matching.append(eth)
                else:
                    mismatched.append(eth)
            if not matching:
                diagnostics.append(
                    PreflightDiagnostic(
                        code="BMC_SHARED_VLAN_MISMATCH",
                        severity="error",
                        message=(
                            f"Shared NC-SI BMC {node.id!r} expects VLAN {node.config.vlan_id}, "
                            f"but no switch port wired to host {host_id!r} carries VLAN {node.config.vlan_id}."
                        ),
                        node_ids=[node.id, host_id, *sorted({e.source_node for e in mismatched})],
                        edge_ids=[e.id for e in mismatched],
                    )
                )
            elif mismatched:
                diagnostics.append(
                    PreflightDiagnostic(
                        code="BMC_SHARED_VLAN_MISMATCH",
                        severity="warning",
                        message=(
                            f"Shared NC-SI BMC {node.id!r} expects VLAN {node.config.vlan_id}, which is present on "
                            f"{[e.id for e in matching]} but absent on other host {host_id!r} NIC edge(s) "
                            f"{[e.id for e in mismatched]}; confirm which NIC hosts the NC-SI LOM."
                        ),
                        node_ids=[node.id, host_id, *sorted({e.source_node for e in mismatched})],
                        edge_ids=[e.id for e in mismatched],
                    )
                )
        # Emit BMC_OOB_NOT_INDEPENDENT warning whenever the draft adds/modifies the shared BMC, host, or shared port
        touched = (
            cur_nodes_map.get(node.id) != node
            or cur_nodes_map.get(host_id) != nodes.get(host_id)
            or any(cur_edges_map.get(eth.id) != eth for eth in host_eth_edges)
        )
        if touched and node.config.lan_mode == "shared_ncsi":
            diagnostics.append(
                PreflightDiagnostic(
                    code="BMC_OOB_NOT_INDEPENDENT",
                    severity="warning",
                    message=(
                        f"BMC {node.id!r} shares host {host_id!r}'s physical NIC (shared_ncsi); "
                        "switch port or NIC changes affect both host and out-of-band IPMI reachability."
                    ),
                    node_ids=[node.id, host_id],
                    edge_ids=[eth.id for eth in host_eth_edges],
                )
            )

    # 2c. R1: Reject changing a UniFi switch controller flavor/URL/site AND mutating its switch ports in the same draft
    cur_sw_ports: dict[str, list[tuple[int, str, int, tuple[int, ...], bool, int | None]]] = defaultdict(list)
    for edge in current.edges:
        if isinstance(edge.data, EthernetEdgeData):
            cur_sw_ports[edge.source_node].append(
                (
                    edge.data.switch_port,
                    edge.target_node,
                    edge.data.vlan_id,
                    tuple(edge.data.trunk_vlans),
                    edge.data.poe,
                    edge.data.speed_mbps,
                )
            )
    new_sw_ports: dict[str, list[tuple[int, str, int, tuple[int, ...], bool, int | None]]] = defaultdict(list)
    for edge in graph.edges:
        if isinstance(edge.data, EthernetEdgeData):
            new_sw_ports[edge.source_node].append(
                (
                    edge.data.switch_port,
                    edge.target_node,
                    edge.data.vlan_id,
                    tuple(edge.data.trunk_vlans),
                    edge.data.poe,
                    edge.data.speed_mbps,
                )
            )
    for node in graph.nodes:
        if not isinstance(node.config, UniFiSwitchConfig):
            continue
        prev_sw = cur_nodes_map.get(node.id)
        if prev_sw is None or not isinstance(prev_sw.config, UniFiSwitchConfig):
            continue
        controller_changed = (
            prev_sw.config.controller_flavor,
            prev_sw.config.controller_url,
            prev_sw.config.site,
        ) != (
            node.config.controller_flavor,
            node.config.controller_url,
            node.config.site,
        )
        if (
            controller_changed
            and node.config.controller_flavor != "none"
            and sorted(cur_sw_ports.get(node.id, [])) != sorted(new_sw_ports.get(node.id, []))
        ):
            diagnostics.append(
                PreflightDiagnostic(
                    code="UNIFI_CONTROLLER_CHANGE_WITH_PORTS",
                    severity="error",
                    message=(
                        f"Switch {node.id!r} changes controller_flavor/controller_url/site and switch port bindings "
                        "in the same draft (rollback cannot target two controllers); apply controller switchover first."
                    ),
                    node_ids=[node.id],
                )
            )

    # 3. Host port collisions
    claims = _host_ports_claimed(graph)
    by_host_port: dict[tuple[str, str, int], list[tuple[str, str]]] = defaultdict(list)
    for host_id, bind_host, protocol, port, owner_id in claims:
        by_host_port[(host_id, protocol, port)].append((bind_host, owner_id))
    for (host_id, protocol, port), entries in sorted(by_host_port.items()):
        if len(entries) < 2:
            continue
        colliding: set[str] = set()
        for idx, (bind_a, owner_a) in enumerate(entries):
            for bind_b, owner_b in entries[idx + 1 :]:
                if owner_a != owner_b and _binds_overlap(bind_a, bind_b):
                    colliding.update((owner_a, owner_b))
        if colliding:
            diagnostics.append(
                PreflightDiagnostic(
                    code="HOST_PORT_CONFLICT",
                    severity="error",
                    message=(
                        f"Host {host_id!r} has overlapping {protocol}/{port} listeners: {', '.join(sorted(colliding))}."
                    ),
                    node_ids=[host_id, *sorted(colliding)],
                )
            )

    # 4. Ingress, DNS, and Authelia policy integrity
    dns_fqdns = {edge.data.fqdn.lower() for edge in graph.edges if isinstance(edge.data, DnsRecordEdgeData)}
    auth_edges = [edge for edge in graph.edges if isinstance(edge.data, AuthPolicyEdgeData)]
    for edge in auth_edges:
        assert isinstance(edge.data, AuthPolicyEdgeData)
        if edge.data.policy == "bypass" and not (edge.data.justification and edge.data.justification.strip()):
            diagnostics.append(
                PreflightDiagnostic(
                    code="UNJUSTIFIED_AUTH_BYPASS",
                    severity="warning",
                    message=f"Authelia bypass policy on {edge.data.domain_pattern!r} should state a justification.",
                    node_ids=[edge.source_node, edge.target_node],
                    edge_ids=[edge.id],
                )
            )

    http_routes_by_proxy: dict[tuple[str, str], list[str]] = defaultdict(list)
    for edge in graph.edges:
        if not isinstance(edge.data, HttpUpstreamEdgeData):
            continue
        http_routes_by_proxy[(edge.source_node, edge.data.hostname.lower())].append(edge.id)
        target = nodes[edge.target_node]
        if target.lifecycle == "planned":
            diagnostics.append(
                PreflightDiagnostic(
                    code="PLANNED_UPSTREAM",
                    severity="warning",
                    message=f"Caddy route {edge.data.hostname!r} points to planned node {target.id!r}.",
                    node_ids=[edge.source_node, target.id],
                    edge_ids=[edge.id],
                )
            )
        if isinstance(target.config, AppServiceConfig):
            if not target.config.enabled:
                diagnostics.append(
                    PreflightDiagnostic(
                        code="DISABLED_UPSTREAM",
                        severity="warning",
                        message=f"Caddy route {edge.data.hostname!r} points to disabled app {target.id!r}.",
                        node_ids=[edge.source_node, target.id],
                        edge_ids=[edge.id],
                    )
                )
            src_proxy = nodes[edge.source_node]
            proxy_host = getattr(src_proxy.config, "host_node_id", edge.source_node)
            if proxy_host != target.config.host_node_id and _normalize_bind_host(target.config.bind_host) in {
                "127.0.0.1",
                "::1",
            }:
                diagnostics.append(
                    PreflightDiagnostic(
                        code="UPSTREAM_LOOPBACK_BIND",
                        severity="error",
                        message=(
                            f"Caddy route {edge.data.hostname!r} on {proxy_host!r} cannot reach loopback-bound app "
                            f"{target.id!r} ({target.config.bind_host}:{target.config.port}) "
                            f"on {target.config.host_node_id!r}."
                        ),
                        node_ids=[edge.source_node, target.id],
                        edge_ids=[edge.id],
                    )
                )
            elif edge.data.auth_required and _normalize_bind_host(target.config.bind_host) in {"0.0.0.0", "::", "*"}:
                diagnostics.append(
                    PreflightDiagnostic(
                        code="WILDCARD_APP_BIND",
                        severity="warning",
                        message=(
                            f"Authelia-protected route {edge.data.hostname!r} targets {target.id!r} bound to "
                            f"wildcard {target.config.bind_host!r}; bind to the host management IP or loopback "
                            "to reduce direct LAN bypass."
                        ),
                        node_ids=[edge.source_node, target.id],
                        edge_ids=[edge.id],
                    )
                )
        expected_ports = _upstream_ports_of(target)
        if expected_ports is not None and edge.data.upstream_port not in expected_ports:
            diagnostics.append(
                PreflightDiagnostic(
                    code="UPSTREAM_PORT_MISMATCH",
                    severity="error",
                    message=(
                        f"Caddy route {edge.data.hostname!r} forwards to port {edge.data.upstream_port}, "
                        f"but {target.id!r} exposes {sorted(expected_ports)}."
                    ),
                    node_ids=[edge.source_node, target.id],
                    edge_ids=[edge.id],
                )
            )
        if edge.data.hostname.lower() not in dns_fqdns:
            diagnostics.append(
                PreflightDiagnostic(
                    code="MISSING_DNS_RECORD",
                    severity="warning",
                    message=f"Caddy route {edge.data.hostname!r} has no matching Pi-hole DNS record.",
                    node_ids=[edge.source_node, target.id],
                    edge_ids=[edge.id],
                )
            )
        if edge.data.auth_required:
            matched = effective_auth_policy(graph, edge.source_node, edge.data.hostname)
            bypass = matched is not None and matched[0].policy == "bypass"
            if edge.data.entrypoint == "lan_http" and not bypass:
                # Authelia sets its session cookie `Secure` and does not support protecting plain-HTTP sites: browsers
                # are always sent back to the login portal, and an Authorization header would cross the LAN in clear.
                diagnostics.append(
                    PreflightDiagnostic(
                        code="LAN_HTTP_AUTH_ROUTE",
                        severity="error",
                        message=(
                            f"LAN-only HTTP route {edge.data.hostname!r} requires Authelia, which only protects HTTPS "
                            "sites: browsers never send its session cookie over plain HTTP, so every browser request "
                            "would be denied. Serve it on the https entrypoint under a hostname inside Authelia's "
                            "session cookie domain, or, if the upstream authenticates clients itself, set "
                            "auth_required=false and record why in a justified bypass auth_policy."
                        ),
                        node_ids=[edge.source_node, target.id],
                        edge_ids=[edge.id],
                    )
                )
            if matched is None or bypass:
                owners = live_wired_authelia_ids(graph, edge.source_node) if matched is None else []
                ambiguity = ""
                if len(owners) > 1:
                    ambiguity = f" The default Authelia destination is ambiguous among {', '.join(owners)}."
                diagnostics.append(
                    PreflightDiagnostic(
                        code="MISSING_AUTH_POLICY",
                        severity="error",
                        message=(
                            f"Caddy route {edge.data.hostname!r} requires auth but has no enforcing Authelia policy "
                            f"wired to {edge.source_node!r}.{ambiguity}"
                        ),
                        node_ids=[edge.source_node, target.id],
                        edge_ids=[edge.id],
                    )
                )
            elif edge.source_node in caddy_render_ids:
                policy, owner = matched
                try:
                    authelia_route_endpoint(graph, owner, edge.data.hostname, policy)
                except ValueError as exc:
                    diagnostics.append(
                        PreflightDiagnostic(
                            code="INVALID_AUTH_DESTINATION",
                            severity="error",
                            message=str(exc),
                            node_ids=[edge.source_node, owner.id],
                            edge_ids=[edge.id],
                        )
                    )

    for (proxy_id, host_key), route_edge_ids in sorted(http_routes_by_proxy.items()):
        if len(route_edge_ids) > 1:
            diagnostics.append(
                PreflightDiagnostic(
                    code="DUPLICATE_HTTP_HOSTNAME",
                    severity="error",
                    message=(
                        f"Proxy {proxy_id!r} defines duplicate http_upstream routes for hostname {host_key!r}: "
                        f"{', '.join(route_edge_ids)}."
                    ),
                    node_ids=[proxy_id],
                    edge_ids=route_edge_ids,
                )
            )

    # 4b. Cloudflare public DNS route safety (private targets, proxied UDP/WireGuard, zone mismatch, duplicates)
    cf_routes_by_host: dict[tuple[str, str], list[tuple[str, str, str]]] = defaultdict(list)
    for edge in graph.edges:
        if not isinstance(edge.data, CloudflareRouteEdgeData):
            continue
        src = nodes[edge.source_node]
        target = nodes[edge.target_node]
        zone_key = src.config.zone_name.lower() if isinstance(src.config, CloudflareEdgeConfig) else edge.source_node
        cf_routes_by_host[(zone_key, edge.data.hostname.lower())].append(
            (edge.id, edge.source_node, edge.data.record_type)
        )
        if isinstance(src.config, CloudflareEdgeConfig):
            zone = src.config.zone_name.lower()
            host = edge.data.hostname.lower()
            if host != zone and not host.endswith(f".{zone}"):
                diagnostics.append(
                    PreflightDiagnostic(
                        code="CLOUDFLARE_ZONE_MISMATCH",
                        severity="error",
                        message=(
                            f"Cloudflare route {edge.data.hostname!r} does not belong to zone "
                            f"{src.config.zone_name!r} on {src.id!r}."
                        ),
                        node_ids=[src.id, target.id],
                        edge_ids=[edge.id],
                    )
                )
        is_private = (
            _is_non_public_ip(edge.data.target)
            if edge.data.record_type in {"A", "AAAA"}
            else _is_private_cname_target(edge.data.target)
        )
        if is_private:
            diagnostics.append(
                PreflightDiagnostic(
                    code="CLOUDFLARE_PRIVATE_TARGET",
                    severity="error",
                    message=(
                        f"Cloudflare public DNS route {edge.data.hostname!r} points to non-public/private "
                        f"target {edge.data.target!r}; public DNS records must use routable public targets."
                    ),
                    node_ids=[src.id, target.id],
                    edge_ids=[edge.id],
                )
            )
        is_udp_target = target.kind == "wireguard_vpn" or (
            isinstance(target.config, AppServiceConfig) and target.config.protocol == "udp"
        )
        if edge.data.proxied is True and is_udp_target:
            diagnostics.append(
                PreflightDiagnostic(
                    code="CLOUDFLARE_UDP_PROXIED",
                    severity="error",
                    message=(
                        f"Cloudflare route {edge.data.hostname!r} enables orange-cloud proxying on UDP/WireGuard "
                        f"target {target.id!r}; set proxied=false (DNS-only) for non-HTTP protocols."
                    ),
                    node_ids=[src.id, target.id],
                    edge_ids=[edge.id],
                )
            )

    for (zone_key, host_key), cf_entries in sorted(cf_routes_by_host.items()):
        by_type: dict[str, list[tuple[str, str]]] = defaultdict(list)
        for edge_id, cf_id, rec_type in cf_entries:
            by_type[rec_type].append((edge_id, cf_id))
        for rec_type, typed_entries in sorted(by_type.items()):
            if len(typed_entries) > 1:
                diagnostics.append(
                    PreflightDiagnostic(
                        code="DUPLICATE_CLOUDFLARE_HOSTNAME",
                        severity="error",
                        message=(
                            f"Cloudflare zone {zone_key!r} defines duplicate {rec_type} routes for {host_key!r}: "
                            f"{', '.join(sorted(eid for eid, _ in typed_entries))}."
                        ),
                        node_ids=sorted({cid for _, cid in typed_entries}),
                        edge_ids=sorted(eid for eid, _ in typed_entries),
                    )
                )
        if "CNAME" in by_type and len(by_type) > 1:
            other_types = ", ".join(sorted(k for k in by_type if k != "CNAME"))
            diagnostics.append(
                PreflightDiagnostic(
                    code="DUPLICATE_CLOUDFLARE_HOSTNAME",
                    severity="error",
                    message=(
                        f"Cloudflare zone {zone_key!r} defines a CNAME alongside {other_types} "
                        f"for {host_key!r}: {', '.join(sorted(eid for eid, _, _ in cf_entries))}."
                    ),
                    node_ids=sorted({cid for _, cid, _ in cf_entries}),
                    edge_ids=sorted(eid for eid, _, _ in cf_entries),
                )
            )

    # 5. Physical underlay control-plane reachability: every live LAN node must be reachable from a live hub
    current_hubs = {
        node.id
        for node in current.nodes
        if node.lifecycle == "live" and node.kind not in _NON_UNDERLAY_KINDS and node.control_plane_role == "hub"
    }
    draft_hubs = {
        node.id
        for node in graph.nodes
        if node.lifecycle == "live" and node.kind not in _NON_UNDERLAY_KINDS and node.control_plane_role == "hub"
    }
    if current_hubs and not draft_hubs:
        diagnostics.append(
            PreflightDiagnostic(
                code="CONTROL_PLANE_STRANDED",
                severity="error",
                message="Draft removes or decommissions the last live control-plane hub node.",
                node_ids=sorted(current_hubs),
            )
        )

    after_reachable = reachable_live_nodes(graph)
    draft_live_ids = {
        node.id for node in graph.nodes if node.lifecycle == "live" and node.kind not in _NON_UNDERLAY_KINDS
    }
    stranded = sorted(draft_live_ids - after_reachable)
    if stranded:
        diagnostics.append(
            PreflightDiagnostic(
                code="CONTROL_PLANE_STRANDED",
                severity="error",
                message=(f"Live node(s) have no underlay path from the control-plane hub: {', '.join(stranded)}."),
                node_ids=stranded,
            )
        )

    # 6. Global execution-dependency acyclicity across all edges (catches cross-edge/cross-draft cycles)
    dep_adj: dict[str, set[str]] = defaultdict(set)
    for edge in graph.edges:
        if isinstance(
            edge.data,
            (
                HostsWorkloadEdgeData,
                EthernetEdgeData,
                ManagesBmcEdgeData,
                AuthPolicyEdgeData,
                WireGuardPeerEdgeData,
            ),
        ):
            dep_adj[edge.target_node].add(edge.source_node)
        elif isinstance(edge.data, DnsRecordEdgeData):
            dst_node = nodes.get(edge.target_node)
            # DNS records depend on IP-bearing underlay hosts, and precede apps/ingress that resolve them.
            if dst_node is not None and dst_node.kind in {
                "gateway",
                "unifi_switch",
                "ipmi_bmc",
                "truenas_blade",
                "linux_host",
            }:
                dep_adj[edge.source_node].add(edge.target_node)
            else:
                dep_adj[edge.target_node].add(edge.source_node)
        elif isinstance(edge.data, (DependsOnEdgeData, HttpUpstreamEdgeData, CloudflareRouteEdgeData)):
            dep_adj[edge.source_node].add(edge.target_node)
    for node in graph.nodes:
        host_ref = getattr(node.config, "host_node_id", None)
        if isinstance(host_ref, str):
            dep_adj[node.id].add(host_ref)

    color: dict[str, int] = {}
    cycle_nodes_set: set[str] = set()

    def _dfs_dep(node_id: str, trail: list[str]) -> None:
        color[node_id] = 1
        trail.append(node_id)
        for nxt in sorted(dep_adj.get(node_id, ())):
            state = color.get(nxt, 0)
            if state == 1:
                idx = trail.index(nxt)
                cycle_nodes_set.update(trail[idx:])
            elif state == 0:
                _dfs_dep(nxt, trail)
        trail.pop()
        color[node_id] = 2

    for start_id in sorted(dep_adj):
        if color.get(start_id, 0) == 0:
            _dfs_dep(start_id, [])
    if cycle_nodes_set:
        ordered_cycle = sorted(cycle_nodes_set)
        diagnostics.append(
            PreflightDiagnostic(
                code="DEPENDENCY_CYCLE",
                severity="error",
                message=f"Topology execution dependency graph contains a cycle involving: {', '.join(ordered_cycle)}.",
                node_ids=ordered_cycle,
            )
        )

    # 7. Surface service contract pin changes explicitly for operator approval review (R6)
    current_nodes = current.node_map()
    for node in graph.nodes:
        if not isinstance(node.config, AppServiceConfig):
            continue
        prev = current_nodes.get(node.id)
        prev_cid = prev.config.service_contract_id if prev and isinstance(prev.config, AppServiceConfig) else None
        prev_sha = prev.config.descriptor_sha256 if prev and isinstance(prev.config, AppServiceConfig) else None
        if node.config.service_contract_id != prev_cid or node.config.descriptor_sha256 != prev_sha:
            sha_label = node.config.descriptor_sha256[:12] if node.config.descriptor_sha256 else "unpinned"
            diagnostics.append(
                PreflightDiagnostic(
                    code="SERVICE_CONTRACT_PIN_CHANGED",
                    severity="info",
                    message=(
                        f"Node {node.id!r} updates service contract pin to "
                        f"{node.config.service_contract_id!r} ({sha_label}, policy={node.config.lifecycle_policy})."
                    ),
                    node_ids=[node.id],
                )
            )

    # 8. Fleet-managed monitoring (Prometheus placement, exposure, and scrape-target reachability)
    diagnostics.extend(_monitoring_diagnostics(current, graph))

    return diagnostics


def domain_matches(hostname: str, pattern: str) -> bool:
    """Return True when `hostname` matches exact or leading-wildcard `pattern`."""
    host = hostname.lower()
    pat = pattern.lower()
    if pat == host:
        return True
    if pat.startswith("*."):
        suffix = pat[1:]
        return host.endswith(suffix) and len(host) > len(suffix)
    return False


def domain_specificity(pattern: str) -> tuple[int, int, int]:
    """Rank Authelia pattern specificity: exact host > deeper wildcard > broader wildcard."""
    pat = pattern.strip().lower()
    if pat.startswith("*."):
        return (1, len(pat.split(".")), len(pat))
    return (2, len(pat.split(".")), len(pat))


def auth_policy_sort_key(item: tuple[str, AuthPolicyEdgeData]) -> tuple[int, int, int, int, str, str]:
    """Order `(edge_id, policy)` pairs the way Authelia evaluates its first-match rules.

    Exact domains come first, then deeper wildcards, then longer literals; bypass wins ties at equal specificity.
    """
    eid, pol = item
    tier, depth, length = domain_specificity(pol.domain_pattern)
    return (-tier, -depth, -length, 0 if pol.policy == "bypass" else 1, pol.domain_pattern.lower(), eid)


def _proxy_auth_policies(graph: TopologyGraph, proxy_id: str) -> Iterable[tuple[str, AuthPolicyEdgeData, FleetNode]]:
    """Yield wired policies and their owners, allowing planned owners only for inactive proxies."""
    nodes = graph.node_map()
    proxy = nodes.get(proxy_id)
    for edge in graph.edges:
        if edge.target_node != proxy_id or not isinstance(edge.data, AuthPolicyEdgeData):
            continue
        auth_node = nodes.get(edge.source_node)
        if auth_node is None or auth_node.lifecycle == "decommissioned":
            continue
        if proxy is not None and proxy.lifecycle == "live" and auth_node.lifecycle != "live":
            continue
        yield edge.id, edge.data, auth_node


def effective_auth_policy(
    graph: TopologyGraph, proxy_id: str, hostname: str
) -> tuple[AuthPolicyEdgeData, FleetNode] | None:
    """Return the winning proxy-wired policy and its Authelia owner, if any."""
    candidates = (
        item for item in _proxy_auth_policies(graph, proxy_id) if domain_matches(hostname, item[1].domain_pattern)
    )
    matched = min(candidates, key=lambda item: auth_policy_sort_key((item[0], item[1])), default=None)
    return (matched[1], matched[2]) if matched is not None else None


def live_wired_authelia_ids(graph: TopologyGraph, proxy_id: str) -> list[str]:
    """Return distinct live Authelia owners wired to a proxy, in ID order."""
    return sorted({owner.id for _, _, owner in _proxy_auth_policies(graph, proxy_id) if owner.lifecycle == "live"})


def authelia_rules(graph: TopologyGraph, owner_id: str) -> list[AuthPolicyEdgeData]:
    """Return all rules enforced by an Authelia instance in first-match order."""
    return [
        policy
        for _, policy in sorted(
            (
                (edge.id, edge.data)
                for edge in graph.edges
                if edge.source_node == owner_id and isinstance(edge.data, AuthPolicyEdgeData)
            ),
            key=auth_policy_sort_key,
        )
    ]


def _live_dial_address(
    nodes: Mapping[str, FleetNode], host_id: str
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    host = nodes.get(host_id)
    host_ip = management_ip_of(host) if host is not None and host.lifecycle == "live" else None
    if not host_ip:
        return None
    address = ipaddress.ip_address(host_ip)
    return (address.ipv4_mapped or address) if isinstance(address, ipaddress.IPv6Address) else address


def authelia_route_endpoint(
    graph: TopologyGraph, owner: FleetNode, hostname: str, policy: AuthPolicyEdgeData | None
) -> tuple[str, int]:
    """Return the owner's live endpoint if it will enforce the route's expected policy.

    Raises:
        ValueError: The owner has no unique usable live endpoint or enforces a different policy.
    """
    config = owner.config
    assert isinstance(config, AutheliaAuthConfig)
    nodes = graph.node_map()
    address = _live_dial_address(nodes, config.host_node_id)
    if owner.lifecycle != "live" or address is None:
        raise ValueError(f"Caddy route {hostname!r} cannot reach a live management endpoint for Authelia {owner.id!r}.")
    # A shared host does not establish a shared network namespace for Caddy and Authelia.
    if address.is_unspecified or address.is_loopback:
        raise ValueError(
            f"Caddy route {hostname!r} uses Authelia {owner.id!r} at unusable management address {address}."
        )
    shared = sorted(
        other.id
        for other in graph.nodes
        if other.id != owner.id
        and other.lifecycle == "live"
        and isinstance(other.config, AutheliaAuthConfig)
        and other.config.port == config.port
        and (other_address := _live_dial_address(nodes, other.config.host_node_id)) is not None
        and other_address.packed == address.packed
    )
    if shared:
        raise ValueError(
            f"Caddy route {hostname!r} uses Authelia {owner.id!r} at a listener shared with {', '.join(shared)}."
        )

    expected = policy.policy if policy is not None else config.default_policy
    actual = next(
        (rule.policy for rule in authelia_rules(graph, owner.id) if domain_matches(hostname, rule.domain_pattern)),
        config.default_policy,
    )
    if actual != expected:
        raise ValueError(
            f"Caddy route {hostname!r} uses Authelia {owner.id!r}, which enforces {actual} instead of {expected}."
        )
    return str(address), config.port


_domain_matches = domain_matches
_domain_specificity = domain_specificity


def _redact(value: JsonValue) -> JsonValue:
    return redact_sensitive(value)


def _diff_nodes(before: FleetNode, after: FleetNode) -> list[FieldChange]:
    b_dump = before.model_dump(mode="json")
    a_dump = after.model_dump(mode="json")
    changes: list[FieldChange] = []
    for key in sorted(set(b_dump) | set(a_dump)):
        b_val = b_dump.get(key)
        a_val = a_dump.get(key)
        if b_val == a_val:
            continue
        if (
            key == "config"
            and isinstance(b_val, dict)
            and isinstance(a_val, dict)
            and b_val.get("kind") == a_val.get("kind")
        ):
            changes.extend(
                FieldChange(
                    field=f"config.{sub_key}",
                    before=_redact(b_val.get(sub_key)),
                    after=_redact(a_val.get(sub_key)),
                )
                for sub_key in sorted(set(b_val) | set(a_val))
                if b_val.get(sub_key) != a_val.get(sub_key)
            )
            continue
        changes.append(FieldChange(field=key, before=_redact(b_val), after=_redact(a_val)))
    return changes


def _is_pure_controllable_toggle(
    before: FleetNode | None,
    after: FleetNode | None,
    operation: StepOperation,
    changes: list[FieldChange],
) -> bool:
    if operation not in {"start", "stop"} or before is None or after is None:
        return False
    if not (isinstance(before.config, AppServiceConfig) and isinstance(after.config, AppServiceConfig)):
        return False
    if not (before.config.controllable and after.config.controllable):
        return False
    return len(changes) == 1 and changes[0].field == "config.enabled"


def _classify_single(node: FleetNode, operation: StepOperation, cut_vertices: set[str]) -> RiskLevel:
    if (
        node.kind in _SPINE_KINDS
        or node.control_plane_role in {"hub", "operator", "critical_path"}
        or node.id in cut_vertices
    ):
        return "control_plane_critical"
    if node.kind == "truenas_blade" and node.lifecycle == "live":
        return "high"
    if isinstance(node.config, IpmiBmcConfig) and node.config.lan_mode == "shared_ncsi":
        return "high"
    if node.kind in {"truenas_blade", "ipmi_bmc", "linux_host"}:
        return "high" if operation == "delete" else "medium"
    if isinstance(node.config, AppServiceConfig) and not node.config.controllable:
        return "high"
    return "medium"


_EXECUTION_CONFIG_FIELDS: frozenset[str] = frozenset(
    {
        "runtime",
        "host_node_id",
        "forge_project_id",
        "compose_service",
        "service_contract_id",
        "descriptor_sha256",
        "lifecycle_policy",
    }
)
_EXECUTION_OVERRIDE_KEYS: frozenset[str] = frozenset(
    {
        "systemd_unit",
        "compose_file",
        "compose_service",
        "supervisor",
    }
)


def _is_execution_override_key(key: str) -> bool:
    return key in _EXECUTION_OVERRIDE_KEYS or key.startswith(("manifest_", "descriptor_"))


def _mutates_execution_binding(before: FleetNode | None, after: FleetNode | None) -> bool:
    """Return True when a node create/update binds or changes an app_service execution target."""
    if after is None or not isinstance(after.config, AppServiceConfig):
        return False
    if before is None:
        return (
            after.config.runtime != "external"
            or after.config.forge_project_id is not None
            or after.config.compose_service is not None
            or after.config.service_contract_id is not None
            or after.config.descriptor_sha256 is not None
            or any(_is_execution_override_key(k) for k in after.overrides)
        )
    if not isinstance(before.config, AppServiceConfig):
        return True
    if not before.config.controllable and after.config.controllable:
        return True
    if (
        before.config.runtime != after.config.runtime
        or before.config.host_node_id != after.config.host_node_id
        or before.config.forge_project_id != after.config.forge_project_id
        or before.config.compose_service != after.config.compose_service
        or before.config.service_contract_id != after.config.service_contract_id
        or before.config.descriptor_sha256 != after.config.descriptor_sha256
        or before.config.lifecycle_policy != after.config.lifecycle_policy
    ):
        return True
    # Exposure widening (loopback -> non-loopback or specific IP -> wildcard bind_host) requires high-risk approval.
    loopback_binds = {"127.0.0.1", "::1"}
    wildcard_binds = {"0.0.0.0", "::", "*"}
    before_bind = _normalize_bind_host(before.config.bind_host)
    after_bind = _normalize_bind_host(after.config.bind_host)
    if (before_bind in loopback_binds and after_bind not in loopback_binds) or (
        before_bind not in wildcard_binds and after_bind in wildcard_binds
    ):
        return True
    return any(
        _is_execution_override_key(key) and before.overrides.get(key) != after.overrides.get(key)
        for key in (set(before.overrides) | set(after.overrides))
    )


def _mutates_monitoring_runtime(before: FleetNode | None, after: FleetNode | None) -> bool:
    """Return True when a Prometheus create/update picks or changes its image, mounted directory, UID, or project."""
    if after is None or not isinstance(after.config, PrometheusServerConfig):
        return False
    if before is None or not isinstance(before.config, PrometheusServerConfig):
        return True
    fields = ("image", "config_dir", "run_as_user", "compose_project")
    return any(getattr(before.config, name) != getattr(after.config, name) for name in fields)


def _widens_monitoring_exposure(before: FleetNode | None, after: FleetNode | None) -> bool:
    """Return True when an unauthenticated Prometheus listener moves off loopback."""
    if after is None or not isinstance(after.config, PrometheusServerConfig):
        return False
    loopback_binds = {"127.0.0.1", "::1"}
    after_open = _normalize_bind_host(after.config.bind_host) not in loopback_binds
    if before is None or not isinstance(before.config, PrometheusServerConfig):
        return after_open
    return after_open and _normalize_bind_host(before.config.bind_host) in loopback_binds


def _classify_risk(
    before: FleetNode | None,
    after: FleetNode | None,
    operation: StepOperation,
    cut_vertices: set[str],
    changes: list[FieldChange],
) -> RiskLevel:
    candidates = [node for node in (before, after) if node is not None]
    assert candidates
    for node in candidates:
        if (
            node.kind in _SPINE_KINDS
            or node.control_plane_role in {"hub", "operator", "critical_path"}
            or node.id in cut_vertices
        ):
            return "control_plane_critical"
    if _is_pure_controllable_toggle(before, after, operation, changes):
        return "low"
    levels = [_classify_single(node, operation, cut_vertices) for node in candidates]
    # Changing a node's kind replaces the resource class (equivalent to delete+create), demoting a
    # live node removes it from live governance, and removing/relaxing a workstation's manual_only
    # T3 load-balancing policy overrides an explicit human scheduling constraint; all require approval.
    if (
        before is not None
        and after is not None
        and (before.kind != after.kind or (before.lifecycle == "live" and after.lifecycle != "live"))
    ):
        levels.append("high")
    if (
        before is not None
        and isinstance(before.config, T3EnvironmentConfig)
        and before.config.balance_weight == "manual_only"
        and (
            after is None
            or not isinstance(after.config, T3EnvironmentConfig)
            or after.config.balance_weight != "manual_only"
        )
    ):
        levels.append("high")
    if _mutates_execution_binding(before, after):
        levels.append("high")
    if _widens_monitoring_exposure(before, after) or _mutates_monitoring_runtime(before, after):
        levels.append("high")
    return max(levels, key=lambda level: _RISK_RANK[level])


def _step_for(
    before: FleetNode | None,
    after: FleetNode | None,
    operation: StepOperation,
    changes: list[FieldChange],
    cut_vertices: set[str],
    *,
    risk_floor: RiskLevel | None = None,
) -> PlanStep:
    primary = after if after is not None else before
    assert primary is not None
    risk = _classify_risk(before, after, operation, cut_vertices, changes)
    if risk_floor is not None and _RISK_RANK[risk_floor] > _RISK_RANK[risk]:
        risk = risk_floor
    if risk == "control_plane_critical":
        rollback = RollbackSpec(
            strategy="deadman_revert",
            deadman_timeout_s=120,
            notes="Dead-man revert policy (120s); enforced by Phase 2 live hardware executor.",
        )
        verification = VerificationSpec(check_kind="reachability", target=primary.id, timeout_s=45)
    elif operation in {"start", "stop"}:
        rollback = RollbackSpec(strategy="reverse_toggle", notes="Restore prior service running state.")
        verification = VerificationSpec(check_kind="port_listen", target=primary.id, timeout_s=20)
    else:
        rollback = RollbackSpec(strategy="restore_previous_config", notes="Re-apply prior revision state.")
        verification = VerificationSpec(check_kind="driver_observe", target=primary.id, timeout_s=30)

    safe_label = str(redact_sensitive(primary.label))
    return PlanStep(
        step_id=f"{operation}-{primary.id}",
        node_id=primary.id,
        node_kind=primary.kind,
        driver=primary.kind,
        operation=operation,
        risk=risk,
        summary=f"{operation.capitalize()} {primary.kind} {safe_label} ({primary.id})",
        changes=changes,
        rollback=rollback,
        verification=verification,
        requires_break_glass=(risk == "control_plane_critical" and rollback is None),
    )


def _has_path(deps: Mapping[str, set[str]], start: str, target: str) -> bool:
    """Return True if `target` is reachable from `start` following dependency edges `u -> dep`."""
    visited: set[str] = set()
    stack = [start]
    while stack:
        current = stack.pop()
        if current == target:
            return True
        if current in visited:
            continue
        visited.add(current)
        stack.extend(deps.get(current, ()))
    return False


def _step_dependencies(
    steps_by_node: Mapping[str, PlanStep],
    current: TopologyGraph,
    target: TopologyGraph,
) -> dict[str, set[str]]:
    """Derive real step dependencies from graph edges and cycle-safe expand-before-contract rules."""
    deps: dict[str, set[str]] = {step.step_id: set() for step in steps_by_node.values()}

    def add_dep(before_node: str, after_node: str) -> None:
        first = steps_by_node.get(before_node)
        second = steps_by_node.get(after_node)
        if first is None or second is None or first.step_id == second.step_id:
            return
        deps[second.step_id].add(first.step_id)

    # 1. Dependency edges for creates/updates (using target graph)
    target_nodes = target.node_map()
    for edge in target.edges:
        src_step = steps_by_node.get(edge.source_node)
        dst_step = steps_by_node.get(edge.target_node)
        if src_step is None or dst_step is None:
            continue
        if src_step.operation == "delete" or dst_step.operation == "delete":
            continue
        if isinstance(
            edge.data,
            (
                HostsWorkloadEdgeData,
                EthernetEdgeData,
                ManagesBmcEdgeData,
                AuthPolicyEdgeData,
                WireGuardPeerEdgeData,
            ),
        ):
            add_dep(edge.source_node, edge.target_node)
        elif isinstance(edge.data, DnsRecordEdgeData):
            dst_node = target_nodes.get(edge.target_node)
            # DNS records run after IP-bearing hosts exist and before apps/ingress that resolve them.
            if dst_node is not None and dst_node.kind in {
                "gateway",
                "unifi_switch",
                "ipmi_bmc",
                "truenas_blade",
                "linux_host",
            }:
                add_dep(edge.target_node, edge.source_node)
            else:
                add_dep(edge.source_node, edge.target_node)
        elif isinstance(edge.data, (DependsOnEdgeData, HttpUpstreamEdgeData, CloudflareRouteEdgeData)):
            # source depends on target (or caddy/cloudflare routes to target) -> target runs before source
            add_dep(edge.target_node, edge.source_node)

    for node in target.nodes:
        host_ref = getattr(node.config, "host_node_id", None)
        if isinstance(host_ref, str):
            host_step = steps_by_node.get(host_ref)
            node_step = steps_by_node.get(node.id)
            if host_step and node_step and host_step.operation != "delete" and node_step.operation != "delete":
                add_dep(host_ref, node.id)

    # 2. Reverse dependency edges for deletes (using current graph)
    for edge in current.edges:
        src_step = steps_by_node.get(edge.source_node)
        dst_step = steps_by_node.get(edge.target_node)
        if src_step is None or dst_step is None:
            continue
        if src_step.operation == "delete" and dst_step.operation == "delete":
            if isinstance(edge.data, (HostsWorkloadEdgeData, EthernetEdgeData, ManagesBmcEdgeData)):
                add_dep(edge.target_node, edge.source_node)
            elif isinstance(edge.data, (DependsOnEdgeData, HttpUpstreamEdgeData, CloudflareRouteEdgeData)):
                add_dep(edge.source_node, edge.target_node)

    # 3. Expand-before-contract: creates finish before critical spine updates / deletes unless transitive dep exists.
    # Monitoring is never a prerequisite for the spine, so its creates stay out of this rule.
    create_steps = [
        step for step in steps_by_node.values() if step.operation == "create" and step.node_kind not in MONITORING_KINDS
    ]
    for step in steps_by_node.values():
        if step.operation == "delete":
            for created in create_steps:
                if not _has_path(deps, created.step_id, step.step_id):
                    deps[step.step_id].add(created.step_id)
        elif step.operation == "update" and step.risk == "control_plane_critical":
            for created in create_steps:
                if created.step_id == step.step_id:
                    continue
                if not _has_path(deps, created.step_id, step.step_id):
                    deps[step.step_id].add(created.step_id)

    return deps


def _toposort_layers(
    steps: list[PlanStep], deps: Mapping[str, set[str]]
) -> tuple[list[list[PlanStep]], list[PlanStep]]:
    """Group steps into topologically valid execution waves using Kahn's algorithm; return cyclic leftovers."""
    if not steps:
        return [], []
    by_id = {step.step_id: step for step in steps}
    remaining_deps: dict[str, set[str]] = {
        step.step_id: {dep for dep in deps.get(step.step_id, set()) if dep in by_id} for step in steps
    }
    dependents: dict[str, list[str]] = defaultdict(list)
    for step_id, step_deps in remaining_deps.items():
        for dep in step_deps:
            dependents[dep].append(step_id)

    def sort_key(step: PlanStep) -> tuple[int, int, str]:
        stage_num, _stage_name = _CREATE_STAGE_ORDER[step.node_kind]
        if step.node_kind in MONITORING_KINDS:
            # After every other ready step, deletes included, so a failing monitoring step can be rolled back on
            # its own without touching spine changes (only a step that depends on monitoring can follow it).
            return (3, stage_num, step.step_id)
        if step.operation == "delete":
            return (2, 100 - stage_num, step.step_id)
        if step.operation == "update" and step.risk == "control_plane_critical":
            return (1, stage_num, step.step_id)
        return (0, stage_num, step.step_id)

    ready_heap: list[tuple[tuple[int, int, str], str]] = []
    for step in steps:
        if not remaining_deps[step.step_id]:
            heapq.heappush(ready_heap, (sort_key(step), step.step_id))

    ordered_waves: list[list[PlanStep]] = []
    placed: set[str] = set()
    while ready_heap:
        first_key, first_id = heapq.heappop(ready_heap)
        wave_group = (first_key[0], first_key[1])
        wave_ids = [first_id]
        deferred: list[tuple[tuple[int, int, str], str]] = []
        while ready_heap:
            nxt_key, nxt_id = heapq.heappop(ready_heap)
            if (nxt_key[0], nxt_key[1]) == wave_group:
                wave_ids.append(nxt_id)
            else:
                deferred.append((nxt_key, nxt_id))
        for item in deferred:
            heapq.heappush(ready_heap, item)

        wave_steps = [by_id[sid] for sid in wave_ids]
        ordered_waves.append(wave_steps)
        for sid in wave_ids:
            placed.add(sid)
            for child in dependents[sid]:
                remaining_deps[child].discard(sid)
                if not remaining_deps[child] and child not in placed:
                    heapq.heappush(ready_heap, (sort_key(by_id[child]), child))

    leftover = [by_id[sid] for sid in sorted(set(by_id) - placed)]
    return ordered_waves, leftover


def build_plan(
    current: TopologyGraph,
    draft: Draft,
    *,
    profiles: Mapping[str, NodeProfile] | None = None,
    mixins: Mapping[str, HardwareMixin] | None = None,
    observed_node_states: Mapping[str, str] | None = None,
    deployed_prometheus_configs: Mapping[str, str | None] | None = None,
    now: float | None = None,
) -> ExecutionPlan:
    """Compile a deterministic, reachability-aware execution plan from `current` to `draft`.

    `deployed_prometheus_configs` maps a Prometheus node ID to the sha256 of the prometheus.yml it runs (None when
    none is on disk); a listed node gets a re-render step whenever its draft render differs from that digest.
    """
    cuts_before = set(find_cut_vertices(current))
    cuts_after = set(find_cut_vertices(draft.graph))
    cut_set = cuts_before | cuts_after
    cut_vertices = sorted(cut_set)

    before_nodes = current.node_map()
    after_nodes = draft.graph.node_map()
    before_edges = current.edge_map()
    after_edges = draft.graph.edge_map()

    # A planned or retired proxy can point to a live proxy's admin endpoint.
    caddy_targets = {
        node.id for node in after_nodes.values() if node.kind == "caddy_proxy" and node.lifecycle == "live"
    }
    caddy_by_authelia: dict[str, set[str]] = defaultdict(set)

    # Track ALL edge changes across BOTH before and after owners with endpoint risk floors
    # (prevents edge-ID rebinding from downgrading critical spine/auth/ingress edge mutations).
    related_changes_by_node: dict[str, list[FieldChange]] = defaultdict(list)
    edge_risk_floor: dict[str, RiskLevel] = {}
    critical_edge_kinds = {
        "ethernet",
        "auth_policy",
        "http_upstream",
        "dns_record",
        "wireguard_peer",
        "manages_bmc",
        "cloudflare_route",
    }
    for edge_id in sorted(set(before_edges) | set(after_edges)):
        b_edge = before_edges.get(edge_id)
        a_edge = after_edges.get(edge_id)
        if a_edge is not None and isinstance(a_edge.data, AuthPolicyEdgeData) and a_edge.target_node in caddy_targets:
            caddy_by_authelia[a_edge.source_node].add(a_edge.target_node)
        if b_edge == a_edge:
            continue
        endpoints = {
            nid for edge in (b_edge, a_edge) if edge is not None for nid in (edge.source_node, edge.target_node)
        }
        floor: RiskLevel = "medium"
        for nid in endpoints:
            for snap in (before_nodes.get(nid), after_nodes.get(nid)):
                if snap is None:
                    continue
                if (
                    snap.kind in _SPINE_KINDS
                    or snap.control_plane_role in {"hub", "operator", "critical_path"}
                    or snap.id in cut_set
                ):
                    floor = "control_plane_critical"
                elif _RISK_RANK["high"] > _RISK_RANK[floor] and (
                    (isinstance(snap.config, AppServiceConfig) and not snap.config.controllable)
                    or snap.kind in {"truenas_blade", "ipmi_bmc"}
                ):
                    floor = "high"
        if _RISK_RANK["high"] > _RISK_RANK[floor] and any(
            edge is not None and edge.data.kind in critical_edge_kinds for edge in (b_edge, a_edge)
        ):
            floor = "high"

        owners: list[str] = []
        for edge in (b_edge, a_edge):
            if edge is None:
                continue
            is_auth_policy = isinstance(edge.data, AuthPolicyEdgeData)
            targets_live_caddy = is_auth_policy and edge.target_node in caddy_targets
            owner = edge.source_node
            if owner not in after_nodes and (
                targets_live_caddy or (not is_auth_policy and edge.target_node in after_nodes)
            ):
                owner = edge.target_node
            if owner in after_nodes and owner not in owners:
                owners.append(owner)
            if targets_live_caddy and edge.target_node not in owners:
                owners.append(edge.target_node)
        if not owners:
            ref_edge = a_edge or b_edge
            assert ref_edge is not None
            owners.append(ref_edge.source_node)

        change = FieldChange(
            field=f"edge:{edge_id}",
            before=_redact(b_edge.model_dump(mode="json")) if b_edge else None,
            after=_redact(a_edge.model_dump(mode="json")) if a_edge else None,
        )
        for owner_node_id in owners:
            related_changes_by_node[owner_node_id].append(change)
            prior = edge_risk_floor.get(owner_node_id)
            if prior is None or _RISK_RANK[floor] > _RISK_RANK[prior]:
                edge_risk_floor[owner_node_id] = floor

    # Caddy renders against the Authelia lifecycle and dial address. Removed policy wires already invalidate it above.
    for auth_id, proxy_ids in sorted(caddy_by_authelia.items()):
        before = before_nodes.get(auth_id)
        after = after_nodes[auth_id]
        if before is None or not isinstance(before.config, AutheliaAuthConfig) or before == after:
            continue
        changes = [
            change.model_copy(update={"field": f"authelia:{auth_id}.{change.field}"})
            for change in _diff_nodes(before, after)
            if change.field in {"lifecycle", "config.host_node_id", "config.port"}
        ]
        for proxy_id in sorted(proxy_ids):
            related_changes_by_node[proxy_id].extend(changes)

    # Shared NC-SI host nodes also carry a high risk floor even when planned or off-spine
    shared_ncsi_hosts = {
        node.config.target_node_id
        for g in (current, draft.graph)
        for node in g.nodes
        if isinstance(node.config, IpmiBmcConfig) and node.config.lan_mode == "shared_ncsi"
    }
    for host_id in shared_ncsi_hosts:
        prior = edge_risk_floor.get(host_id)
        if prior is None or _RISK_RANK["high"] > _RISK_RANK[prior]:
            edge_risk_floor[host_id] = "high"

    steps_by_node: dict[str, PlanStep] = {}

    for node_id in sorted(after_nodes):
        after = after_nodes[node_id]
        before = before_nodes.get(node_id)
        if before is None:
            step = _step_for(
                None,
                after,
                "create",
                [FieldChange(field="node", before=None, after=after.id), *related_changes_by_node.get(node_id, [])],
                cut_set,
                risk_floor=edge_risk_floor.get(node_id),
            )
            steps_by_node[node_id] = step
            continue
        changes = _diff_nodes(before, after) + related_changes_by_node.get(node_id, [])
        if not changes:
            continue
        operation: StepOperation = "update"
        if (
            isinstance(before.config, AppServiceConfig)
            and isinstance(after.config, AppServiceConfig)
            and before.config.enabled != after.config.enabled
            and len(changes) == 1
            and changes[0].field == "config.enabled"
        ):
            operation = "start" if after.config.enabled else "stop"
        steps_by_node[node_id] = _step_for(
            before, after, operation, changes, cut_set, risk_floor=edge_risk_floor.get(node_id)
        )

    for node_id in sorted(before_nodes):
        if node_id in after_nodes:
            continue
        before = before_nodes[node_id]
        steps_by_node[node_id] = _step_for(
            before,
            None,
            "delete",
            [FieldChange(field="node", before=before.id, after=None), *related_changes_by_node.get(node_id, [])],
            cut_set,
            risk_floor=edge_risk_floor.get(node_id),
        )

    # Attach generated monitoring artifacts so plans show the prometheus.yml/compose diff, even when only
    # scrape inputs (e.g. a host's node_exporter toggle) changed.
    for node_id in sorted(after_nodes):
        after = after_nodes[node_id]
        if not isinstance(after.config, PrometheusServerConfig) or after.lifecycle == "decommissioned":
            continue
        before = before_nodes.get(node_id)
        artifact_changes = _monitoring_artifact_changes(
            before, current, after, draft.graph, deployed_prometheus_configs or {}
        )
        if not artifact_changes:
            continue
        existing = steps_by_node.get(node_id)
        if existing is not None:
            steps_by_node[node_id] = existing.model_copy(update={"changes": [*existing.changes, *artifact_changes]})
        else:
            steps_by_node[node_id] = _step_for(before, after, "update", artifact_changes, cut_set)

    # Track rack metadata/geometry changes explicitly so rack edits are never silent 0-step plans
    before_racks = {rack.id: rack for rack in current.racks}
    after_racks = {rack.id: rack for rack in draft.graph.racks}
    for rack_id in sorted(set(before_racks) | set(after_racks)):
        b_rack = before_racks.get(rack_id)
        a_rack = after_racks.get(rack_id)
        if b_rack == a_rack:
            continue
        op: StepOperation = "create" if b_rack is None else ("delete" if a_rack is None else "update")
        steps_by_node[f"rack:{rack_id}"] = PlanStep(
            step_id=f"{op}-rack-{rack_id}",
            node_id=rack_id,
            node_kind="rack",
            driver="rack",
            operation=op,
            risk="medium",
            summary=f"{op.capitalize()} rack {rack_id}",
            changes=[
                FieldChange(
                    field="rack",
                    before=b_rack.model_dump(mode="json") if b_rack else None,
                    after=a_rack.model_dump(mode="json") if a_rack else None,
                )
            ],
            rollback=RollbackSpec(strategy="restore_previous_config", notes="Restore prior rack geometry."),
            verification=VerificationSpec(check_kind="driver_observe", target=rack_id, timeout_s=15),
        )

    # Caddy's apply driver also renders routes for planned proxies with an executable step.
    caddy_render_ids = caddy_targets | {
        node_id for node_id in steps_by_node.keys() & after_nodes.keys() if after_nodes[node_id].kind == "caddy_proxy"
    }
    diagnostics = _preflight(current, draft, caddy_render_ids=caddy_render_ids, profiles=profiles, mixins=mixins)
    step_list = list(steps_by_node.values())
    deps = _step_dependencies(steps_by_node, current, draft.graph)
    waves, cyclic_leftover = _toposort_layers(step_list, deps)
    if cyclic_leftover:
        if not any(diag.code == "DEPENDENCY_CYCLE" for diag in diagnostics):
            cycle_nodes = [step.node_id for step in cyclic_leftover]
            diagnostics.append(
                PreflightDiagnostic(
                    code="DEPENDENCY_CYCLE",
                    severity="error",
                    message=(
                        f"Execution plan contains a cyclic dependency among step(s): "
                        f"{', '.join(step.step_id for step in cyclic_leftover)}."
                    ),
                    node_ids=cycle_nodes,
                )
            )
        waves.append(cyclic_leftover)

    phases: list[ExecutionPhase] = []
    cycle_step_ids = {step.step_id for step in cyclic_leftover}
    for phase_order, wave_steps in enumerate(waves, start=1):
        has_critical = any(step.risk == "control_plane_critical" for step in wave_steps)
        is_cycle_wave = bool(cycle_step_ids) and all(step.step_id in cycle_step_ids for step in wave_steps)
        first = wave_steps[0]
        _stage_num, stage_name = _CREATE_STAGE_ORDER[first.node_kind]
        if is_cycle_wave:
            phase_slug = "blocked-dependency-cycle"
        elif all(step.operation == "delete" for step in wave_steps):
            phase_slug = f"teardown-{stage_name}"
        elif any(step.operation == "delete" for step in wave_steps):
            phase_slug = f"contract-{stage_name}"
        elif all(step.operation == "create" for step in wave_steps):
            phase_slug = f"deploy-{stage_name}"
        elif has_critical:
            phase_slug = f"update-critical-{stage_name}"
        else:
            phase_slug = f"update-{stage_name}"

        wired: list[PlanStep] = []
        for step in wave_steps:
            wired_step = step.model_copy(update={"depends_on": sorted(deps.get(step.step_id, set()))})
            wired.append(wired_step)
            if wired_step.risk == "control_plane_critical":
                timeout = wired_step.rollback.deadman_timeout_s if wired_step.rollback else 0
                diagnostics.append(
                    PreflightDiagnostic(
                        code="CONTROL_PLANE_CRITICAL_STEP",
                        severity="info",
                        message=(
                            f"Step {wired_step.step_id!r} mutates control-plane/cut-vertex node "
                            f"{wired_step.node_id!r}; dead-man rollback policy ({timeout}s) required "
                            "on live hardware apply (Phase 2)."
                        ),
                        node_ids=[wired_step.node_id],
                    )
                )
        phases.append(
            ExecutionPhase(
                phase_id=f"phase-{phase_order}-{phase_slug}",
                title=phase_slug.replace("-", " ").title(),
                order=phase_order,
                parallel_safe=not has_critical and not is_cycle_wave and len(wired) > 1,
                steps=wired,
            )
        )

    if observed_node_states:
        for step in [s for phase in phases for s in phase.steps]:
            if observed_node_states.get(step.node_id) == "unreachable":
                diagnostics.append(
                    PreflightDiagnostic(
                        code="TARGET_UNREACHABLE",
                        severity="warning",
                        message=f"Target node {step.node_id!r} was last observed unreachable.",
                        node_ids=[step.node_id],
                    )
                )

    all_steps = [step for phase in phases for step in phase.steps]
    highest: RiskLevel = "low"
    for step in all_steps:
        if _RISK_RANK[step.risk] > _RISK_RANK[highest]:
            highest = step.risk

    topo_hash = canonical_topology_hash(draft.graph)
    if profiles is not None or mixins is not None:
        import hashlib
        import json

        ref_profiles: dict[str, object] = {}
        ref_mixins: dict[str, object] = {}
        prof_map = profiles or {}
        mixin_map = mixins or {}
        for node in (*current.nodes, *draft.graph.nodes):
            cursor = node.profile_id
            seen_chain: set[str] = set()
            while cursor is not None and cursor not in seen_chain:
                seen_chain.add(cursor)
                prof = prof_map.get(cursor)
                if prof is None:
                    break
                ref_profiles[cursor] = prof.model_dump(mode="json")
                cursor = prof.extends
            for mid in node.mixins:
                mixin_obj = mixin_map.get(mid)
                if mixin_obj is not None:
                    ref_mixins[mid] = mixin_obj.model_dump(mode="json")
        prof_blob = json.dumps({"profiles": ref_profiles, "mixins": ref_mixins}, sort_keys=True, separators=(",", ":"))
        plan_digest = hashlib.sha256(f"{topo_hash}:{prof_blob}".encode()).hexdigest()
    else:
        plan_digest = topo_hash
    plan_id = f"plan-{draft.draft_id}-{plan_digest}"
    blocked = any(diag.severity == "error" for diag in diagnostics)

    return ExecutionPlan(
        plan_id=plan_id,
        draft_id=draft.draft_id,
        base_revision=draft.base_revision,
        committed_revision=current.revision,
        generated_at=time.time() if now is None else now,
        topology_hash=topo_hash,
        blocked=blocked,
        highest_risk=highest,
        cut_vertices=cut_vertices,
        diagnostics=diagnostics,
        phases=phases,
    )
