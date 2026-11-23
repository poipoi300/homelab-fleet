"""`fleet plan` preflight simulator, control-plane reachability analysis, and DAG ordering."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import time
from collections import defaultdict
from collections.abc import Mapping
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue

from homelab_fleet.domain.rack import management_ip_of
from homelab_fleet.domain.topology import (
    AppServiceConfig,
    AutheliaAuthConfig,
    AuthPolicyEdgeData,
    CaddyProxyConfig,
    DnsRecordEdgeData,
    DockerStackConfig,
    Draft,
    EthernetEdgeData,
    FleetNode,
    GatewayConfig,
    HttpUpstreamEdgeData,
    NodeKind,
    PiholeDnsConfig,
    T3EnvironmentConfig,
    TopologyEdge,
    TopologyGraph,
    UniFiSwitchConfig,
    WireGuardVpnConfig,
)
from homelab_fleet.domain.ui import ui

DiagnosticSeverity = Literal["error", "warning", "info"]
RiskLevel = Literal["low", "medium", "high", "control_plane_critical"]
StepOperation = Literal["create", "update", "delete", "start", "stop", "restart"]

_SPINE_KINDS: frozenset[NodeKind] = frozenset(
    {"gateway", "unifi_switch", "pihole_dns", "caddy_proxy", "authelia_auth", "wireguard_vpn"}
)

_CREATE_STAGE_ORDER: dict[NodeKind, tuple[int, str]] = {
    "gateway": (1, "physical-l2"),
    "unifi_switch": (1, "physical-l2"),
    "ipmi_bmc": (1, "physical-l2"),
    "wireguard_vpn": (2, "network-vpn"),
    "linux_host": (3, "host-storage"),
    "truenas_blade": (3, "host-storage"),
    "docker_stack": (4, "workloads"),
    "app_service": (4, "workloads"),
    "t3_environment": (4, "workloads"),
    "caddy_proxy": (5, "ingress-auth"),
    "authelia_auth": (5, "ingress-auth"),
    "pihole_dns": (6, "dns"),
}

_CONNECTIVITY_EDGE_KINDS: frozenset[str] = frozenset(
    {"ethernet", "wireguard_peer", "hosts_workload", "dns_record", "manages_bmc"}
)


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
    node_kind: NodeKind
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
    return claims


def _binds_overlap(first: str, second: str) -> bool:
    wildcards = {"0.0.0.0", "::", "*"}
    return first == second or first in wildcards or second in wildcards


def _preflight(current: TopologyGraph, draft: Draft) -> list[PreflightDiagnostic]:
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

    # 1. IP collisions and gateway LAN CIDR checks
    lan_networks = [
        ipaddress.ip_network(node.config.lan_cidr, strict=False)
        for node in graph.nodes
        if isinstance(node.config, GatewayConfig)
    ]
    ip_owners: dict[str, list[str]] = defaultdict(list)
    for node in graph.nodes:
        if node.lifecycle == "decommissioned":
            continue
        ip_text = management_ip_of(node)
        if ip_text is None:
            continue
        ip_owners[ip_text].append(node.id)
        if lan_networks:
            addr = ipaddress.ip_address(ip_text)
            if not any(addr in net for net in lan_networks):
                diagnostics.append(
                    PreflightDiagnostic(
                        code="IP_OUTSIDE_LAN_CIDR",
                        severity="warning",
                        message=f"Node {node.id!r} IP {ip_text} is outside declared gateway LAN CIDR(s).",
                        node_ids=[node.id],
                    )
                )

    for ip_text, owners in sorted(ip_owners.items()):
        # A service node (like pihole_dns) may legitimately share its host_node_id's IP.
        independent: list[str] = []
        for owner_id in owners:
            host_ref = getattr(nodes[owner_id].config, "host_node_id", None)
            if host_ref is not None and host_ref in owners:
                continue
            independent.append(owner_id)
        if len(independent) > 1:
            diagnostics.append(
                PreflightDiagnostic(
                    code="DUPLICATE_IP",
                    severity="error",
                    message=f"IP address {ip_text} is claimed by multiple nodes: {', '.join(sorted(independent))}.",
                    node_ids=sorted(independent),
                )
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

    for edge in graph.edges:
        if not isinstance(edge.data, HttpUpstreamEdgeData):
            continue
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
            if target.config.port != edge.data.upstream_port:
                diagnostics.append(
                    PreflightDiagnostic(
                        code="UPSTREAM_PORT_MISMATCH",
                        severity="error",
                        message=(
                            f"Caddy route {edge.data.hostname!r} forwards to port {edge.data.upstream_port}, "
                            f"but {target.id!r} listens on {target.config.port}."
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
            covered = any(
                isinstance(auth.data, AuthPolicyEdgeData)
                and _domain_matches(edge.data.hostname, auth.data.domain_pattern)
                for auth in auth_edges
            )
            if not covered:
                diagnostics.append(
                    PreflightDiagnostic(
                        code="MISSING_AUTH_POLICY",
                        severity="error",
                        message=(
                            f"Caddy route {edge.data.hostname!r} requires auth but has no matching Authelia policy."
                        ),
                        node_ids=[edge.source_node, target.id],
                        edge_ids=[edge.id],
                    )
                )

    return diagnostics


def _domain_matches(hostname: str, pattern: str) -> bool:
    host = hostname.lower()
    pat = pattern.lower()
    if pat == host:
        return True
    if pat.startswith("*."):
        suffix = pat[1:]
        return host.endswith(suffix) and len(host) > len(suffix)
    return False


def find_cut_vertices(graph: TopologyGraph) -> list[str]:
    """Identify articulation points (single points of failure) in the active connectivity subgraph."""
    adjacency: dict[str, set[str]] = defaultdict(set)
    active_ids = {node.id for node in graph.nodes if node.lifecycle != "decommissioned"}
    for edge in graph.edges:
        if edge.data.kind not in _CONNECTIVITY_EDGE_KINDS:
            continue
        if edge.source_node in active_ids and edge.target_node in active_ids:
            adjacency[edge.source_node].add(edge.target_node)
            adjacency[edge.target_node].add(edge.source_node)

    # Also treat explicit `host_node_id` references as physical hosting links.
    for node in graph.nodes:
        if node.id not in active_ids:
            continue
        host_id = getattr(node.config, "host_node_id", None)
        if isinstance(host_id, str) and host_id in active_ids:
            adjacency[node.id].add(host_id)
            adjacency[host_id].add(node.id)

    roots = [
        node.id for node in graph.nodes if node.id in active_ids and node.control_plane_role in {"hub", "operator"}
    ]
    start_nodes = roots or sorted(adjacency)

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


def _redact(value: JsonValue) -> JsonValue:
    if isinstance(value, dict):
        return {k: _redact(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact(item) for item in value]
    return value


def _diff_nodes(before: FleetNode, after: FleetNode) -> list[FieldChange]:
    b_dump = before.model_dump(mode="json")
    a_dump = after.model_dump(mode="json")
    changes: list[FieldChange] = []
    for key in sorted(set(b_dump) | set(a_dump)):
        if key == "canvas_pos":
            continue
        if b_dump.get(key) != a_dump.get(key):
            changes.append(FieldChange(field=key, before=_redact(b_dump.get(key)), after=_redact(a_dump.get(key))))
    return changes


def _classify_risk(node: FleetNode, operation: StepOperation, cut_vertices: set[str]) -> RiskLevel:
    if node.kind in _SPINE_KINDS or node.control_plane_role in {"hub", "critical_path"} or node.id in cut_vertices:
        return "control_plane_critical"
    if node.kind in {"truenas_blade", "ipmi_bmc", "linux_host"}:
        return "high" if operation == "delete" else "medium"
    if node.kind == "app_service" and operation in {"start", "stop", "update"}:
        return "low"
    return "medium"


def _step_for(
    node: FleetNode,
    operation: StepOperation,
    changes: list[FieldChange],
    cut_vertices: set[str],
) -> PlanStep:
    risk = _classify_risk(node, operation, cut_vertices)
    if risk == "control_plane_critical":
        rollback = RollbackSpec(
            strategy="deadman_revert",
            deadman_timeout_s=120,
            notes="Auto-revert if hub fails to verify reachability and confirm before timer expires.",
        )
        verification = VerificationSpec(check_kind="reachability", target=node.id, timeout_s=45)
    elif operation in {"start", "stop"}:
        rollback = RollbackSpec(strategy="reverse_toggle", notes="Restore prior service running state.")
        verification = VerificationSpec(check_kind="port_listen", target=node.id, timeout_s=20)
    else:
        rollback = RollbackSpec(strategy="restore_previous_config", notes="Re-apply prior revision state.")
        verification = VerificationSpec(check_kind="driver_observe", target=node.id, timeout_s=30)

    return PlanStep(
        step_id=f"{operation}-{node.id}",
        node_id=node.id,
        node_kind=node.kind,
        operation=operation,
        risk=risk,
        summary=f"{operation.capitalize()} {node.kind} {node.label} ({node.id})",
        changes=changes,
        rollback=rollback,
        verification=verification,
    )


def build_plan(
    current: TopologyGraph,
    draft: Draft,
    *,
    observed_node_states: Mapping[str, str] | None = None,
    now: float | None = None,
) -> ExecutionPlan:
    """Compile a deterministic, reachability-aware execution plan from `current` to `draft`."""
    diagnostics = _preflight(current, draft)
    cut_vertices = find_cut_vertices(draft.graph)
    cut_set = set(cut_vertices)

    before_nodes = current.node_map()
    after_nodes = draft.graph.node_map()
    before_edges = current.edge_map()
    after_edges = draft.graph.edge_map()

    # Only edges whose source owns live network/ingress/DNS/auth rules mutate the source node.
    config_owning_edge_kinds = {"ethernet", "http_upstream", "auth_policy", "dns_record", "wireguard_peer"}
    edge_touched_nodes: set[str] = set()
    for edge_id in set(before_edges) ^ set(after_edges):
        edge = after_edges.get(edge_id) or before_edges[edge_id]
        if edge.data.kind in config_owning_edge_kinds:
            edge_touched_nodes.add(edge.source_node)
    for edge_id in set(before_edges) & set(after_edges):
        if before_edges[edge_id] != after_edges[edge_id] and after_edges[edge_id].data.kind in config_owning_edge_kinds:
            edge_touched_nodes.add(after_edges[edge_id].source_node)

    create_buckets: dict[tuple[int, str], list[PlanStep]] = defaultdict(list)
    delete_buckets: dict[tuple[int, str], list[PlanStep]] = defaultdict(list)

    for node_id in sorted(after_nodes):
        after = after_nodes[node_id]
        before = before_nodes.get(node_id)
        if before is None:
            step = _step_for(after, "create", [FieldChange(field="node", before=None, after=after.id)], cut_set)
            create_buckets[_CREATE_STAGE_ORDER[after.kind]].append(step)
            continue
        changes = _diff_nodes(before, after)
        if node_id in edge_touched_nodes and not changes:
            changes.append(FieldChange(field="edges", before="previous", after="updated"))
        if not changes:
            continue
        operation: StepOperation = "update"
        if (
            isinstance(before.config, AppServiceConfig)
            and isinstance(after.config, AppServiceConfig)
            and before.config.enabled != after.config.enabled
            and len(changes) == 1
        ):
            operation = "start" if after.config.enabled else "stop"
        step = _step_for(after, operation, changes, cut_set)
        create_buckets[_CREATE_STAGE_ORDER[after.kind]].append(step)

    for node_id in sorted(before_nodes):
        if node_id in after_nodes:
            continue
        before = before_nodes[node_id]
        step = _step_for(before, "delete", [FieldChange(field="node", before=before.id, after=None)], cut_set)
        stage_num, stage_name = _CREATE_STAGE_ORDER[before.kind]
        delete_buckets[(100 - stage_num, f"teardown-{stage_name}")].append(step)

    phases: list[ExecutionPhase] = []
    prior_step_ids: list[str] = []
    phase_order = 0

    for (_stage_num, stage_name), steps in sorted(create_buckets.items()):
        phase_order += 1
        has_critical = any(step.risk == "control_plane_critical" for step in steps)
        wired: list[PlanStep] = []
        for step in steps:
            wired.append(step.model_copy(update={"depends_on": list(prior_step_ids)}))
            if step.risk == "control_plane_critical":
                diagnostics.append(
                    PreflightDiagnostic(
                        code="CONTROL_PLANE_CRITICAL_STEP",
                        severity="info",
                        message=(
                            f"Step {step.step_id!r} mutates control-plane/cut-vertex node {step.node_id!r}; "
                            f"dead-man rollback ({step.rollback.deadman_timeout_s if step.rollback else 0}s) armed."
                        ),
                        node_ids=[step.node_id],
                    )
                )
        phases.append(
            ExecutionPhase(
                phase_id=f"phase-{phase_order}-{stage_name}",
                title=stage_name.replace("-", " ").title(),
                order=phase_order,
                parallel_safe=not has_critical and len(wired) > 1,
                steps=wired,
            )
        )
        prior_step_ids = [step.step_id for step in wired]

    for (_stage_num, stage_name), steps in sorted(delete_buckets.items()):
        phase_order += 1
        has_critical = any(step.risk == "control_plane_critical" for step in steps)
        wired = [step.model_copy(update={"depends_on": list(prior_step_ids)}) for step in steps]
        phases.append(
            ExecutionPhase(
                phase_id=f"phase-{phase_order}-{stage_name}",
                title=stage_name.replace("-", " ").title(),
                order=phase_order,
                parallel_safe=not has_critical and len(wired) > 1,
                steps=wired,
            )
        )
        prior_step_ids = [step.step_id for step in wired]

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

    risk_rank: dict[RiskLevel, int] = {"low": 0, "medium": 1, "high": 2, "control_plane_critical": 3}
    all_steps = [step for phase in phases for step in phase.steps]
    highest: RiskLevel = "low"
    for step in all_steps:
        if risk_rank[step.risk] > risk_rank[highest]:
            highest = step.risk

    canonical = json.dumps(draft.graph.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    topo_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    plan_id = f"plan-{draft.draft_id}-{topo_hash[:8]}"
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
