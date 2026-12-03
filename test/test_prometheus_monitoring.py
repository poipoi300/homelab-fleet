"""Fleet-managed Prometheus: deterministic config rendering, fleet plan preflight, and node_exporter provisioning."""

from __future__ import annotations

import pytest
import yaml
from pydantic import ValidationError

from homelab_fleet.domain.monitoring import (
    control_plane_credentials_path,
    prometheus_scrape_targets,
    render_prometheus_compose,
    render_prometheus_config,
)
from homelab_fleet.domain.planner import ExecutionPlan, build_plan
from homelab_fleet.domain.profiles import resolve_profile
from homelab_fleet.domain.provisioning import (
    NODE_EXPORTER_APT_PACKAGE,
    BundleRequest,
    EnrollmentTicket,
    build_usb_bundle,
)
from homelab_fleet.domain.seed import default_mixins, default_profiles
from homelab_fleet.domain.topology import (
    DnsRecordEdgeData,
    Draft,
    EthernetEdgeData,
    FleetNode,
    GatewayConfig,
    HostsWorkloadEdgeData,
    LinuxHostConfig,
    NodeLifecycle,
    PiholeDnsConfig,
    PrometheusServerConfig,
    SecretRef,
    TopologyEdge,
    TopologyGraph,
    UniFiSwitchConfig,
    node_kind_defaults,
)

CREDENTIALS_REF = SecretRef(provider="env", ref="FLEET_METRICS_TOKEN")


def _host(node_id: str, ip: str, *, node_exporter: bool = True, lifecycle: NodeLifecycle = "live") -> FleetNode:
    return FleetNode(
        id=node_id,
        label=node_id,
        lifecycle=lifecycle,
        config=LinuxHostConfig(hostname=node_id, management_ip=ip, node_exporter=node_exporter),
    )


def _prometheus(**overrides: object) -> FleetNode:
    cfg: dict[str, object] = {
        "host_node_id": "host-a",
        "control_plane_url": "http://127.0.0.1:8780",
        "control_plane_credentials": CREDENTIALS_REF,
    }
    cfg.update(overrides)
    return FleetNode(id="prometheus-1", label="Prometheus", config=PrometheusServerConfig.model_validate(cfg))


def _eth(edge_id: str, target: str, port: int) -> TopologyEdge:
    return TopologyEdge(
        id=edge_id,
        source_node="switch-1",
        source_socket="ports",
        target_node=target,
        target_socket="lan-uplink" if target == "gateway-1" else "nic",
        data=EthernetEdgeData(switch_port=port),
    )


def _graph(
    *, with_prometheus: bool = True, extra_nodes: list[FleetNode] | None = None, revision: int = 1
) -> TopologyGraph:
    nodes = [
        FleetNode(
            id="gateway-1",
            label="Gateway",
            control_plane_role="hub",
            config=GatewayConfig(management_ip="192.0.2.1", lan_cidr="192.0.2.0/24"),
        ),
        FleetNode(
            id="switch-1",
            label="Switch",
            config=UniFiSwitchConfig(management_ip="192.0.2.2", controller_url="https://192.0.2.2:8443"),
        ),
        _host("host-a", "192.0.2.10"),
        _host("host-b", "192.0.2.11"),
        _host("host-c", "192.0.2.12", node_exporter=False),
        *(extra_nodes or []),
    ]
    edges = [
        _eth("eth-gw", "gateway-1", 1),
        _eth("eth-a", "host-a", 2),
        _eth("eth-b", "host-b", 3),
        _eth("eth-c", "host-c", 4),
    ]
    if with_prometheus:
        nodes.append(_prometheus())
        edges.append(
            TopologyEdge(
                id="hosts-prometheus",
                source_node="host-a",
                source_socket="workloads",
                target_node="prometheus-1",
                target_socket="hosted-on",
                data=HostsWorkloadEdgeData(isolation="docker"),
            )
        )
    return TopologyGraph(revision=revision, nodes=nodes, edges=edges)


def _replace_node(graph: TopologyGraph, node: FleetNode) -> TopologyGraph:
    nodes = [node if item.id == node.id else item for item in graph.nodes]
    return graph.model_copy(update={"nodes": nodes})


def _plan(current: TopologyGraph, after: TopologyGraph) -> ExecutionPlan:
    draft = Draft(
        draft_id="monitoring", title="Monitoring", base_revision=current.revision, created_at=0.0, graph=after
    )
    return build_plan(current, draft, now=0.0)


def _codes(plan: ExecutionPlan, severity: str) -> set[str]:
    return {diag.code for diag in plan.diagnostics if diag.severity == severity}


# --- Rendering -----------------------------------------------------------------------------------------------------


def test_identical_topologies_render_byte_identical_prometheus_yml() -> None:
    first = _graph()
    second = TopologyGraph.model_validate(first.model_dump(mode="json"))
    # Node order must not leak into the artifact.
    shuffled = second.model_copy(update={"nodes": list(reversed(second.nodes))})
    node = first.node_map()["prometheus-1"]

    rendered = render_prometheus_config(node, first)
    assert rendered == render_prometheus_config(second.node_map()["prometheus-1"], second)
    assert rendered == render_prometheus_config(shuffled.node_map()["prometheus-1"], shuffled)
    assert render_prometheus_compose(node) == render_prometheus_compose(second.node_map()["prometheus-1"])

    doc = yaml.safe_load(rendered)
    assert doc["global"] == {
        "scrape_interval": "30s",
        "scrape_timeout": "10s",
        "external_labels": {"fleet_prometheus": "prometheus-1"},
    }
    control, exporters = doc["scrape_configs"]
    assert control["job_name"] == "homelab-fleet"
    assert control["metrics_path"] == "/metrics"
    assert control["authorization"] == {
        "type": "Bearer",
        "credentials_file": "/etc/prometheus/secrets/control-plane.credentials",
    }
    assert control["static_configs"] == [{"targets": ["127.0.0.1:8780"], "labels": {"fleet_node_id": "host-a"}}]
    # Only live hosts with node_exporter enabled are scraped, sorted by node ID.
    assert exporters == {
        "job_name": "node",
        "static_configs": [
            {"targets": ["192.0.2.10:9100"], "labels": {"fleet_node_id": "host-a"}},
            {"targets": ["192.0.2.11:9100"], "labels": {"fleet_node_id": "host-b"}},
        ],
    }


def test_compose_carries_retention_listen_address_and_readonly_config_mount() -> None:
    node = _prometheus(bind_host="::1", port=9091, retention_days=30, config_dir="/srv/prom/")
    doc = yaml.safe_load(render_prometheus_compose(node))
    service = doc["services"]["prometheus"]
    assert doc["name"] == "fleet-prometheus"
    assert service["image"] == "prom/prometheus:v3.5.0"
    assert service["network_mode"] == "host"
    assert "--storage.tsdb.retention.time=30d" in service["command"]
    assert "--web.listen-address=[::1]:9091" in service["command"]
    assert service["volumes"][0] == "/srv/prom:/etc/prometheus:ro"


def test_rendered_config_omits_auth_without_credentials_and_skips_unset_control_plane() -> None:
    graph = _graph()
    no_creds = _prometheus(control_plane_credentials=None)
    assert "authorization" not in render_prometheus_config(no_creds, graph)

    no_control = _prometheus(control_plane_url=None)
    jobs = [job["job_name"] for job in yaml.safe_load(render_prometheus_config(no_control, graph))["scrape_configs"]]
    assert jobs == ["node"]
    assert control_plane_credentials_path("/tmp/x/") == "/tmp/x/secrets/control-plane.credentials"


@pytest.mark.parametrize(
    "overrides",
    [
        {"image": "prom/prometheus"},
        {"image": "Prom/Prometheus:v3"},
        {"config_dir": "relative/dir"},
        {"config_dir": "/srv/../etc"},
        {"config_dir": "/"},
        {"run_as_user": "nobody"},
        {"bind_host": "not-an-ip"},
        {"control_plane_url": "ftp://fleet.home.arpa"},
        {"control_plane_url": "https://fleet.home.arpa/?token=abc"},
        {"compose_project": "Bad_Project"},
    ],
)
def test_prometheus_config_rejects_unsafe_values(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        _prometheus(**overrides)


def test_prometheus_node_must_stay_a_workload() -> None:
    with pytest.raises(ValidationError, match="control_plane_role"):
        FleetNode(
            id="prometheus-1",
            label="Prometheus",
            control_plane_role="critical_path",
            config=PrometheusServerConfig(host_node_id="host-a"),
        )


# --- fleet plan ----------------------------------------------------------------------------------------------------


def test_adding_prometheus_plans_rendered_diff_with_rollback_and_is_not_control_plane_critical() -> None:
    current = _graph(with_prometheus=False)
    after = _graph()
    plan = _plan(current, after)

    assert not plan.blocked, plan.diagnostics
    step = next(step for step in plan.all_steps() if step.node_id == "prometheus-1")
    assert step.operation == "create"
    assert step.risk == "medium"
    assert plan.highest_risk != "control_plane_critical"
    assert step.rollback is not None and step.rollback.strategy == "restore_previous_config"
    fields = {change.field: change for change in step.changes}
    assert fields["rendered:prometheus.yml"].before is None
    assert fields["rendered:prometheus.yml"].after == render_prometheus_config(after.node_map()["prometheus-1"], after)
    assert "rendered:compose.yaml" in fields
    # Monitoring lands in its own final phase.
    assert plan.phases[-1].steps[-1].node_id == "prometheus-1"
    assert plan.phases[-1].phase_id.endswith("monitoring")


def test_node_exporter_toggle_replans_prometheus_with_config_diff() -> None:
    current = _graph()
    host_c = _host("host-c", "192.0.2.12", node_exporter=True)
    plan = _plan(current, _replace_node(current, host_c))

    prom_step = next(step for step in plan.all_steps() if step.node_id == "prometheus-1")
    assert prom_step.operation == "update"
    (change,) = prom_step.changes
    assert change.field == "rendered:prometheus.yml"
    assert isinstance(change.before, str) and "192.0.2.12:9100" not in change.before
    assert isinstance(change.after, str) and "192.0.2.12:9100" in change.after
    host_step = next(step for step in plan.all_steps() if step.node_id == "host-c")
    assert [phase.steps for phase in plan.phases].index([host_step]) < len(plan.phases) - 1


def test_plan_rejects_scrape_target_unreachable_from_prometheus_host() -> None:
    current = _graph(with_prometheus=False)
    # host-d is live with node_exporter but has no underlay link to host-a.
    after = _graph(extra_nodes=[_host("host-d", "192.0.2.13")])
    plan = _plan(current, after)

    assert plan.blocked
    unreachable = [diag for diag in plan.diagnostics if diag.code == "PROMETHEUS_TARGET_UNREACHABLE"]
    assert len(unreachable) == 1
    assert unreachable[0].severity == "error"
    assert unreachable[0].node_ids == ["host-d", "prometheus-1"]
    assert "192.0.2.13:9100" in unreachable[0].message
    step = next(step for step in plan.all_steps() if step.node_id == "prometheus-1")
    assert step.risk != "control_plane_critical"


def test_plan_rejects_control_plane_url_that_resolves_to_nothing_modeled() -> None:
    current = _graph(with_prometheus=False)
    after = _replace_node(_graph(), _prometheus(control_plane_url="https://198.51.100.7"))
    plan = _plan(current, after)
    assert plan.blocked
    assert any(
        diag.code == "PROMETHEUS_TARGET_UNREACHABLE" and "does not resolve" in diag.message for diag in plan.diagnostics
    )


def test_control_plane_fqdn_resolves_through_dns_record_edges() -> None:
    pihole = FleetNode(
        id="pihole-1",
        label="Pi-hole",
        config=PiholeDnsConfig(host_node_id="host-c", management_ip="192.0.2.12"),
    )
    graph = _graph(extra_nodes=[pihole])
    graph = graph.model_copy(
        update={
            "edges": [
                *graph.edges,
                TopologyEdge(
                    id="hosts-pihole",
                    source_node="host-c",
                    source_socket="workloads",
                    target_node="pihole-1",
                    target_socket="hosted-on",
                    data=HostsWorkloadEdgeData(),
                ),
                TopologyEdge(
                    id="dns-fleet",
                    source_node="pihole-1",
                    source_socket="records",
                    target_node="host-b",
                    target_socket="dns-target",
                    data=DnsRecordEdgeData(fqdn="fleet.home.arpa"),
                ),
            ]
        }
    )
    prom = _prometheus(control_plane_url="https://fleet.home.arpa/fleet")
    graph = TopologyGraph.model_validate(_replace_node(graph, prom).model_dump(mode="json"))
    control = prometheus_scrape_targets(prom, graph)[0]
    assert control.node_id == "host-b"
    assert control.address == "fleet.home.arpa:443"
    assert control.metrics_path == "/fleet/metrics"
    plan = _plan(
        _graph(with_prometheus=False, extra_nodes=[pihole]).model_copy(update={"edges": graph.edges[:-1]}), graph
    )
    assert "PROMETHEUS_TARGET_UNREACHABLE" not in _codes(plan, "error")


def test_existing_monitoring_problem_never_blocks_unrelated_spine_change() -> None:
    broken = _graph(extra_nodes=[_host("host-d", "192.0.2.13")], revision=1)
    gateway = broken.node_map()["gateway-1"]
    assert isinstance(gateway.config, GatewayConfig)
    spine_change = gateway.model_copy(
        update={"config": gateway.config.model_copy(update={"dhcp_range_start": "192.0.2.100"})}
    )
    plan = _plan(broken, _replace_node(broken, spine_change))

    assert "PROMETHEUS_TARGET_UNREACHABLE" in _codes(plan, "warning")
    assert "PROMETHEUS_TARGET_UNREACHABLE" not in _codes(plan, "error")
    assert all(step.node_id != "prometheus-1" for step in plan.all_steps())


def test_prometheus_placement_exposure_and_cleartext_credentials_diagnostics() -> None:
    current = _graph(with_prometheus=False)
    lan_bound = _replace_node(_graph(), _prometheus(bind_host="0.0.0.0", control_plane_url="http://192.0.2.11:8780"))
    plan = _plan(current, lan_bound)
    assert {"PROMETHEUS_UNAUTHENTICATED_BIND", "PROMETHEUS_CLEARTEXT_CREDENTIALS"} <= _codes(plan, "warning")
    step = next(step for step in plan.all_steps() if step.node_id == "prometheus-1")
    assert step.risk == "high"

    widened = _plan(_graph(), lan_bound)
    assert next(step for step in widened.all_steps() if step.node_id == "prometheus-1").risk == "high"

    on_planned_host = _replace_node(_graph(), _host("host-a", "192.0.2.10", lifecycle="planned"))
    assert "PROMETHEUS_HOST_NOT_LIVE" in _codes(_plan(current, on_planned_host), "error")


def test_node_exporter_port_collision_is_rejected() -> None:
    current = _graph(with_prometheus=False)
    clash = _replace_node(_graph(), _prometheus(bind_host="0.0.0.0", port=9100))
    assert "HOST_PORT_CONFLICT" in _codes(_plan(current, clash), "error")


# --- Provisioning (arcus worker path) -------------------------------------------------------------------------------


def test_usb_bundle_installs_node_exporter_only_when_enabled() -> None:
    profiles = default_profiles()
    resolved = resolve_profile(
        "ubuntu-server-base", profiles, default_mixins(), defaults=node_kind_defaults("linux_host")
    )
    req = BundleRequest(
        gateway_ip="192.0.2.1",
        dns_ip="192.0.2.3",
        ssh_authorized_keys=["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForUnitTestsOnly admin@test"],
        arcus_sha256="a" * 64,
    )
    ticket = EnrollmentTicket(
        token_id="enr-12345678",
        node_id="worker-1",
        hub_url="https://192.0.2.2:8443",
        hub_cert_sha256="b" * 64,
        expires_at=9999999999.0,
        one_time_token="short-lived-bootstrap-token-value",
    )

    def packages_for(node_exporter: bool) -> list[str]:
        node = FleetNode(
            id="worker-1",
            label="Worker",
            lifecycle="planned",
            config=LinuxHostConfig(hostname="worker-1", management_ip="192.0.2.30", node_exporter=node_exporter),
        )
        bundle = build_usb_bundle(node, resolved, req, ticket)
        return list(yaml.safe_load(bundle.files["user-data"])["autoinstall"]["packages"])

    assert NODE_EXPORTER_APT_PACKAGE in packages_for(True)
    assert NODE_EXPORTER_APT_PACKAGE not in packages_for(False)
