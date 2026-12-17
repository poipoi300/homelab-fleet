"""Fleet-managed Prometheus: deterministic config rendering, preflight, secret hygiene, driver, and visibility."""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import shutil
import stat
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from pydantic import ValidationError

from homelab_fleet.api.app import create_app
from homelab_fleet.core.paths import DataPaths
from homelab_fleet.core.runtime import Runtime
from homelab_fleet.core.service import ActionError, NoInput
from homelab_fleet.domain import topology as topology_module
from homelab_fleet.domain.monitoring import (
    control_plane_credentials_path,
    prometheus_scrape_targets,
    render_prometheus_compose,
    render_prometheus_config,
)
from homelab_fleet.domain.planner import ExecutionPlan, PlanStep, StepOperation, VerificationSpec, build_plan
from homelab_fleet.domain.profiles import resolve_profile
from homelab_fleet.domain.provisioning import (
    NODE_EXPORTER_APT_PACKAGE,
    BundleRequest,
    EnrollmentTicket,
    build_usb_bundle,
)
from homelab_fleet.domain.seed import default_mixins, default_profiles, default_topology
from homelab_fleet.domain.topology import (
    DnsRecordEdgeData,
    Draft,
    EthernetEdgeData,
    FleetNode,
    GatewayConfig,
    HostsWorkloadEdgeData,
    HttpUpstreamEdgeData,
    LinuxHostConfig,
    NodeKind,
    NodeLifecycle,
    PiholeDnsConfig,
    PrometheusServerConfig,
    SecretRef,
    TopologyEdge,
    TopologyGraph,
    UniFiSwitchConfig,
    node_kind_defaults,
)
from homelab_fleet.drivers.prometheus import (
    PrometheusDriver,
    parse_active_targets,
    prometheus_probe_url,
    promtool_preflight,
    scrape_target_records,
)
from homelab_fleet.drivers.protocol import (
    ApplySnapshot,
    DriverContext,
    DriverError,
    DriverRecoveryError,
    LiveDriverRegistry,
    LiveNodeDriver,
    StepOutcome,
    resolve_local_host_node_id,
    resolve_observed_hostname,
)
from homelab_fleet.drivers.secret_resolver import DictSecretResolver
from homelab_fleet.server import build_runtime
from homelab_fleet.services.dashboard import DashboardService, _is_loopback
from homelab_fleet.services.inventory import InventoryConfig, InventoryService
from homelab_fleet.services.monitoring import MonitoringService
from homelab_fleet.services.planner import (
    ApplyPlanInput,
    MintApprovalInput,
    PlannerConfig,
    PlannerService,
    RunRef,
    SimulateInput,
)
from homelab_fleet.services.topology import CreateDraftInput, DeleteNodeInput, TopologyService, UpsertNodeInput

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
    node = _prometheus(bind_host="::1", port=9091, retention_days=30, config_dir="/srv/homelab-fleet/prom/")
    doc = yaml.safe_load(render_prometheus_compose(node))
    service = doc["services"]["prometheus"]
    assert doc["name"] == "fleet-prometheus"
    assert service["image"] == "prom/prometheus:v3.5.0"
    assert service["network_mode"] == "host"
    assert "--storage.tsdb.retention.time=30d" in service["command"]
    assert "--web.listen-address=[::1]:9091" in service["command"]
    assert service["volumes"][0] == "/srv/homelab-fleet/prom:/etc/prometheus:ro"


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
        {"config_dir": "/root"},
        {"config_dir": "/srv/homelab-fleet"},
        {"config_dir": "/srv/homelab-fleetx/prom"},
        {"config_dir": "/srv/homelab-fleet/./prom"},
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
    # A create picks the image, mounted directory, and container UID, so it needs human approval.
    assert step.risk == "high"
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


def test_rerendered_scrape_config_alone_never_turns_existing_monitoring_problem_into_error() -> None:
    # Pre-existing problem: the control plane URL resolves to nothing modeled.
    current = _replace_node(
        _graph(), _prometheus(control_plane_url="https://203.0.113.9", control_plane_credentials=None)
    )
    host_b = current.node_map()["host-b"].model_copy(update={"control_plane_role": "hub"})
    current = _replace_node(current, host_b)
    assert isinstance(host_b.config, LinuxHostConfig)
    moved = host_b.model_copy(update={"config": host_b.config.model_copy(update={"management_ip": "192.0.2.21"})})
    plan = _plan(current, _replace_node(current, moved))

    prom_step = next(step for step in plan.all_steps() if step.node_id == "prometheus-1")
    assert [change.field for change in prom_step.changes] == ["rendered:prometheus.yml"]
    assert "PROMETHEUS_TARGET_UNREACHABLE" in _codes(plan, "warning")
    assert not plan.blocked, plan.diagnostics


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


@pytest.mark.parametrize(
    ("change", "risk"),
    [
        ({"image": "prom/prometheus:v3.6.0"}, "high"),
        ({"config_dir": "/srv/homelab-fleet/other"}, "high"),
        ({"run_as_user": "0:0"}, "high"),
        ({"compose_project": "other-prometheus"}, "high"),
        ({"retention_days": 30}, "medium"),
    ],
)
def test_prometheus_runtime_binding_changes_plan_as_high_risk(change: dict[str, object], risk: str) -> None:
    plan = _plan(_graph(), _replace_node(_graph(), _prometheus(**change)))
    assert next(step for step in plan.all_steps() if step.node_id == "prometheus-1").risk == risk


@pytest.mark.parametrize(
    ("second", "conflict"),
    [
        ({}, True),  # default config_dir and compose_project: a create rollback's `down` would stop the first
        ({"config_dir": "/srv/homelab-fleet/prometheus/secrets", "compose_project": "p2"}, True),
        ({"config_dir": "/srv/homelab-fleet/p2"}, True),
        ({"config_dir": "/srv/homelab-fleet/prometheus-2", "compose_project": "p2"}, False),
        ({"host_node_id": "host-b", "bind_host": "0.0.0.0"}, False),
    ],
)
def test_prometheus_nodes_on_one_host_need_their_own_config_dir_and_project(
    second: dict[str, object], conflict: bool
) -> None:
    node = _prometheus(port=9091, **second).model_copy(update={"id": "prometheus-2"})
    current = _graph()
    plan = _plan(current, current.model_copy(update={"nodes": [*current.nodes, node]}))
    assert ("PROMETHEUS_STACK_CONFLICT" in _codes(plan, "error")) == conflict


@pytest.mark.parametrize("field", ["config_dir", "compose_project"])
def test_prometheus_node_cannot_take_over_a_stack_another_node_moves_away_from(field: str) -> None:
    # Committing a move deletes the old directory and a rename stops the old project, so neither may be reused.
    current = _graph()
    after = _replace_node(current, _prometheus(config_dir="/srv/homelab-fleet/moved", compose_project="moved"))
    taken = {"config_dir": "/srv/homelab-fleet/p2", "compose_project": "p2"}
    taken[field] = str(getattr(current.node_map()["prometheus-1"].config, field))
    second = _prometheus(port=9091, **taken).model_copy(update={"id": "prometheus-2"})
    plan = _plan(current, after.model_copy(update={"nodes": [*after.nodes, second]}))
    assert "PROMETHEUS_STACK_CONFLICT" in _codes(plan, "error")


def test_node_exporter_port_collision_is_rejected() -> None:
    current = _graph(with_prometheus=False)
    clash = _replace_node(_graph(), _prometheus(bind_host="0.0.0.0", port=9100))
    assert "HOST_PORT_CONFLICT" in _codes(_plan(current, clash), "error")


def _e1_spine_draft(current: TopologyGraph) -> TopologyGraph:
    """Widen the gateway LAN (critical spine update), enable node_exporter on host-c, and delete host-b."""
    gateway = current.node_map()["gateway-1"]
    assert isinstance(gateway.config, GatewayConfig)
    after = _replace_node(
        current,
        gateway.model_copy(update={"config": gateway.config.model_copy(update={"lan_cidr": "192.0.2.0/23"})}),
    )
    after = _replace_node(after, _host("host-c", "192.0.2.12", node_exporter=True))
    return after.model_copy(
        update={
            "nodes": [node for node in after.nodes if node.id != "host-b"],
            "edges": [edge for edge in after.edges if "host-b" not in (edge.source_node, edge.target_node)],
        }
    )


def test_monitoring_steps_run_after_every_spine_step_including_deletes() -> None:
    current = _graph()
    plan = _plan(current, _e1_spine_draft(current))

    order = [(step.node_id, step.operation) for step in plan.all_steps()]
    assert order[-1] == ("prometheus-1", "update")
    assert order.index(("host-b", "delete")) < order.index(("prometheus-1", "update"))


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


# --- Live driver ------------------------------------------------------------------------------------------------------

SECRET = "metrics-bearer-9f8e7d6c5b4a39281706f5e4d3c2b1a0"
POSIX_ONLY = pytest.mark.skipif(sys.platform == "win32", reason="config_dir is a POSIX path; 0600 needs POSIX modes")


@pytest.fixture
def managed_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the managed Prometheus config root at `tmp_path` so drivers can write there."""
    monkeypatch.setattr(topology_module, "PROMETHEUS_CONFIG_ROOT", str(tmp_path))
    return tmp_path


class _Runner:
    """CommandRunner double recording argv; `fail` maps an argv substring to a non-zero exit (once if `fail_once`)."""

    def __init__(self, fail: dict[str, int] | None = None, *, fail_once: bool = False) -> None:
        self.calls: list[list[str]] = []
        self.fail = fail or {}
        self.fail_once = fail_once

    async def run(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        stdin_bytes: bytes | None = None,
        timeout_s: float = 30.0,
    ) -> tuple[int, str, str]:
        del env, stdin_bytes, timeout_s
        cmd = list(argv)
        self.calls.append(cmd)
        joined = " ".join(cmd)
        for needle, rc in self.fail.items():
            if needle in joined:
                if self.fail_once:
                    del self.fail[needle]
                return rc, "", f"{needle} failed"
        return 0, "", ""


def _driver_ctx(runner: _Runner, **overrides: Any) -> DriverContext:
    fields: dict[str, Any] = {
        "secrets": DictSecretResolver({"FLEET_METRICS_TOKEN": SECRET}),
        "cmd": runner,
        "local_host_node_id": "host-a",
        "observed_hostname": "host-a",
    }
    fields.update(overrides)
    return DriverContext(**fields)


def _owned_prometheus(config_dir: Path, **overrides: object) -> FleetNode:
    run_as = "65534:65534"
    if sys.platform != "win32":
        run_as = f"{os.getuid()}:{os.getgid()}"
    return _prometheus(config_dir=str(config_dir), run_as_user=run_as, **overrides)


def _live_step(operation: StepOperation = "update") -> PlanStep:
    return PlanStep(
        step_id=f"{operation}-prometheus-1",
        node_id="prometheus-1",
        node_kind="prometheus_server",
        driver="prometheus_server",
        operation=operation,
        risk="medium",
        summary="prometheus",
        verification=VerificationSpec(check_kind="driver_observe", target="prometheus-1"),
    )


@POSIX_ONLY
async def test_driver_deploys_0600_credentials_validates_reloads_and_rolls_back(managed_root: Path) -> None:
    tmp_path = managed_root
    config_dir = tmp_path / "prom"
    before = _replace_node(_graph(), _owned_prometheus(config_dir, control_plane_credentials=None))
    after = _replace_node(before, _owned_prometheus(config_dir))
    runner = _Runner()
    driver = PrometheusDriver()
    ctx = _driver_ctx(runner)

    created = await driver.apply_step(_live_step("create"), before, before, ctx)
    assert created.status == "ok"
    first_config = (config_dir / "prometheus.yml").read_bytes()
    assert not (config_dir / "secrets" / "control-plane.credentials").exists()

    snap = await driver.snapshot(before.node_map()["prometheus-1"], before, ctx)
    assert snap.payload["config_sha256"] is not None
    outcome = await driver.apply_step(_live_step(), before, after, ctx)
    assert outcome.status == "ok"
    rendered = (config_dir / "prometheus.yml").read_text(encoding="utf-8")
    credentials = config_dir / "secrets" / "control-plane.credentials"
    assert SECRET not in rendered and "credentials_file: /etc/prometheus/secrets/control-plane.credentials" in rendered
    assert credentials.read_text(encoding="utf-8") == SECRET
    assert stat.S_IMODE(credentials.stat().st_mode) == 0o600
    assert stat.S_IMODE(credentials.parent.stat().st_mode) == 0o700
    assert SECRET not in json.dumps([outcome.model_dump(), snap.model_dump()])
    joined = [" ".join(call) for call in runner.calls]
    assert any("--entrypoint promtool prom/prometheus:v3.5.0 check config" in call for call in joined)
    assert any(call.endswith("up -d") for call in joined)
    assert any(call.endswith("kill -s SIGHUP prometheus") for call in joined)

    rolled = await driver.rollback_step(_live_step(), snap, before, ctx)
    assert rolled.status == "rolled_back"
    assert (config_dir / "prometheus.yml").read_bytes() == first_config
    assert not credentials.exists()


@POSIX_ONLY
async def test_driver_restores_previous_files_when_promtool_rejects_config(managed_root: Path) -> None:
    tmp_path = managed_root
    config_dir = tmp_path / "prom"
    graph = _replace_node(_graph(), _owned_prometheus(config_dir))
    driver = PrometheusDriver()
    await driver.apply_step(_live_step("create"), graph, graph, _driver_ctx(_Runner()))
    previous = (config_dir / "prometheus.yml").read_bytes()

    changed = _replace_node(graph, _owned_prometheus(config_dir, scrape_interval_s=15))
    failing = _Runner(fail={"promtool": 1})
    with pytest.raises(DriverError, match="promtool check config exited 1"):
        await driver.apply_step(_live_step(), graph, changed, _driver_ctx(failing))
    assert (config_dir / "prometheus.yml").read_bytes() == previous
    assert not any("up -d" in " ".join(call) for call in failing.calls)
    assert (config_dir / "secrets" / "control-plane.credentials").read_text(encoding="utf-8") == SECRET


@POSIX_ONLY
async def test_driver_create_rollback_removes_files_and_delete_round_trips(managed_root: Path) -> None:
    tmp_path = managed_root
    config_dir = tmp_path / "prom"
    graph = _replace_node(_graph(), _owned_prometheus(config_dir))
    empty = _graph(with_prometheus=False)
    runner = _Runner()
    driver = PrometheusDriver()
    ctx = _driver_ctx(runner)

    await driver.apply_step(_live_step("create"), empty, graph, ctx)
    empty_snap = ApplySnapshot(node_id="prometheus-1", driver_kind="prometheus_server")
    rolled = await driver.rollback_step(_live_step("create"), empty_snap, empty, ctx)
    assert rolled.changes[0].startswith("compose:down")
    assert not (config_dir / "prometheus.yml").exists()
    assert (await driver.rollback_step(_live_step("create"), empty_snap, empty, ctx)).status == "skipped"

    deleted = await driver.apply_step(_live_step("delete"), graph, empty, ctx)
    assert deleted.changes == ["compose:down:fleet-prometheus"]
    restarted = await driver.rollback_step(_live_step("delete"), empty_snap, graph, ctx)
    assert restarted.status == "rolled_back" and "prometheus:reload" in restarted.changes
    assert (await driver.apply_step(_live_step("delete"), empty, empty, ctx)).status == "skipped"


@POSIX_ONLY
async def test_driver_failed_create_rollback_retries_undo_instead_of_skipping(managed_root: Path) -> None:
    config_dir = managed_root / "prom"
    graph = _replace_node(_graph(), _owned_prometheus(config_dir))
    empty = _graph(with_prometheus=False)
    driver = PrometheusDriver()

    await driver.apply_step(_live_step("create"), empty, graph, _driver_ctx(_Runner()))
    empty_snap = ApplySnapshot(node_id="prometheus-1", driver_kind="prometheus_server")

    failing = _Runner(fail={"down": 1})
    with pytest.raises(DriverError, match="docker compose down exited 1"):
        await driver.rollback_step(_live_step("create"), empty_snap, empty, _driver_ctx(failing))
    assert (config_dir / "prometheus.yml").is_file()

    # A second rollback attempt must try `down` again rather than returning `skipped`.
    with pytest.raises(DriverError, match="docker compose down exited 1"):
        await driver.rollback_step(_live_step("create"), empty_snap, empty, _driver_ctx(failing))
    assert _compose_calls(failing) == [
        ("fleet-prometheus", "prom", "down"),
        ("fleet-prometheus", "prom", "down"),
    ]
    assert (config_dir / "prometheus.yml").is_file()

    # Once `down` succeeds, the files and record are removed, and any further call skips cleanly.
    succeeding = _Runner()
    rolled = await driver.rollback_step(_live_step("create"), empty_snap, empty, _driver_ctx(succeeding))
    assert rolled.status == "rolled_back"
    assert rolled.changes == ["compose:down:fleet-prometheus", "files:restored"]
    assert _compose_calls(succeeding) == [("fleet-prometheus", "prom", "down")]
    assert not (config_dir / "prometheus.yml").exists()
    assert not (config_dir / "compose.yaml").exists()

    noop = _Runner()
    again = await driver.rollback_step(_live_step("create"), empty_snap, empty, _driver_ctx(noop))
    assert again.status == "skipped" and noop.calls == []


@POSIX_ONLY
async def test_driver_create_rollback_retries_file_cleanup_without_rerunning_down(
    managed_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_dir = managed_root / "prom"
    graph = _replace_node(_graph(), _owned_prometheus(config_dir))
    empty = _graph(with_prometheus=False)
    driver = PrometheusDriver()
    await driver.apply_step(_live_step("create"), empty, graph, _driver_ctx(_Runner()))
    empty_snap = ApplySnapshot(node_id="prometheus-1", driver_kind="prometheus_server")

    real_unlink = Path.unlink
    failed_once = False

    def fail_first_unlink(self: Path, *, missing_ok: bool = False) -> None:
        nonlocal failed_once
        if not failed_once and self.name == "prometheus.yml":
            failed_once = True
            raise OSError(5, "Input/output error")
        real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", fail_first_unlink)
    first_runner = _Runner()
    with pytest.raises(OSError, match="Input/output error"):
        await driver.rollback_step(_live_step("create"), empty_snap, empty, _driver_ctx(first_runner))
    assert _compose_calls(first_runner) == [("fleet-prometheus", "prom", "down")]

    retry_runner = _Runner()
    rolled = await driver.rollback_step(_live_step("create"), empty_snap, empty, _driver_ctx(retry_runner))
    assert rolled.status == "rolled_back" and rolled.changes == ["files:restored"]
    assert retry_runner.calls == []
    assert not (config_dir / "prometheus.yml").exists() and not (config_dir / "compose.yaml").exists()


@POSIX_ONLY
@pytest.mark.parametrize("change", ["in_place", "config_dir", "compose_project"])
async def test_driver_failed_update_rollback_retries_without_losing_previous_files(
    managed_root: Path, change: str
) -> None:
    old_dir, new_dir = managed_root / "a", managed_root / "b"
    before = _replace_node(_graph(), _owned_prometheus(old_dir))
    if change == "in_place":
        updated = _owned_prometheus(old_dir, scrape_interval_s=15)
    elif change == "config_dir":
        updated = _owned_prometheus(new_dir)
    else:
        updated = _owned_prometheus(old_dir, compose_project="other-prometheus")
    after = _replace_node(before, updated)
    driver = PrometheusDriver()
    await driver.apply_step(_live_step("create"), before, before, _driver_ctx(_Runner()))
    previous_files = _file_bytes(old_dir)
    snap = await driver.snapshot(before.node_map()["prometheus-1"], before, _driver_ctx(_Runner()))
    await driver.apply_step(_live_step(), before, after, _driver_ctx(_Runner()))

    if change != "in_place":
        # Failing `down` on the new stack must keep the record and both directories so retry stops the new stack.
        new_project = "other-prometheus" if change == "compose_project" else "fleet-prometheus"
        new_dir_name = "b" if change == "config_dir" else "a"
        down_fail = _Runner(fail={"down": 1})
        with pytest.raises(DriverError, match="docker compose down exited 1"):
            await driver.rollback_step(_live_step(), snap, before, _driver_ctx(down_fail))
        assert _compose_calls(down_fail) == [(new_project, new_dir_name, "down")]
        assert (old_dir / "prometheus.yml").is_file()

    # Failing reload after files are restored must not delete the restored files or re-down a removed directory.
    reload_fail = _Runner(fail={"SIGHUP": 1})
    with pytest.raises(DriverError, match="prometheus reload exited 1"):
        await driver.rollback_step(_live_step(), snap, before, _driver_ctx(reload_fail))
    if change != "in_place":
        assert _compose_calls(reload_fail)[0] == (new_project, new_dir_name, "down")
    assert _file_bytes(old_dir) == previous_files
    if change == "config_dir":
        assert not new_dir.exists()

    retry_runner = _Runner()
    rolled = await driver.rollback_step(_live_step(), snap, before, _driver_ctx(retry_runner))
    assert rolled.status == "rolled_back"
    assert _compose_calls(retry_runner) == [
        ("fleet-prometheus", "a", "up -d"),
        ("fleet-prometheus", "a", "kill -s SIGHUP prometheus"),
    ]
    assert _file_bytes(old_dir) == previous_files


@POSIX_ONLY
async def test_driver_update_rollback_retries_mid_restore_error_without_unlinking_restored_files(
    managed_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_dir = managed_root / "a"
    before = _replace_node(_graph(), _owned_prometheus(config_dir))
    after = _replace_node(before, _owned_prometheus(config_dir, scrape_interval_s=15, port=9091))
    driver = PrometheusDriver()
    await driver.apply_step(_live_step("create"), before, before, _driver_ctx(_Runner()))
    previous_files = _file_bytes(config_dir)
    snap = await driver.snapshot(before.node_map()["prometheus-1"], before, _driver_ctx(_Runner()))
    await driver.apply_step(_live_step(), before, after, _driver_ctx(_Runner()))

    real_replace = Path.replace
    failed_once = False

    def fail_compose_replace(self: Path, target: str | Path) -> Path:
        nonlocal failed_once
        if not failed_once and Path(target).name == "compose.yaml":
            failed_once = True
            raise OSError(5, "Input/output error")
        return real_replace(self, target)

    monkeypatch.setattr(Path, "replace", fail_compose_replace)
    # Attempt 1 restores prometheus.yml (consuming its backup) then fails on compose.yaml.
    with pytest.raises(OSError, match="Input/output error"):
        await driver.rollback_step(_live_step(), snap, before, _driver_ctx(_Runner()))

    # Retry must skip the already-restored prometheus.yml rather than unlinking it, and finish cleanly.
    rolled = await driver.rollback_step(_live_step(), snap, before, _driver_ctx(_Runner()))
    assert rolled.status == "rolled_back"
    assert _file_bytes(config_dir) == previous_files


@POSIX_ONLY
@pytest.mark.parametrize("fail_at", ["restore", "reload"])
async def test_release_rollback_after_partial_moved_dir_rollback_keeps_previous_dir(
    managed_root: Path, monkeypatch: pytest.MonkeyPatch, fail_at: str
) -> None:
    old_dir, new_dir = managed_root / "a", managed_root / "b"
    before = _replace_node(_graph(), _owned_prometheus(old_dir))
    after = _replace_node(before, _owned_prometheus(new_dir))
    driver = PrometheusDriver()
    await driver.apply_step(_live_step("create"), before, before, _driver_ctx(_Runner()))
    previous_files = _file_bytes(old_dir)
    snap = await driver.snapshot(before.node_map()["prometheus-1"], before, _driver_ctx(_Runner()))
    await driver.apply_step(_live_step(), before, after, _driver_ctx(_Runner()))

    if fail_at == "restore":
        real_unlink = Path.unlink

        def fail_new_unlink(self: Path, *, missing_ok: bool = False) -> None:
            if self.parent == new_dir and self.name == "prometheus.yml":
                raise OSError(5, "Input/output error")
            real_unlink(self, missing_ok=missing_ok)

        monkeypatch.setattr(Path, "unlink", fail_new_unlink)
        with pytest.raises(OSError, match="Input/output error"):
            await driver.rollback_step(_live_step(), snap, before, _driver_ctx(_Runner()))
    else:
        with pytest.raises(DriverError, match="prometheus reload exited 1"):
            await driver.rollback_step(_live_step(), snap, before, _driver_ctx(_Runner(fail={"SIGHUP": 1})))
        assert not new_dir.exists()

    await driver.release_rollback(_live_step(), _driver_ctx(_Runner()))
    assert _file_bytes(old_dir) == previous_files


@POSIX_ONLY
async def test_release_rollback_after_mid_restore_in_place_failure_keeps_remaining_backups(
    managed_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_dir = managed_root / "a"
    before = _replace_node(_graph(), _owned_prometheus(config_dir))
    after = _replace_node(before, _owned_prometheus(config_dir, scrape_interval_s=15, port=9091))
    driver = PrometheusDriver()
    await driver.apply_step(_live_step("create"), before, before, _driver_ctx(_Runner()))
    snap = await driver.snapshot(before.node_map()["prometheus-1"], before, _driver_ctx(_Runner()))
    await driver.apply_step(_live_step(), before, after, _driver_ctx(_Runner()))

    real_replace = Path.replace

    def fail_compose_replace(self: Path, target: str | Path) -> Path:
        if Path(target).name == "compose.yaml":
            raise OSError(5, "Input/output error")
        return real_replace(self, target)

    monkeypatch.setattr(Path, "replace", fail_compose_replace)
    with pytest.raises(OSError, match="Input/output error"):
        await driver.rollback_step(_live_step(), snap, before, _driver_ctx(_Runner()))

    await driver.release_rollback(_live_step(), _driver_ctx(_Runner()))
    assert (config_dir / "compose.yaml.fleet-rollback").is_file()


async def test_driver_refuses_remote_hosts_unreadable_credentials_and_missing_secrets(managed_root: Path) -> None:
    tmp_path = managed_root
    graph = _graph()
    driver = PrometheusDriver()
    with pytest.raises(DriverError, match="remote host"):
        await driver.apply_step(_live_step(), graph, graph, _driver_ctx(_Runner(), local_host_node_id="host-b"))
    with pytest.raises(DriverError, match="observed host"):
        await driver.apply_step(_live_step(), graph, graph, _driver_ctx(_Runner(), observed_hostname="elsewhere"))
    planned = _replace_node(graph, _prometheus().model_copy(update={"lifecycle": "planned"}))
    assert (await driver.apply_step(_live_step(), graph, planned, _driver_ctx(_Runner()))).status == "skipped"
    if sys.platform != "win32" and os.geteuid() != 0:
        with pytest.raises(DriverError, match="cannot read"):
            await driver.apply_step(_live_step(), graph, graph, _driver_ctx(_Runner()))
        owned = _replace_node(graph, _owned_prometheus(tmp_path / "prom"))
        with pytest.raises(DriverError, match="credentials unavailable"):
            await driver.apply_step(_live_step(), owned, owned, _driver_ctx(_Runner(), secrets=DictSecretResolver({})))


def _record_chowns(monkeypatch: pytest.MonkeyPatch) -> tuple[list[tuple[str, bool]], list[tuple[int, int, int]]]:
    """Pretend to run as root and record `os.chown` as (name, follows_symlink) and `os.fchown` as (inode, uid, gid)."""
    by_path: list[tuple[str, bool]] = []
    by_fd: list[tuple[int, int, int]] = []

    def chown(path: str | Path, _uid: int, _gid: int, *, follow_symlinks: bool = True) -> None:
        by_path.append((Path(path).name, follow_symlinks and Path(path).is_symlink()))

    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "chown", chown)
    monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: by_fd.append((os.fstat(fd).st_ino, uid, gid)))
    return by_path, by_fd


@POSIX_ONLY
async def test_credentials_backup_keeps_container_owner_when_running_as_root(
    managed_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Real chown needs root, so record it: the backup must carry the file's owner, as rollback renames it into place.
    _by_path, by_fd = _record_chowns(monkeypatch)
    config_dir = managed_root / "prom"
    graph = _replace_node(_graph(), _owned_prometheus(config_dir))
    driver = PrometheusDriver()
    ctx = _driver_ctx(_Runner())
    await driver.apply_step(_live_step("create"), graph, graph, ctx)
    snap = await driver.snapshot(graph.node_map()["prometheus-1"], graph, ctx)
    by_fd.clear()

    await driver.apply_step(_live_step(), graph, _replace_node(graph, _owned_prometheus(config_dir, port=9091)), ctx)
    credentials = config_dir / "secrets" / "control-plane.credentials"
    backup = credentials.with_name(credentials.name + ".fleet-rollback").stat()
    assert (backup.st_ino, credentials.stat().st_uid, credentials.stat().st_gid) in by_fd

    await driver.rollback_step(_live_step(), snap, graph, ctx)
    assert credentials.read_text(encoding="utf-8") == SECRET


@POSIX_ONLY
async def test_credentials_chown_never_follows_a_symlink_swapped_in_after_rename(
    managed_root: Path, monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    # The secrets directory belongs to run_as_user, which can swap the renamed file for a symlink before a chown.
    victim = tmp_path_factory.mktemp("outside") / "victim"
    victim.write_text("root-owned", encoding="utf-8")
    by_path, by_fd = _record_chowns(monkeypatch)
    real_replace = Path.replace

    def racing_replace(self: Path, target: str | Path) -> Path:
        moved = real_replace(self, target)
        if Path(target).name.startswith("control-plane.credentials"):
            Path(target).unlink()
            Path(target).symlink_to(victim)
        return moved

    monkeypatch.setattr(Path, "replace", racing_replace)
    config_dir = managed_root / "prom"
    graph = _replace_node(_graph(), _owned_prometheus(config_dir))
    await PrometheusDriver().apply_step(_live_step("create"), graph, graph, _driver_ctx(_Runner()))

    assert by_path and not any(followed for _name, followed in by_path)
    assert by_fd and victim.stat().st_ino not in {inode for inode, _uid, _gid in by_fd}


@POSIX_ONLY
async def test_driver_drops_rollback_copies_once_released_or_rolled_back(managed_root: Path) -> None:
    config_dir = managed_root / "prom"
    graph = _replace_node(_graph(), _owned_prometheus(config_dir))
    changed = _replace_node(graph, _owned_prometheus(config_dir, port=9091))
    driver = PrometheusDriver()
    ctx = _driver_ctx(_Runner())
    await driver.apply_step(_live_step("create"), graph, graph, ctx)
    snap = await driver.snapshot(graph.node_map()["prometheus-1"], graph, ctx)

    await driver.apply_step(_live_step(), graph, changed, ctx)
    assert (config_dir / "secrets" / "control-plane.credentials.fleet-rollback").is_file()
    await driver.release_rollback(_live_step(), ctx)
    assert sorted(config_dir.rglob("*.fleet-rollback")) == []
    await driver.release_rollback(_live_step(), ctx)

    await driver.apply_step(_live_step(), changed, graph, ctx)
    await driver.rollback_step(_live_step(), snap, changed, ctx)
    assert sorted(config_dir.rglob("*.fleet-rollback")) == []


@POSIX_ONLY
async def test_failed_reload_after_compose_up_restarts_previous_config(managed_root: Path) -> None:
    config_dir = managed_root / "prom"
    graph = _replace_node(_graph(), _owned_prometheus(config_dir))
    driver = PrometheusDriver()
    await driver.apply_step(_live_step("create"), graph, graph, _driver_ctx(_Runner()))
    previous = {name: (config_dir / name).read_bytes() for name in ("prometheus.yml", "compose.yaml")}

    changed = _replace_node(graph, _owned_prometheus(config_dir, scrape_interval_s=15, retention_days=30))
    runner = _Runner(fail={"SIGHUP": 1}, fail_once=True)
    with pytest.raises(DriverError, match="prometheus reload exited 1"):
        await driver.apply_step(_live_step(), graph, changed, _driver_ctx(runner))

    assert {name: (config_dir / name).read_bytes() for name in previous} == previous
    tails = [" ".join(call[-2:]) for call in runner.calls[1:]]
    assert tails == ["up -d", "SIGHUP prometheus", "up -d", "SIGHUP prometheus"]

    with pytest.raises(DriverError, match="restoring the previous stack failed: prometheus reload exited 1"):
        await driver.apply_step(_live_step(), graph, changed, _driver_ctx(_Runner(fail={"SIGHUP": 1})))
    assert {name: (config_dir / name).read_bytes() for name in previous} == previous


@POSIX_ONLY
async def test_failed_reload_after_first_compose_up_stops_new_stack(managed_root: Path) -> None:
    config_dir = managed_root / "prom"
    graph = _replace_node(_graph(), _owned_prometheus(config_dir))
    runner = _Runner(fail={"SIGHUP": 1})
    with pytest.raises(DriverError, match="prometheus reload exited 1"):
        await PrometheusDriver().apply_step(
            _live_step("create"), _graph(with_prometheus=False), graph, _driver_ctx(runner)
        )

    assert runner.calls[-1][-1] == "down"
    assert not (config_dir / "prometheus.yml").exists() and not (config_dir / "compose.yaml").exists()


@POSIX_ONLY
@pytest.mark.parametrize("change", ["config_dir", "compose_project"])
async def test_rollback_of_moved_stack_tears_down_new_one_and_keeps_previous_files(
    managed_root: Path, change: str
) -> None:
    old_dir, new_dir = managed_root / "a", managed_root / "b"
    before = _replace_node(_graph(), _owned_prometheus(old_dir))
    moved = (
        _owned_prometheus(new_dir)
        if change == "config_dir"
        else _owned_prometheus(old_dir, compose_project="other-prometheus")
    )
    after = _replace_node(before, moved)
    driver = PrometheusDriver()
    await driver.apply_step(_live_step("create"), before, before, _driver_ctx(_Runner()))
    previous = {path.name: path.read_bytes() for path in (old_dir / "prometheus.yml", old_dir / "compose.yaml")}
    ctx = _driver_ctx(_Runner())
    snap = await driver.snapshot(before.node_map()["prometheus-1"], before, ctx)
    await driver.apply_step(_live_step(), before, after, ctx)

    runner = _Runner()
    rolled = await driver.rollback_step(_live_step(), snap, before, _driver_ctx(runner))

    assert rolled.status == "rolled_back"
    assert {name: (old_dir / name).read_bytes() for name in previous} == previous
    assert (old_dir / "secrets" / "control-plane.credentials").read_text(encoding="utf-8") == SECRET
    assert not new_dir.exists()
    assert not list(old_dir.glob("**/*.fleet-rollback"))
    moved_cfg = moved.config
    assert isinstance(moved_cfg, PrometheusServerConfig)
    down, up = runner.calls[0], runner.calls[1]
    assert down[:7] == [
        "docker",
        "compose",
        "-p",
        moved_cfg.compose_project,
        "-f",
        f"{moved_cfg.config_dir}/compose.yaml",
        "down",
    ]
    assert up[:8] == ["docker", "compose", "-p", "fleet-prometheus", "-f", f"{old_dir}/compose.yaml", "up", "-d"]


def _compose_calls(runner: _Runner) -> list[tuple[str, str, str]]:
    """Reduce recorded `docker compose` calls to (project, config_dir name, subcommand)."""
    return [
        (call[3], Path(call[5]).parent.name, " ".join(call[6:]))
        for call in runner.calls
        if call[:2] == ["docker", "compose"]
    ]


def _moved_stack(managed_root: Path, change: str) -> tuple[TopologyGraph, TopologyGraph]:
    before = _replace_node(_graph(), _owned_prometheus(managed_root / "a"))
    moved = (
        _owned_prometheus(managed_root / "b")
        if change == "config_dir"
        else _owned_prometheus(managed_root / "a", compose_project="other-prometheus")
    )
    return before, _replace_node(before, moved)


@POSIX_ONLY
@pytest.mark.parametrize(
    ("change", "expected"),
    [
        # Same project: compose recreates the container in place, so only the old directory is left to delete.
        ("config_dir", [("fleet-prometheus", "b", "up -d"), ("fleet-prometheus", "b", "kill -s SIGHUP prometheus")]),
        # Host networking: the old project must free the port before the renamed one starts.
        (
            "compose_project",
            [
                ("fleet-prometheus", "a", "down"),
                ("other-prometheus", "a", "up -d"),
                ("other-prometheus", "a", "kill -s SIGHUP prometheus"),
            ],
        ),
    ],
)
async def test_moved_stack_update_stops_previous_project_and_deletes_old_dir_once_released(
    managed_root: Path, change: str, expected: list[tuple[str, str, str]]
) -> None:
    before, after = _moved_stack(managed_root, change)
    driver = PrometheusDriver()
    await driver.apply_step(_live_step("create"), before, before, _driver_ctx(_Runner()))
    runner = _Runner()
    await driver.apply_step(_live_step(), before, after, _driver_ctx(runner))

    assert _compose_calls(runner) == expected
    old_credentials = managed_root / "a" / "secrets" / "control-plane.credentials"
    assert old_credentials.is_file()  # still needed by a rollback until the run commits
    await driver.release_rollback(_live_step(), _driver_ctx(_Runner()))
    assert old_credentials.is_file() == (change == "compose_project")
    assert (managed_root / "a").exists() == (change == "compose_project")
    assert (managed_root / ("b" if change == "config_dir" else "a") / "prometheus.yml").is_file()


@POSIX_ONLY
@pytest.mark.parametrize("change", ["config_dir", "compose_project"])
async def test_failed_moved_stack_update_restarts_previous_stack(managed_root: Path, change: str) -> None:
    before, after = _moved_stack(managed_root, change)
    driver = PrometheusDriver()
    await driver.apply_step(_live_step("create"), before, before, _driver_ctx(_Runner()))
    previous = {name: (managed_root / "a" / name).read_bytes() for name in ("prometheus.yml", "compose.yaml")}
    runner = _Runner(fail={"SIGHUP": 1}, fail_once=True)
    with pytest.raises(DriverError, match="prometheus reload exited 1"):
        await driver.apply_step(_live_step(), before, after, _driver_ctx(runner))

    new_project = "other-prometheus" if change == "compose_project" else "fleet-prometheus"
    new_dir = "b" if change == "config_dir" else "a"
    assert _compose_calls(runner)[-3:] == [
        (new_project, new_dir, "down"),
        ("fleet-prometheus", "a", "up -d"),
        ("fleet-prometheus", "a", "kill -s SIGHUP prometheus"),
    ]
    assert {name: (managed_root / "a" / name).read_bytes() for name in previous} == previous
    assert not (managed_root / "b" / "prometheus.yml").exists()


@POSIX_ONLY
@pytest.mark.parametrize("escape", ["config_dir", "secrets"])
async def test_driver_refuses_config_dir_symlinked_outside_managed_root(
    managed_root: Path, tmp_path_factory: pytest.TempPathFactory, escape: str
) -> None:
    outside = tmp_path_factory.mktemp("outside")
    config_dir = managed_root / "prom"
    if escape == "config_dir":
        config_dir.symlink_to(outside, target_is_directory=True)
    else:
        config_dir.mkdir()
        (config_dir / "secrets").symlink_to(outside, target_is_directory=True)
    graph = _replace_node(_graph(), _owned_prometheus(config_dir))
    runner = _Runner()
    with pytest.raises(DriverError, match="outside"):
        await PrometheusDriver().apply_step(_live_step("create"), graph, graph, _driver_ctx(runner))
    assert list(outside.iterdir()) == [] and runner.calls == []


def _mock_prometheus(ready_status: int = 200) -> Callable[[float, bool], httpx.AsyncClient]:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/-/ready":
            return httpx.Response(ready_status, text="Prometheus Server is Ready.\n")
        if request.url.path == "/api/v1/targets":
            return httpx.Response(
                200,
                json={
                    "status": "success",
                    "data": {
                        "activeTargets": [
                            {
                                "labels": {"job": "node", "instance": "192.0.2.11:9100", "fleet_node_id": "host-b"},
                                "health": "down",
                                "lastScrape": "2026-12-03T10:00:00.123456789Z",
                                "lastScrapeDuration": 0.004,
                                "lastError": "Get http://192.0.2.11:9100/metrics: connection refused",
                            },
                            {
                                "labels": {"job": "node", "instance": "192.0.2.10:9100"},
                                "health": "up",
                                "lastScrape": "2026-12-03T10:00:01Z",
                                "lastScrapeDuration": 0.002,
                                "lastError": "",
                            },
                            {"labels": {"job": "stale", "instance": "198.51.100.9:9100"}, "health": "weird"},
                            "garbage",
                        ]
                    },
                },
            )
        return httpx.Response(404)

    return lambda timeout_s, verify: httpx.AsyncClient(transport=httpx.MockTransport(handler), timeout=timeout_s)


async def test_driver_observe_reports_ready_and_scrape_target_health() -> None:
    graph = _graph()
    node = graph.node_map()["prometheus-1"]
    driver = PrometheusDriver()

    obs = await driver.observe(node, graph, _driver_ctx(_Runner(), http_client_factory=_mock_prometheus()))
    assert obs.status == "online" and obs.metrics["targets_up"] == 1 and obs.metrics["targets_total"] == 3
    records = list(scrape_target_records(obs))
    assert [(rec["job"], rec["instance"], rec["health"]) for rec in records] == [
        ("node", "192.0.2.10:9100", "up"),
        ("node", "192.0.2.11:9100", "down"),
        ("stale", "198.51.100.9:9100", "unknown"),
    ]

    degraded = await driver.observe(node, graph, _driver_ctx(_Runner(), http_client_factory=_mock_prometheus(503)))
    assert degraded.status == "degraded"
    remote = await driver.observe(node, graph, _driver_ctx(_Runner(), local_host_node_id="host-b"))
    assert remote.status == "unknown"

    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    offline_ctx = _driver_ctx(
        _Runner(), http_client_factory=lambda t, v: httpx.AsyncClient(transport=httpx.MockTransport(refuse))
    )
    assert (await driver.observe(node, graph, offline_ctx)).status == "offline"

    wildcard = _prometheus(bind_host="0.0.0.0")
    assert prometheus_probe_url(wildcard, graph, _driver_ctx(_Runner())) == "http://127.0.0.1:9090"
    assert prometheus_probe_url(wildcard, graph, _driver_ctx(_Runner(), local_host_node_id=None)) == (
        "http://192.0.2.10:9090"
    )
    assert prometheus_probe_url(_prometheus(bind_host="192.0.2.10"), graph, _driver_ctx(_Runner())) == (
        "http://192.0.2.10:9090"
    )
    assert parse_active_targets({"data": []}) == [] and parse_active_targets(None) == []
    assert list(scrape_target_records(None)) == []


async def test_plan_time_promtool_runs_when_available(monkeypatch: pytest.MonkeyPatch) -> None:
    graph = _graph()
    node = graph.node_map()["prometheus-1"]
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    unavailable = await promtool_preflight(node, graph, _Runner())
    assert unavailable is not None and unavailable.code == "PROMETHEUS_PROMTOOL_UNAVAILABLE"

    monkeypatch.setattr(shutil, "which", lambda _name: "/opt/bin/promtool")
    runner = _Runner()
    assert await promtool_preflight(node, graph, runner) is None
    assert runner.calls[0][:3] == ["/opt/bin/promtool", "check", "config"]
    rejected = await promtool_preflight(node, graph, _Runner(fail={"promtool": 1}))
    assert rejected is not None and rejected.code == "PROMETHEUS_PROMTOOL_FAILED" and rejected.severity == "error"


# --- Runtime: secret hygiene, dashboard card, and monitoring API ------------------------------------------------------


async def _stage_prometheus(rt: Runtime, draft_id: str, node: FleetNode) -> ExecutionPlan:
    topo = rt.services["topology"]
    planner = rt.services["planner"]
    assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
    await topo.create_draft(CreateDraftInput(draft_id=draft_id, title="Add Prometheus"))
    await topo.upsert_node(UpsertNodeInput(draft_id=draft_id, node=node))
    return await planner.simulate(SimulateInput(draft_id=draft_id))


@POSIX_ONLY
async def test_resolved_secret_never_leaks_through_live_apply(
    managed_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tmp_path = managed_root
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    local_id = InventoryConfig().local_host_node_id
    local_host = default_topology().node_map()[local_id]
    assert isinstance(local_host.config, LinuxHostConfig)
    runner = _Runner()
    ctx = DriverContext(
        secrets=DictSecretResolver({"FLEET_METRICS_TOKEN": SECRET}),
        cmd=runner,
        observed_hostname=local_host.config.hostname,
    )
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_context=ctx)
    config_dir = tmp_path / "prom"
    node = _owned_prometheus(config_dir).model_copy(
        update={
            "config": _owned_prometheus(config_dir).config.model_copy(update={"host_node_id": local_id}),
        }
    )
    await rt.start()
    patches: list[str] = []
    try:
        async with rt.states.subscribe() as queue:
            planner = rt.services["planner"]
            assert isinstance(planner, PlannerService)
            await planner.update_config(PlannerConfig(execution_mode="live_driver_apply"))
            plan = await _stage_prometheus(rt, "add-prometheus", node)
            assert not plan.blocked, plan.diagnostics
            assert "PROMETHEUS_PROMTOOL_UNAVAILABLE" in {diag.code for diag in plan.diagnostics}
            result = await _approved_apply(planner, "add-prometheus")
            assert result.status == "completed"
            assert isinstance(node.config, PrometheusServerConfig)
            moved_port = node.model_copy(update={"config": node.config.model_copy(update={"port": 9091})})
            await _stage_prometheus(rt, "move-port", moved_port)
            assert (await _approved_apply(planner, "move-port")).status == "completed"
            # Committed runs cannot roll back, so no copy of the credentials (or other files) stays behind.
            assert sorted(config_dir.rglob("*.fleet-rollback")) == []
            rt.states.flush()
            while not queue.empty():
                item = queue.get_nowait()
                if item is not None:
                    patches.append(item.model_dump_json())
        committed, drafts, _profiles, _mixins, _version = await rt.db.read_planning_snapshot()
        audit = await rt.db.list_audit(500)
        openapi = create_app(rt).openapi()
    finally:
        await rt.stop()

    credentials = config_dir / "secrets" / "control-plane.credentials"
    assert credentials.read_text(encoding="utf-8") == SECRET
    assert stat.S_IMODE(credentials.stat().st_mode) == 0o600
    rendered = (config_dir / "prometheus.yml").read_text(encoding="utf-8")
    assert "/etc/prometheus/secrets/control-plane.credentials" in rendered
    assert patches, "expected WebSocket state patches during apply"
    surfaces = {
        "topology": json.dumps(committed),
        "drafts": json.dumps(drafts),
        "audit": json.dumps([entry.model_dump(mode="json") for entry in audit]),
        "websocket": "\n".join(patches),
        "openapi": json.dumps(openapi),
        "plan": plan.model_dump_json(),
        "rendered": rendered,
    }
    leaks = [name for name, text in surfaces.items() if SECRET in text]
    assert leaks == []
    assert '"FLEET_METRICS_TOKEN"' in surfaces["topology"]


async def test_dashboard_card_and_monitoring_api_report_ready_probe_and_targets(tmp_path: Path) -> None:
    local_id = InventoryConfig().local_host_node_id
    local_host = default_topology().node_map()[local_id]
    assert isinstance(local_host.config, LinuxHostConfig)
    ctx = DriverContext(
        cmd=_Runner(),
        observed_hostname=local_host.config.hostname,
        http_client_factory=_mock_prometheus(),
    )
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_context=ctx)
    node = _prometheus(host_node_id=local_id, control_plane_credentials=None)
    await rt.start()
    try:
        planner = rt.services["planner"]
        inventory = rt.services["inventory"]
        dashboard = rt.services["dashboard"]
        monitoring = rt.services["monitoring"]
        assert isinstance(planner, PlannerService) and isinstance(inventory, InventoryService)
        assert isinstance(dashboard, DashboardService) and isinstance(monitoring, MonitoringService)
        await _stage_prometheus(rt, "add-prometheus", node)
        await _approved_apply(planner, "add-prometheus")

        card = next(card for card in dashboard.state.cards if card.node_id == "prometheus-1")
        assert (card.category, card.runtime, card.launch_url, card.controllable) == (
            "Monitoring",
            "prometheus",
            "http://127.0.0.1:9090/",
            False,
        )
        (server,) = (await monitoring.refresh(NoInput())).servers
        assert server.ready == "unknown" and server.targets[0].job == "homelab-fleet"

        await inventory.probe_fleet(NoInput())
        card = next(card for card in dashboard.state.cards if card.node_id == "prometheus-1")
        assert (card.status, card.status_source) == ("online", "observed")

        paths = create_app(rt).openapi()["paths"]
        assert {"/api/services/monitoring/state", "/api/services/monitoring/actions/refresh"} <= set(paths)
        assert "put" not in paths["/api/services/monitoring/state"]
        (server_doc,) = monitoring.state.model_dump(mode="json")["servers"]
        assert server_doc["ready"] == "online"
        by_address = {target["address"]: target for target in server_doc["targets"]}
        assert by_address["127.0.0.1:8780"]["health"] == "unknown"
        assert by_address["192.0.2.11:9100"]["health"] == "down"
        assert "connection refused" in by_address["192.0.2.11:9100"]["last_error"]
        assert by_address["198.51.100.9:9100"]["modeled"] is False
    finally:
        await rt.stop()


@pytest.mark.parametrize(
    ("host", "loopback"),
    [
        ("localhost", True),
        ("LocalHost.", True),
        (" 127.0.0.1 ", True),
        ("127.0.0.2", True),
        ("::1", True),
        ("::ffff:127.0.0.1", True),
        ("192.0.2.10", False),
        ("::ffff:192.0.2.10", False),
        ("fd00::1", False),
        ("nas.home.arpa", False),
    ],
)
def test_loopback_detection_covers_names_ranges_and_mapped_addresses(host: str, loopback: bool) -> None:
    assert _is_loopback(host) is loopback


def _prometheus_card(dash: DashboardService, graph: TopologyGraph) -> tuple[str | None, str | None]:
    dash._rebuild(graph)
    card = next(card for card in dash.state.cards if card.node_id == "prometheus-1")
    return card.launch_url, card.launch_note


async def test_dashboard_links_loopback_prometheus_only_on_the_control_plane_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    local_id = InventoryConfig().local_host_node_id
    base = _graph(extra_nodes=[_host(local_id, "192.0.2.20")])

    def with_prom(*edges: TopologyEdge, **cfg: object) -> TopologyGraph:
        graph = _replace_node(base, _prometheus(**cfg))
        return graph.model_copy(update={"edges": [*graph.edges, *edges]})

    route = TopologyEdge(
        id="caddy-prometheus",
        source_node="caddy-1",
        source_socket="upstreams",
        target_node="prometheus-1",
        target_socket="ingress",
        data=HttpUpstreamEdgeData(hostname="prometheus.home.arpa", upstream_port=9090),
    )
    hint = "Add an http_upstream route from Caddy to open it from here."
    rt = build_runtime(DataPaths(tmp_path / "data"))
    await rt.start()
    try:
        dash = rt.services["dashboard"]
        planner = rt.services["planner"]
        assert isinstance(dash, DashboardService) and isinstance(planner, PlannerService)

        # Remote loopback binds never send the viewer to its own machine, and the card says why.
        for bind in ("127.0.0.1", "::1"):
            note = f"Listens on loopback {bind} on host-a, which is not this control plane's host. {hint}"
            assert _prometheus_card(dash, with_prom(bind_host=bind)) == (None, note)
        # A wildcard bind on a remote host with no modeled address has nothing reachable to link.
        note = f"Listens on all addresses on ghost-host, which has no modeled management IP. {hint}"
        assert _prometheus_card(dash, with_prom(bind_host="0.0.0.0", host_node_id="ghost-host")) == (None, note)
        assert _prometheus_card(dash, with_prom(bind_host="::", host_node_id=local_id))[0] == "http://192.0.2.20:9090/"

        # Unchanged: the local host's loopback, a remote LAN address, and routed Prometheus keep their links.
        assert _prometheus_card(dash, with_prom(host_node_id=local_id)) == ("http://127.0.0.1:9090/", None)
        assert _prometheus_card(dash, with_prom(bind_host="::1", host_node_id=local_id)) == ("http://[::1]:9090/", None)
        assert _prometheus_card(dash, with_prom(bind_host="0.0.0.0")) == ("http://192.0.2.10:9090/", None)
        assert _prometheus_card(dash, with_prom(route)) == ("https://prometheus.home.arpa", None)

        # Live apply trusts the local host only once the observed hostname matches, the same rule app cards use.
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply"))
        observed = "some-other-machine"
        monkeypatch.setattr(dash, "_observed_hostname", lambda: observed)
        unverified = "the observed hostname does not confirm this control plane runs there"
        note = f"Listens on loopback 127.0.0.1 on {local_id}, {unverified}. {hint}"
        assert _prometheus_card(dash, with_prom(host_node_id=local_id)) == (None, note)
        observed = f"{local_id}.home.arpa"
        assert _prometheus_card(dash, with_prom(host_node_id=local_id)) == ("http://127.0.0.1:9090/", None)
    finally:
        await rt.stop()


# --- Live apply: a monitoring failure never undoes the spine ----------------------------------------------------------


class _StubDriver:
    """In-memory live driver recording applies and rollbacks; raises on `fail_on` node IDs."""

    supports_apply = True

    def __init__(self, *kinds: NodeKind, fail_on: Sequence[str] = ()) -> None:
        self.node_kinds: tuple[NodeKind, ...] = kinds
        self.fail_on = set(fail_on)
        self.applied: list[str] = []
        self.rolled_back: list[str] = []

    async def observe(self, node: FleetNode, _graph: TopologyGraph, _ctx: DriverContext) -> Any:
        raise DriverError("not observed in these tests")

    async def snapshot(self, node: FleetNode, _graph: TopologyGraph, _ctx: DriverContext) -> ApplySnapshot:
        return ApplySnapshot(node_id=node.id, driver_kind=node.kind)

    async def apply_step(
        self, step: PlanStep, _b: TopologyGraph, _a: TopologyGraph, _ctx: DriverContext
    ) -> StepOutcome:
        if step.node_id in self.fail_on:
            raise DriverError(f"injected failure on {step.node_id}")
        self.applied.append(step.node_id)
        return StepOutcome(step_id=step.step_id, node_id=step.node_id, status="ok", detail="applied")

    async def rollback_step(
        self, step: PlanStep, snapshot: ApplySnapshot, _b: TopologyGraph, _ctx: DriverContext
    ) -> StepOutcome:
        self.rolled_back.append(snapshot.node_id)
        return StepOutcome(step_id=step.step_id, node_id=snapshot.node_id, status="rolled_back", detail="restored")


class _UnreleasableDriver(_StubDriver):
    async def release_rollback(self, step: PlanStep, _ctx: DriverContext) -> None:
        raise DriverError(f"cannot remove rollback copies for {step.node_id}")


async def test_failed_rollback_release_is_reported_without_failing_committed_run(tmp_path: Path) -> None:
    rt, topo, planner = await _live_planner(
        tmp_path, _StubDriver("linux_host"), _UnreleasableDriver("prometheus_server")
    )
    try:
        await _stage(topo, "toggle", _replace_node(topo.committed, _host("host-c", "192.0.2.12", node_exporter=True)))
        result = await _approved_apply(planner, "toggle")
        assert result.status == "completed"
        kept = [outcome for outcome in planner.state.recent_runs[-1].step_results if outcome.status == "skipped"]
        assert [outcome.detail for outcome in kept] == [
            "rollback copies kept: cannot remove rollback copies for prometheus-1"
        ]
    finally:
        await rt.stop()


async def _live_planner(
    tmp_path: Path, *drivers: LiveNodeDriver, graph: TopologyGraph | None = None
) -> tuple[Runtime, TopologyService, PlannerService]:
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry(drivers))
    await rt.start()
    topo, planner = rt.services["topology"], rt.services["planner"]
    assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
    await topo.commit_direct(expected_revision=topo.committed.revision, next_graph=graph or _graph(), label="seed")
    await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
    return rt, topo, planner


async def _stage(topo: TopologyService, draft_id: str, after: TopologyGraph) -> None:
    await topo.create_draft(CreateDraftInput(draft_id=draft_id, title=draft_id))
    before = topo.committed.node_map()
    for node in after.nodes:
        if before.get(node.id) != node:
            await topo.upsert_node(UpsertNodeInput(draft_id=draft_id, node=node))
    # Hosted workloads go before their hosts, which refuse deletion while still referenced.
    for node_id in sorted(
        set(before) - set(after.node_map()),
        key=lambda nid: (getattr(before[nid].config, "host_node_id", None) is None, nid),
    ):
        await topo.delete_node(DeleteNodeInput(draft_id=draft_id, node_id=node_id))


async def _approved_apply(planner: PlannerService, draft_id: str) -> Any:
    plan = await planner.simulate(SimulateInput(draft_id=draft_id))
    assert not plan.blocked, plan.diagnostics
    receipt = await planner.mint_approval(
        MintApprovalInput(draft_id=draft_id, expected_topology_hash=plan.topology_hash)
    )
    return await planner.apply(
        ApplyPlanInput(
            draft_id=draft_id, expected_topology_hash=plan.topology_hash, approval_token=receipt.approval_token
        )
    )


async def test_failing_prometheus_step_keeps_spine_changes_and_commits_without_monitoring(tmp_path: Path) -> None:
    spine = _StubDriver("gateway", "unifi_switch", "linux_host")
    monitoring = _StubDriver("prometheus_server", fail_on=["prometheus-1"])
    rt, topo, planner = await _live_planner(tmp_path, spine, monitoring)
    try:
        before_prometheus = topo.committed.node_map()["prometheus-1"]
        await _stage(topo, "spine", _e1_spine_draft(topo.committed))

        armed = await _approved_apply(planner, "spine")
        assert armed.status == "awaiting_dead_man_confirm" and armed.run_id is not None
        assert {"gateway-1", "host-b", "host-c"} <= set(spine.applied)
        assert spine.rolled_back == []
        assert planner.state.active_run is not None
        results = {outcome.node_id: outcome.status for outcome in planner.state.active_run.step_results}
        assert results["prometheus-1"] == "failed" and results["gateway-1"] == "ok"

        done = await planner.confirm_run(RunRef(run_id=armed.run_id))
        assert done.status == "monitoring_rolled_back"
        run = planner.state.recent_runs[-1]
        assert run.status == "monitoring_rolled_back"
        assert run.rollback_reason is not None and "update-prometheus-1" in run.rollback_reason
        committed = topo.committed.node_map()
        gateway = committed["gateway-1"].config
        assert isinstance(gateway, GatewayConfig) and gateway.lan_cidr == "192.0.2.0/23"
        assert "host-b" not in committed
        assert committed["prometheus-1"] == before_prometheus
        assert spine.rolled_back == []
    finally:
        await rt.stop()


def _config_sha256(node: FleetNode, graph: TopologyGraph) -> str:
    return hashlib.sha256(render_prometheus_config(node, graph).encode("utf-8")).hexdigest()


class _DeployingStub(_StubDriver):
    """Stub Prometheus driver tracking each node's deployed prometheus.yml digest, as the real snapshot reports it."""

    def __init__(self, graph: TopologyGraph, *, fail_on: Sequence[str] = ()) -> None:
        super().__init__("prometheus_server", fail_on=fail_on)
        self.deployed = {
            node.id: _config_sha256(node, graph) for node in graph.nodes if node.kind == "prometheus_server"
        }

    async def snapshot(self, node: FleetNode, _graph: TopologyGraph, _ctx: DriverContext) -> ApplySnapshot:
        return ApplySnapshot(
            node_id=node.id, driver_kind=node.kind, payload={"config_sha256": self.deployed.get(node.id)}
        )

    async def apply_step(
        self, step: PlanStep, before: TopologyGraph, after: TopologyGraph, ctx: DriverContext
    ) -> StepOutcome:
        outcome = await super().apply_step(step, before, after, ctx)
        self.deployed[step.node_id] = _config_sha256(after.node_map()[step.node_id], after)
        return outcome


async def test_failed_rerender_is_replanned_from_the_deployed_config_until_it_converges(tmp_path: Path) -> None:
    monitoring = _DeployingStub(_graph(), fail_on=["prometheus-1"])
    rt, topo, planner = await _live_planner(tmp_path, _StubDriver("gateway", "unifi_switch", "linux_host"), monitoring)
    try:
        inventory = rt.services["inventory"]
        assert isinstance(inventory, InventoryService)
        await inventory.update_config(InventoryConfig(local_host_node_id="host-a"))
        await _stage(topo, "spine", _e1_spine_draft(topo.committed))
        armed = await _approved_apply(planner, "spine")
        await planner.confirm_run(RunRef(run_id=armed.run_id))

        def committed_sha256() -> str:
            return _config_sha256(topo.committed.node_map()["prometheus-1"], topo.committed)

        # The spine change dropped host-b from the committed scrape config, but disk still runs the old one.
        assert monitoring.deployed["prometheus-1"] != committed_sha256()
        monitoring.fail_on.clear()
        await _stage(topo, "retry", topo.committed)
        retry_plan = await planner.simulate(SimulateInput(draft_id="retry"))
        assert [step.step_id for step in retry_plan.all_steps()] == ["update-prometheus-1"]
        assert (await _approved_apply(planner, "retry")).status == "completed"
        assert monitoring.deployed["prometheus-1"] == committed_sha256()

        await _stage(topo, "after", topo.committed)
        assert (await planner.simulate(SimulateInput(draft_id="after"))).all_steps() == []
    finally:
        await rt.stop()


async def _prometheus_planner(
    tmp_path: Path, graph: TopologyGraph, runner: _Runner
) -> tuple[Runtime, TopologyService, PlannerService]:
    """Live planner on host-a running the real PrometheusDriver against `runner`."""
    spine = _StubDriver("gateway", "unifi_switch", "linux_host")
    rt, topo, planner = await _live_planner(tmp_path, spine, PrometheusDriver(), graph=graph)
    inventory = rt.services["inventory"]
    assert isinstance(inventory, InventoryService)
    await inventory.update_config(InventoryConfig(local_host_node_id="host-a"))
    planner._base_driver_ctx = _driver_ctx(runner, local_host_node_id=None)
    return rt, topo, planner


@pytest.mark.skipif(
    sys.platform == "win32" or os.geteuid() == 0, reason="needs POSIX modes that bind a non-root reader"
)
async def test_unreadable_deployed_config_warns_without_blocking_spine_plan(managed_root: Path, tmp_path: Path) -> None:
    graph = _replace_node(_graph(), _owned_prometheus(managed_root / "a"))
    await PrometheusDriver().apply_step(_live_step("create"), graph, graph, _driver_ctx(_Runner()))
    deployed_config = managed_root / "a" / "prometheus.yml"
    deployed_config.chmod(0o000)
    rt, topo, planner = await _prometheus_planner(tmp_path / "rt", graph, _Runner())
    try:
        await _stage(topo, "spine", _e1_spine_draft(topo.committed))

        plan = await planner.simulate(SimulateInput(draft_id="spine"))

        assert not plan.blocked
        warning = next(diag for diag in plan.diagnostics if diag.code == "PROMETHEUS_DEPLOYED_CONFIG_UNREADABLE")
        assert warning.severity == "warning" and warning.node_ids == ["prometheus-1"]
    finally:
        deployed_config.chmod(0o644)
        await rt.stop()


def _file_bytes(root: Path) -> dict[str, bytes]:
    return {str(path.relative_to(root)): path.read_bytes() for path in sorted(root.rglob("*")) if path.is_file()}


@POSIX_ONLY
async def test_failed_in_step_recovery_restores_the_previous_files_even_when_stopping_the_new_stack_fails(
    managed_root: Path,
) -> None:
    before = _replace_node(_graph(), _owned_prometheus(managed_root / "a"))
    await PrometheusDriver().apply_step(_live_step("create"), before, before, _driver_ctx(_Runner()))
    deployed = _file_bytes(managed_root / "a")
    after = _replace_node(before, _owned_prometheus(managed_root / "a", compose_project="other-prometheus"))

    with pytest.raises(DriverRecoveryError):
        await PrometheusDriver().apply_step(_live_step(), before, after, _driver_ctx(_Runner(fail={"down": 1})))

    assert _file_bytes(managed_root / "a") == deployed


@POSIX_ONLY
async def test_failed_file_restore_during_recovery_is_a_recovery_failure_that_keeps_both_errors(
    managed_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = _replace_node(_graph(), _owned_prometheus(managed_root / "a"))
    await PrometheusDriver().apply_step(_live_step("create"), before, before, _driver_ctx(_Runner()))
    after = _replace_node(before, _owned_prometheus(managed_root / "a", compose_project="other-prometheus"))

    def _fail_restore(self: object) -> None:
        raise OSError(5, "Input/output error")

    monkeypatch.setattr("homelab_fleet.drivers.prometheus._ManagedFiles.restore", _fail_restore)

    with pytest.raises(DriverRecoveryError) as raised:
        await PrometheusDriver().apply_step(_live_step(), before, after, _driver_ctx(_Runner(fail={"up -d": 1})))

    message = str(raised.value)
    assert "docker compose up exited 1" in message  # the original deploy error
    assert "Input/output error" in message  # the restore error
    assert "Prometheus may be down" in message


@POSIX_ONLY
@pytest.mark.parametrize("change", [{"compose_project": "other-prometheus"}, {"image": "prom/prometheus:v9.9.9"}])
async def test_failed_in_step_recovery_fails_the_run_and_replans_the_change(
    managed_root: Path, tmp_path: Path, change: dict[str, str]
) -> None:
    before = _replace_node(_graph(), _owned_prometheus(managed_root / "a"))
    await PrometheusDriver().apply_step(_live_step("create"), before, before, _driver_ctx(_Runner()))
    deployed = _file_bytes(managed_root / "a")
    changed = _owned_prometheus(managed_root / "a", **change)
    # Every `up -d` fails: the changed stack cannot start and the previous one cannot be restarted either.
    runner = _Runner(fail={"up -d": 1})
    rt, topo, planner = await _prometheus_planner(tmp_path / "rt", before, runner)
    try:
        await _stage(topo, "change", _replace_node(before, changed))

        result = await _approved_apply(planner, "change")

        assert result.status == "failed"
        run = planner.state.recent_runs[-1]
        assert run.status == "failed" and "update-prometheus-1" in (run.rollback_reason or "")
        assert "Prometheus may be down" in (run.rollback_reason or "")
        assert topo.committed.node_map()["prometheus-1"] == before.node_map()["prometheus-1"]
        assert _file_bytes(managed_root / "a") == deployed

        runner.fail.clear()
        await _stage(topo, "retry", _replace_node(topo.committed, changed))
        retry_plan = await planner.simulate(SimulateInput(draft_id="retry"))
        assert [step.step_id for step in retry_plan.all_steps()] == ["update-prometheus-1"]
        assert (await _approved_apply(planner, "retry")).status == "completed"
        assert topo.committed.node_map()["prometheus-1"].config == changed.config
        await _stage(topo, "after", topo.committed)
        assert (await planner.simulate(SimulateInput(draft_id="after"))).all_steps() == []
    finally:
        await rt.stop()


@POSIX_ONLY
async def test_dead_man_expiry_after_failed_in_step_recovery_keeps_the_previous_files(
    managed_root: Path, tmp_path: Path
) -> None:
    before = _replace_node(_graph(), _owned_prometheus(managed_root / "a"))
    await PrometheusDriver().apply_step(_live_step("create"), before, before, _driver_ctx(_Runner()))
    deployed = _file_bytes(managed_root / "a")
    renamed = _owned_prometheus(managed_root / "a", compose_project="other-prometheus")
    runner = _Runner(fail={"up -d": 1})
    rt, topo, planner = await _prometheus_planner(tmp_path / "rt", before, runner)
    try:
        await _stage(topo, "both", _replace_node(_e1_spine_draft(topo.committed), renamed))
        armed = await _approved_apply(planner, "both")
        assert armed.status == "awaiting_dead_man_confirm" and armed.run_id is not None
        runner.fail.clear()

        await planner._dead_man_watchdog(armed.run_id, 0)

        # The spine rolled back, but the previous Prometheus stack never restarted, so the run is not a clean revert.
        run = planner.state.recent_runs[-1]
        assert run.run_id == armed.run_id and run.status == "failed"
        assert (run.rollback_reason or "").endswith("; failed step could not undo itself: prometheus-1")
        prometheus_results = [outcome for outcome in run.step_results if outcome.node_id == "prometheus-1"]
        assert [outcome.status for outcome in prometheus_results] == ["failed"]
        assert _file_bytes(managed_root / "a") == deployed
    finally:
        await rt.stop()


class _UnrollbackableDriver(_StubDriver):
    async def rollback_step(
        self, step: PlanStep, snapshot: ApplySnapshot, _b: TopologyGraph, _ctx: DriverContext
    ) -> StepOutcome:
        raise DriverError(f"compose down failed for {snapshot.node_id}")


class _UnrecoverableDriver(_StubDriver):
    """Its `fail_on` steps fail and cannot put the previous stack back either."""

    async def apply_step(
        self, step: PlanStep, before: TopologyGraph, after: TopologyGraph, ctx: DriverContext
    ) -> StepOutcome:
        if step.node_id in self.fail_on:
            raise DriverRecoveryError(f"previous stack of {step.node_id} did not restart")
        return await super().apply_step(step, before, after, ctx)


async def test_dead_man_expiry_after_an_unrecovered_monitoring_step_fails_the_run(tmp_path: Path) -> None:
    spine = _StubDriver("gateway", "unifi_switch", "linux_host")
    rt, topo, planner = await _live_planner(
        tmp_path, spine, _UnrecoverableDriver("prometheus_server", fail_on=["prometheus-1"])
    )
    try:
        await _stage(topo, "spine", _e1_spine_draft(topo.committed))
        armed = await _approved_apply(planner, "spine")
        assert armed.status == "awaiting_dead_man_confirm" and armed.run_id is not None

        await planner._dead_man_watchdog(armed.run_id, 0)

        run = planner.state.recent_runs[-1]
        assert run.status == "failed" and set(spine.rolled_back) == set(spine.applied)
        assert (run.rollback_reason or "").endswith("; failed step could not undo itself: prometheus-1")
    finally:
        await rt.stop()


async def test_commit_conflict_after_an_unrecovered_monitoring_step_fails_the_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spine = _StubDriver("linux_host")
    rt, topo, planner = await _live_planner(
        tmp_path, spine, _UnrecoverableDriver("prometheus_server", fail_on=["prometheus-1"])
    )
    try:
        await _stage(topo, "toggle", _replace_node(topo.committed, _host("host-c", "192.0.2.12", node_exporter=True)))

        async def _conflict(*_args: object, **_kwargs: object) -> TopologyGraph:
            raise ActionError("simulated revision conflict", status=409)

        monkeypatch.setattr(topo, "commit_draft", _conflict)
        with pytest.raises(ActionError) as raised:
            await _approved_apply(planner, "toggle")

        assert raised.value.message == "simulated revision conflict; failed step could not undo itself: prometheus-1"
        run = planner.state.recent_runs[-1]
        assert run.status == "failed" and spine.rolled_back == ["host-c"]
    finally:
        await rt.stop()


class _UnregisteredSnapshotDriver(_StubDriver):
    """Its snapshots name a driver kind nobody registered, so no rollback outcome ever comes back for its steps."""

    async def snapshot(self, node: FleetNode, _graph: TopologyGraph, _ctx: DriverContext) -> ApplySnapshot:
        return ApplySnapshot(node_id=node.id, driver_kind="caddy_proxy")


async def test_failed_monitoring_rollback_fails_the_run_and_keeps_the_still_deployed_node(tmp_path: Path) -> None:
    monitoring = _UnrollbackableDriver("prometheus_server", fail_on=["prometheus-1"])
    rt, topo, planner = await _live_planner(tmp_path, _StubDriver("gateway", "unifi_switch", "linux_host"), monitoring)
    try:
        before_prometheus = topo.committed.node_map()["prometheus-1"]
        second = _prometheus(port=9091, config_dir="/srv/homelab-fleet/p2", compose_project="p2").model_copy(
            update={"id": "prometheus-2"}
        )
        after = _replace_node(topo.committed, _prometheus(retention_days=30))
        await _stage(topo, "two", after.model_copy(update={"nodes": [*after.nodes, second]}))

        result = await _approved_apply(planner, "two")
        assert monitoring.applied == ["prometheus-2"]
        assert result.status == "failed"
        run = planner.state.recent_runs[-1]
        assert run.status == "failed" and "rollback FAILED" in (run.rollback_reason or "")
        committed = topo.committed.node_map()
        assert committed["prometheus-2"] == second
        assert committed["prometheus-1"] == before_prometheus
    finally:
        await rt.stop()


async def test_monitoring_step_without_a_rollback_outcome_stays_deployed_and_fails_the_run(tmp_path: Path) -> None:
    second = _prometheus(port=9091, config_dir="/srv/homelab-fleet/p2", compose_project="p2").model_copy(
        update={"id": "prometheus-2"}
    )
    monitoring = _UnregisteredSnapshotDriver("prometheus_server", fail_on=["prometheus-2"])
    rt, topo, planner = await _live_planner(
        tmp_path, _StubDriver("gateway", "unifi_switch", "linux_host"), monitoring, graph=_graph(extra_nodes=[second])
    )
    try:
        updated = _prometheus(retention_days=30)
        after = _replace_node(_replace_node(topo.committed, updated), second.model_copy(update={"label": "P2"}))
        await _stage(topo, "both", after)

        result = await _approved_apply(planner, "both")

        assert monitoring.applied == ["prometheus-1"] and monitoring.rolled_back == []
        assert result.status == "failed"
        assert "rollback FAILED for update-prometheus-1" in (planner.state.recent_runs[-1].rollback_reason or "")
        assert topo.committed.node_map()["prometheus-1"] == updated
    finally:
        await rt.stop()


async def test_failing_spine_step_still_rolls_back_monitoring_that_already_ran(tmp_path: Path) -> None:
    spine = _StubDriver("gateway", "unifi_switch", "linux_host", fail_on=["host-a"])
    monitoring = _StubDriver("prometheus_server")
    rt, topo, planner = await _live_planner(tmp_path, spine, monitoring)
    try:
        current = topo.committed
        # Prometheus is stopped before its host is removed, so the spine delete depends on the monitoring step.
        after = current.model_copy(
            update={
                "nodes": [node for node in current.nodes if node.id not in {"host-a", "prometheus-1"}],
                "edges": [edge for edge in current.edges if "host-a" not in (edge.source_node, edge.target_node)],
            }
        )
        await _stage(topo, "drop-host-a", after)
        with pytest.raises(ActionError, match="rolled back"):
            await _approved_apply(planner, "drop-host-a")
        assert monitoring.applied == ["prometheus-1"] and monitoring.rolled_back == ["prometheus-1"]
        assert planner.state.recent_runs[-1].status == "rolled_back"
        assert "prometheus-1" in topo.committed.node_map()
    finally:
        await rt.stop()


@POSIX_ONLY
async def test_dead_man_expiry_fails_when_failed_monitoring_create_rollback_keeps_failing(
    managed_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    before = _replace_node(_graph(), _owned_prometheus(managed_root / "a"))
    await PrometheusDriver().apply_step(_live_step("create"), before, before, _driver_ctx(_Runner()))
    # `prometheus-1` fails promtool (clean DriverError, not DriverRecoveryError) after `create-prometheus-2` succeeds,
    # and every `docker compose down` fails so `prometheus-2` stays deployed through both rollback attempts.
    runner = _Runner(fail={f"{managed_root / 'a'}:/etc/prometheus:ro": 1, "down": 1})
    spine = _StubDriver("gateway", "unifi_switch", "linux_host")
    rt, topo, planner = await _live_planner(tmp_path / "rt", spine, PrometheusDriver(), graph=before)
    try:
        inventory = rt.services["inventory"]
        assert isinstance(inventory, InventoryService)
        await inventory.update_config(InventoryConfig(local_host_node_id="host-a"))
        planner._base_driver_ctx = _driver_ctx(runner, local_host_node_id=None)

        second = _owned_prometheus(managed_root / "p2", port=9091, compose_project="p2").model_copy(
            update={"id": "prometheus-2"}
        )
        draft_graph = _e1_spine_draft(topo.committed)
        draft_graph = draft_graph.model_copy(update={"nodes": [*draft_graph.nodes, second]})
        await _stage(topo, "armed-prom-create", draft_graph)

        armed = await _approved_apply(planner, "armed-prom-create")
        assert armed.status == "awaiting_dead_man_confirm" and armed.run_id is not None
        assert _compose_calls(runner).count(("p2", "p2", "down")) == 1
        assert (managed_root / "p2" / "prometheus.yml").is_file()

        await planner._dead_man_watchdog(armed.run_id, 0)

        run = planner.state.recent_runs[-1]
        assert run.run_id == armed.run_id and run.status == "failed"
        assert (run.rollback_reason or "").endswith("; rollback FAILED for prometheus-2")
        assert _compose_calls(runner).count(("p2", "p2", "down")) == 2
        prom2_statuses = [outcome.status for outcome in run.step_results if outcome.node_id == "prometheus-2"]
        assert prom2_statuses == ["ok", "failed", "failed"]
        assert set(spine.rolled_back) == set(spine.applied)
        assert (managed_root / "p2" / "prometheus.yml").is_file()
        audits = [entry for entry in await rt.db.list_audit() if entry.action == "planner.rollback-run"]
        assert audits and audits[-1].outcome == "error:rollback_failed" and "prometheus-2" in audits[-1].summary
    finally:
        await rt.stop()


async def test_promtool_rejection_blocks_only_drafts_that_edit_prometheus(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rt, topo, planner = await _live_planner(tmp_path, _StubDriver("gateway", "unifi_switch", "linux_host"))
    try:
        monkeypatch.setattr(shutil, "which", lambda _name: "/opt/bin/promtool")
        planner._base_driver_ctx = dataclasses.replace(planner._base_driver_ctx, cmd=_Runner(fail={"promtool": 1}))
        await _stage(topo, "spine", _e1_spine_draft(topo.committed))
        spine_plan = await planner.simulate(SimulateInput(draft_id="spine"))
        assert "PROMETHEUS_PROMTOOL_FAILED" in _codes(spine_plan, "warning")
        assert not spine_plan.blocked, spine_plan.diagnostics

        await _stage(topo, "edit", _replace_node(topo.committed, _prometheus(scrape_interval_s=15)))
        edit_plan = await planner.simulate(SimulateInput(draft_id="edit"))
        assert "PROMETHEUS_PROMTOOL_FAILED" in _codes(edit_plan, "error")
        assert edit_plan.blocked
    finally:
        await rt.stop()


class _ContextRecordingDriver(_StubDriver):
    """In-memory stub driver that records the DriverContext passed to observe and apply_step."""

    def __init__(self, *kinds: NodeKind) -> None:
        super().__init__(*kinds)
        self.observe_ctxs: list[DriverContext] = []
        self.apply_ctxs: list[DriverContext] = []

    async def observe(self, node: FleetNode, _graph: TopologyGraph, ctx: DriverContext) -> Any:
        from homelab_fleet.drivers.base import NodeObservation

        self.observe_ctxs.append(ctx)
        return NodeObservation(node_id=node.id, status="online", observed_at=1.0, detail="recorded")

    async def apply_step(
        self, step: PlanStep, before: TopologyGraph, after: TopologyGraph, ctx: DriverContext
    ) -> StepOutcome:
        self.apply_ctxs.append(ctx)
        return await super().apply_step(step, before, after, ctx)


async def test_inventory_and_planner_agree_on_local_host_when_driver_context_and_config_conflict(
    tmp_path: Path,
) -> None:
    """Conflicting DriverContext and InventoryConfig local_host_node_id resolve identically for probe and apply."""
    prom_recorder = _ContextRecordingDriver("prometheus_server")
    spine = _StubDriver("gateway", "unifi_switch", "linux_host")
    base_ctx = DriverContext(cmd=_Runner(), local_host_node_id="host-b", observed_hostname="host-a")
    rt = build_runtime(
        DataPaths(tmp_path / "data"),
        driver_registry=LiveDriverRegistry((spine, prom_recorder)),
        driver_context=base_ctx,
    )
    await rt.start()
    try:
        topo = rt.services["topology"]
        inventory = rt.services["inventory"]
        planner = rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(inventory, InventoryService)
        assert isinstance(planner, PlannerService)
        await topo.commit_direct(expected_revision=topo.committed.revision, next_graph=_graph(), label="seed")
        await inventory.update_config(InventoryConfig(local_host_node_id="host-a"))
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))

        # Both services resolve the conflicting inputs identically (InventoryConfig wins over DriverContext).
        await inventory.probe_fleet(NoInput())
        assert prom_recorder.observe_ctxs
        probe_ctx = prom_recorder.observe_ctxs[-1]

        await _stage(topo, "bump", _replace_node(topo.committed, _prometheus(retention_days=30)))
        assert (await _approved_apply(planner, "bump")).status == "completed"
        assert prom_recorder.apply_ctxs
        apply_ctx = prom_recorder.apply_ctxs[-1]

        assert probe_ctx.local_host_node_id == apply_ctx.local_host_node_id == "host-a"
        assert probe_ctx.observed_hostname == apply_ctx.observed_hostname == "host-a"

        # Runtime config switch updates both probes and apply together while still conflicting with DriverContext.
        await inventory.update_config(InventoryConfig(local_host_node_id="host-c"))
        await inventory.probe_fleet(NoInput())
        switched_probe_ctx = prom_recorder.observe_ctxs[-1]
        switched_apply_ctx = await planner._build_driver_context()
        assert switched_probe_ctx.local_host_node_id == switched_apply_ctx.local_host_node_id == "host-c"

        # When DriverContext.observed_hostname is unset, probes also inherit the observed local hostname.
        from homelab_fleet.drivers.base import NodeObservation

        inventory._driver_ctx = dataclasses.replace(inventory._driver_ctx, observed_hostname=None)
        planner._base_driver_ctx = dataclasses.replace(planner._base_driver_ctx, observed_hostname=None)
        synthetic_obs = NodeObservation(
            node_id="host-c",
            status="online",
            observed_at=1.0,
            metrics={"hostname": "host-c.home.arpa"},
        )
        inventory.set_state(inventory.state.model_copy(update={"local_observation": synthetic_obs}))
        await inventory.probe_fleet(NoInput())
        inherited_probe_ctx = prom_recorder.observe_ctxs[-1]
        inherited_apply_ctx = await planner._build_driver_context()
        assert inherited_probe_ctx.observed_hostname == inherited_apply_ctx.observed_hostname == "host-c.home.arpa"

        # scan() and _sample_once() also forward the freshly observed local hostname to live probes.
        await inventory.update_config(InventoryConfig(local_host_node_id="host-c", enable_remote_probes=True))
        with pytest.MonkeyPatch.context() as mp:
            from homelab_fleet.services import inventory as inventory_module

            fresh_hostname = "fresh-scan.home.arpa"
            mp.setattr(
                inventory_module,
                "observe_local_host",
                lambda node_id: NodeObservation(
                    node_id=node_id,
                    status="online",
                    observed_at=2.0,
                    metrics={"hostname": fresh_hostname},
                ),
            )
            await inventory.scan(NoInput())
            assert prom_recorder.observe_ctxs[-1].observed_hostname == "fresh-scan.home.arpa"

            fresh_hostname = "fresh-sample.home.arpa"
            inventory._last_node_poll.clear()
            await inventory._sample_once()
            assert prom_recorder.observe_ctxs[-1].observed_hostname == "fresh-sample.home.arpa"

        # Without an attached InventoryService, PlannerService falls back to DriverContext.local_host_node_id.
        standalone_planner = PlannerService(
            rt,
            topo,
            inventory=None,
            driver_context=DriverContext(local_host_node_id="host-b", observed_hostname="host-b"),
        )
        assert (await standalone_planner._build_driver_context()).local_host_node_id == "host-b"
    finally:
        await rt.stop()


@pytest.mark.parametrize("bind_host", ["127.0.0.1", "::1", "127.0.0.2", "::ffff:127.0.0.1"])
@pytest.mark.parametrize("observed_hostname", ["other-host", "host-b.home.arpa", None, "", "   "])
async def test_loopback_prometheus_reports_unknown_when_observed_hostname_does_not_match(
    bind_host: str,
    observed_hostname: str | None,
) -> None:
    """Loopback Prometheus refuses to probe loopback when observed_hostname fails to match host_node_id."""
    graph = _replace_node(_graph(), _prometheus(bind_host=bind_host))
    node = graph.node_map()["prometheus-1"]
    driver = PrometheusDriver()
    requests: list[str] = []

    def fail_if_called(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        return httpx.Response(200)

    ctx = _driver_ctx(
        _Runner(),
        local_host_node_id="host-a",
        observed_hostname=observed_hostname,
        http_client_factory=lambda t, v: httpx.AsyncClient(transport=httpx.MockTransport(fail_if_called)),
    )
    assert prometheus_probe_url(node, graph, ctx) is None
    obs = await driver.observe(node, graph, ctx)
    assert obs.status == "unknown"
    assert "observed host" in obs.detail
    assert requests == []


async def test_wildcard_and_inventory_probe_require_matching_observed_hostname(tmp_path: Path) -> None:
    """Wildcard binds avoid loopback on hostname mismatch, and InventoryService probes fail closed end to end."""
    graph = _graph()
    mismatch_ctx = _driver_ctx(_Runner(), local_host_node_id="host-a", observed_hostname="other-host")
    for wildcard_bind in ("0.0.0.0", "::", "::ffff:0.0.0.0"):
        wildcard = _prometheus(bind_host=wildcard_bind)
        assert prometheus_probe_url(wildcard, graph, mismatch_ctx) == "http://192.0.2.10:9090"

    # An unverified wildcard bind whose host management_ip is itself loopback or unspecified never probes loopback.
    for bad_mgmt_ip in ("127.0.0.1", "0.0.0.0"):
        bad_host_graph = _replace_node(graph, _host("host-a", bad_mgmt_ip))
        assert prometheus_probe_url(_prometheus(bind_host="0.0.0.0"), bad_host_graph, mismatch_ctx) is None

    ghost_wildcard = _prometheus(bind_host="::", host_node_id="ghost-host")
    ghost_ctx = _driver_ctx(_Runner(), local_host_node_id="ghost-host")
    assert prometheus_probe_url(ghost_wildcard, graph, ghost_ctx) is None
    ghost_obs = await PrometheusDriver().observe(ghost_wildcard, graph, ghost_ctx)
    assert ghost_obs.status == "unknown" and "no reachable management IP" in ghost_obs.detail

    # Shared helper edge cases: empty/None fallbacks and fail-closed explicit blank observed_hostname.
    from homelab_fleet.drivers.base import NodeObservation

    assert resolve_local_host_node_id(None, DriverContext()) is None
    assert resolve_local_host_node_id("   ", DriverContext(local_host_node_id="host-b")) == "host-b"
    assert resolve_observed_hostname(None, DriverContext()) is None
    obs_with_host = NodeObservation(node_id="host-a", status="online", observed_at=1.0, metrics={"hostname": "host-a"})
    assert resolve_observed_hostname(obs_with_host, DriverContext(observed_hostname="  ")) is None
    obs_blank = NodeObservation(node_id="host-a", status="online", observed_at=1.0, metrics={"hostname": "  "})
    assert resolve_observed_hostname(obs_blank, DriverContext()) is None

    # End-to-end through InventoryService.probe_fleet: conflicting DriverContext + mismatched hostname never probes.
    requests: list[str] = []

    def counting_prom(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        if request.url.path == "/-/ready":
            return httpx.Response(200, text="Prometheus Server is Ready.\n")
        if request.url.path == "/api/v1/targets":
            return httpx.Response(200, json={"status": "success", "data": {"activeTargets": []}})
        return httpx.Response(404)

    ctx = DriverContext(
        cmd=_Runner(),
        local_host_node_id="host-b",
        observed_hostname="wrong-host",
        http_client_factory=lambda t, v: httpx.AsyncClient(transport=httpx.MockTransport(counting_prom)),
    )
    rt = build_runtime(
        DataPaths(tmp_path / "data"),
        driver_registry=LiveDriverRegistry((PrometheusDriver(),)),
        driver_context=ctx,
    )
    await rt.start()
    try:
        topo = rt.services["topology"]
        inventory = rt.services["inventory"]
        assert isinstance(topo, TopologyService) and isinstance(inventory, InventoryService)
        await topo.commit_direct(expected_revision=topo.committed.revision, next_graph=graph, label="seed")
        await inventory.update_config(InventoryConfig(local_host_node_id="host-a"))

        state = await inventory.probe_fleet(NoInput())
        assert state.node_observations["prometheus-1"].status == "unknown"
        assert requests == []

        # Once the observed hostname matches host-a, probe_fleet probes loopback even with conflicting DriverContext.
        inventory._driver_ctx = dataclasses.replace(inventory._driver_ctx, observed_hostname="host-a.home.arpa")
        state = await inventory.probe_fleet(NoInput())
        assert state.node_observations["prometheus-1"].status == "online"
        assert any(url.startswith("http://127.0.0.1:9090/") for url in requests)
    finally:
        await rt.stop()
