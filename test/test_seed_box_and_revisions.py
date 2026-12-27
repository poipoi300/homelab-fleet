"""Issue #14: .internal seed topology, SillyTavern on brain-1, seed corrections, and deployed-SHA reporting."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from homelab_fleet.core.paths import DataPaths
from homelab_fleet.core.service import NoInput
from homelab_fleet.domain.planner import build_plan
from homelab_fleet.domain.revisions import (
    DeployedRevisionRecord,
    DeployedRevisionsDocument,
    evaluate_deployed_revision,
    match_deployed_revisions,
    shas_match,
    validate_git_sha,
    validate_utc_timestamp,
)
from homelab_fleet.domain.seed import (
    build_seed_corrections_graph,
    default_mixins,
    default_profiles,
    default_topology,
)
from homelab_fleet.domain.topology import (
    AppServiceConfig,
    DnsRecordEdgeData,
    DockerStackConfig,
    Draft,
    FleetNode,
    HostsWorkloadEdgeData,
    HttpUpstreamEdgeData,
    PiholeDnsConfig,
    TopologyEdge,
    TopologyGraph,
    effective_compose_service,
)
from homelab_fleet.drivers.brain import AppServiceDriver
from homelab_fleet.drivers.pihole import desired_dns_records
from homelab_fleet.drivers.protocol import DriverContext, LiveDriverRegistry
from homelab_fleet.drivers.revisions import load_deployed_revisions
from homelab_fleet.server import build_runtime
from homelab_fleet.services.dashboard import DashboardService
from homelab_fleet.services.inventory import InventoryConfig, InventoryService
from homelab_fleet.services.planner import PlannerService
from homelab_fleet.services.topology import (
    CreateDraftInput,
    StageSeedCorrectionsInput,
    TopologyService,
    UpsertNodeInput,
)

SHA_A = "1111111aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
SHA_B = "2222222bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
SHA_C = "3333333ccccccccccccccccccccccccccccccccc"


def _mock_http_factory(status_code: int | None) -> httpx.AsyncClient:
    def _handler(request: httpx.Request) -> httpx.Response:
        if status_code is None:
            raise httpx.ConnectError("connection refused", request=request)
        return httpx.Response(status_code, text="ok" if status_code < 400 else "err")

    return httpx.AsyncClient(transport=httpx.MockTransport(_handler))


def test_fresh_seed_models_box_dns_brain_docker_and_sillytavern() -> None:
    graph = default_topology()
    nodes = graph.node_map()
    edges = graph.edge_map()

    pihole = nodes["pihole-1"]
    assert isinstance(pihole.config, PiholeDnsConfig)
    assert pihole.config.local_domain == "box"

    brain_docker = nodes["brain-docker"]
    assert isinstance(brain_docker.config, DockerStackConfig)
    assert brain_docker.config.compose_path == "/srv/homelab/docker-compose.yml"

    silly = nodes["sillytavern-app"]
    assert isinstance(silly.config, AppServiceConfig)
    assert silly.config.host_node_id == "brain-1"
    assert silly.config.runtime == "docker"
    assert silly.config.bind_host == "0.0.0.0"
    assert silly.config.port == 8000
    assert silly.config.launch_url == "http://sillytavern.internal"
    assert silly.config.lifecycle_policy == "desired_state"
    assert silly.config.service_contract_id is None
    assert silly.config.compose_service == "sillytavern"
    assert silly.tags == ["ai", "docker"]

    assert "host-pc-sillytavern" not in edges
    host_edge = edges["host-brain-sillytavern"]
    assert host_edge.source_node == "brain-1"
    assert host_edge.target_node == "sillytavern-app"
    assert isinstance(host_edge.data, HostsWorkloadEdgeData)
    assert host_edge.data.isolation == "docker"

    http_edge = edges["http-sillytavern"]
    assert http_edge.source_node == "caddy-1"
    assert http_edge.target_node == "sillytavern-app"
    assert isinstance(http_edge.data, HttpUpstreamEdgeData)
    assert http_edge.data.hostname == "sillytavern.internal"
    assert http_edge.data.entrypoint == "lan_http"
    assert http_edge.data.upstream_port == 8000
    assert http_edge.data.auth_required is False

    for edge_id, fqdn in (
        ("dns-sillytavern", "sillytavern.internal"),
        ("dns-tavern", "tavern.internal"),
        ("dns-fleet", "fleet.internal"),
    ):
        dns_edge = edges[edge_id]
        assert dns_edge.source_node == "pihole-1"
        assert dns_edge.target_node == "caddy-1"
        assert isinstance(dns_edge.data, DnsRecordEdgeData)
        assert dns_edge.data.fqdn == fqdn
        assert dns_edge.data.record_type == "CNAME"
        assert dns_edge.data.target_host == "brain-1.home.arpa"
        assert dns_edge.data.target_ip is None

    _hosts, cnames = desired_dns_records(pihole, graph)
    assert set(cnames) >= {
        "sillytavern.internal,brain-1.home.arpa",
        "tavern.internal,brain-1.home.arpa",
        "fleet.internal,brain-1.home.arpa",
    }

    noop_plan = build_plan(
        graph,
        Draft(draft_id="noop", title="Noop", base_revision=1, created_at=1.0, graph=graph),
        profiles=default_profiles(),
        mixins=default_mixins(),
        now=1.0,
    )
    assert noop_plan.blocked is False
    assert noop_plan.diagnostics == []

    rechecked, changes = build_seed_corrections_graph(graph)
    assert changes == []
    assert rechecked == graph


@pytest.mark.parametrize("shape", ["pre_m24", "mid_m24", "m24_contract"])
def test_seed_corrections_migrates_legacy_shapes_and_is_idempotent(shape: str) -> None:
    seed = default_topology()
    legacy_st_updates: dict[str, object] = {
        "host_node_id": "workstation-1",
        "compose_service": None,
    }
    if shape == "pre_m24":
        legacy_st_updates.update(
            {
                "runtime": "external",
                "bind_host": "0.0.0.0",
                "launch_url": "http://192.168.2.50:8000",
                "lifecycle_policy": "desired_state",
                "service_contract_id": None,
            }
        )
    elif shape == "mid_m24":
        legacy_st_updates.update(
            {
                "runtime": "external",
                "bind_host": "127.0.0.1",
                "launch_url": "http://127.0.0.1:8000",
                "lifecycle_policy": "desired_state",
                "service_contract_id": None,
            }
        )
    else:
        legacy_st_updates.update(
            {
                "runtime": "systemd",
                "bind_host": "127.0.0.1",
                "launch_url": "http://127.0.0.1:8000",
                "lifecycle_policy": "on_demand",
                "service_contract_id": "sillytavern",
            }
        )

    legacy_nodes: list[FleetNode] = []
    for node in seed.nodes:
        if node.id == "pihole-1" and isinstance(node.config, PiholeDnsConfig):
            legacy_nodes.append(
                node.model_copy(update={"config": node.config.model_copy(update={"local_domain": "home.arpa"})})
            )
        elif node.id == "brain-docker" and isinstance(node.config, DockerStackConfig):
            legacy_nodes.append(
                node.model_copy(
                    update={
                        "config": node.config.model_copy(update={"compose_path": "/opt/homelab/docker-compose.yml"})
                    }
                )
            )
        elif node.id == "sillytavern-app" and isinstance(node.config, AppServiceConfig):
            legacy_nodes.append(
                node.model_copy(
                    update={
                        "tags": ["ai", "workstation", "custom-keep"],
                        "config": node.config.model_copy(update=legacy_st_updates),
                    }
                )
            )
        else:
            legacy_nodes.append(node)

    drop_ids = {"host-brain-sillytavern", "http-sillytavern", "dns-sillytavern", "dns-tavern", "dns-fleet"}
    legacy_edges = [edge for edge in seed.edges if edge.id not in drop_ids] + [
        TopologyEdge(
            id="custom-host-ws-st" if shape == "mid_m24" else "host-pc-sillytavern",
            source_node="workstation-1",
            source_socket="workloads",
            target_node="sillytavern-app",
            target_socket="hosted-on",
            data=HostsWorkloadEdgeData(isolation="native"),
        ),
    ]
    if shape == "pre_m24":
        legacy_edges.extend(
            [
                TopologyEdge(
                    id="http-sillytavern",
                    source_node="caddy-1",
                    source_socket="upstreams",
                    target_node="sillytavern-app",
                    target_socket="http-in",
                    data=HttpUpstreamEdgeData(hostname="tavern.home.arpa", upstream_port=8000, auth_required=True),
                ),
                TopologyEdge(
                    id="dns-tavern",
                    source_node="pihole-1",
                    source_socket="records",
                    target_node="caddy-1",
                    target_socket="dns-target",
                    data=DnsRecordEdgeData(fqdn="tavern.home.arpa", record_type="A", target_ip="192.168.2.2"),
                ),
            ]
        )

    legacy = TopologyGraph(racks=seed.racks, nodes=legacy_nodes, edges=legacy_edges)
    migrated, changes = build_seed_corrections_graph(legacy)
    assert changes

    pihole_after = migrated.node_map()["pihole-1"].config
    assert isinstance(pihole_after, PiholeDnsConfig) and pihole_after.local_domain == "box"

    docker_after = migrated.node_map()["brain-docker"].config
    assert isinstance(docker_after, DockerStackConfig)
    assert docker_after.compose_path == "/srv/homelab/docker-compose.yml"

    st_after = migrated.node_map()["sillytavern-app"]
    assert isinstance(st_after.config, AppServiceConfig)
    assert st_after.config.host_node_id == "brain-1"
    assert st_after.config.runtime == "docker"
    assert st_after.config.launch_url == "http://sillytavern.internal"
    assert st_after.config.compose_service == "sillytavern"
    assert st_after.config.service_contract_id is None
    assert "custom-keep" in st_after.tags and "docker" in st_after.tags and "workstation" not in st_after.tags

    edge_map = migrated.edge_map()
    assert "host-brain-sillytavern" in edge_map
    assert "host-pc-sillytavern" not in edge_map
    assert "custom-host-ws-st" not in edge_map
    assert isinstance(edge_map["http-sillytavern"].data, HttpUpstreamEdgeData)
    assert edge_map["http-sillytavern"].data.hostname == "sillytavern.internal"
    assert edge_map["http-sillytavern"].data.entrypoint == "lan_http"
    for edge_id, fqdn in (
        ("dns-sillytavern", "sillytavern.internal"),
        ("dns-tavern", "tavern.internal"),
        ("dns-fleet", "fleet.internal"),
    ):
        dns_data = edge_map[edge_id].data
        assert isinstance(dns_data, DnsRecordEdgeData)
        assert dns_data.fqdn == fqdn
        assert dns_data.record_type == "CNAME"
        assert dns_data.target_host == "brain-1.home.arpa"

    # Second pass is strictly idempotent.
    second, second_changes = build_seed_corrections_graph(migrated)
    assert second_changes == []
    assert second == migrated

    # Migrated draft passes preflight cleanly without blocking errors.
    plan = build_plan(
        legacy,
        Draft(draft_id="seed-corr", title="Seed corr", base_revision=1, created_at=1.0, graph=migrated),
        profiles=default_profiles(),
        mixins=default_mixins(),
        now=1.0,
    )
    assert plan.blocked is False


def test_seed_corrections_preserves_pinned_workstation_contract_and_custom_overrides_without_looping() -> None:
    seed = default_topology()
    pinned_nodes: list[FleetNode] = []
    for node in seed.nodes:
        if node.id == "pihole-1" and isinstance(node.config, PiholeDnsConfig):
            pinned_nodes.append(
                node.model_copy(update={"config": node.config.model_copy(update={"local_domain": "home.arpa"})})
            )
        elif node.id == "brain-docker" and isinstance(node.config, DockerStackConfig):
            pinned_nodes.append(
                node.model_copy(
                    update={"config": node.config.model_copy(update={"compose_path": "/custom/docker-compose.yml"})}
                )
            )
        elif node.id == "sillytavern-app" and isinstance(node.config, AppServiceConfig):
            pinned_nodes.append(
                node.model_copy(
                    update={
                        "config": node.config.model_copy(
                            update={
                                "host_node_id": "workstation-1",
                                "runtime": "systemd",
                                "bind_host": "127.0.0.1",
                                "launch_url": "http://127.0.0.1:8000",
                                "lifecycle_policy": "on_demand",
                                "service_contract_id": "sillytavern",
                                "descriptor_sha256": "a" * 64,
                                "compose_service": None,
                            }
                        )
                    }
                )
            )
        else:
            pinned_nodes.append(node)

    drop_ids = {"host-brain-sillytavern", "http-sillytavern", "dns-sillytavern", "dns-tavern", "dns-fleet"}
    pinned_edges = [edge for edge in seed.edges if edge.id not in drop_ids] + [
        TopologyEdge(
            id="host-pc-sillytavern",
            source_node="workstation-1",
            source_socket="workloads",
            target_node="sillytavern-app",
            target_socket="hosted-on",
            data=HostsWorkloadEdgeData(isolation="native"),
        ),
        TopologyEdge(
            id="http-sillytavern",
            source_node="caddy-1",
            source_socket="upstreams",
            target_node="sillytavern-app",
            target_socket="http-in",
            data=HttpUpstreamEdgeData(hostname="tavern.home.arpa", upstream_port=8000, auth_required=True),
        ),
        TopologyEdge(
            id="dns-tavern",
            source_node="pihole-1",
            source_socket="records",
            target_node="caddy-1",
            target_socket="dns-target",
            data=DnsRecordEdgeData(fqdn="tavern.home.arpa", record_type="A", target_ip="192.168.2.2"),
        ),
    ]

    graph = TopologyGraph(racks=seed.racks, nodes=pinned_nodes, edges=pinned_edges)
    first, first_changes = build_seed_corrections_graph(graph)
    assert any("pihole-1.local_domain -> box" in c for c in first_changes)
    assert any("dns-fleet" in c for c in first_changes)
    # Pinned workstation SillyTavern and custom brain-docker compose_path are preserved verbatim.
    st_after = first.node_map()["sillytavern-app"]
    assert isinstance(st_after.config, AppServiceConfig)
    assert st_after.config.host_node_id == "workstation-1"
    assert st_after.config.descriptor_sha256 == "a" * 64
    bd_after = first.node_map()["brain-docker"]
    assert isinstance(bd_after.config, DockerStackConfig)
    assert bd_after.config.compose_path == "/custom/docker-compose.yml"
    assert "http-sillytavern" not in first.edge_map()
    assert "dns-tavern" not in first.edge_map()
    assert "dns-sillytavern" not in first.edge_map()
    assert "dns-fleet" in first.edge_map()

    # Running again must yield zero changes (no delete/re-add loop on dns-tavern!).
    second, second_changes = build_seed_corrections_graph(first)
    assert second_changes == []
    assert second == first


def test_compose_service_validation_backward_compat_and_runtime_binding() -> None:
    with pytest.raises(ValidationError, match="compose_service"):
        AppServiceConfig(
            host_node_id="brain-1",
            runtime="docker",
            port=8081,
            launch_url="http://app.internal",
            compose_service="--evil-flag",
        )
    with pytest.raises(ValidationError, match="compose_service"):
        AppServiceConfig.model_validate(
            {
                "host_node_id": "brain-1",
                "runtime": "docker",
                "port": 8081,
                "launch_url": "http://app.internal",
                "compose_service": 123,
            }
        )

    blank_cfg = AppServiceConfig(
        host_node_id="brain-1",
        runtime="docker",
        port=8081,
        launch_url="http://app.internal",
        compose_service="   ",
    )
    assert blank_cfg.compose_service is None

    # Persisted pre-#14 node with overrides["compose_service"] and config.compose_service=None must not fail preflight.
    seed = default_topology()
    bw = seed.node_map()["bitwarden-app"]
    assert isinstance(bw.config, AppServiceConfig)
    legacy_bw = bw.model_copy(
        update={
            "overrides": {"compose_file": "/srv/homelab/docker-compose.yml", "compose_service": "vaultwarden"},
        }
    )
    assert effective_compose_service(legacy_bw) == "vaultwarden"
    assert PlannerService._has_runtime_binding(legacy_bw) is True
    assert effective_compose_service(bw.model_copy(update={"overrides": {"compose_service": "--bad"}})) is None

    legacy_graph = seed.model_copy(update={"nodes": [legacy_bw if n.id == "bitwarden-app" else n for n in seed.nodes]})
    plan = build_plan(
        legacy_graph,
        Draft(draft_id="compat", title="Compat", base_revision=1, created_at=1.0, graph=legacy_graph),
        profiles=default_profiles(),
        mixins=default_mixins(),
        now=1.0,
    )
    assert not any(diag.code == "PROFILE_CONFIG_MISMATCH" for diag in plan.diagnostics)

    # Config-level compose_service also satisfies PlannerService._has_runtime_binding and triggers high risk on create.
    typed_docker_node = FleetNode(
        id="typed-docker-app",
        label="Typed Docker App",
        config=AppServiceConfig(
            host_node_id="brain-1",
            runtime="docker",
            port=8091,
            launch_url="http://typed.internal",
            compose_service="typed-svc",
        ),
        overrides={"compose_file": "/srv/homelab/docker-compose.yml"},
    )
    assert PlannerService._has_runtime_binding(typed_docker_node) is True
    assert effective_compose_service(typed_docker_node) == "typed-svc"

    created_graph = seed.model_copy(
        update={
            "nodes": [*seed.nodes, typed_docker_node],
            "edges": [
                *seed.edges,
                TopologyEdge(
                    id="host-brain-typed",
                    source_node="brain-1",
                    source_socket="workloads",
                    target_node="typed-docker-app",
                    target_socket="hosted-on",
                    data=HostsWorkloadEdgeData(isolation="docker"),
                ),
            ],
        }
    )
    create_plan = build_plan(
        seed,
        Draft(draft_id="add-typed", title="Add typed docker", base_revision=1, created_at=1.0, graph=created_graph),
        profiles=default_profiles(),
        mixins=default_mixins(),
        now=1.0,
    )
    typed_step = next(step for step in create_plan.all_steps() if step.node_id == "typed-docker-app")
    assert typed_step.risk == "high"


def test_deployed_revision_domain_validation_lag_and_matching() -> None:
    assert validate_git_sha("ABCDEF1") == "abcdef1"
    assert shas_match(SHA_A, "1111111") is True
    assert shas_match(SHA_A, SHA_B) is False
    assert shas_match(SHA_A, "") is False
    assert shas_match("not-hex!", SHA_A) is False

    assert validate_utc_timestamp("2026-12-16T12:00:00Z") == 1797422400.0
    assert validate_utc_timestamp("2026-12-16T14:00:00+02:00") == 1797422400.0
    assert validate_utc_timestamp(1797422400) == 1797422400.0
    bad_timestamps: tuple[object, ...] = (
        True,
        False,
        -1,
        10**400,
        float("nan"),
        float("inf"),
        1e15,
        "2026-12-16T12:00:00",
        "9999-12-31T23:59:59-05:00",
        "0001-01-01T00:00:00+05:00",
        "",
        "not-a-date",
        [],
    )
    for bad_ts in bad_timestamps:
        with pytest.raises(ValueError):
            validate_utc_timestamp(bad_ts)

    # Current (matching full/short SHA clamps contradictory commits_behind to 0)
    rec_current = DeployedRevisionRecord.model_validate(
        {
            "compose_service": "sillytavern",
            "deployed_sha": SHA_A.upper(),
            "upstream_sha": SHA_A[:12],
            "commits_behind": 2,
            "built_at": "2026-12-16T11:58:00Z",
            "branch": "main",
            "repo": "SillyTavern/SillyTavern",
        }
    )
    sum_current = evaluate_deployed_revision(rec_current, node_id="sillytavern-app")
    assert sum_current.status == "current"
    assert sum_current.commits_behind == 0

    # Stale via upstream_sha mismatch
    rec_stale = DeployedRevisionRecord(
        compose_service="sillytavern",
        deployed_sha=SHA_A,
        upstream_sha=SHA_B,
        commits_behind=3,
        built_at=1797422280.0,
        branch="main",
        last_build_ok=False,
    )
    sum_stale = evaluate_deployed_revision(rec_stale, node_id="sillytavern-app")
    assert sum_stale.status == "stale"
    assert sum_stale.target_sha == SHA_B
    assert sum_stale.commits_behind == 3
    assert sum_stale.last_build_ok is False

    # No target SHA: commits_behind > 0 -> stale; commits_behind == 0 -> current; neither -> recorded.
    rec_lag_only = DeployedRevisionRecord(
        compose_service="sillytavern", deployed_sha=SHA_A, built_at=1797422280.0, commits_behind=1
    )
    assert evaluate_deployed_revision(rec_lag_only).status == "stale"
    rec_zero_only = DeployedRevisionRecord(
        compose_service="sillytavern", deployed_sha=SHA_A, built_at=1797422280.0, commits_behind=0
    )
    assert evaluate_deployed_revision(rec_zero_only).status == "current"
    rec_recorded = DeployedRevisionRecord(compose_service="sillytavern", deployed_sha=SHA_A, built_at=1797422280.0)
    assert evaluate_deployed_revision(rec_recorded).status == "recorded"

    # Rejects URL repo, bool schema_version, bool commits_behind, duplicate trimmed keys, and secret-bearing mismatch.
    with pytest.raises(ValidationError):
        DeployedRevisionRecord(
            compose_service="sillytavern",
            deployed_sha=SHA_A,
            built_at=1797422280.0,
            repo="https://github.com/org/repo",
        )
    with pytest.raises(ValidationError):
        DeployedRevisionsDocument.model_validate({"schema_version": True, "services": {}})
    with pytest.raises(ValidationError):
        DeployedRevisionRecord.model_validate(
            {"compose_service": "sillytavern", "deployed_sha": SHA_A, "built_at": 1797422280.0, "commits_behind": True}
        )
    with pytest.raises(ValidationError, match="duplicate compose service entry"):
        DeployedRevisionsDocument.model_validate(
            {
                "schema_version": 1,
                "services": {
                    "sillytavern": {"deployed_sha": SHA_A, "built_at": 1797422280.0},
                    " sillytavern ": {"deployed_sha": SHA_B, "built_at": 1797422280.0},
                },
            }
        )
    secret_declared = "ghp_1234567890abcdef1234567890abcdef"
    with pytest.raises(ValidationError, match="does not match map key") as mismatch_exc:
        DeployedRevisionsDocument.model_validate(
            {
                "schema_version": 1,
                "services": {
                    "sillytavern": {
                        "compose_service": secret_declared,
                        "deployed_sha": SHA_A,
                        "built_at": 1797422280.0,
                    }
                },
            }
        )
    assert secret_declared not in str(mismatch_exc.value.errors(include_url=False, include_input=False))

    # Matching: unique compose_service matches live docker node, planned duplicate ignored, duplicate claims cleared.
    seed = default_topology()
    planned_dup = FleetNode(
        id="sillytavern-planned",
        label="Planned ST",
        lifecycle="planned",
        config=AppServiceConfig(
            host_node_id="brain-1",
            runtime="docker",
            port=8001,
            launch_url="http://sillytavern-next.internal",
            compose_service="sillytavern",
        ),
    )
    other_host_docker = FleetNode(
        id="workstation-docker-app",
        label="Workstation Docker App",
        lifecycle="live",
        config=AppServiceConfig(
            host_node_id="workstation-1",
            runtime="docker",
            port=8002,
            launch_url="http://ws-app.internal",
            compose_service="ws-app",
        ),
    )
    graph = seed.model_copy(update={"nodes": [*seed.nodes, planned_dup, other_host_docker]})
    doc = DeployedRevisionsDocument.model_validate(
        {
            "schema_version": 1,
            "host_node_id": "brain-1",
            "services": {
                "sillytavern": {
                    "deployed_sha": SHA_A,
                    "upstream_sha": SHA_B,
                    "commits_behind": 1,
                    "built_at": "2026-12-16T11:58:00Z",
                },
                "homelab-fleet": {
                    "deployed_sha": SHA_C,
                    "built_at": "2026-12-16T11:59:00Z",
                },
                # Explicit node_id pointing to planned, non-docker, or other-host nodes must stay unmatched.
                "planned-target": {
                    "node_id": "sillytavern-planned",
                    "deployed_sha": SHA_A,
                    "built_at": 1797422280.0,
                },
                "non-docker-target": {
                    "node_id": "forge-dashboard-app",
                    "deployed_sha": SHA_A,
                    "built_at": 1797422280.0,
                },
                "other-host-target": {
                    "node_id": "workstation-docker-app",
                    "deployed_sha": SHA_A,
                    "built_at": 1797422280.0,
                },
            },
        }
    )
    matched = match_deployed_revisions(doc, graph)
    by_svc = {item.compose_service: item for item in matched}
    assert by_svc["sillytavern"].node_id == "sillytavern-app"
    assert by_svc["sillytavern"].status == "stale"
    assert by_svc["homelab-fleet"].node_id is None
    assert by_svc["homelab-fleet"].status == "recorded"
    assert by_svc["planned-target"].node_id is None
    assert by_svc["non-docker-target"].node_id is None
    assert by_svc["other-host-target"].node_id is None

    # Two entries claiming the same node_id become ambiguous (both unmatched rather than silent overwrite).
    dup_doc = DeployedRevisionsDocument.model_validate(
        {
            "schema_version": 1,
            "host_node_id": "brain-1",
            "services": {
                "sillytavern": {"deployed_sha": SHA_A, "built_at": 1797422280.0},
                "sillytavern-alt": {"node_id": "sillytavern-app", "deployed_sha": SHA_B, "built_at": 1797422280.0},
            },
        }
    )
    dup_matched = match_deployed_revisions(dup_doc, graph)
    assert all(item.node_id is None for item in dup_matched)


def test_load_deployed_revisions_security_and_edge_cases(tmp_path: Path) -> None:
    missing_warnings: list[str] = []
    assert load_deployed_revisions(tmp_path / "missing.json", warnings=missing_warnings) is None
    assert len(missing_warnings) == 1 and str(tmp_path) not in missing_warnings[0]

    # Valid file loads cleanly.
    good = tmp_path / "deployed-revisions.json"
    good.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "host_node_id": "brain-1",
                "generated_at": "2026-12-16T12:00:00Z",
                "services": {
                    "sillytavern": {
                        "deployed_sha": SHA_A,
                        "upstream_sha": SHA_B,
                        "built_at": "2026-12-16T11:58:00Z",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    good.chmod(0o644)
    warnings: list[str] = []
    doc = load_deployed_revisions(good, warnings=warnings)
    assert doc is not None and warnings == []
    assert doc.services["sillytavern"].deployed_sha == SHA_A

    # Symlink rejected.
    link = tmp_path / "link.json"
    try:
        link.symlink_to(good)
    except OSError:
        link = None  # type: ignore[assignment]
    if link is not None:
        sym_warnings: list[str] = []
        assert load_deployed_revisions(link, warnings=sym_warnings) is None
        assert any("symlink" in w for w in sym_warnings)

    # Directory (non-regular) rejected.
    dir_warnings: list[str] = []
    assert load_deployed_revisions(tmp_path, warnings=dir_warnings) is None
    assert dir_warnings

    # World-writable file rejected on POSIX.
    if os.name == "posix":
        ww = tmp_path / "ww.json"
        ww.write_text(good.read_text(encoding="utf-8"), encoding="utf-8")
        ww.chmod(0o666)
        ww_warnings: list[str] = []
        assert load_deployed_revisions(ww, warnings=ww_warnings) is None
        assert any("world-writable" in w for w in ww_warnings)

    # Oversized file rejected.
    big = tmp_path / "big.json"
    big.write_bytes(b"{" + b" " * (260 * 1024) + b"}")
    big.chmod(0o644)
    big_warnings: list[str] = []
    assert load_deployed_revisions(big, warnings=big_warnings) is None
    assert any("oversized" in w for w in big_warnings)

    # Secret-bearing payload rejected without leaking secret value in warnings.
    secret_val = "ghp_" + "A" * 36
    sec = tmp_path / "secret.json"
    sec.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "services": {
                    "sillytavern": {
                        "deployed_sha": SHA_A,
                        "built_at": 1797422280.0,
                        "branch": secret_val,
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    sec.chmod(0o644)
    sec_warnings: list[str] = []
    assert load_deployed_revisions(sec, warnings=sec_warnings) is None
    assert sec_warnings and all(secret_val not in w for w in sec_warnings)

    # Malformed / non-object JSON and overflowing timestamps are rejected gracefully (never crash).
    bad = tmp_path / "bad.json"
    bad.write_text("[]", encoding="utf-8")
    bad.chmod(0o644)
    bad_warnings: list[str] = []
    assert load_deployed_revisions(bad, warnings=bad_warnings) is None
    assert bad_warnings

    overflow = tmp_path / "overflow.json"
    overflow.write_text(
        '{"schema_version": 1, "services": {"sillytavern": {"deployed_sha": "'
        + SHA_A
        + '", "built_at": '
        + ("9" * 400)
        + "}}}",
        encoding="utf-8",
    )
    overflow.chmod(0o644)
    overflow_warnings: list[str] = []
    assert load_deployed_revisions(overflow, warnings=overflow_warnings) is None
    assert overflow_warnings


def test_seed_corrections_skips_rewriting_legacy_edges_when_custom_box_names_already_exist() -> None:
    seed = default_topology()
    legacy_nodes = [
        node.model_copy(update={"config": node.config.model_copy(update={"local_domain": "home.arpa"})})
        if node.id == "pihole-1" and isinstance(node.config, PiholeDnsConfig)
        else node
        for node in seed.nodes
    ]
    base_edges = [edge for edge in seed.edges if edge.id not in {"http-sillytavern", "dns-tavern"}]
    edges = [
        *base_edges,
        TopologyEdge(
            id="http-sillytavern",
            source_node="caddy-1",
            source_socket="upstreams",
            target_node="sillytavern-app",
            target_socket="http-in",
            data=HttpUpstreamEdgeData(hostname="tavern.home.arpa", upstream_port=8000, auth_required=False),
        ),
        TopologyEdge(
            id="http-sillytavern-custom",
            source_node="caddy-1",
            source_socket="upstreams",
            target_node="sillytavern-app",
            target_socket="http-in",
            data=HttpUpstreamEdgeData(
                hostname="sillytavern.internal", entrypoint="lan_http", upstream_port=8000, auth_required=False
            ),
        ),
        TopologyEdge(
            id="dns-tavern",
            source_node="pihole-1",
            source_socket="records",
            target_node="caddy-1",
            target_socket="dns-target",
            data=DnsRecordEdgeData(fqdn="tavern.home.arpa", record_type="A", target_ip="192.168.2.2"),
        ),
        TopologyEdge(
            id="dns-tavern-custom",
            source_node="pihole-1",
            source_socket="records",
            target_node="caddy-1",
            target_socket="dns-target",
            data=DnsRecordEdgeData(fqdn="tavern.internal", record_type="CNAME", target_host="brain-1.home.arpa"),
        ),
    ]
    graph = TopologyGraph(racks=seed.racks, nodes=legacy_nodes, edges=edges)
    migrated, changes = build_seed_corrections_graph(graph)
    assert any("pihole-1.local_domain -> box" in c for c in changes)
    # Neither legacy edge is rewritten into a duplicate hostname/FQDN.
    edge_map = migrated.edge_map()
    assert isinstance(edge_map["http-sillytavern"].data, HttpUpstreamEdgeData)
    assert edge_map["http-sillytavern"].data.hostname == "tavern.home.arpa"
    assert isinstance(edge_map["dns-tavern"].data, DnsRecordEdgeData)
    assert edge_map["dns-tavern"].data.fqdn == "tavern.home.arpa"
    # Resulting draft passes preflight cleanly (no DUPLICATE_HTTP_HOSTNAME).
    plan = build_plan(
        graph,
        Draft(draft_id="custom-box", title="Custom box", base_revision=1, created_at=1.0, graph=migrated),
        profiles=default_profiles(),
        mixins=default_mixins(),
        now=1.0,
    )
    assert plan.blocked is False
    # Strictly idempotent.
    second, second_changes = build_seed_corrections_graph(migrated)
    assert second_changes == []
    assert second == migrated


@pytest.mark.asyncio
async def test_inventory_and_dashboard_surface_healthy_but_stale_separately_from_http_probes(tmp_path: Path) -> None:
    rev_file = tmp_path / "deployed-revisions.json"
    rev_file.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "host_node_id": "brain-1",
                "generated_at": "2026-12-16T12:00:00Z",
                "services": {
                    "sillytavern": {
                        "deployed_sha": SHA_A,
                        "upstream_sha": SHA_B,
                        "commits_behind": 2,
                        "branch": "main",
                        "built_at": "2026-12-16T11:58:00Z",
                        "last_build_ok": True,
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    rev_file.chmod(0o644)

    probe_status: dict[str, int | None] = {"code": 200}

    def _client_factory(_timeout: float, _verify: bool) -> httpx.AsyncClient:
        return _mock_http_factory(probe_status["code"])

    rt = build_runtime(
        DataPaths(tmp_path / "data"),
        driver_registry=LiveDriverRegistry((AppServiceDriver(),)),
        driver_context=DriverContext(http_client_factory=_client_factory),
    )
    await rt.start()
    try:
        inv = rt.services["inventory"]
        dash = rt.services["dashboard"]
        topo = rt.services["topology"]
        assert isinstance(inv, InventoryService)
        assert isinstance(dash, DashboardService)
        assert isinstance(topo, TopologyService)

        await inv.update_config(
            InventoryConfig(
                local_host_node_id="brain-1",
                enable_remote_probes=True,
                deployed_revisions_path=str(rev_file),
            )
        )

        # 1. Healthy-but-stale: HTTP probe 200 -> online, while revision reports stale separately.
        await inv.probe_fleet(NoInput())
        cards = {card.node_id: card for card in dash.state.cards}
        st_card = cards["sillytavern-app"]
        assert st_card.status == "online"
        assert st_card.status_source == "observed"
        assert st_card.deployed_revision is not None
        assert st_card.deployed_revision.status == "stale"
        assert st_card.deployed_revision.deployed_sha == SHA_A
        assert st_card.deployed_revision.target_sha == SHA_B
        assert st_card.deployed_revision.commits_behind == 2

        # 2. Unhealthy-and-stale: HTTP probe 502 -> degraded, revision still stale independently.
        probe_status["code"] = 502
        await inv.probe_fleet(NoInput())
        st_degraded = {card.node_id: card for card in dash.state.cards}["sillytavern-app"]
        assert st_degraded.status == "degraded"
        assert st_degraded.deployed_revision is not None
        assert st_degraded.deployed_revision.status == "stale"

        # 3. Unhealthy-and-current: updater lands SHA_B, but HTTP probe is offline -> offline + current.
        rev_file.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "host_node_id": "brain-1",
                    "services": {
                        "sillytavern": {
                            "deployed_sha": SHA_B,
                            "upstream_sha": SHA_B,
                            "commits_behind": 0,
                            "built_at": "2026-12-16T12:05:00Z",
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        probe_status["code"] = None
        await inv.probe_fleet(NoInput())
        st_offline = {card.node_id: card for card in dash.state.cards}["sillytavern-app"]
        assert st_offline.status == "offline"
        assert st_offline.deployed_revision is not None
        assert st_offline.deployed_revision.status == "current"
        assert st_offline.deployed_revision.deployed_sha == SHA_B

        # 4. Healthy-and-current: HTTP probe 200 -> online + current.
        probe_status["code"] = 200
        await inv.scan(NoInput())
        st_healthy = {card.node_id: card for card in dash.state.cards}["sillytavern-app"]
        assert st_healthy.status == "online"
        assert st_healthy.deployed_revision is not None
        assert st_healthy.deployed_revision.status == "current"

        # 5. Topology commit re-matches cached revisions in memory when compose_service changes.
        await topo.create_draft(CreateDraftInput(draft_id="rename-svc", title="Rename compose service"))
        st_node = topo.committed.node_map()["sillytavern-app"]
        assert isinstance(st_node.config, AppServiceConfig)
        await topo.upsert_node(
            UpsertNodeInput(
                draft_id="rename-svc",
                node=st_node.model_copy(
                    update={"config": st_node.config.model_copy(update={"compose_service": "other-svc"})}
                ),
            )
        )
        await topo.commit_draft("rename-svc")
        assert {card.node_id: card for card in dash.state.cards}["sillytavern-app"].deployed_revision is None

        # Restore compose_service via stage-seed-corrections? No, commit back to verify re-match.
        await topo.create_draft(CreateDraftInput(draft_id="restore-svc", title="Restore compose service"))
        await topo.upsert_node(UpsertNodeInput(draft_id="restore-svc", node=st_node))
        await topo.commit_draft("restore-svc")
        assert {card.node_id: card for card in dash.state.cards}["sillytavern-app"].deployed_revision is not None

        # 6. Deleting metadata file clears revisions and adds a warning without disturbing HTTP probe health.
        rev_file.unlink()
        await inv._sample_once()
        assert inv.state.deployed_revisions == []
        assert any("not found" in w for w in inv.state.scan_warnings)
        st_after_del = {card.node_id: card for card in dash.state.cards}["sillytavern-app"]
        assert st_after_del.status == "online"
        assert st_after_del.deployed_revision is None

        # 7. Clearing deployed_revisions_path clears revision warnings too.
        await inv.update_config(
            InventoryConfig(
                local_host_node_id="brain-1",
                enable_remote_probes=True,
                deployed_revisions_path=None,
            )
        )
        assert inv.state.deployed_revisions == []
        assert not any("deployed-revisions" in w for w in inv.state.scan_warnings)

        # 8. stage_seed_corrections on fresh DB raises 409 (already up-to-date).
        with pytest.raises(Exception) as exc_info:
            await topo.stage_seed_corrections(StageSeedCorrectionsInput(draft_id="noop-corr"))
        assert "already matches" in str(exc_info.value)
    finally:
        await rt.stop()


@pytest.mark.asyncio
async def test_inventory_revision_listener_and_config_race_guard(tmp_path: Path) -> None:
    rev_file = tmp_path / "deployed-revisions.json"
    rev_file.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "host_node_id": "brain-1",
                "services": {
                    "sillytavern": {
                        "deployed_sha": SHA_A,
                        "upstream_sha": SHA_B,
                        "commits_behind": 1,
                        "built_at": "2026-12-16T11:58:00Z",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    rev_file.chmod(0o644)

    probe_started = asyncio.Event()
    release_probe = asyncio.Event()

    async def _gated_probe_handler(request: httpx.Request) -> httpx.Response:
        probe_started.set()
        await release_probe.wait()
        return httpx.Response(200, request=request)

    def _client_factory(_timeout: float, _verify: bool) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(_gated_probe_handler))

    rt = build_runtime(
        DataPaths(tmp_path / "data"),
        driver_registry=LiveDriverRegistry((AppServiceDriver(),)),
        driver_context=DriverContext(http_client_factory=_client_factory),
    )
    inv = rt.services["inventory"]
    dash = rt.services["dashboard"]
    assert isinstance(inv, InventoryService)
    assert isinstance(dash, DashboardService)

    rev_notifications: list[int] = []
    inv.listen_revisions(lambda: rev_notifications.append(len(inv.state.deployed_revisions)))

    await rt.start()
    try:
        # Enable deployed_revisions_path and verify revision-only listener fires when revisions load.
        await inv.update_config(
            InventoryConfig(
                local_host_node_id="brain-1",
                enable_remote_probes=True,
                deployed_revisions_path=str(rev_file),
            )
        )
        assert rev_notifications == [1]

        # Update file and run scan() (which also emits local_obs in batch); listener must still fire.
        rev_file.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "host_node_id": "brain-1",
                    "services": {
                        "sillytavern": {
                            "deployed_sha": SHA_B,
                            "upstream_sha": SHA_B,
                            "commits_behind": 0,
                            "built_at": "2026-12-16T12:05:00Z",
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        release_probe.set()
        await inv.scan(NoInput())
        assert len(rev_notifications) == 2

        # Race test: start probe_fleet() while deployed_revisions_path is set, then clear it mid-probe.
        probe_started.clear()
        release_probe.clear()
        probe_task = asyncio.create_task(inv.probe_fleet(NoInput()))
        await asyncio.wait_for(probe_started.wait(), timeout=5.0)

        await inv.update_config(
            InventoryConfig(
                local_host_node_id="brain-1",
                enable_remote_probes=True,
                deployed_revisions_path=None,
            )
        )
        assert inv.state.deployed_revisions == []

        release_probe.set()
        await probe_task

        # Completing stale probe must NOT resurrect revisions or dashboard deployed_revision.
        assert inv.state.deployed_revisions == []
        assert not any("deployed-revisions" in w for w in inv.state.scan_warnings)
        assert {c.node_id: c for c in dash.state.cards}["sillytavern-app"].deployed_revision is None
    finally:
        release_probe.set()
        await rt.stop()

    # Restart runtime with persisted path so start() loads revisions and fires listen_revisions.
    rt2 = build_runtime(
        DataPaths(tmp_path / "data"),
        driver_registry=LiveDriverRegistry((AppServiceDriver(),)),
        driver_context=DriverContext(http_client_factory=lambda _t, _v: _mock_http_factory(200)),
    )
    inv2 = rt2.services["inventory"]
    assert isinstance(inv2, InventoryService)
    await rt2.open()
    await rt2.db.kv_put(
        "config",
        "inventory",
        InventoryConfig(local_host_node_id="brain-1", deployed_revisions_path=str(rev_file)).model_dump(mode="json"),
    )
    start_notifications: list[int] = []
    inv2.listen_revisions(lambda: start_notifications.append(len(inv2.state.deployed_revisions)))
    await rt2.start()
    try:
        assert start_notifications == [1]
    finally:
        await rt2.stop()
