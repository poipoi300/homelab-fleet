"""CaddyDriver owns only its `homelab_fleet_*` servers and never overwrites sites it does not manage (issue #16)."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import JsonValue

from homelab_fleet.core.paths import DataPaths
from homelab_fleet.core.service import ActionError
from homelab_fleet.domain.planner import PlanStep, VerificationSpec, build_plan
from homelab_fleet.domain.seed import default_topology
from homelab_fleet.domain.topology import (
    AutheliaAuthConfig,
    AuthPolicyEdgeData,
    CaddyProxyConfig,
    Draft,
    FleetNode,
    HttpUpstreamEdgeData,
    TopologyEdge,
    TopologyGraph,
)
from homelab_fleet.drivers.brain import (
    AutheliaDriver,
    CaddyDriver,
    merge_managed_caddy_servers,
    partition_caddy_config,
    render_caddy_config,
    render_caddy_servers,
)
from homelab_fleet.drivers.protocol import ApplySnapshot, DriverContext, DriverError, LiveDriverRegistry
from homelab_fleet.server import build_runtime
from homelab_fleet.services.planner import (
    ApplyPlanInput,
    MintApprovalInput,
    PlannerConfig,
    PlannerService,
    RunRef,
    SimulateInput,
)
from homelab_fleet.services.topology import CreateDraftInput, TopologyService, UpsertEdgeInput


def _brain_caddyfile_config() -> dict[str, Any]:
    """Shape of `caddy adapt` output for brain-1's Caddyfile: public TLS sites plus LAN-only `:80` `.box` blocks."""
    forward_auth = {
        "handler": "reverse_proxy",
        "upstreams": [{"dial": "authelia:9091"}],
        "rewrite": {"uri": "/api/authz/forward-auth"},
    }
    return {
        "admin": {"listen": "0.0.0.0:2019"},
        "apps": {
            "http": {
                "servers": {
                    "srv0": {
                        "listen": [":443"],
                        "routes": [
                            {
                                "match": [{"host": ["auth.homelab.example"]}],
                                "handle": [{"handler": "reverse_proxy", "upstreams": [{"dial": "authelia:9091"}]}],
                                "terminal": True,
                            },
                            {
                                "match": [{"host": ["tavern.homelab.example"]}],
                                "handle": [forward_auth, {"handler": "reverse_proxy"}],
                                "terminal": True,
                            },
                        ],
                    },
                    "srv1": {
                        "listen": [":80"],
                        "routes": [
                            {
                                "match": [{"host": ["fleet.box", "brain-1.home.arpa"]}],
                                "handle": [{"handler": "reverse_proxy", "upstreams": [{"dial": "127.0.0.1:8765"}]}],
                                "terminal": True,
                            }
                        ],
                    },
                }
            },
            "tls": {"automation": {"policies": [{"issuers": [{"module": "acme", "email": "ops@homelab.example"}]}]}},
        },
    }


class _FakeCaddy:
    """In-memory Caddy Admin API whose `Etag` follows the config and which rejects a stale `If-Match` with 412."""

    def __init__(self, config: Any, *, send_etag: bool = True, write_status: int = 200) -> None:
        self.config = config
        self.send_etag = send_etag
        self.write_status = write_status
        self.writes: list[httpx.Request] = []
        self.edit_after_read: Any = None

    @property
    def etag(self) -> str:
        return f'"/config/ {hashlib.sha256(json.dumps(self.config, sort_keys=True).encode()).hexdigest()[:8]}"'

    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.path != "/config/":
            return httpx.Response(404)
        if request.method == "GET":
            # Real Caddy answers `null` for an empty config, which `json=None` would not encode.
            headers = {"Content-Type": "application/json", **({"Etag": self.etag} if self.send_etag else {})}
            response = httpx.Response(200, content=json.dumps(self.config), headers=headers)
            if self.edit_after_read is not None:
                self.edit_after_read(self.config)
                self.edit_after_read = None
            return response
        self.writes.append(request)
        if request.headers.get("If-Match") != self.etag:
            return httpx.Response(412)
        if self.write_status >= 400:
            return httpx.Response(self.write_status)
        self.config = json.loads(request.content)
        return httpx.Response(200)

    def context(self) -> DriverContext:
        transport = httpx.MockTransport(self.handler)
        return DriverContext(
            http_client_factory=lambda timeout_s, _verify: httpx.AsyncClient(transport=transport, timeout=timeout_s)
        )


def _step(node_id: str = "caddy-1") -> PlanStep:
    return PlanStep(
        step_id="step-caddy",
        node_id=node_id,
        node_kind="caddy_proxy",
        driver="caddy_proxy",
        operation="update",
        risk="control_plane_critical",
        summary=f"update {node_id}",
        verification=VerificationSpec(check_kind="driver_observe", target=node_id),
    )


def _graph_with_box_route() -> TopologyGraph:
    graph = default_topology()
    box_edge = TopologyEdge(
        id="http-fleet-box",
        source_node="caddy-1",
        source_socket="upstreams",
        target_node="bitwarden-app",
        target_socket="http-in",
        data=HttpUpstreamEdgeData(hostname="vault.box", entrypoint="lan_http", upstream_port=8222, auth_required=False),
    )
    return TopologyGraph(racks=graph.racks, nodes=graph.nodes, edges=[*graph.edges, box_edge])


async def test_apply_refuses_caddyfile_managed_instance_without_writing() -> None:
    graph = default_topology()
    original = _brain_caddyfile_config()
    caddy = _FakeCaddy(copy.deepcopy(original))

    with pytest.raises(DriverError) as refused:
        await CaddyDriver().apply_step(_step(), graph, graph, caddy.context())

    message = refused.value.message
    assert "does not manage" in message and "Caddyfile" in message
    for host in ("auth.homelab.example", "tavern.homelab.example", "fleet.box", "brain-1.home.arpa"):
        assert host in message
    assert refused.value.retryable is False
    assert caddy.writes == []
    assert caddy.config == original


async def test_apply_refuses_hand_added_route_inside_managed_server() -> None:
    graph = default_topology()
    live: dict[str, Any] = render_caddy_config(graph.node_map()["caddy-1"], graph)
    live["apps"]["http"]["servers"]["homelab_fleet_https"]["routes"].append(
        {"match": [{"host": ["manual.home.arpa"]}], "handle": [{"handler": "static_response"}]}
    )
    caddy = _FakeCaddy(copy.deepcopy(live))

    with pytest.raises(DriverError, match=r"manual\.home\.arpa"):
        await CaddyDriver().apply_step(_step(), graph, graph, caddy.context())
    assert caddy.writes == []


async def test_apply_writes_only_managed_servers_and_keeps_other_settings() -> None:
    graph = _graph_with_box_route()
    unrelated: dict[str, Any] = {
        "admin": {"listen": "0.0.0.0:2019"},
        "logging": {"logs": {"default": {"level": "INFO"}}},
        "apps": {
            "http": {"grace_period": "5s", "servers": {"homelab_fleet_https": {"listen": [":443"], "routes": []}}},
            "tls": {"automation": {"policies": [{"issuers": [{"module": "internal"}]}]}},
        },
    }
    caddy = _FakeCaddy(copy.deepcopy(unrelated))
    driver = CaddyDriver()

    outcome = await driver.apply_step(_step(), graph, graph, caddy.context())

    assert outcome.status == "ok"
    assert outcome.changes == ["homelab_fleet_https", "homelab_fleet_lan_http"]
    assert len(caddy.writes) == 1
    written = caddy.config
    assert {key: written[key] for key in ("admin", "logging")} == {
        "admin": unrelated["admin"],
        "logging": unrelated["logging"],
    }
    assert written["apps"]["tls"] == unrelated["apps"]["tls"]
    assert written["apps"]["http"]["grace_period"] == "5s"
    servers = written["apps"]["http"]["servers"]
    assert servers["homelab_fleet_lan_http"]["listen"] == [":80"]
    assert servers["homelab_fleet_lan_http"]["automatic_https"] == {"disable": True}
    assert servers["homelab_fleet_lan_http"]["routes"][0]["match"][0]["remote_ip"]["ranges"][0] == "192.168.0.0/16"
    assert servers["homelab_fleet_https"]["listen"] == [":443"]
    assert servers["homelab_fleet_https"]["tls_connection_policies"] == [{}]
    assert "remote_ip" not in servers["homelab_fleet_https"]["routes"][0]["match"][0]
    lan_hosts = [route["match"][0]["host"] for route in servers["homelab_fleet_lan_http"]["routes"]]
    tls_hosts = [route["match"][0]["host"] for route in servers["homelab_fleet_https"]["routes"]]
    assert lan_hosts == [["vault.box"], ["sillytavern.internal"]] and tls_hosts == [["vault.home.arpa"]]
    assert servers["homelab_fleet_lan_http"]["routes"][0]["@id"] == "homelab-fleet:http-fleet-box"
    for server in servers.values():
        for route in server["routes"]:
            strip = route["handle"][0]
            assert strip == {
                "handler": "headers",
                "request": {"delete": ["Remote-User", "Remote-Groups", "Remote-Name", "Remote-Email"]},
            }

    # Re-applying the same desired state is a no-op that does not reload Caddy.
    again = await driver.apply_step(_step(), graph, graph, caddy.context())
    assert again.status == "ok" and "already match" in again.detail
    assert len(caddy.writes) == 1


async def test_apply_and_rollback_on_a_fresh_instance_round_trip() -> None:
    graph = default_topology()
    caddy = _FakeCaddy(None)
    driver = CaddyDriver()
    snap = await driver.snapshot(graph.node_map()["caddy-1"], graph, caddy.context())
    assert snap.payload == {"managed_servers": {}}

    assert (await driver.apply_step(_step(), graph, graph, caddy.context())).status == "ok"
    assert "homelab_fleet_https" in caddy.config["apps"]["http"]["servers"]

    # A site someone adds by hand after the apply is left alone by rollback.
    caddy.config["apps"]["http"]["servers"]["late"] = {"listen": [":8443"], "routes": []}
    rolled = await driver.rollback_step(_step(), snap, graph, caddy.context())
    assert rolled.status == "rolled_back"
    assert caddy.config == {"apps": {"http": {"servers": {"late": {"listen": [":8443"], "routes": []}}}}}


async def test_rollback_without_snapshot_removes_only_managed_servers() -> None:
    """A node that was `planned` before the run has an empty snapshot: rollback must not load an empty config."""
    graph = default_topology()
    live = merge_managed_caddy_servers(
        _brain_caddyfile_config(), {"homelab_fleet_https": {"listen": [":8443"], "routes": []}}
    )
    caddy = _FakeCaddy(copy.deepcopy(live))
    empty = ApplySnapshot(node_id="caddy-1", driver_kind="caddy_proxy")

    assert (await CaddyDriver().rollback_step(_step(), empty, graph, caddy.context())).status == "rolled_back"
    assert caddy.config == _brain_caddyfile_config()


async def test_snapshot_keeps_only_managed_servers() -> None:
    graph = default_topology()
    managed: dict[str, JsonValue] = {"homelab_fleet_https": {"listen": [":443"], "routes": []}}
    caddy = _FakeCaddy(merge_managed_caddy_servers(_brain_caddyfile_config(), managed))

    snap = await CaddyDriver().snapshot(graph.node_map()["caddy-1"], graph, caddy.context())

    assert snap.payload == {"managed_servers": managed}


async def test_write_conflicts_and_missing_etag_fail_closed() -> None:
    graph = default_topology()
    driver = CaddyDriver()

    conflict = _FakeCaddy({})
    conflict.edit_after_read = lambda config: config.update({"apps": {"http": {"servers": {"srv0": {}}}}})
    with pytest.raises(DriverError, match="HTTP 412") as raced:
        await driver.apply_step(_step(), graph, graph, conflict.context())
    assert raced.value.retryable is True
    assert conflict.config == {"apps": {"http": {"servers": {"srv0": {}}}}}

    failing = _FakeCaddy({}, write_status=400)
    with pytest.raises(DriverError, match=r"POST /config/ failed \(HTTP 400\)"):
        await driver.apply_step(_step(), graph, graph, failing.context())

    no_etag = _FakeCaddy({}, send_etag=False)
    with pytest.raises(DriverError, match="no Etag"):
        await driver.apply_step(_step(), graph, graph, no_etag.context())
    assert no_etag.writes == []

    bad_snapshot = ApplySnapshot(node_id="caddy-1", driver_kind="caddy_proxy", payload={"managed_servers": []})
    with pytest.raises(DriverError, match="no managed_servers object"):
        await driver.rollback_step(_step(), bad_snapshot, graph, _FakeCaddy({}).context())

    def refuse(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down")

    transport = httpx.MockTransport(refuse)
    down = DriverContext(http_client_factory=lambda t, _v: httpx.AsyncClient(transport=transport, timeout=t))
    with pytest.raises(DriverError, match="rollback failed: ConnectError"):
        await driver.rollback_step(_step(), ApplySnapshot(node_id="caddy-1", driver_kind="caddy_proxy"), graph, down)


async def test_observe_reports_unmanaged_servers() -> None:
    graph = default_topology()
    caddy = _FakeCaddy(_brain_caddyfile_config())

    obs = await CaddyDriver().observe(graph.node_map()["caddy-1"], graph, caddy.context())

    assert obs.status == "online"
    assert obs.metrics == {"routes": 3, "unmanaged_site_groups": 2}
    assert "live apply blocked by 2 unmanaged site group(s)" in obs.detail


def _graph_with_auth_route(*, authelia_live: bool) -> TopologyGraph:
    graph = default_topology()
    nodes = [
        n.model_copy(update={"lifecycle": "planned"}) if n.id == "authelia-1" and not authelia_live else n
        for n in graph.nodes
    ]
    dns_edge = TopologyEdge(
        id="http-dns-ui",
        source_node="caddy-1",
        source_socket="upstreams",
        target_node="pihole-1",
        target_socket="http-in",
        data=HttpUpstreamEdgeData(hostname="dns.home.arpa", upstream_port=8080, auth_required=True),
    )
    return TopologyGraph(racks=graph.racks, nodes=nodes, edges=[*graph.edges, dns_edge])


def _graph_with_two_auth_owners() -> TopologyGraph:
    graph = _graph_with_auth_route(authelia_live=True)
    second_owner = FleetNode(
        id="authelia-2",
        label="Second Authelia",
        config=AutheliaAuthConfig(host_node_id="workstation-1", port=9191, default_policy="deny"),
    )
    policy = graph.edge_map()["auth-home-arpa"].model_copy(
        update={
            "id": "auth-dns",
            "source_node": second_owner.id,
            "data": AuthPolicyEdgeData(domain_pattern="dns.home.arpa", policy="one_factor"),
        }
    )
    return TopologyGraph(racks=graph.racks, nodes=[*graph.nodes, second_owner], edges=[*graph.edges, policy])


def test_caddy_routes_dial_the_owner_of_each_winning_policy() -> None:
    graph = _graph_with_two_auth_owners()
    second_route = graph.edge_map()["http-dns-ui"].model_copy(
        update={
            "id": "http-other-ui",
            "data": HttpUpstreamEdgeData(hostname="other.home.arpa", upstream_port=8080, auth_required=True),
        }
    )
    graph = TopologyGraph(racks=graph.racks, nodes=graph.nodes, edges=[*graph.edges, second_route])
    servers: dict[str, Any] = render_caddy_servers(graph.node_map()["caddy-1"], graph)
    dials = {
        route["@id"]: route["handle"][1]["routes"][0]["handle"][0]["upstreams"]
        for route in servers["homelab_fleet_https"]["routes"]
        if route["@id"] in {"homelab-fleet:http-dns-ui", "homelab-fleet:http-other-ui"}
    }
    assert dials == {
        "homelab-fleet:http-dns-ui": [{"dial": "192.168.2.10:9191"}],
        "homelab-fleet:http-other-ui": [{"dial": "192.168.2.2:9091"}],
    }


def test_unmatched_route_with_two_wired_authelia_owners_is_blocked() -> None:
    before = _graph_with_two_auth_owners()
    unmatched = HttpUpstreamEdgeData(hostname="unmatched.example.test", upstream_port=8080, auth_required=True)
    edges = [edge.model_copy(update={"data": unmatched}) if edge.id == "http-dns-ui" else edge for edge in before.edges]
    graph = TopologyGraph(racks=before.racks, nodes=before.nodes, edges=edges)
    plan = build_plan(
        before, Draft(draft_id="unmatched", title="Unmatched route", base_revision=1, created_at=1.0, graph=graph)
    )
    assert plan.blocked
    assert any(
        diagnostic.code == "MISSING_AUTH_POLICY"
        and diagnostic.severity == "error"
        and diagnostic.edge_ids == ["http-dns-ui"]
        and "ambiguous" in diagnostic.message
        and "authelia-1, authelia-2" in diagnostic.message
        for diagnostic in plan.diagnostics
    )
    with pytest.raises(DriverError, match=r"ambiguous.*authelia-1, authelia-2"):
        render_caddy_servers(graph.node_map()["caddy-1"], graph)


@pytest.mark.parametrize("remove_owner", [False, True], ids=["unwired", "removed"])
def test_caddy_does_not_fall_back_to_an_unwired_authelia(remove_owner: bool) -> None:
    before = _graph_with_two_auth_owners()
    nodes = [node for node in before.nodes if not remove_owner or node.id != "authelia-2"]
    edges = [
        edge
        for edge in before.edges
        if not isinstance(edge.data, AuthPolicyEdgeData)
        and (not remove_owner or "authelia-2" not in (edge.source_node, edge.target_node))
    ]
    graph = TopologyGraph(racks=before.racks, nodes=nodes, edges=edges)
    with pytest.raises(DriverError, match=r"no live Authelia node.*wired"):
        render_caddy_servers(graph.node_map()["caddy-1"], graph)


def test_caddy_refuses_a_policy_owner_without_a_live_endpoint() -> None:
    before = _graph_with_two_auth_owners()
    nodes = [
        node.model_copy(update={"lifecycle": "decommissioned"}) if node.id == "workstation-1" else node
        for node in before.nodes
    ]
    graph = TopologyGraph(racks=before.racks, nodes=nodes, edges=before.edges)
    plan = build_plan(
        before, Draft(draft_id="retired-host", title="Retired auth host", base_revision=1, created_at=1.0, graph=graph)
    )
    assert any(
        diagnostic.code == "INVALID_AUTH_DESTINATION" and diagnostic.edge_ids == ["http-dns-ui"]
        for diagnostic in plan.diagnostics
    )
    with pytest.raises(DriverError, match=r"live management endpoint.*authelia-2"):
        render_caddy_servers(graph.node_map()["caddy-1"], graph)


@pytest.mark.parametrize("address", ["127.0.0.1", "::1", "::ffff:127.0.0.1", "0.0.0.0"])
def test_caddy_refuses_an_unusable_auth_address(address: str) -> None:
    before = _graph_with_two_auth_owners()
    host = before.node_map()["workstation-1"]
    changed_host = host.model_copy(update={"config": host.config.model_copy(update={"management_ip": address})})
    nodes = [changed_host if node.id == host.id else node for node in before.nodes]
    graph = TopologyGraph(racks=before.racks, nodes=nodes, edges=before.edges)
    _assert_invalid_auth_destination(before, graph, r"authelia-2.*unusable management address")


def test_caddy_refuses_same_host_loopback_without_a_shared_network_namespace() -> None:
    before = _graph_with_two_auth_owners()
    nodes = before.node_map()
    host = nodes["brain-1"]
    nodes[host.id] = host.model_copy(update={"config": host.config.model_copy(update={"management_ip": "127.0.0.1"})})
    owner = nodes["authelia-2"]
    nodes[owner.id] = owner.model_copy(
        update={"config": AutheliaAuthConfig(host_node_id=host.id, deployment="systemd", port=9191)}
    )
    graph = TopologyGraph(racks=before.racks, nodes=list(nodes.values()), edges=before.edges)
    _assert_invalid_auth_destination(before, graph, r"authelia-2.*unusable management address")


@pytest.mark.parametrize(
    "aliases",
    [None, ("192.168.2.2", "::ffff:192.168.2.2"), ("fd00::2", "fd00::2%lan")],
    ids=["same-host", "mapped-address", "scoped-address"],
)
def test_caddy_refuses_a_listener_shared_by_live_auth_owners(aliases: tuple[str, str] | None) -> None:
    before = _graph_with_two_auth_owners()
    nodes = before.node_map()
    placement = "brain-1" if aliases is None else "workstation-1"
    nodes["authelia-2"] = nodes["authelia-2"].model_copy(update={"config": AutheliaAuthConfig(host_node_id=placement)})
    if aliases is not None:
        for host_id, address in zip(("brain-1", "workstation-1"), aliases, strict=True):
            host = nodes[host_id]
            nodes[host_id] = host.model_copy(
                update={"config": host.config.model_copy(update={"management_ip": address})}
            )
    graph = TopologyGraph(racks=before.racks, nodes=list(nodes.values()), edges=before.edges)
    _assert_invalid_auth_destination(before, graph, r"authelia-2.*shared.*authelia-1")


def test_planned_caddy_step_requires_a_live_auth_destination() -> None:
    before = _graph_with_two_auth_owners()
    nodes = [
        node.model_copy(update={"lifecycle": "planned"}) if node.id in {"caddy-1", "authelia-2"} else node
        for node in before.nodes
    ]
    graph = TopologyGraph(racks=before.racks, nodes=nodes, edges=before.edges)
    _assert_invalid_auth_destination(before, graph, r"live management endpoint.*authelia-2")


def _assert_invalid_auth_destination(before: TopologyGraph, graph: TopologyGraph, message: str) -> None:
    plan = build_plan(
        before,
        Draft(draft_id="invalid-auth", title="Invalid auth destination", base_revision=1, created_at=1.0, graph=graph),
    )
    assert plan.blocked
    assert any(
        diagnostic.code == "INVALID_AUTH_DESTINATION" and diagnostic.edge_ids == ["http-dns-ui"]
        for diagnostic in plan.diagnostics
    )
    with pytest.raises(DriverError, match=message):
        render_caddy_servers(graph.node_map()["caddy-1"], graph)


def test_selected_owner_must_enforce_the_policy_that_caddy_matched() -> None:
    before = _graph_with_two_auth_owners()
    other_proxy = FleetNode(id="caddy-2", label="Second Caddy", config=CaddyProxyConfig(host_node_id="workstation-1"))
    other_policy = before.edge_map()["auth-dns"].model_copy(
        update={
            "id": "auth-0-other-proxy",
            "target_node": other_proxy.id,
            "data": AuthPolicyEdgeData(domain_pattern="dns.home.arpa", policy="two_factor"),
        }
    )
    graph = TopologyGraph(racks=before.racks, nodes=[*before.nodes, other_proxy], edges=[*before.edges, other_policy])
    plan = build_plan(
        before, Draft(draft_id="policy", title="Conflicting policy", base_revision=1, created_at=1.0, graph=graph)
    )
    assert plan.blocked
    assert any(
        diagnostic.code == "INVALID_AUTH_DESTINATION" and diagnostic.edge_ids == ["http-dns-ui"]
        for diagnostic in plan.diagnostics
    )
    with pytest.raises(DriverError, match=r"authelia-2.*two_factor.*one_factor"):
        render_caddy_servers(graph.node_map()["caddy-1"], graph)


def _lan_http_route_graph(scenario: str) -> TopologyGraph:
    """A `lan_http` route requiring auth, under one of the auth_policy setups preflight and the driver must agree on."""
    graph = default_topology()
    hostname = "dns.box" if scenario == "no_matching_policy" else "dns.home.arpa"
    nodes = list(graph.nodes)
    edges = [
        *graph.edges,
        TopologyEdge(
            id="http-dns-ui",
            source_node="caddy-1",
            source_socket="upstreams",
            target_node="pihole-1",
            target_socket="http-in",
            data=HttpUpstreamEdgeData(hostname=hostname, upstream_port=8080, entrypoint="lan_http"),
        ),
    ]
    if scenario in {"bypass", "retired_authelia_bypass"}:
        source = "authelia-1"
        if scenario == "retired_authelia_bypass":
            source = "authelia-old"
            retired = graph.node_map()["authelia-1"].model_copy(update={"id": source, "lifecycle": "decommissioned"})
            nodes.append(retired)
        edges.append(
            TopologyEdge(
                id="auth-dns-bypass",
                source_node=source,
                source_socket="policies",
                target_node="caddy-1",
                target_socket="auth",
                data=AuthPolicyEdgeData(domain_pattern="dns.home.arpa", policy="bypass", justification="test"),
            )
        )
    return TopologyGraph(racks=graph.racks, nodes=nodes, edges=edges)


@pytest.mark.parametrize(
    ("scenario", "forwards_to_authelia"),
    [("enforced", True), ("bypass", False), ("retired_authelia_bypass", True), ("no_matching_policy", True)],
)
def test_lan_http_auth_diagnostic_matches_rendered_auth_check(scenario: str, forwards_to_authelia: bool) -> None:
    """Preflight blocks a `lan_http` route exactly when Caddy would send it to Authelia (issue #19).

    A decommissioned Authelia node's bypass must not drop the check either: preflight ignores that node, so the
    route would otherwise be served without authentication while preflight counted it as protected.
    """
    graph = _lan_http_route_graph(scenario)
    doc: dict[str, Any] = render_caddy_config(graph.node_map()["caddy-1"], graph)
    route = doc["apps"]["http"]["servers"]["homelab_fleet_lan_http"]["routes"][0]
    handlers = [handler["handler"] for handler in route["handle"]]
    assert ("subroute" in handlers) is forwards_to_authelia

    plan = build_plan(
        default_topology(),
        Draft(draft_id="lan-http", title="LAN route", base_revision=1, created_at=1.0, graph=graph),
    )
    codes = {d.code for d in plan.diagnostics if d.severity == "error"}
    assert ("LAN_HTTP_AUTH_ROUTE" in codes) is forwards_to_authelia


def test_forward_auth_matches_caddy_adapt_shape() -> None:
    """Pins the JSON `caddy adapt` (v2.11.9) emits for `forward_auth ... { uri ...; copy_headers Remote-* }`."""
    graph = _graph_with_auth_route(authelia_live=True)
    doc: dict[str, Any] = render_caddy_config(graph.node_map()["caddy-1"], graph)
    route = next(
        r for r in doc["apps"]["http"]["servers"]["homelab_fleet_https"]["routes"] if r["@id"].endswith("dns-ui")
    )
    check = route["handle"][1]["routes"][0]["handle"][0]
    assert check["handler"] == "reverse_proxy" and "copy_headers" not in check
    assert check["rewrite"] == {"method": "GET", "uri": "/api/authz/forward-auth"}
    assert check["headers"]["request"]["set"] == {
        "X-Forwarded-Method": ["{http.request.method}"],
        "X-Forwarded-Uri": ["{http.request.uri}"],
    }
    (on_success,) = check["handle_response"]
    assert on_success["match"] == {"status_code": [2]}
    assert on_success["routes"][0] == {"handle": [{"handler": "vars"}]}
    assert on_success["routes"][1] == {
        "handle": [
            {"handler": "headers", "request": {"set": {"Remote-User": ["{http.reverse_proxy.header.Remote-User}"]}}}
        ],
        "match": [{"not": [{"vars": {"{http.reverse_proxy.header.Remote-User}": [""]}}]}],
    }
    assert route["handle"][2]["upstreams"] == [{"dial": "192.168.2.3:8080"}]


def test_auth_route_without_live_authelia_fails_closed() -> None:
    graph = _graph_with_auth_route(authelia_live=False)
    with pytest.raises(DriverError, match="no live Authelia node"):
        render_caddy_config(graph.node_map()["caddy-1"], graph)


def test_merge_never_writes_unprefixed_servers() -> None:
    live = _brain_caddyfile_config()
    managed: dict[str, JsonValue] = {"srv0": {"listen": [":1"]}, "homelab_fleet_x": {"listen": [":2"]}}
    merged: dict[str, Any] = merge_managed_caddy_servers(live, managed)
    assert merged["apps"]["http"]["servers"]["srv0"] == live["apps"]["http"]["servers"]["srv0"]
    assert merged["apps"]["http"]["servers"]["homelab_fleet_x"] == {"listen": [":2"]}


def test_partition_reports_malformed_and_hostless_config() -> None:
    assert partition_caddy_config(None) == ({}, [])
    assert partition_caddy_config({}) == ({}, [])
    assert partition_caddy_config([]) == ({}, ["non-object config document"])
    assert partition_caddy_config({"apps": {"http": {"servers": []}}}) == ({}, ["unparseable apps.http.servers"])
    assert partition_caddy_config({"apps": []}) == ({}, ["unparseable apps.http.servers"])
    _managed, unmanaged = partition_caddy_config(
        {
            "apps": {
                "http": {
                    "servers": {
                        "homelab_fleet_broken": "not-a-server",
                        "srv0": {"listen": [":8080"], "routes": [{"handle": [{"handler": "file_server"}]}]},
                    }
                }
            }
        }
    )
    assert unmanaged == [
        "server 'homelab_fleet_broken' (0 route(s) without host matcher)",
        "server 'srv0' (1 route(s) without host matcher)",
    ]


async def test_live_planner_apply_cannot_wipe_caddyfile_routes(tmp_path: Path) -> None:
    """`planner.apply` in `live_driver_apply` mode fails and leaves public and control-plane routes intact."""
    original = _brain_caddyfile_config()
    caddy = _FakeCaddy(copy.deepcopy(original))
    rt = build_runtime(
        DataPaths(tmp_path / "caddy-guard"),
        driver_registry=LiveDriverRegistry((CaddyDriver(),)),
        driver_context=caddy.context(),
    )
    await rt.start()
    try:
        topo = rt.services["topology"]
        planner = rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        await topo.create_draft(CreateDraftInput(draft_id="add-box-route", title="Add vault.box route"))
        box_edge = _graph_with_box_route().edge_map()["http-fleet-box"]
        await topo.upsert_edge(UpsertEdgeInput(draft_id="add-box-route", edge=box_edge))
        plan = await planner.simulate(SimulateInput(draft_id="add-box-route"))
        assert any(step.node_id == "caddy-1" for step in plan.all_steps())
        approval = await planner.mint_approval(
            MintApprovalInput(draft_id="add-box-route", expected_topology_hash=plan.topology_hash)
        )
        revision = topo.committed.revision

        with pytest.raises(ActionError) as failed:
            await planner.apply(
                ApplyPlanInput(
                    draft_id="add-box-route",
                    expected_topology_hash=plan.topology_hash,
                    approval_token=approval.approval_token,
                )
            )

        assert failed.value.status == 502
        assert "does not manage" in str(failed.value)
        assert caddy.writes == []
        assert caddy.config == original
        assert topo.committed.revision == revision
        assert planner.state.recent_runs[-1].status == "rolled_back"
    finally:
        await rt.stop()


async def test_live_planner_apply_restores_caddy_forward_auth_after_policy_edit(tmp_path: Path) -> None:
    graph = _graph_with_auth_route(authelia_live=True)
    policy = graph.edge_map()["auth-vault-bypass"].model_copy(
        update={
            "id": "auth-dns-bypass",
            "data": AuthPolicyEdgeData(domain_pattern="dns.home.arpa", policy="bypass", justification="Test fixture"),
        }
    )
    graph = TopologyGraph(racks=graph.racks, nodes=graph.nodes, edges=[*graph.edges, policy])
    caddy = _FakeCaddy(render_caddy_config(graph.node_map()["caddy-1"], graph))

    def dns_route() -> dict[str, Any]:
        routes = caddy.config["apps"]["http"]["servers"]["homelab_fleet_https"]["routes"]
        return dict(next(route for route in routes if route["match"] == [{"host": ["dns.home.arpa"]}]))

    assert [handler["handler"] for handler in dns_route()["handle"]] == ["headers", "reverse_proxy"]
    rt = build_runtime(
        DataPaths(tmp_path / "caddy-policy"),
        driver_registry=LiveDriverRegistry((CaddyDriver(), AutheliaDriver())),
        driver_context=caddy.context(),
    )
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        # Model an already deployed bypass. Current preflight rejects adding it to an auth-required route.
        await topo.commit_direct(expected_revision=topo.committed.revision, next_graph=graph, label="seed-bypass")
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        draft_id = "protect-dns-route"
        await topo.create_draft(CreateDraftInput(draft_id=draft_id, title="Require two-factor auth"))
        protected = policy.model_copy(
            update={"data": AuthPolicyEdgeData(domain_pattern="dns.home.arpa", policy="two_factor")}
        )
        await topo.upsert_edge(UpsertEdgeInput(draft_id=draft_id, edge=protected))
        plan = await planner.simulate(SimulateInput(draft_id=draft_id))
        assert not plan.blocked
        approval = await planner.mint_approval(
            MintApprovalInput(draft_id=draft_id, expected_topology_hash=plan.topology_hash)
        )
        result = await planner.apply(
            ApplyPlanInput(
                draft_id=draft_id, expected_topology_hash=plan.topology_hash, approval_token=approval.approval_token
            )
        )

        assert len(caddy.writes) == 1
        headers, auth, upstream = dns_route()["handle"]
        assert headers["handler"] == "headers" and upstream["handler"] == "reverse_proxy"
        assert auth["handler"] == "subroute"
        check = auth["routes"][0]["handle"][0]
        assert check["handler"] == "reverse_proxy"
        assert check["rewrite"] == {"method": "GET", "uri": "/api/authz/forward-auth"}
        assert result.status == "awaiting_dead_man_confirm" and result.run_id is not None
        run = await planner.confirm_run(RunRef(run_id=result.run_id))
        assert run.status == "completed"
    finally:
        await rt.stop()
