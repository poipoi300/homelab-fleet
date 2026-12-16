"""CNAME `dns_record` edges carry validated hostname targets; A/AAAA keep strict IP targets (issue #15)."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import unquote

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from homelab_fleet.core.paths import DataPaths
from homelab_fleet.domain.planner import FieldChange, PlanStep, VerificationSpec
from homelab_fleet.domain.seed import default_topology
from homelab_fleet.domain.topology import (
    DnsRecordEdgeData,
    PiholeDnsConfig,
    SecretRef,
    TopologyEdge,
    TopologyGraph,
)
from homelab_fleet.drivers.pihole import PiholeDriver, desired_dns_records
from homelab_fleet.drivers.protocol import DriverContext
from homelab_fleet.drivers.secret_resolver import DictSecretResolver
from homelab_fleet.server import build_app


def _cname15_edge(edge_id: str, data: DnsRecordEdgeData) -> TopologyEdge:
    return TopologyEdge(
        id=edge_id,
        source_node="pihole-1",
        source_socket="records",
        target_node="brain-1",
        target_socket="dns-target",
        data=data,
    )


def test_cname15_accepts_and_normalizes_hostname_target() -> None:
    data = DnsRecordEdgeData(fqdn="sillytavern.box", record_type="CNAME", target_host="Brain-1.Home.Arpa.")
    assert data.target_host == "brain-1.home.arpa"
    assert data.target_ip is None
    assert DnsRecordEdgeData(fqdn="alias15.home.arpa", record_type="CNAME").target_host is None


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"record_type": "CNAME", "target_host": "bad host/slash"}, "RFC 1123 hostname"),
        ({"record_type": "CNAME", "target_host": "-leading-dash.home.arpa"}, "RFC 1123 hostname"),
        ({"record_type": "CNAME", "target_host": "brain-1\n.home.arpa"}, "control"),
        ({"record_type": "CNAME", "target_host": ""}, "RFC 1123 hostname"),
        ({"record_type": "CNAME", "target_ip": "192.168.2.2"}, "target_host"),
        ({"record_type": "CNAME", "target_host": "SillyTavern.box."}, "itself"),
        ({"record_type": "A", "target_host": "brain-1.home.arpa"}, "target_ip"),
        ({"record_type": "AAAA", "target_host": "brain-1.home.arpa"}, "target_ip"),
        ({"record_type": "A", "target_ip": "brain-1.home.arpa"}, "invalid IPv4 or IPv6 address"),
        ({"record_type": "AAAA", "target_ip": "not-an-ip"}, "invalid IPv4 or IPv6 address"),
    ],
)
def test_cname15_rejects_invalid_or_mismatched_targets(kwargs: dict[str, str], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        DnsRecordEdgeData.model_validate({"fqdn": "sillytavern.box", **kwargs})


def test_cname15_a_and_aaaa_keep_ip_targets() -> None:
    assert DnsRecordEdgeData(fqdn="v4-15.home.arpa", record_type="A", target_ip="192.168.2.2").target_ip == (
        "192.168.2.2"
    )
    assert DnsRecordEdgeData(fqdn="v6-15.home.arpa", record_type="AAAA", target_ip="FD00::0002").target_ip == "fd00::2"


def test_cname15_schema_exposes_target_host() -> None:
    props = DnsRecordEdgeData.model_json_schema()["properties"]
    assert "target_host" in props and "target_ip" in props


def _cname15_step(step_id: str, edge: TopologyEdge) -> PlanStep:
    return PlanStep(
        step_id=step_id,
        node_id="pihole-1",
        node_kind="pihole_dns",
        driver="pihole_dns",
        operation="update",
        risk="low",
        summary="update pihole-1",
        changes=[FieldChange(field=f"edge:{edge.id}", before=None, after=edge.model_dump(mode="json"))],
        verification=VerificationSpec(check_kind="driver_observe", target="pihole-1"),
    )


async def test_cname15_pihole_projects_and_reconciles_hostname_cname() -> None:
    graph = default_topology()
    nodes = graph.node_map()
    pihole_node = nodes["pihole-1"].model_copy(
        update={
            "config": nodes["pihole-1"].config.model_copy(
                update={"api_secret": SecretRef(provider="bitwarden", ref="cname15-token")}
            )
        }
    )
    assert isinstance(pihole_node.config, PiholeDnsConfig)
    explicit = _cname15_edge(
        "dns-cname15-sillytavern",
        DnsRecordEdgeData(fqdn="sillytavern.box", record_type="CNAME", target_host="brain-1.home.arpa"),
    )
    other_nodes = [pihole_node if n.id == "pihole-1" else n for n in graph.nodes]
    before = TopologyGraph(racks=graph.racks, nodes=other_nodes, edges=list(graph.edges))
    after = TopologyGraph(racks=graph.racks, nodes=other_nodes, edges=[*graph.edges, explicit])

    _hosts, cnames = desired_dns_records(pihole_node, after)
    assert "sillytavern.box,brain-1.home.arpa" in cnames

    live_hosts: list[str] = []
    live_cnames = ["manual15.home.arpa,router.home.arpa", "sillytavern.box,stale15.home.arpa"]
    put_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/auth":
            return httpx.Response(200, json={"session": {"sid": "sid-cname15"}})
        if path == "/api/config/dns/hosts":
            return httpx.Response(200, json={"config": {"dns": {"hosts": list(live_hosts)}}})
        if path == "/api/config/dns/cnameRecords":
            return httpx.Response(200, json={"config": {"dns": {"cnameRecords": list(live_cnames)}}})
        if path.startswith("/api/config/dns/hosts/"):
            decoded_host = unquote(httpx.URL(str(request.url)).path.split("/api/config/dns/hosts/", 1)[1])
            if request.method == "PUT" and decoded_host not in live_hosts:
                live_hosts.append(decoded_host)
            elif request.method == "DELETE" and decoded_host in live_hosts:
                live_hosts.remove(decoded_host)
            return httpx.Response(200, json={"ok": True})
        if path.startswith("/api/config/dns/cnameRecords/"):
            decoded = unquote(httpx.URL(str(request.url)).path.split("/api/config/dns/cnameRecords/", 1)[1])
            if request.method == "PUT":
                put_paths.append(decoded)
                if decoded not in live_cnames:
                    live_cnames.append(decoded)
            elif request.method == "DELETE" and decoded in live_cnames:
                live_cnames.remove(decoded)
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    ctx = DriverContext(
        secrets=DictSecretResolver({"cname15-token": "cname15-secret"}),
        http_client_factory=lambda timeout_s, verify_tls: httpx.AsyncClient(transport=transport, timeout=timeout_s),
    )
    driver = PiholeDriver()
    snap = await driver.snapshot(pihole_node, before, ctx)
    outcome = await driver.apply_step(_cname15_step("step-cname15", explicit), before, after, ctx)
    assert outcome.status == "ok"
    assert "+CNAME sillytavern.box,brain-1.home.arpa" in outcome.changes
    assert "-CNAME sillytavern.box,stale15.home.arpa" in outcome.changes
    assert set(live_cnames) == {"manual15.home.arpa,router.home.arpa", "sillytavern.box,brain-1.home.arpa"}

    # A second apply is a no-op: the projected entry already matches live state.
    again = await driver.apply_step(_cname15_step("step-cname15-again", explicit), before, after, ctx)
    assert again.status == "ok" and again.changes == [] and put_paths == ["sillytavern.box,brain-1.home.arpa"]

    rolled = await driver.rollback_step(_cname15_step("step-cname15", explicit), snap, before, ctx)
    assert rolled.status == "rolled_back"
    assert set(live_cnames) == {"manual15.home.arpa,router.home.arpa", "sillytavern.box,stale15.home.arpa"}


def test_cname15_upsert_edge_api_accepts_hostname_and_rejects_ip_mismatch(tmp_path: Path) -> None:
    app = build_app(paths=DataPaths(tmp_path / "data-cname15"), allowed_hosts=("127.0.0.1",))
    with TestClient(app, base_url="http://127.0.0.1:8780", client=("127.0.0.1", 50015)) as client:
        created = client.post(
            "/api/services/topology/actions/create-draft",
            json={"draft_id": "cname15-draft", "title": "CNAME hostname target", "source": "ui"},
        )
        assert created.status_code == 200
        edge_data = {
            "kind": "dns_record",
            "fqdn": "sillytavern.box",
            "record_type": "CNAME",
            "target_host": "brain-1.home.arpa",
        }
        edge: dict[str, object] = {
            "id": "dns-cname15-api",
            "source_node": "pihole-1",
            "source_socket": "records",
            "target_node": "brain-1",
            "target_socket": "dns-target",
            "data": edge_data,
        }
        ok = client.post("/api/services/topology/actions/upsert-edge", json={"draft_id": "cname15-draft", "edge": edge})
        assert ok.status_code == 200, ok.text
        stored = next(e for e in ok.json()["graph"]["edges"] if e["id"] == "dns-cname15-api")
        assert stored["data"]["target_host"] == "brain-1.home.arpa"

        bad_edge = {**edge, "data": {**edge_data, "record_type": "A"}}
        bad = client.post(
            "/api/services/topology/actions/upsert-edge", json={"draft_id": "cname15-draft", "edge": bad_edge}
        )
        assert bad.status_code == 422
