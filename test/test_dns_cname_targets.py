"""CNAME `dns_record` edges carry validated hostname targets; A/AAAA keep strict IP targets (issue #15)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import aiosqlite
import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import JsonValue, ValidationError

from homelab_fleet.core import db as db_module
from homelab_fleet.core.db import MIGRATIONS, Database
from homelab_fleet.core.paths import DataPaths
from homelab_fleet.domain.planner import FieldChange, PlanStep, VerificationSpec
from homelab_fleet.domain.seed import default_topology
from homelab_fleet.domain.topology import (
    DnsRecordEdgeData,
    PiholeDnsConfig,
    SecretRef,
    TopologyEdge,
    TopologyGraph,
    canonical_topology_hash,
    drop_cname_target_ips,
)
from homelab_fleet.drivers.pihole import PiholeDriver, desired_dns_records
from homelab_fleet.drivers.protocol import DriverContext
from homelab_fleet.drivers.secret_resolver import DictSecretResolver
from homelab_fleet.server import build_app, build_runtime
from homelab_fleet.services.topology import TopologyService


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
        ({"record_type": "CNAME", "target_host": "192.168.2.2"}, "not an IP address"),
        ({"record_type": "CNAME", "target_host": "2130706433"}, "not an IP address"),
        ({"record_type": "CNAME", "target_host": "brain-1.123"}, "not an IP address"),
        ({"record_type": "CNAME", "target_host": "fd00::2"}, "RFC 1123 hostname"),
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
    base_edges = [
        e for e in graph.edges if not (isinstance(e.data, DnsRecordEdgeData) and e.data.record_type == "CNAME")
    ]
    before = TopologyGraph(racks=graph.racks, nodes=other_nodes, edges=base_edges)
    after = TopologyGraph(racks=graph.racks, nodes=other_nodes, edges=[*base_edges, explicit])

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


def _cname15_legacy_graph() -> dict[str, JsonValue]:
    graph = default_topology()
    edges: list[JsonValue] = [edge.model_dump(mode="json") for edge in graph.edges]
    edges.append(
        {
            "id": "dns-cname15-legacy",
            "source_node": "pihole-1",
            "source_socket": "records",
            "target_node": "brain-1",
            "target_socket": "dns-target",
            "data": {
                "kind": "dns_record",
                "fqdn": "legacy15.home.arpa",
                "record_type": "CNAME",
                "target_ip": "192.168.2.2",
            },
        }
    )
    return {**graph.model_dump(mode="json"), "edges": edges}


def test_cname15_drop_cname_target_ips_only_touches_legacy_cname_edges() -> None:
    legacy = _cname15_legacy_graph()
    migrated, changed = drop_cname_target_ips(legacy)
    assert changed == ["dns-cname15-legacy"]
    assert isinstance(migrated, dict) and isinstance(migrated["edges"], list)
    by_id = {edge["id"]: edge for edge in migrated["edges"] if isinstance(edge, dict)}
    assert by_id["dns-cname15-legacy"]["data"] == {
        "kind": "dns_record",
        "fqdn": "legacy15.home.arpa",
        "record_type": "CNAME",
        "target_ip": None,
    }
    legacy_edges = legacy["edges"]
    assert isinstance(legacy_edges, list)
    assert migrated["edges"][:-1] == legacy_edges[:-1]  # A records keep target_ip
    assert TopologyGraph.model_validate(migrated).revision == legacy["revision"]
    assert drop_cname_target_ips(migrated) == (migrated, [])
    assert drop_cname_target_ips(None) == (None, [])
    assert drop_cname_target_ips({"edges": "nope"}) == ({"edges": "nope"}, [])


def _cname15_seed_legacy_db(path: Path) -> None:
    """Write a database the way the previous schema left it: user_version 1, CNAME edges holding target_ip."""
    path.parent.mkdir(parents=True, exist_ok=True)
    first = MIGRATIONS[0]
    assert isinstance(first, tuple)
    legacy = _cname15_legacy_graph()
    draft = {
        "draft_id": "cname15-legacy-draft",
        "title": "Legacy CNAME draft",
        "base_revision": legacy["revision"],
        "source": "ui",
        "created_at": 1.0,
        "graph": legacy,
        "topology_hash": "",
    }
    conn = sqlite3.connect(path)
    try:
        for statement in first:
            conn.execute(statement)
        conn.execute("PRAGMA user_version = 1")
        conn.executemany(
            "INSERT INTO kv (namespace, key, value, updated_at) VALUES (?, ?, ?, 0)",
            [
                ("topology", "committed", json.dumps(legacy)),
                ("drafts", "cname15-legacy-draft", json.dumps(draft)),
                ("config", "topology", json.dumps({"auto_seed_default_network": True})),
            ],
        )
        conn.commit()
    finally:
        conn.close()


async def test_cname15_legacy_stored_cname_target_ip_is_migrated_and_loads(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    paths = DataPaths(tmp_path / "data-cname15-legacy")
    _cname15_seed_legacy_db(paths.database)

    runtime = build_runtime(paths)
    await runtime.start()
    try:
        topology = runtime.services["topology"]
        assert isinstance(topology, TopologyService)
        for graph in (topology.committed, topology.get_draft("cname15-legacy-draft").graph):
            legacy_edge = next(edge for edge in graph.edges if edge.id == "dns-cname15-legacy")
            assert isinstance(legacy_edge.data, DnsRecordEdgeData)
            assert legacy_edge.data.target_ip is None and legacy_edge.data.target_host is None
    finally:
        await runtime.stop()
    assert sum("rewrote stored" in record.getMessage() for record in caplog.records) == 2

    conn = sqlite3.connect(paths.database)
    try:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == len(MIGRATIONS)
        config_row = conn.execute("SELECT value FROM kv WHERE namespace = 'config'").fetchone()[0]
        assert json.loads(config_row) == {"auto_seed_default_network": True}
    finally:
        conn.close()

    # The rewritten draft row hashes like the loaded model, so commit's stored-draft check still matches.
    conn = sqlite3.connect(paths.database)
    try:
        raw_draft = json.loads(
            conn.execute("SELECT value FROM kv WHERE namespace = 'drafts' AND key = 'cname15-legacy-draft'").fetchone()[
                0
            ]
        )
    finally:
        conn.close()
    stored_hash = hashlib.sha256(
        json.dumps(raw_draft["graph"], sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    assert stored_hash == canonical_topology_hash(TopologyGraph.model_validate(raw_draft["graph"]))
    assert raw_draft["topology_hash"] == stored_hash

    # Reopening a migrated database rewrites nothing.
    caplog.clear()
    database = await Database.open(paths.database)
    await database.close()
    assert not any("rewrote stored" in record.getMessage() for record in caplog.records)


async def test_cname15_migration_rereads_version_under_the_write_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A process that read a stale user_version before another finished migrating must not re-run or write."""
    db_path = tmp_path / "data-cname15-race" / "fleet.db"
    _cname15_seed_legacy_db(db_path)
    calls: list[str] = []

    def counting(namespace: str, _value: JsonValue) -> JsonValue | None:
        calls.append(namespace)
        return None

    monkeypatch.setattr(db_module, "MIGRATIONS", (*MIGRATIONS, counting))
    database = await Database.open(db_path)
    try:
        calls.clear()
        real_user_version = Database._user_version
        reads: list[int] = []

        async def first_read_stale(self: Database) -> int:
            if not reads:
                reads.append(0)
                return 0
            return await real_user_version(self)

        monkeypatch.setattr(Database, "_user_version", first_read_stale)
        version_before = await database.data_version()
        await database._migrate()
        assert calls == []
        assert not database._connection.in_transaction
        assert await database.data_version() == version_before
    finally:
        await database.close()
    conn = sqlite3.connect(db_path)
    try:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == len(MIGRATIONS) + 1
    finally:
        conn.close()


async def test_cname15_failed_migration_rolls_back_and_keeps_the_original_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    db_path = tmp_path / "data-cname15-fail" / "fleet.db"
    _cname15_seed_legacy_db(db_path)

    def boom(namespace: str, value: JsonValue) -> JsonValue | None:
        if namespace == "topology":
            raise RuntimeError("cname15 migration failure")
        return None

    monkeypatch.setattr(db_module, "MIGRATIONS", (*MIGRATIONS, boom))
    with pytest.raises(RuntimeError, match="cname15 migration failure"):
        await Database.open(db_path)
    conn = sqlite3.connect(db_path)
    try:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 1
        committed = json.loads(conn.execute("SELECT value FROM kv WHERE namespace = 'topology'").fetchone()[0])
    finally:
        conn.close()
    legacy_edge = next(edge for edge in committed["edges"] if edge["id"] == "dns-cname15-legacy")
    assert legacy_edge["data"]["target_ip"] == "192.168.2.2"
    assert not any("rewrote stored" in record.getMessage() for record in caplog.records)


def test_cname15_migration_helpers_handle_odd_rows() -> None:
    legacy = _cname15_legacy_graph()
    # A draft that fails validation for an unrelated reason is still rewritten, just not canonicalized.
    broken_draft: JsonValue = {"draft_id": "cname15-broken", "graph": legacy}
    rewritten = db_module._drop_stored_cname_target_ips("drafts", broken_draft)
    assert isinstance(rewritten, dict) and set(rewritten) == {"draft_id", "graph"}
    assert (
        db_module._drop_stored_cname_target_ips("drafts", {"graph": default_topology().model_dump(mode="json")}) is None
    )
    assert db_module._drop_stored_cname_target_ips("config", legacy) is None


async def _cname15_open_unmigrated_database(db_path: Path) -> Database:
    """Open a Database handle against an existing SQLite file without running `_migrate` yet."""
    connection = await aiosqlite.connect(db_path, isolation_level=None)
    connection.row_factory = sqlite3.Row
    await connection.execute("PRAGMA journal_mode=WAL")
    await connection.execute("PRAGMA synchronous=NORMAL")
    await connection.execute("PRAGMA busy_timeout=5000")
    read_connection = await aiosqlite.connect(db_path, isolation_level=None)
    read_connection.row_factory = sqlite3.Row
    await read_connection.execute("PRAGMA query_only=ON")
    await read_connection.execute("PRAGMA busy_timeout=5000")
    return Database(connection, read_connection, db_path)


@pytest.mark.parametrize("statement", ["BEGIN IMMEDIATE", "COMMIT"])
async def test_cname15_cancelled_migration_releases_the_writer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, statement: str
) -> None:
    """Cancelling `_migrate` during BEGIN IMMEDIATE or COMMIT propagates CancelledError and releases the writer."""
    db_path = tmp_path / f"data-cname15-cancel-{statement.lower().replace(' ', '-')}" / "fleet.db"
    _cname15_seed_legacy_db(db_path)
    database = await _cname15_open_unmigrated_database(db_path)
    try:
        original_execute = database._connection.execute
        fired = False

        def cancel_on_statement(sql: str, *args: Any, **kwargs: Any) -> Any:
            nonlocal fired
            if sql == statement and not fired:
                fired = True
                task = asyncio.current_task()
                assert task is not None
                task.cancel()
            return original_execute(sql, *args, **kwargs)

        with monkeypatch.context() as mp:
            mp.setattr(database._connection, "execute", cancel_on_statement)
            migrate_task = asyncio.create_task(database._migrate())
            with pytest.raises(asyncio.CancelledError):
                await migrate_task

        # One round trip on the writer runs everything still queued behind the cancelled statement.
        await database.data_version()
        assert not database._connection.in_transaction

        conn = sqlite3.connect(db_path)
        try:
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            committed = json.loads(conn.execute("SELECT value FROM kv WHERE namespace = 'topology'").fetchone()[0])
        finally:
            conn.close()
        legacy_edge = next(edge for edge in committed["edges"] if edge["id"] == "dns-cname15-legacy")
        if statement == "BEGIN IMMEDIATE":
            assert version == 1
            assert legacy_edge["data"]["target_ip"] == "192.168.2.2"
        else:
            # COMMIT still ran on aiosqlite's FIFO worker thread; rollback queued behind it as a no-op.
            assert version == len(MIGRATIONS)
            assert legacy_edge["data"]["target_ip"] is None
        assert not any("rewrote stored" in record.getMessage() for record in caplog.records)

        # Another process can immediately open/migrate and write without hitting a held transaction lock.
        other = await Database.open(db_path)
        try:
            await other.kv_put("cname15-cancel", "other-writer", "unlocked")
        finally:
            await other.close()
        assert await database.kv_get("cname15-cancel", "other-writer") == "unlocked"
    finally:
        await database.close()


async def test_cname15_locked_migration_keeps_original_error(tmp_path: Path) -> None:
    """When BEGIN IMMEDIATE fails on a locked DB, `_rollback` stays a no-op and preserves OperationalError."""
    db_path = tmp_path / "data-cname15-locked" / "fleet.db"
    _cname15_seed_legacy_db(db_path)
    database = await _cname15_open_unmigrated_database(db_path)
    blocker = await aiosqlite.connect(db_path, isolation_level=None)
    try:
        await database._connection.execute("PRAGMA busy_timeout=0")
        await blocker.execute("BEGIN IMMEDIATE")
        with pytest.raises(sqlite3.OperationalError, match="database is locked"):
            await database._migrate()
        await blocker.rollback()

        assert not database._connection.in_transaction
        await database._connection.execute("PRAGMA busy_timeout=5000")
        await database._migrate()
        assert await database._user_version() == len(MIGRATIONS)
    finally:
        await blocker.close()
        await database.close()
