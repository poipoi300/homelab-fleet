"""Integration tests for Runtime, services, atomic DB commits, FastAPI HTTP/WS, /api/enroll, MCP tiers, and CLI."""

from __future__ import annotations

import asyncio
import io
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.datastructures import Headers

from homelab_fleet.api.access import (
    is_loopback_peer,
    origin_host,
    parse_host_name,
    resolve_actor,
    resolve_enroll_client_key,
    resolve_http_identity,
)
from homelab_fleet.api.app import _SlidingWindowRateLimiter
from homelab_fleet.cli import main as cli_main
from homelab_fleet.core.db import ApprovalConsumedError, EnrollmentError, TopologyConflictError
from homelab_fleet.core.paths import DataPaths
from homelab_fleet.core.service import ActionError, NoInput
from homelab_fleet.domain.profiles import HardwareMixin, NodeProfile
from homelab_fleet.domain.provisioning import BundleRequest
from homelab_fleet.domain.topology import (
    AppServiceConfig,
    DependsOnEdgeData,
    FleetNode,
    HostsWorkloadEdgeData,
    LinuxHostConfig,
    TopologyEdge,
)
from homelab_fleet.mcp_server.server import FleetMcpServer
from homelab_fleet.server import build_app, build_runtime
from homelab_fleet.services.audit import AuditService, ListAuditInput
from homelab_fleet.services.dashboard import DashboardService, ToggleServiceInput
from homelab_fleet.services.drivers import DriversService
from homelab_fleet.services.inventory import ImportDiscoveredInput, InventoryConfig, InventoryService
from homelab_fleet.services.planner import PlannerService, SimulateInput
from homelab_fleet.services.profiles import (
    BuildUsbBundleInput,
    ProfilesService,
    RedeemEnrollmentInput,
    ResolveProfileInput,
    RevokeEnrollmentInput,
    UpsertMixinInput,
    UpsertProfileInput,
)
from homelab_fleet.services.rack import RackService
from homelab_fleet.services.topology import (
    CreateDraftInput,
    DeleteEdgeInput,
    DeleteNodeInput,
    DraftRef,
    TopologyService,
    UpsertEdgeInput,
    UpsertNodeInput,
)

DUMMY_SHA = "b" * 64
DUMMY_PUBKEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForIntegrationTests operator@test"
DUMMY_WG_PUBKEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="


def test_access_helpers_enforce_fail_closed_trusted_proxies_and_no_testclient_bypass() -> None:
    assert parse_host_name("[::1]") == "::1"
    assert parse_host_name("::ffff:127.0.0.1") == "127.0.0.1"
    assert parse_host_name("Fleet.Home.Arpa") == "fleet.home.arpa"
    with pytest.raises(ValueError):
        parse_host_name("*.home.arpa")
    assert origin_host("http://127.0.0.1:5180") == "127.0.0.1"
    assert origin_host("null") is None
    assert is_loopback_peer("127.0.0.1") is True
    assert is_loopback_peer("testclient") is False

    # Bounded rate limiter never evicts actively blocked buckets when decoy peers flood max_keys
    limiter = _SlidingWindowRateLimiter(max_requests=1, window_s=10.0, max_keys=2)
    assert limiter.check("peer-a", now=0.0) == (True, False)
    assert limiter.check("peer-a", now=1.0) == (False, True)
    assert limiter.check("peer-a", now=2.0) == (False, False)
    assert limiter.check("peer-b", now=2.0) == (True, False)
    # Decoy peer-c at t=3.0 cannot evict actively blocked peer-a (all buckets blocked -> fail closed)
    assert limiter.check("peer-c", now=3.0) == (False, False)
    assert limiter.check("peer-a", now=3.5) == (False, False)
    # Once window expires, stale buckets are evicted cleanly
    assert limiter.check("peer-c", now=20.0) == (True, False)
    assert limiter.check("peer-d", now=21.0) == (True, False)

    # Duplicate Remote-User headers rejected fail-closed (401), multiple Remote-Groups headers combined
    dup_user_headers = Headers(raw=[(b"remote-user", b"alice"), (b"remote-user", b"admin")])
    with pytest.raises(ActionError) as dup_user_err:
        resolve_http_identity(dup_user_headers, "192.168.2.2", frozenset({"192.168.2.2"}))
    assert dup_user_err.value.status == 401
    multi_group_headers = Headers(
        raw=[(b"remote-user", b"operator"), (b"remote-groups", b"users"), (b"remote-groups", b"admins")]
    )
    assert resolve_http_identity(multi_group_headers, "192.168.2.2", frozenset({"192.168.2.2"})) == (
        "operator",
        "full_operator",
    )

    # Trusted-proxy X-Forwarded-For extracts rightmost untrusted client IP for /api/enroll rate limiting
    xff_headers = Headers({"x-forwarded-for": "203.0.113.5, 192.168.2.6, 127.0.0.1"})
    assert resolve_enroll_client_key(xff_headers, "127.0.0.1", frozenset({"127.0.0.1"})) == "192.168.2.6"
    assert resolve_enroll_client_key(xff_headers, "::ffff:192.168.2.7", frozenset({"127.0.0.1"})) == "192.168.2.7"

    # Non-blocked bucket eviction when max_keys is full while another peer is blocked
    lim2 = _SlidingWindowRateLimiter(max_requests=2, window_s=60.0, max_keys=2)
    assert lim2.check("attacker", now=1.0) == (True, False)
    assert lim2.check("attacker", now=1.1) == (True, False)
    assert lim2.check("attacker", now=1.2) == (False, True)
    assert lim2.check("normal-1", now=1.3) == (True, False)
    assert lim2.check("normal-2", now=1.4) == (True, False)
    assert lim2.check("attacker", now=1.5) == (False, False)

    headers = Headers({"remote-user": "operator"})
    assert resolve_actor(headers, "192.168.2.2", frozenset({"192.168.2.2"})) == "operator"
    assert resolve_actor(headers, "192.168.2.99", frozenset({"192.168.2.2"})) == "local"

    # Fail-closed Remote-Groups mapping: missing or unknown group -> read_only!
    assert resolve_http_identity(Headers({}), "127.0.0.1", frozenset()) == ("local", "full_operator")
    assert resolve_http_identity(
        Headers({"remote-user": "operator", "remote-groups": "admins"}), "192.168.2.2", frozenset({"192.168.2.2"})
    ) == ("operator", "full_operator")
    assert resolve_http_identity(
        Headers({"remote-user": "ops", "remote-groups": "fleet-operator"}), "192.168.2.2", frozenset({"192.168.2.2"})
    ) == ("ops", "full_operator")
    assert resolve_http_identity(
        Headers({"remote-user": "toggler", "remote-groups": "fleet-apply-safe"}),
        "192.168.2.2",
        frozenset({"192.168.2.2"}),
    ) == ("toggler", "apply_safe")
    assert resolve_http_identity(
        Headers({"remote-user": "planner", "remote-groups": "fleet-planner"}),
        "192.168.2.2",
        frozenset({"192.168.2.2"}),
    ) == ("planner", "plan_only")
    assert resolve_http_identity(
        Headers({"remote-user": "family", "remote-groups": "users"}),
        "192.168.2.2",
        frozenset({"192.168.2.2"}),
    ) == ("family", "read_only")
    assert resolve_http_identity(
        Headers({"remote-user": "nogroups"}),
        "192.168.2.2",
        frozenset({"192.168.2.2"}),
    ) == ("nogroups", "read_only")
    # Same-host loopback proxy (--trusted-proxy 127.0.0.1) blocks ALL loopback aliases without Remote-User!
    for loopback_peer in ("127.0.0.1", "::1", "::ffff:127.0.0.1", "127.0.0.2"):
        with pytest.raises(ActionError) as same_host_no_user:
            resolve_http_identity(Headers({}), loopback_peer, frozenset({"127.0.0.1"}))
        assert same_host_no_user.value.status == 401
    with pytest.raises(ActionError) as untrusted_peer:
        resolve_http_identity(Headers({"remote-user": "spoof"}), "192.168.2.99", frozenset({"192.168.2.2"}))
    assert untrusted_peer.value.status == 403


def test_fastapi_http_websocket_spa_enroll_and_origin_guard(tmp_path: Path) -> None:
    static_dir = tmp_path / "dist"
    (static_dir / "assets").mkdir(parents=True)
    (static_dir / "index.html").write_text("<!doctype html><html><body>fleet</body></html>", encoding="utf-8")
    (static_dir / "assets" / "app.js").write_text("console.log('ok');", encoding="utf-8")

    app = build_app(
        paths=DataPaths(tmp_path / "data"),
        static_dir=static_dir,
        allowed_hosts=("127.0.0.1", "localhost", "192.168.2.2"),
    )
    with TestClient(app, base_url="http://127.0.0.1:8780", client=("127.0.0.1", 50000)) as client:
        assert client.get("/api/health").json() == {"status": "ok", "services": 8}

        assert "fleet" in client.get("/").text
        assert "console.log" in client.get("/assets/app.js").text
        assert client.get("/api/nonexistent").status_code == 404

        forbidden = client.get("/api/services", headers={"Origin": "https://evil.example"})
        assert forbidden.status_code == 403
        # Cross-port localhost Origin (e.g. ComfyUI :8188 against :8780) is blocked on HTTP and WS!
        cross_port = client.get("/api/services", headers={"Origin": "http://localhost:8188"})
        assert cross_port.status_code == 403

        descriptors = client.get("/api/services").json()
        service_ids = {desc["id"] for desc in descriptors}
        assert {"dashboard", "topology", "rack", "profiles", "planner", "inventory", "drivers", "audit"} == service_ids

        # Config GET/PUT round-trip + audit trail
        cfg = client.get("/api/services/dashboard/config").json()
        assert cfg["show_planned_cards"] is True
        updated_cfg = client.put("/api/services/dashboard/config", json={**cfg, "show_planned_cards": False})
        assert updated_cfg.status_code == 200
        audit_state = client.get("/api/services/audit/state").json()["state"]
        assert any(entry["action"] == "dashboard.update-config" for entry in audit_state["recent"])

        # Dashboard cards & controllable toggle
        dash_state = client.get("/api/services/dashboard/state").json()["state"]
        assert dash_state["total_count"] >= 5
        toggled = client.post(
            "/api/services/dashboard/actions/toggle-service",
            json={"node_id": "sillytavern-app", "enabled": False},
        )
        assert toggled.status_code == 200
        assert toggled.json()["enabled"] is False
        assert toggled.json()["status"] == "stopped"

        denied = client.post(
            "/api/services/dashboard/actions/toggle-service",
            json={"node_id": "bitwarden-app", "enabled": False},
        )
        assert denied.status_code == 403

        # Invalid ProfilesConfig.hub_url is rejected at PUT /config (HTTP 422, never deferred HTTP 500)
        bad_prof_cfg = client.put(
            "/api/services/profiles/config",
            json={"hub_url": "http://192.168.2.2:8780", "hub_cert_sha256": "0" * 64, "enrollment_ttl_s": 3600},
        )
        assert bad_prof_cfg.status_code == 422

        # Deleting a referenced host returns HTTP 422 + audit row (never HTTP 500!)
        assert (
            client.post(
                "/api/services/topology/actions/create-draft",
                json={"draft_id": "del-ref", "title": "Delete referenced host", "source": "ui"},
            ).status_code
            == 200
        )
        del_host = client.post(
            "/api/services/topology/actions/delete-node",
            json={"draft_id": "del-ref", "node_id": "brain-1"},
        )
        assert del_host.status_code == 422

        # Mint a real USB bundle, then redeem it from a non-loopback booting node via POST /api/enroll!
        bundle_resp = client.post(
            "/api/services/profiles/actions/build-usb-bundle",
            json={
                "node_id": "truenas-r1-c2",
                "bundle": {"ssh_authorized_keys": [DUMMY_PUBKEY], "arcus_sha256": DUMMY_SHA},
            },
        )
        assert bundle_resp.status_code == 200
        ticket_data = json.loads(bundle_resp.json()["files"]["enrollment.json"])

        with client.websocket_connect("/api/events", headers={"host": "127.0.0.1:8780"}) as ws:
            hello = ws.receive_json()
            assert hello["kind"] == "hello"
            res = client.post(
                "/api/services/dashboard/actions/toggle-service",
                json={"node_id": "sillytavern-app", "enabled": True},
            )
            assert res.status_code == 200
            ws.send_json({"kind": "resync"})
            seen_kinds: set[str] = set()
            for _ in range(4):
                frame = ws.receive_json()
                seen_kinds.add(frame["kind"])
                if "hello" in seen_kinds and ("state" in seen_kinds or "event" in seen_kinds):
                    break
            assert "hello" in seen_kinds

    # Non-loopback booting node (192.168.2.6) cannot read /api/services (403) but CAN enroll via POST /api/enroll!
    with TestClient(app, base_url="http://192.168.2.2:8780", client=("192.168.2.6", 55000)) as boot_client:
        assert boot_client.get("/api/services").status_code == 403
        enroll_ok = boot_client.post(
            "/api/enroll",
            json={
                "node_id": "truenas-r1-c2",
                "one_time_token": ticket_data["one_time_token"],
                "wireguard_public_key": DUMMY_WG_PUBKEY,
            },
        )
        assert enroll_ok.status_code == 200
        body = enroll_ok.json()
        assert body["token_id"] == ticket_data["token_id"]
        assert body["wireguard_public_key_stored"] is True
        # Replay is immediately blocked (403)
        replay = boot_client.post(
            "/api/enroll",
            json={
                "node_id": "truenas-r1-c2",
                "one_time_token": ticket_data["one_time_token"],
            },
        )
        assert replay.status_code == 403
        # Rate limiter triggers HTTP 429 on excessive probes
        statuses = [
            boot_client.post(
                "/api/enroll",
                json={"node_id": "truenas-r1-c2", "one_time_token": "x" * 24},
            ).status_code
            for _ in range(12)
        ]
        assert 429 in statuses


async def test_cross_process_atomic_commits_and_persistence(tmp_path: Path) -> None:
    """Two independent Runtime instances sharing one SQLite DB must never lose updates or double-spend approvals."""
    paths = DataPaths(tmp_path / "shared-data")
    rt_server = build_runtime(paths)
    rt_cli = build_runtime(paths)
    await rt_server.start()
    await rt_cli.start()
    try:
        topo_server = rt_server.services["topology"]
        topo_cli = rt_cli.services["topology"]
        planner_server = rt_server.services["planner"]
        planner_cli = rt_cli.services["planner"]
        assert isinstance(topo_server, TopologyService)
        assert isinstance(topo_cli, TopologyService)
        assert isinstance(planner_server, PlannerService)
        assert isinstance(planner_cli, PlannerService)

        # Both processes stage drafts against revision 1
        await topo_server.create_draft(CreateDraftInput(draft_id="server-draft", title="Server change"))
        await topo_cli.create_draft(CreateDraftInput(draft_id="cli-draft", title="CLI change"))

        # PRAGMA data_version live sync: server detects CLI's draft + audit entries automatically!
        await rt_cli.invoke(
            "topology",
            "create-draft",
            {"draft_id": "mcp-live-draft", "title": "From MCP process", "source": "mcp"},
            actor="mcp-proc",
            channel="mcp",
            tier="plan_only",
        )
        synced = await rt_server.sync_external_changes()
        assert synced is True
        assert any(draft.draft_id == "mcp-live-draft" for draft in topo_server.state.drafts)
        audit_server = rt_server.services["audit"]
        assert isinstance(audit_server, AuditService)
        assert any(entry.channel == "mcp" and entry.actor == "mcp-proc" for entry in audit_server.state.recent)

        # TOCTOU draft-swap defense: planning toggle A then mutating stored draft to drop eth-sw-brain -> HTTP 409!
        await topo_server.create_draft(CreateDraftInput(draft_id="toctou-draft", title="Safe toggle"))
        silly = topo_server.committed.node_map()["sillytavern-app"]
        assert isinstance(silly.config, AppServiceConfig)
        await topo_server.upsert_node(
            UpsertNodeInput(
                draft_id="toctou-draft",
                node=silly.model_copy(update={"config": silly.config.model_copy(update={"enabled": False})}),
            )
        )
        planned_safe = await planner_server.simulate(SimulateInput(draft_id="toctou-draft"))
        assert planned_safe.highest_risk == "low"
        # Poison the draft in SQLite behind planner's back before commit_draft executes
        await topo_cli.delete_edge(DeleteEdgeInput(draft_id="toctou-draft", edge_id="eth-sw-brain"))
        with pytest.raises(ActionError) as toctou_err:
            await topo_server.commit_draft(
                "toctou-draft",
                expected_graph=topo_server.get_draft("toctou-draft").graph,
                expected_topology_hash=planned_safe.topology_hash,
            )
        assert toctou_err.value.status == 409
        assert "changed concurrently" in toctou_err.value.message

        # CLI commits revision 1 -> 2 first; zombie-draft edit on committed draft fails 409 (never resurrects!)
        cli_draft_snapshot = topo_cli.get_draft("cli-draft")
        await topo_cli.commit_draft("cli-draft")
        assert topo_cli.committed.revision == 2
        with pytest.raises(ActionError) as zombie_err:
            await topo_server.save_draft(cli_draft_snapshot, update_only=True)
        assert zombie_err.value.status == 409

        # Server tries to commit stale base_revision=1 draft -> MUST fail with 409 (never overwrite CLI!)
        with pytest.raises(ActionError) as conflict:
            await topo_server.commit_draft("server-draft")
        assert conflict.value.status == 409
        assert topo_server.committed.revision == 2

        # Atomic approval token burn: critical draft mints token pinned to reviewed hash, applies once
        await topo_server.create_draft(CreateDraftInput(draft_id="crit-draft", title="Critical edit"))
        brain = topo_server.committed.node_map()["brain-1"]
        assert isinstance(brain.config, LinuxHostConfig)
        await topo_server.upsert_node(
            UpsertNodeInput(
                draft_id="crit-draft",
                node=brain.model_copy(update={"config": brain.config.model_copy(update={"ssh_port": 2222})}),
            )
        )
        crit_plan = await planner_server.simulate(SimulateInput(draft_id="crit-draft"))
        # Minting or applying with a stale topology_hash returns 409 Conflict (plan-to-apply pinning!)
        with pytest.raises(ActionError) as stale_mint:
            await rt_server.invoke(
                "planner",
                "mint-approval",
                {"draft_id": "crit-draft", "expected_topology_hash": "0" * 64},
                actor="operator",
                channel="cli",
                tier="full_operator",
            )
        assert stale_mint.value.status == 409
        receipt = await rt_server.invoke(
            "planner",
            "mint-approval",
            {
                "draft_id": "crit-draft",
                "expected_topology_hash": crit_plan.topology_hash,
                "expected_plan_id": crit_plan.plan_id,
            },
            actor="operator",
            channel="cli",
            tier="full_operator",
        )
        with pytest.raises(ActionError) as stale_apply:
            await rt_cli.invoke(
                "planner",
                "apply",
                {
                    "draft_id": "crit-draft",
                    "expected_topology_hash": "0" * 64,
                    "approval_token": receipt.model_dump()["approval_token"],
                },
                actor="cli-user",
                channel="cli",
                tier="full_operator",
            )
        assert stale_apply.value.status == 409
        applied = await rt_cli.invoke(
            "planner",
            "apply",
            {
                "draft_id": "crit-draft",
                "expected_topology_hash": crit_plan.topology_hash,
                "expected_plan_id": crit_plan.plan_id,
                "approval_token": receipt.model_dump()["approval_token"],
            },
            actor="cli-user",
            channel="cli",
            tier="full_operator",
        )
        assert applied.model_dump()["new_revision"] == 3
        row = await rt_cli.db.fetch_one("SELECT token_hash, consumed_at FROM approval_tokens")
        assert row is not None and row["consumed_at"] is not None

        # Concurrent two-runtime draft RMW edits to distinct nodes preserve BOTH edits (zero lost updates!)
        await topo_server.create_draft(CreateDraftInput(draft_id="rmw-draft", title="Concurrent edits"))
        bw = topo_server.committed.node_map()["bitwarden-app"]
        st = topo_server.committed.node_map()["sillytavern-app"]
        await asyncio.gather(
            topo_server.upsert_node(
                UpsertNodeInput(draft_id="rmw-draft", node=bw.model_copy(update={"label": "Bitwarden Renamed"}))
            ),
            topo_cli.upsert_node(
                UpsertNodeInput(draft_id="rmw-draft", node=st.model_copy(update={"label": "SillyTavern Renamed"}))
            ),
        )
        await topo_server.reload_from_db()
        merged_nodes = topo_server.get_draft("rmw-draft").graph.node_map()
        assert merged_nodes["bitwarden-app"].label == "Bitwarden Renamed"
        assert merged_nodes["sillytavern-app"].label == "SillyTavern Renamed"

        # Concurrent create_draft with same ID: strictly 1 succeeds, 1 fails with 409 (no silent overwrite)
        create_results = await asyncio.gather(
            topo_server.create_draft(CreateDraftInput(draft_id="race-create", title="First")),
            topo_cli.create_draft(CreateDraftInput(draft_id="race-create", title="Second")),
            return_exceptions=True,
        )
        ok_creates = [r for r in create_results if not isinstance(r, BaseException)]
        err_creates = [r for r in create_results if isinstance(r, ActionError)]
        assert len(ok_creates) == 1 and len(err_creates) == 1 and err_creates[0].status == 409

        # Expired approval token rejected atomically inside commit_topology_atomic SQL!
        await rt_cli.db.execute(
            "INSERT INTO approval_tokens (token_hash, plan_id, topology_hash, issued_by, created_at, expires_at) "
            "VALUES (?, 'plan-exp', ?, 'operator', 1.0, 2.0)",
            ("e" * 64, "f" * 64),
        )
        with pytest.raises(ApprovalConsumedError):
            await rt_cli.db.commit_topology_atomic(
                expected_revision=3,
                next_graph_json="{}",
                draft_id=None,
                approval_token_hash="e" * 64,
                approval_plan_id="plan-exp",
                approval_topology_hash="f" * 64,
                now=9999.0,
            )

        # Isolated WAL reader connection NEVER observes uncommitted writes inside BEGIN IMMEDIATE!
        await topo_server.create_draft(CreateDraftInput(draft_id="iso-draft", title="Isolation check"))
        iso_plan = await planner_server.simulate(SimulateInput(draft_id="iso-draft"))
        torn_seen = False

        async def _probe_reads() -> None:
            nonlocal torn_seen
            for _ in range(15):
                row_check = await rt_cli.db.fetch_one(
                    "SELECT "
                    "(SELECT value FROM kv WHERE namespace='topology' AND key='committed') AS comm, "
                    "(SELECT COUNT(*) FROM kv WHERE namespace='drafts' AND key='iso-draft') AS dcnt"
                )
                assert row_check is not None
                comm_rev = json.loads(row_check["comm"])["revision"]
                # Revision 4 must NEVER be visible while iso-draft still exists (atomic commit + delete!)
                if comm_rev == 4 and int(row_check["dcnt"]) == 1:
                    torn_seen = True
                await asyncio.sleep(0)

        await asyncio.gather(
            rt_cli.invoke(
                "planner",
                "apply",
                {"draft_id": "iso-draft", "expected_topology_hash": iso_plan.topology_hash},
                actor="cli-user",
                channel="cli",
                tier="full_operator",
            ),
            _probe_reads(),
        )
        assert torn_seen is False

        # Cross-process config reload updates service config cleanly
        dash_cli = rt_cli.services["dashboard"]
        dash_server = rt_server.services["dashboard"]
        assert isinstance(dash_cli, DashboardService) and isinstance(dash_server, DashboardService)
        await dash_cli.update_config(dash_cli.config.model_copy(update={"show_planned_cards": False}))
        await rt_server.sync_external_changes()
        assert dash_server.config.show_planned_cards is False

        # Direct atomic DB conflict & double-burn guards + execute_many + cross-process profile reload
        with pytest.raises(TopologyConflictError):
            await rt_cli.db.commit_topology_atomic(
                expected_revision=1,
                next_graph_json="{}",
                draft_id=None,
                approval_token_hash=None,
                now=1.0,
            )
        with pytest.raises(ApprovalConsumedError):
            await rt_cli.db.commit_topology_atomic(
                expected_revision=4,
                next_graph_json="{}",
                draft_id=None,
                approval_token_hash=str(row["token_hash"]),
                now=1.0,
            )
        await rt_cli.db.execute_many(
            "INSERT INTO kv (namespace, key, value, updated_at) VALUES (?, ?, ?, ?)",
            [("test_ns", "k1", '"v1"', 1.0), ("test_ns", "k2", '"v2"', 1.0)],
        )
        assert await rt_cli.db.kv_get("test_ns", "k1") == "v1"

        # Cross-process profile reload
        prof_server = rt_server.services["profiles"]
        prof_cli = rt_cli.services["profiles"]
        assert isinstance(prof_server, ProfilesService)
        assert isinstance(prof_cli, ProfilesService)
        await prof_cli.upsert_profile(
            UpsertProfileInput(
                profile=NodeProfile(
                    id="cli-shared-prof", title="Shared Profile", node_kind="linux_host", values={"ssh_port": 2200}
                )
            )
        )
        reloaded_res = await prof_server.resolve(ResolveProfileInput(profile_id="cli-shared-prof"))
        assert reloaded_res.values["ssh_port"] == 2200

        # Direct enrollment atomic error paths (unknown token, wrong node, expired token)
        with pytest.raises(EnrollmentError):
            await rt_cli.db.consume_enrollment_atomic(
                token_hash="0" * 64, node_id="truenas-r1-c2", now=10.0, wireguard_public_key=None
            )
        await rt_cli.db.execute(
            "INSERT INTO enrollment_tokens (token_id, node_id, token_hash, created_at, expires_at) "
            "VALUES ('enr-expired1', 'truenas-r1-c2', ?, 1.0, 2.0)",
            ("1" * 64,),
        )
        with pytest.raises(EnrollmentError, match="different node"):
            await rt_cli.db.consume_enrollment_atomic(
                token_hash="1" * 64, node_id="other-node", now=1.5, wireguard_public_key=None
            )
        with pytest.raises(EnrollmentError, match="expired"):
            await rt_cli.db.consume_enrollment_atomic(
                token_hash="1" * 64, node_id="truenas-r1-c2", now=10.0, wireguard_public_key=None
            )
        with pytest.raises(EnrollmentError, match="different node"):
            await rt_cli.db.verify_enrollment_token(token_hash="1" * 64, node_id="other-node", now=1.5)
        with pytest.raises(EnrollmentError, match="expired"):
            await rt_cli.db.verify_enrollment_token(token_hash="1" * 64, node_id="truenas-r1-c2", now=10.0)
    finally:
        await rt_cli.stop()
        await rt_server.stop()


async def test_topology_profiles_enrollment_dashboard_preflight_and_persistence(tmp_path: Path) -> None:
    paths = DataPaths(tmp_path / "data")
    runtime = build_runtime(paths)
    await runtime.start()
    try:
        topology = runtime.services["topology"]
        profiles = runtime.services["profiles"]
        dashboard = runtime.services["dashboard"]
        rack = runtime.services["rack"]
        drivers = runtime.services["drivers"]
        audit = runtime.services["audit"]
        assert isinstance(topology, TopologyService)
        assert isinstance(profiles, ProfilesService)
        assert isinstance(dashboard, DashboardService)
        assert isinstance(rack, RackService)
        assert isinstance(drivers, DriversService)
        assert isinstance(audit, AuditService)

        assert len((await rack.refresh(NoInput())).racks) == 1
        assert (await dashboard.refresh(NoInput())).total_count >= 5
        assert any(item.node_kind == "truenas_blade" for item in (await drivers.catalog(NoInput())).drivers)

        # Dashboard toggle_service skips no-op toggles without bumping revision, and blocks HOST_PORT_CONFLICT
        rev_before_noop = topology.committed.revision
        noop_card = await dashboard.toggle_service(ToggleServiceInput(node_id="sillytavern-app", enabled=True))
        assert noop_card.enabled is True
        assert topology.committed.revision == rev_before_noop

        await topology.create_draft(CreateDraftInput(draft_id="add-shadow-8000", title="Add disabled shadow :8000"))
        shadow = FleetNode(
            id="shadow-app",
            label="Shadow App",
            config=AppServiceConfig(
                host_node_id="workstation-1",
                port=8000,
                launch_url="http://192.168.2.50:8000",
                enabled=False,
                controllable=True,
            ),
        )
        await topology.upsert_node(UpsertNodeInput(draft_id="add-shadow-8000", node=shadow))
        await topology.upsert_edge(
            UpsertEdgeInput(
                draft_id="add-shadow-8000",
                edge=TopologyEdge(
                    id="host-pc-shadow",
                    source_node="workstation-1",
                    source_socket="workloads",
                    target_node="shadow-app",
                    target_socket="hosted-on",
                    data=HostsWorkloadEdgeData(isolation="native"),
                ),
            )
        )
        await topology.commit_draft("add-shadow-8000")
        with pytest.raises(ActionError) as conflict_toggle:
            await dashboard.toggle_service(ToggleServiceInput(node_id="shadow-app", enabled=True))
        assert conflict_toggle.value.status == 409
        assert "HOST_PORT_CONFLICT" in conflict_toggle.value.message

        # Topology draft CRUD + monotonic reset_seed
        with pytest.raises(ActionError) as bad_slug:
            await topology.create_draft(CreateDraftInput(draft_id="BAD SLUG", title="Invalid"))
        assert bad_slug.value.status == 422

        await topology.create_draft(CreateDraftInput(draft_id="crud-draft", title="CRUD Test"))
        with pytest.raises(ActionError) as dup_draft:
            await topology.create_draft(CreateDraftInput(draft_id="crud-draft", title="Dup"))
        assert dup_draft.value.status == 409

        dep_edge = TopologyEdge(
            id="edge-silly-dep-bitwarden",
            source_node="sillytavern-app",
            source_socket="depends",
            target_node="bitwarden-app",
            target_socket="dep-in",
            data=DependsOnEdgeData(hard=False),
        )
        assert any(
            edge.id == dep_edge.id
            for edge in (await topology.upsert_edge(UpsertEdgeInput(draft_id="crud-draft", edge=dep_edge))).graph.edges
        )
        await topology.delete_edge(DeleteEdgeInput(draft_id="crud-draft", edge_id=dep_edge.id))
        await topology.delete_node(DeleteNodeInput(draft_id="crud-draft", node_id="sillytavern-app"))
        await topology.delete_draft(DraftRef(draft_id="crud-draft"))

        rev_before_reset = topology.committed.revision
        reset_graph = await topology.reset_seed(NoInput())
        assert reset_graph.revision == rev_before_reset + 1

        # Profiles resolve includes Layer 0 defaults, upsert_profile validates parent & child node_kind
        resolved = await profiles.resolve(
            ResolveProfileInput(
                profile_id="blade-truenas-scale",
                mixin_ids=["mixin-10gbe-nic"],
                params={"row": 2, "col": 1, "mgmt_ip": "192.168.2.8"},
                node_id="truenas-r2-c1",
            )
        )
        assert resolved.values["hostname"] == "truenas-r2-c1"
        assert any(entry.layer_kind == "default" for entry in resolved.provenance)

        derived = NodeProfile(
            id="blade-truenas-gpu",
            title="TrueNAS Blade with GPU",
            node_kind="truenas_blade",
            extends="blade-truenas-scale",
            values={"gpu_passthrough": True},
        )
        await profiles.upsert_profile(UpsertProfileInput(profile=derived))
        with pytest.raises(ActionError) as child_mismatch:
            await profiles.upsert_profile(
                UpsertProfileInput(
                    profile=NodeProfile(id="blade-truenas-scale", title="Mutated Kind", node_kind="linux_host")
                )
            )
        assert child_mismatch.value.status == 422

        # Shared profile update cannot break committed live nodes (preflight blocks with 422)
        with pytest.raises(ActionError) as bad_prof_update:
            await profiles.upsert_profile(
                UpsertProfileInput(
                    profile=NodeProfile(
                        id="ubuntu-server-base",
                        title="Broken Base",
                        node_kind="linux_host",
                        values={"management_ip": "not-an-ip"},
                    )
                )
            )
        assert bad_prof_update.value.status == 422

        # Long valid app_service slug (50 chars) toggles cleanly without ValidationError 500
        long_id = "a" * 50
        await topology.create_draft(CreateDraftInput(draft_id="add-long-app", title="Long slug app"))
        await topology.upsert_node(
            UpsertNodeInput(
                draft_id="add-long-app",
                node=FleetNode(
                    id=long_id,
                    label="Long Slug App",
                    config=AppServiceConfig(
                        host_node_id="workstation-1",
                        port=9444,
                        launch_url="http://192.168.2.50:9444",
                        controllable=True,
                        enabled=True,
                    ),
                ),
            )
        )
        await topology.upsert_edge(
            UpsertEdgeInput(
                draft_id="add-long-app",
                edge=TopologyEdge(
                    id="host-pc-long",
                    source_node="workstation-1",
                    source_socket="workloads",
                    target_node=long_id,
                    target_socket="hosted-on",
                    data=HostsWorkloadEdgeData(isolation="native"),
                ),
            )
        )
        await topology.commit_draft("add-long-app")
        toggled_long = await dashboard.toggle_service(ToggleServiceInput(node_id=long_id, enabled=False))
        assert toggled_long.enabled is False

        custom_mixin = HardwareMixin(
            id="mixin-nvme-slog",
            title="NVMe SLOG",
            applies_to=["truenas_blade"],
            values={"slog_device": "/dev/nvme0n1"},
        )
        await profiles.upsert_mixin(UpsertMixinInput(mixin=custom_mixin))

        # Enrollment token redeem stores wireguard_public_key and burns atomically; revoke blocks redemption
        bundle_req = BuildUsbBundleInput(
            node_id="truenas-r1-c2",
            bundle=BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
        )
        built = await profiles.build_usb_bundle(bundle_req)
        ticket_data = json.loads(built.files["enrollment.json"])
        redeemed = await profiles.redeem_enrollment_token(
            RedeemEnrollmentInput(
                node_id="truenas-r1-c2",
                one_time_token=ticket_data["one_time_token"],
                wireguard_public_key=DUMMY_WG_PUBKEY,
            )
        )
        assert redeemed.token_id == built.enrollment_token_id
        assert redeemed.wireguard_public_key_stored is True
        stored_enrolled = await runtime.db.kv_get("enrolled_nodes", "truenas-r1-c2")
        assert isinstance(stored_enrolled, dict) and stored_enrolled["wireguard_public_key"] == DUMMY_WG_PUBKEY

        with pytest.raises(ActionError) as replay_enr:
            await profiles.redeem_enrollment_token(
                RedeemEnrollmentInput(node_id="truenas-r1-c2", one_time_token=ticket_data["one_time_token"])
            )
        assert replay_enr.value.status == 403

        built2 = await profiles.build_usb_bundle(bundle_req)
        ticket2 = json.loads(built2.files["enrollment.json"])
        await profiles.revoke_enrollment(RevokeEnrollmentInput(token_id=built2.enrollment_token_id))
        with pytest.raises(ActionError) as revoked_enr:
            await profiles.redeem_enrollment_token(
                RedeemEnrollmentInput(node_id="truenas-r1-c2", one_time_token=ticket2["one_time_token"])
            )
        assert revoked_enr.value.status == 403

        # Invalid WireGuard public key rejected with 422
        with pytest.raises(ValueError, match="44-character"):
            RedeemEnrollmentInput(
                node_id="truenas-r1-c2",
                one_time_token="x" * 24,
                wireguard_public_key="bad-key",
            )
        assert isinstance((await audit.list_recent(ListAuditInput(limit=20))).recent, list)
    finally:
        await runtime.stop()


async def test_mcp_security_boundaries_resilience_and_full_approval_workflow(tmp_path: Path) -> None:
    fake_repo = tmp_path / "repos" / "sample-app"
    fake_repo.mkdir(parents=True)
    (fake_repo / "forge.project.toml").write_text(
        "schema = 1\n"
        '[project]\nname = "Sample App"\nid = "sample-app"\nsummary = "Demo"\nkind = "app"\nlanguages = ["python"]\n'
        '[v1]\nsource = "github-milestone"\ngithub_milestone = "V1"\n'
        '[[services]]\nid = "web"\nlabel = "Web"\nargv = ["python"]\n'
        'port = { policy = "dynamic", preferred = 9123 }\n'
        'ready = { kind = "http", path = "/health" }\nopen = "/"\n',
        encoding="utf-8",
    )

    runtime = build_runtime(DataPaths(tmp_path / "data"))
    await runtime.start()
    try:
        topology = runtime.services["topology"]
        planner = runtime.services["planner"]
        inventory = runtime.services["inventory"]
        assert isinstance(topology, TopologyService)
        assert isinstance(planner, PlannerService)
        assert isinstance(inventory, InventoryService)

        await inventory.update_config(
            InventoryConfig(local_host_node_id="workstation-1", forge_scan_roots=[str(tmp_path / "repos")])
        )
        scanned = await inventory.scan(NoInput())
        assert len(scanned.discovered_services) == 1
        await inventory.import_to_draft(ImportDiscoveredInput(draft_id="import-sample"))
        # Importing again onto the same existing draft_id returns 409 Conflict instead of overwriting!
        with pytest.raises(ActionError) as dup_import:
            await inventory.import_to_draft(ImportDiscoveredInput(draft_id="import-sample"))
        assert dup_import.value.status == 409

        # 1. `plan_only` MCP CANNOT mutate shared profiles or mixins (requires full_operator)
        mcp_plan = FleetMcpServer(runtime, tier="plan_only", actor="reader-agent")
        plan_tools = {tool.name for tool in mcp_plan.list_tools()}
        assert "profiles__upsert_profile" not in plan_tools
        assert "profiles__upsert_mixin" not in plan_tools
        with pytest.raises(ActionError) as denied_profile:
            await mcp_plan.call_tool(
                "profiles__upsert_profile",
                {
                    "profile": {
                        "id": "rogue-prof",
                        "title": "Rogue",
                        "node_kind": "linux_host",
                        "values": {},
                    }
                },
            )
        assert denied_profile.value.status == 403

        # 2. Unknown `svc__action` MCP tool writes an error:404 audit row, redacting secrets in action & summary
        with pytest.raises(ActionError) as unknown_action:
            await mcp_plan.call_tool("planner__nonexistent_action", {})
        assert unknown_action.value.status == 404
        with pytest.raises(ActionError):
            await mcp_plan.call_tool("badtool_sk-ant-1234567890abcdef1234567890", {})

        # 3. Even `full_operator` MCP CANNOT list or call interactive-only actions
        mcp_full = FleetMcpServer(runtime, tier="full_operator", actor="ops-agent")
        full_tools = {tool.name for tool in mcp_full.list_tools()}
        assert "planner__mint_approval" not in full_tools
        assert "topology__reset_seed" not in full_tools
        assert "profiles__revoke_enrollment" not in full_tools

        for forbidden_tool, args in (
            ("planner__mint_approval", {"draft_id": "import-sample", "expected_topology_hash": "0" * 64}),
            ("topology__reset_seed", {}),
            ("profiles__revoke_enrollment", {"token_id": "enr-12345678"}),
        ):
            with pytest.raises(ActionError) as denied_interactive:
                await mcp_full.call_tool(forbidden_tool, args)
            assert denied_interactive.value.status == 403

        # 4. `apply_safe` enforces exact positive predicate across BOTH MCP and direct API/Runtime:
        #    - non-controllable bitwarden stop -> 403
        #    - empty/no-op draft -> 403
        #    - deleting manages_bmc edge -> 403
        mcp_safe = FleetMcpServer(runtime, tier="apply_safe", actor="safe-agent")
        await topology.create_draft(CreateDraftInput(draft_id="stop-bw", title="Stop BW"))
        bw = topology.committed.node_map()["bitwarden-app"]
        assert isinstance(bw.config, AppServiceConfig)
        await topology.upsert_node(
            UpsertNodeInput(
                draft_id="stop-bw",
                node=bw.model_copy(update={"config": bw.config.model_copy(update={"enabled": False})}),
            )
        )
        bw_plan = await planner.simulate(SimulateInput(draft_id="stop-bw"))
        with pytest.raises(ActionError) as denied_bw:
            await mcp_safe.call_tool(
                "planner__apply",
                {"draft_id": "stop-bw", "expected_topology_hash": bw_plan.topology_hash},
            )
        assert denied_bw.value.status == 403

        await topology.create_draft(CreateDraftInput(draft_id="drop-bmc", title="Drop BMC edge"))
        await topology.delete_edge(DeleteEdgeInput(draft_id="drop-bmc", edge_id="bmc-r1c1"))
        bmc_plan = await planner.simulate(SimulateInput(draft_id="drop-bmc"))
        with pytest.raises(ActionError) as denied_bmc:
            await runtime.invoke(
                "planner",
                "apply",
                {"draft_id": "drop-bmc", "expected_topology_hash": bmc_plan.topology_hash},
                actor="safe-http",
                channel="api",
                tier="apply_safe",
            )
        assert denied_bmc.value.status == 403

        await topology.create_draft(CreateDraftInput(draft_id="noop-empty", title="Empty draft"))
        empty_plan = await planner.simulate(SimulateInput(draft_id="noop-empty"))
        with pytest.raises(ActionError) as denied_empty:
            await mcp_safe.call_tool(
                "planner__apply",
                {"draft_id": "noop-empty", "expected_topology_hash": empty_plan.topology_hash},
            )
        assert denied_empty.value.status == 403

        # 5. Critical draft: CLI human approval -> MCP full_operator applies once; same-actor (incl. whitespace) blocked
        await topology.create_draft(CreateDraftInput(draft_id="edit-brain", title="Edit Brain"))
        brain = topology.committed.node_map()["brain-1"]
        assert isinstance(brain.config, LinuxHostConfig)
        await topology.upsert_node(
            UpsertNodeInput(
                draft_id="edit-brain",
                node=brain.model_copy(update={"config": brain.config.model_copy(update={"ssh_port": 2222})}),
            )
        )
        brain_plan = await planner.simulate(SimulateInput(draft_id="edit-brain"))
        same_actor_receipt = await runtime.invoke(
            "planner",
            "mint-approval",
            {"draft_id": "edit-brain", "expected_topology_hash": brain_plan.topology_hash},
            actor="ops-agent",
            channel="cli",
            tier="full_operator",
        )
        mcp_whitespace_same = FleetMcpServer(runtime, tier="full_operator", actor="OPS-AGENT ")
        with pytest.raises(ActionError) as same_actor_err:
            await mcp_whitespace_same.call_tool(
                "planner__apply",
                {
                    "draft_id": "edit-brain",
                    "expected_topology_hash": brain_plan.topology_hash,
                    "approval_token": same_actor_receipt.model_dump()["approval_token"],
                },
            )
        assert same_actor_err.value.status == 403

        human_receipt = await runtime.invoke(
            "planner",
            "mint-approval",
            {"draft_id": "edit-brain", "expected_topology_hash": brain_plan.topology_hash},
            actor="operator",
            channel="cli",
            tier="full_operator",
        )
        applied = await mcp_full.call_tool(
            "planner__apply",
            {
                "draft_id": "edit-brain",
                "expected_topology_hash": brain_plan.topology_hash,
                "approval_token": human_receipt.model_dump()["approval_token"],
            },
        )
        assert applied["new_revision"] == 2

        # 6. MCP stdio handles malformed JSON (-32700), non-object arguments (-32602), id-less notifications (silent)
        rpc_lines = [
            "{not valid json",
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "method": "custom/notification"}),
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "fleet_state", "arguments": {"service_id": "rack"}},
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "planner__simulate", "arguments": {"draft_id": "import-sample"}},
                }
            ),
            json.dumps({"jsonrpc": "2.0", "id": 4, "method": "unknown/method"}),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "fleet_state", "arguments": []},
                }
            ),
        ]
        stdout = io.StringIO()
        await mcp_plan.serve_stdio(stdin=io.StringIO("\n".join(rpc_lines) + "\n"), stdout=stdout)
        responses = [json.loads(line) for line in stdout.getvalue().splitlines()]
        assert responses[0]["error"]["code"] == -32700
        assert responses[1]["id"] == 1 and responses[1]["result"]["serverInfo"]["name"] == "homelab-fleet"
        assert responses[2]["id"] == 2 and responses[2]["result"]["isError"] is False
        assert responses[3]["id"] == 3 and responses[3]["result"]["isError"] is False
        assert responses[4]["id"] == 4 and responses[4]["error"]["code"] == -32601
        assert responses[5]["id"] == 5 and responses[5]["error"]["code"] == -32602

        audit_rows = await runtime.db.list_audit(80)
        actions = {(row.channel, row.action, row.outcome) for row in audit_rows}
        assert ("mcp", "fleet.state", "ok") in actions
        assert ("mcp", "planner.simulate", "ok") in actions
        assert ("mcp", "planner.mint-approval", "denied:403") in actions
        assert ("mcp", "planner.nonexistent-action", "error:404") in actions
        # Ensure raw Anthropic key never leaked into audit_log.action or summary!
        for row in audit_rows:
            assert "sk-ant-" not in row.action
            assert "sk-ant-" not in row.summary
    finally:
        await runtime.stop()


def test_cli_plan_text_approve_and_apply_commands(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out_openapi = tmp_path / "openapi.json"
    out_desc = tmp_path / "desc.json"
    assert cli_main(["openapi", "--output", str(out_openapi)]) == 0
    assert cli_main(["descriptors", "--output", str(out_desc)]) == 0
    assert json.loads(out_openapi.read_text(encoding="utf-8"))["info"]["title"] == "homelab-fleet"
    assert len(json.loads(out_desc.read_text(encoding="utf-8"))) == 8

    cli_data = tmp_path / "cli-data"
    assert cli_main(["--data-dir", str(cli_data), "plan", "--format", "text"]) == 0
    assert "No open drafts" in capsys.readouterr().out

    async def stage_critical_draft() -> None:
        rt = build_runtime(DataPaths(cli_data))
        await rt.start()
        try:
            topo = rt.services["topology"]
            assert isinstance(topo, TopologyService)
            await topo.create_draft(CreateDraftInput(draft_id="cli-brain", title="CLI Brain SSH"))
            brain = topo.committed.node_map()["brain-1"]
            assert isinstance(brain.config, LinuxHostConfig)
            await topo.upsert_node(
                UpsertNodeInput(
                    draft_id="cli-brain",
                    node=brain.model_copy(update={"config": brain.config.model_copy(update={"ssh_port": 2222})}),
                )
            )
        finally:
            await rt.stop()

    asyncio.run(stage_critical_draft())
    assert cli_main(["--data-dir", str(cli_data), "plan", "--draft-id", "cli-brain", "--format", "text"]) == 0
    plan_text = capsys.readouterr().out
    assert "Plan: plan-cli-brain" in plan_text
    assert "control_plane_critical" in plan_text

    assert cli_main(["--data-dir", str(cli_data), "apply", "--draft-id", "cli-brain"]) == 1
    capsys.readouterr()

    assert cli_main(["--data-dir", str(cli_data), "approve", "--draft-id", "cli-brain"]) == 0
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["issued_by"] != ""
    assert (
        cli_main(
            [
                "--data-dir",
                str(cli_data),
                "apply",
                "--draft-id",
                "cli-brain",
                "--approval-token",
                receipt["approval_token"],
            ]
        )
        == 0
    )
    applied = json.loads(capsys.readouterr().out)
    assert applied["new_revision"] == 2
