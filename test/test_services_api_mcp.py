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

    # Trusted-proxy X-Forwarded-For extracts rightmost untrusted client IP and normalizes IPv6 to /64
    xff_headers = Headers({"x-forwarded-for": "203.0.113.5, 192.168.2.6, 127.0.0.1"})
    assert resolve_enroll_client_key(xff_headers, "127.0.0.1", frozenset({"127.0.0.1"})) == "192.168.2.6"
    assert resolve_enroll_client_key(xff_headers, "::ffff:192.168.2.7", frozenset({"127.0.0.1"})) == "192.168.2.7"
    v6_a = resolve_enroll_client_key(
        Headers({"x-forwarded-for": "2001:db8:abcd:1::1"}), "127.0.0.1", frozenset({"127.0.0.1"})
    )
    v6_b = resolve_enroll_client_key(
        Headers({"x-forwarded-for": "2001:db8:abcd:1::9999"}), "127.0.0.1", frozenset({"127.0.0.1"})
    )
    assert v6_a == v6_b == "2001:db8:abcd:1::/64"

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

        # Placeholder all-zero hub_cert_sha256 is allowed for preview-usb-bundle (200) but refused on HTTPS build (422)
        preview_resp = client.post(
            "/api/services/profiles/actions/preview-usb-bundle",
            json={
                "node_id": "truenas-r1-c2",
                "bundle": {"ssh_authorized_keys": [DUMMY_PUBKEY], "arcus_sha256": DUMMY_SHA},
            },
        )
        assert preview_resp.status_code == 200
        placeholder_build = client.post(
            "/api/services/profiles/actions/build-usb-bundle",
            json={
                "node_id": "truenas-r1-c2",
                "bundle": {"ssh_authorized_keys": [DUMMY_PUBKEY], "arcus_sha256": DUMMY_SHA},
            },
        )
        assert placeholder_build.status_code == 422

        # Configure real hub TLS pin, mint a real USB bundle, then redeem from a non-loopback node via POST /api/enroll
        set_pin = client.put(
            "/api/services/profiles/config",
            json={"hub_url": "https://fleet.home.arpa", "hub_cert_sha256": DUMMY_SHA, "enrollment_ttl_s": 86400},
        )
        assert set_pin.status_code == 200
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
            for _ in range(10):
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
            await runtime.invoke("topology", "create-draft", {"draft_id": "BAD SLUG", "title": "Invalid"})
        assert bad_slug.value.status == 422
        assert "BAD SLUG" not in bad_slug.value.message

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
            title="TrueNAS Blade Performance",
            node_kind="truenas_blade",
            extends="blade-truenas-scale",
            values={"hardware": {"fan_policy": "performance"}},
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
        await profiles.update_config(profiles.config.model_copy(update={"hub_cert_sha256": DUMMY_SHA}))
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

        # 6. MCP stdio handles ping, malformed JSON (-32700), non-object arguments (-32602), id-less notifications
        rpc_lines = [
            "{not valid json",
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "method": "custom/notification"}),
            json.dumps({"jsonrpc": "2.0", "id": 0, "method": "ping"}),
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
        assert responses[1]["id"] == 0 and responses[1]["result"] == {}
        assert responses[2]["id"] == 1 and responses[2]["result"]["serverInfo"]["name"] == "homelab-fleet"
        assert responses[3]["id"] == 2 and responses[3]["result"]["isError"] is False
        assert responses[4]["id"] == 3 and responses[4]["result"]["isError"] is False
        assert responses[5]["id"] == 4 and responses[5]["error"]["code"] == -32601
        assert responses[6]["id"] == 5 and responses[6]["error"]["code"] == -32602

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
    # Missing draft returns clean error (1) on stderr, not an unhandled traceback
    assert cli_main(["--data-dir", str(cli_data), "plan", "--draft-id", "does-not-exist"]) == 1
    assert "error (404)" in capsys.readouterr().err

    assert cli_main(["--data-dir", str(cli_data), "plan", "--draft-id", "cli-brain", "--format", "text"]) == 0
    plan_text = capsys.readouterr().out
    assert "Plan: plan-cli-brain" in plan_text
    assert "control_plane_critical" in plan_text
    assert cli_main(["--data-dir", str(cli_data), "plan", "--draft-id", "cli-brain", "--format", "json"]) == 0
    reviewed_hash = str(json.loads(capsys.readouterr().out)["topology_hash"])

    # CLI approve and apply MUST require --topology-hash (never silently approving/applying unreviewed edits)
    with pytest.raises(SystemExit) as missing_approve_hash:
        cli_main(["--data-dir", str(cli_data), "approve", "--draft-id", "cli-brain"])
    assert missing_approve_hash.value.code == 2
    with pytest.raises(SystemExit) as missing_apply_hash:
        cli_main(["--data-dir", str(cli_data), "apply", "--draft-id", "cli-brain"])
    assert missing_apply_hash.value.code == 2

    # Wrong reviewed hash is rejected with 409; missing approval token is rejected with 403
    assert (
        cli_main(["--data-dir", str(cli_data), "approve", "--draft-id", "cli-brain", "--topology-hash", "0" * 64]) == 1
    )
    assert "error (409)" in capsys.readouterr().err
    assert (
        cli_main(["--data-dir", str(cli_data), "apply", "--draft-id", "cli-brain", "--topology-hash", reviewed_hash])
        == 1
    )
    capsys.readouterr()

    assert (
        cli_main(["--data-dir", str(cli_data), "approve", "--draft-id", "cli-brain", "--topology-hash", reviewed_hash])
        == 0
    )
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
                "--topology-hash",
                reviewed_hash,
                "--approval-token",
                receipt["approval_token"],
            ]
        )
        == 0
    )
    applied = json.loads(capsys.readouterr().out)
    assert applied["new_revision"] == 2


def test_caddy_https_sso_origin_guard_and_ws_error_handling(tmp_path: Path) -> None:
    import uvicorn
    from starlette.websockets import WebSocketDisconnect

    same_host_app = build_app(
        paths=DataPaths(tmp_path / "sso-loopback"),
        allowed_hosts=("127.0.0.1", "localhost", "fleet.home.arpa"),
        trusted_proxies=("127.0.0.1",),
    )
    # Verify uvicorn Config with proxy_headers=False leaves ASGI app unwrapped so peer IP is never overwritten
    cfg = uvicorn.Config(same_host_app, host="127.0.0.1", port=8780, proxy_headers=False)
    cfg.load()
    assert cfg.loaded_app is same_host_app
    # FastAPI app.openapi() still works for CLI export while live HTTP docs/schema routes are disabled (404)
    assert same_host_app.openapi()["info"]["title"] == "homelab-fleet"

    sso_headers = {
        "Host": "fleet.home.arpa",
        "Origin": "https://fleet.home.arpa",
        "X-Forwarded-Proto": "https",
        "X-Forwarded-For": "192.168.2.50",
        "Remote-User": "operator",
        "Remote-Groups": "admins",
    }
    with TestClient(same_host_app, base_url="http://127.0.0.1:8780", client=("127.0.0.1", 51000)) as client:
        for disabled_path in ("/docs", "/redoc", "/openapi.json"):
            assert client.get(disabled_path, headers=sso_headers).status_code == 404
        assert client.get("/api/services", headers=sso_headers).status_code == 200
        created = client.post(
            "/api/services/topology/actions/create-draft",
            headers=sso_headers,
            json={"draft_id": "caddy-sso-draft", "title": "Via Caddy HTTPS", "source": "ui"},
        )
        assert created.status_code == 200
        # Scheme/port downgrade Origin (http port 80 vs https port 443) and malformed X-Forwarded-Host are rejected
        bad_origin = client.post(
            "/api/services/topology/actions/create-draft",
            headers={**sso_headers, "Origin": "http://fleet.home.arpa"},
            json={"draft_id": "bad-origin", "title": "Downgraded", "source": "ui"},
        )
        assert bad_origin.status_code == 403
        bad_xfh = client.get(
            "/api/services",
            headers={**sso_headers, "X-Forwarded-Host": "fleet.home.arpa:notaport"},
        )
        assert bad_xfh.status_code == 403
        # Forbidden WebSocket origin closes cleanly with code 1008 without ASGI server error
        with (
            pytest.raises(WebSocketDisconnect) as ws_err,
            client.websocket_connect("/api/events", headers={**sso_headers, "Origin": "https://evil.example"}) as ws,
        ):
            ws.receive_json()
        assert ws_err.value.code == 1008
        # Origin with userinfo or non-empty path is rejected fail-closed (403)
        assert (
            client.get("/api/services", headers={**sso_headers, "Origin": "https://evil@fleet.home.arpa"}).status_code
            == 403
        )
        assert (
            client.get("/api/services", headers={**sso_headers, "Origin": "https://fleet.home.arpa/path"}).status_code
            == 403
        )
        # Non-JSON and binary WebSocket frames close cleanly with 1003 without crashing server task group
        with client.websocket_connect("/api/events", headers=sso_headers) as ws:
            assert ws.receive_json()["kind"] == "hello"
            ws.send_text("{not-json")
            with pytest.raises(WebSocketDisconnect) as bad_json_ws:
                ws.receive_json()
            assert bad_json_ws.value.code == 1003
        with client.websocket_connect("/api/events", headers=sso_headers) as ws:
            assert ws.receive_json()["kind"] == "hello"
            ws.send_bytes(b"\x00\x01\x02")
            with pytest.raises(WebSocketDisconnect) as bin_ws:
                ws.receive_json()
            assert bin_ws.value.code == 1003
        # Same-process PUT /config emits service.config_reloaded event over live WS
        with client.websocket_connect("/api/events", headers=sso_headers) as ws:
            assert ws.receive_json()["kind"] == "hello"
            cur_cfg = client.get("/api/services/dashboard/config", headers=sso_headers).json()
            assert (
                client.put(
                    "/api/services/dashboard/config",
                    headers=sso_headers,
                    json={**cur_cfg, "show_planned_cards": not cur_cfg["show_planned_cards"]},
                ).status_code
                == 200
            )
            reloaded_seen = False
            for _ in range(5):
                frame = ws.receive_json()
                if frame.get("kind") == "event" and frame["event"]["type"] == "service.config_reloaded":
                    reloaded_seen = True
                    break
            assert reloaded_seen is True

    # --no-local-operator (allow_local_operator=False) rejects direct loopback while allowing trusted proxy
    no_local_app = build_app(
        paths=DataPaths(tmp_path / "sso-no-local"),
        allowed_hosts=("127.0.0.1", "localhost", "fleet.home.arpa"),
        trusted_proxies=("172.18.0.5",),
        allow_local_operator=False,
    )
    with TestClient(no_local_app, base_url="http://127.0.0.1:8780", client=("127.0.0.1", 51500)) as local_denied:
        assert local_denied.get("/api/services").status_code == 403
    with TestClient(no_local_app, base_url="http://172.18.0.1:8780", client=("172.18.0.5", 51501)) as proxy_ok:
        assert proxy_ok.get("/api/services", headers=sso_headers).status_code == 200

    docker_caddy_app = build_app(
        paths=DataPaths(tmp_path / "sso-docker"),
        allowed_hosts=("127.0.0.1", "localhost", "fleet.home.arpa"),
        trusted_proxies=("172.18.0.5",),
    )
    with TestClient(docker_caddy_app, base_url="http://172.18.0.1:8780", client=("172.18.0.5", 52000)) as dclient:
        assert dclient.get("/api/services", headers=sso_headers).status_code == 200
        # Custom external HTTPS port via X-Forwarded-Port is honored only from trusted proxy
        assert (
            dclient.get(
                "/api/services",
                headers={
                    **sso_headers,
                    "Origin": "https://fleet.home.arpa:8443",
                    "X-Forwarded-Port": "8443",
                },
            ).status_code
            == 200
        )
    # Untrusted peer spoofing X-Forwarded-Proto: https cannot bypass OriginGuard scheme/port check
    with TestClient(docker_caddy_app, base_url="http://127.0.0.1:8780", client=("127.0.0.1", 52001)) as spoof_client:
        spoofed = spoof_client.get(
            "/api/services",
            headers={
                "Host": "fleet.home.arpa",
                "Origin": "https://fleet.home.arpa",
                "X-Forwarded-Proto": "https",
            },
        )
        assert spoofed.status_code == 403


async def test_ipv6_forge_discovery_and_runtime_ops_regressions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from homelab_fleet.domain.topology import PiholeDnsConfig, TrueNasBladeConfig, UniFiSwitchConfig
    from homelab_fleet.drivers.catalog import discover_forge_projects

    repos = tmp_path / "v6-repos"
    for idx, host in enumerate(("::1", "127.0.0.1")):
        proj_id = f"very-long-forge-project-identifier-prefix-{'x' * 30}-{idx}"
        repo_dir = repos / f"repo-{idx}"
        repo_dir.mkdir(parents=True)
        (repo_dir / "forge.project.toml").write_text(
            "schema = 1\n"
            f'[project]\nname = "Repo {idx}"\nid = "{proj_id}"\n'
            f'[[services]]\nid = "api"\nlabel = "API"\nhost = "{host}"\n'
            f'port = {{ policy = "pinned", port = {9443 + idx} }}\nopen = "/health"\n',
            encoding="utf-8",
        )
    nested_dir = repos / "group" / "nested-app"
    nested_dir.mkdir(parents=True)
    (nested_dir / "forge.project.toml").write_text(
        'schema = 1\n[project]\nname = "Nested"\nid = "nested-app"\n'
        '[[services]]\nid = "web"\nlabel = "Web"\nhost = "127.0.0.1"\n'
        'port = { policy = "pinned", port = 9446 }\nopen = "/"\n'
        '[[services]]\nid = "badbool"\nlabel = "BadBool"\nhost = "127.0.0.1"\n'
        'port = { policy = "pinned", port = true }\nopen = "/"\n',
        encoding="utf-8",
    )
    junk_dir = repos / "junk-utf8"
    junk_dir.mkdir(parents=True)
    (junk_dir / "forge.project.toml").write_bytes(b"\xff\xfe\x00not-utf8")

    found = discover_forge_projects([repos], host_node_id="workstation-1")
    assert len(found) == 3
    assert len({item.suggested_id for item in found}) == 3
    assert any(item.launch_url == "http://[::1]:9443/health" for item in found)
    assert any(item.suggested_id == "nested-app-web" for item in found)
    assert not any("badbool" in item.suggested_id for item in found)

    rt1 = build_runtime(DataPaths(tmp_path / "ops-data"))
    rt2 = build_runtime(DataPaths(tmp_path / "ops-data"))
    await rt1.start()
    await rt2.start()
    try:
        inv = rt1.services["inventory"]
        topo1 = rt1.services["topology"]
        topo2 = rt2.services["topology"]
        dash1 = rt1.services["dashboard"]
        rack1 = rt1.services["rack"]
        planner1 = rt1.services["planner"]
        assert isinstance(inv, InventoryService)
        assert isinstance(topo1, TopologyService)
        assert isinstance(topo2, TopologyService)
        assert isinstance(dash1, DashboardService)
        assert isinstance(rack1, RackService)
        assert isinstance(planner1, PlannerService)

        # IPv6 + depth-2 discovery imports cleanly into a draft with zero overlapping canvas positions
        await inv.update_config(InventoryConfig(local_host_node_id="workstation-1", forge_scan_roots=[str(repos)]))
        await inv.scan(NoInput())
        imported = await inv.import_to_draft(ImportDiscoveredInput(draft_id="ipv6-import"))
        assert len(imported.graph.nodes) == len(topo1.committed.nodes) + 3
        for i, left in enumerate(imported.graph.nodes):
            assert left.canvas_pos is not None
            for right in imported.graph.nodes[i + 1 :]:
                assert right.canvas_pos is not None
                assert not (
                    abs(left.canvas_pos.x - right.canvas_pos.x) < 208.0
                    and abs(left.canvas_pos.y - right.canvas_pos.y) < 160.0
                ), f"imported canvas overlap: {left.id} and {right.id}"

        # Planner automatically invalidates last_plan when draft is mutated, and MCP cannot alter live hub profile
        sim_imp = await planner1.simulate(SimulateInput(draft_id="ipv6-import"))
        assert planner1.state.last_plan is not None and planner1.state.last_plan.plan_id == sim_imp.plan_id
        st_node = imported.graph.node_map()["sillytavern-app"]
        await topo1.upsert_node(
            UpsertNodeInput(draft_id="ipv6-import", node=st_node.model_copy(update={"label": "Silly Edited"}))
        )
        assert planner1.state.last_plan is None

        prof1 = rt1.services["profiles"]
        assert isinstance(prof1, ProfilesService)
        base_ubuntu = prof1.profiles_map()["ubuntu-server-base"]
        mcp_ops = FleetMcpServer(rt1, tier="full_operator", actor="agent-x")
        with pytest.raises(ActionError) as mcp_prof_err:
            await mcp_ops.call_tool(
                "profiles__upsert_profile",
                {
                    "profile": base_ubuntu.model_copy(
                        update={"values": {**base_ubuntu.values, "timezone": "UTC"}}
                    ).model_dump(mode="json")
                },
            )
        assert mcp_prof_err.value.status == 403
        # Interactive profile edit disagreeing with brain-1.config.management_ip fails 422 PROFILE_CONFIG_MISMATCH
        with pytest.raises(ActionError) as mismatch_prof_err:
            await prof1.upsert_profile(
                UpsertProfileInput(
                    profile=base_ubuntu.model_copy(
                        update={"values": {**base_ubuntu.values, "management_ip": "192.168.2.99"}}
                    )
                )
            )
        assert mismatch_prof_err.value.status == 422
        assert "PROFILE_CONFIG_MISMATCH" in mismatch_prof_err.value.message

        # Cross-process profile version CAS blocks stale commit_topology_atomic
        ver_before = await rt1.db.profile_version()
        await rt2.db.put_profile_or_mixin_atomic(
            "profiles",
            "unused-prof",
            NodeProfile(id="unused-prof", title="Unused", node_kind="linux_host").model_dump(mode="json"),
            now=100.0,
        )
        with pytest.raises(TopologyConflictError, match="profiles/mixins changed concurrently"):
            await rt1.db.commit_topology_atomic(
                expected_revision=topo1.committed.revision,
                next_graph_json=topo1.committed.model_dump_json(),
                draft_id=None,
                expected_profile_version=ver_before,
                now=101.0,
            )

        # Audit redacts secrets in actor too
        await rt1.record_audit(
            actor="sk-ant-1234567890abcdef1234567890",
            channel="api",
            tier="read_only",
            action="test.actor",
            summary="actor redaction check",
            outcome="ok",
        )
        latest_audit = (await rt1.db.list_audit(5))[0]
        assert latest_audit.actor == "[REDACTED]"

        # Missing local_host_node_id raises ActionError(422), never unhandled ValidationError(500)
        await inv.update_config(InventoryConfig(local_host_node_id="missing-host", forge_scan_roots=[str(repos)]))
        await inv.scan(NoInput())
        with pytest.raises(ActionError) as bad_host_err:
            await inv.import_to_draft(ImportDiscoveredInput(draft_id="bad-host-import"))
        assert bad_host_err.value.status == 422

        # PlannerService.apply clears last_plan so reusing a draft_id cannot resurrect an applied plan
        await topo1.create_draft(CreateDraftInput(draft_id="reuse-me", title="First reuse"))
        silly = topo1.committed.node_map()["sillytavern-app"]
        assert isinstance(silly.config, AppServiceConfig)
        await topo1.upsert_node(
            UpsertNodeInput(
                draft_id="reuse-me",
                node=silly.model_copy(update={"config": silly.config.model_copy(update={"enabled": False})}),
            )
        )
        reuse_plan = await planner1.simulate(SimulateInput(draft_id="reuse-me"))
        assert planner1.state.last_plan is not None
        await rt1.invoke(
            "planner",
            "apply",
            {"draft_id": "reuse-me", "expected_topology_hash": reuse_plan.topology_hash},
            actor="operator",
            channel="cli",
            tier="full_operator",
        )
        assert planner1.state.last_plan is None

        # Dashboard parses IPv6 Pi-hole URLs + actual TrueNAS/UniFi URL ports
        await topo1.create_draft(CreateDraftInput(draft_id="card-ports", title="Card URL ports"))
        pihole_node = topo1.committed.node_map()["pihole-1"]
        blade_node = topo1.committed.node_map()["truenas-r1-c1"]
        switch_node = topo1.committed.node_map()["unifi-sw-1"]
        assert isinstance(pihole_node.config, PiholeDnsConfig)
        assert isinstance(blade_node.config, TrueNasBladeConfig)
        assert isinstance(switch_node.config, UniFiSwitchConfig)
        await topo1.upsert_node(
            UpsertNodeInput(
                draft_id="card-ports",
                node=pihole_node.model_copy(
                    update={"config": pihole_node.config.model_copy(update={"management_ip": "fd00::3"})}
                ),
            )
        )
        await topo1.upsert_node(
            UpsertNodeInput(
                draft_id="card-ports",
                node=blade_node.model_copy(
                    update={"config": blade_node.config.model_copy(update={"api_url": "https://192.168.2.4:9443"})}
                ),
            )
        )
        await topo1.upsert_node(
            UpsertNodeInput(
                draft_id="card-ports",
                node=switch_node.model_copy(
                    update={
                        "config": switch_node.config.model_copy(update={"controller_url": "https://192.168.2.2:9444"})
                    }
                ),
            )
        )
        await topo1.commit_draft("card-ports")
        cards_by_id = {card.node_id: card for card in (await dash1.refresh(NoInput())).cards}
        assert cards_by_id["pihole-1"].launch_url == "http://[fd00::3]:80/admin"
        assert cards_by_id["truenas-r1-c1"].port == 9443
        assert cards_by_id["unifi-sw-1"].port == 9444
        # Restore pihole IPv4 so subsequent preflight checks stay inside 192.168.2.0/24
        await topo1.create_draft(CreateDraftInput(draft_id="restore-pi", title="Restore Pi-hole IP"))
        await topo1.upsert_node(UpsertNodeInput(draft_id="restore-pi", node=pihole_node))
        await topo1.commit_draft("restore-pi")

        # Runtime.invoke records error:500 audit entry when an unexpected exception escapes an action
        async def _boom() -> None:
            raise RuntimeError("boom unexpected")

        with monkeypatch.context() as mp:
            mp.setattr(topo1, "reload_from_db", _boom)
            with pytest.raises(RuntimeError, match="boom unexpected"):
                await rt1.invoke("rack", "refresh", {}, actor="operator", channel="cli", tier="full_operator")
        rows = await rt1.db.list_audit(10)
        assert any(row.action == "rack.refresh" and row.outcome == "error:500" for row in rows)

        # Toggle on planned app fails 409 BEFORE committing (revision unchanged, no ghost drafts!)
        await topo1.create_draft(CreateDraftInput(draft_id="add-planned-app", title="Planned app"))
        await topo1.upsert_node(
            UpsertNodeInput(
                draft_id="add-planned-app",
                node=FleetNode(
                    id="planned-app",
                    label="Planned App",
                    lifecycle="planned",
                    config=AppServiceConfig(
                        host_node_id="workstation-1",
                        port=9555,
                        launch_url="http://192.168.2.50:9555",
                        controllable=True,
                        enabled=True,
                    ),
                ),
            )
        )
        await topo1.commit_draft("add-planned-app")
        await dash1.update_config(dash1.config.model_copy(update={"show_planned_cards": False}))
        rev_before = topo1.committed.revision
        with pytest.raises(ActionError) as planned_toggle_err:
            await dash1.toggle_service(ToggleServiceInput(node_id="planned-app", enabled=False))
        assert planned_toggle_err.value.status == 409
        assert topo1.committed.revision == rev_before
        # Live toggle commits directly without leaving any temporary toggle-* drafts; stale commit_direct 409s
        await dash1.toggle_service(ToggleServiceInput(node_id="sillytavern-app", enabled=True))
        assert not any(d.draft_id.startswith("toggle-") for d in topo1.state.drafts)
        with pytest.raises(ActionError) as direct_conflict:
            await topo1.commit_direct(expected_revision=0, next_graph=topo1.committed, label="stale-direct")
        assert direct_conflict.value.status == 409

        # RackService.refresh reloads external cross-process commits immediately
        await topo2.create_draft(CreateDraftInput(draft_id="rename-gw", title="Rename GW"))
        gw = topo2.committed.node_map()["gateway-1"]
        await topo2.upsert_node(
            UpsertNodeInput(draft_id="rename-gw", node=gw.model_copy(update={"label": "Gateway Renamed"}))
        )
        await topo2.commit_draft("rename-gw")
        refreshed_rack = await rack1.refresh(NoInput())
        assert any(u.label == "Gateway Renamed" for u in refreshed_rack.racks[0].u_units)
    finally:
        await rt2.stop()
        await rt1.stop()


def test_future_sqlite_user_version_fails_closed_across_db_and_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import sqlite3

    from homelab_fleet.core.db import Database

    future_dir = tmp_path / "future-cli"
    future_db = DataPaths(future_dir).database
    future_db.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(future_db)
    conn.execute("PRAGMA user_version = 99")
    conn.close()
    with pytest.raises(RuntimeError, match="user_version 99"):
        asyncio.run(Database.open(future_db))

    # CLI plan --draft-id on an empty DB returns exit 1 (404) on stderr, not silent exit 0
    empty_cli_dir = tmp_path / "empty-cli"
    assert cli_main(["--data-dir", str(empty_cli_dir), "plan", "--draft-id", "missing-draft"]) == 1
    assert "error (404)" in capsys.readouterr().err

    for args in (
        ["--data-dir", str(tmp_path / "future-cli"), "plan"],
        ["--data-dir", str(tmp_path / "future-cli"), "approve", "--draft-id", "d1", "--topology-hash", "0" * 64],
        ["--data-dir", str(tmp_path / "future-cli"), "apply", "--draft-id", "d1", "--topology-hash", "0" * 64],
    ):
        assert cli_main(args) == 1
        assert "error (500): database schema user_version 99" in capsys.readouterr().err
    assert cli_main(["--data-dir", str(tmp_path / "future-cli"), "mcp"]) == 1
    assert "error (500): database schema user_version 99" in capsys.readouterr().err


def test_atomic_planning_snapshot_and_profile_cas_races(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Deterministic two-runtime race tests for atomic planning snapshots (B2) and profile/mixin CAS (B3)."""

    async def verify_races() -> None:
        data_dir = tmp_path / "r8-races"
        rt1 = build_runtime(DataPaths(data_dir))
        rt2 = build_runtime(DataPaths(data_dir))
        await rt1.start()
        await rt2.start()
        topo1 = rt1.services["topology"]
        prof1 = rt1.services["profiles"]
        planner1 = rt1.services["planner"]
        prof2 = rt2.services["profiles"]
        assert isinstance(topo1, TopologyService)
        assert isinstance(prof1, ProfilesService)
        assert isinstance(planner1, PlannerService)
        assert isinstance(prof2, ProfilesService)
        try:
            # Seed a clean mixin for both race scenarios
            vm_mixin = HardwareMixin(
                id="mixin-vm-extras",
                title="VM Extras",
                applies_to=["linux_host"],
                values={"timezone": "UTC"},
            )
            tz_mixin = HardwareMixin(
                id="mixin-tz",
                title="Timezone",
                applies_to=["linux_host"],
                values={"timezone": "UTC"},
            )
            await prof1.upsert_mixin(UpsertMixinInput(mixin=vm_mixin))
            await prof1.upsert_mixin(UpsertMixinInput(mixin=tz_mixin))

            # B2: Concurrent profile mutation between _build_plan_fresh and commit_topology_atomic MUST 409
            await topo1.create_draft(CreateDraftInput(draft_id="add-vm-1", title="Add VM 1"))
            await topo1.upsert_node(
                UpsertNodeInput(
                    draft_id="add-vm-1",
                    node=FleetNode(
                        id="vm-1",
                        label="Compute VM 1",
                        lifecycle="planned",
                        profile_id="ubuntu-server-base",
                        mixins=["mixin-vm-extras"],
                        config=LinuxHostConfig(
                            hostname="vm-1",
                            os_family="ubuntu",
                            management_ip="192.168.2.60",
                            ssh_user="operator",
                            host_node_id="truenas-r1-c1",
                        ),
                    ),
                )
            )
            sim_vm = await planner1.simulate(SimulateInput(draft_id="add-vm-1"))
            assert sim_vm.blocked is False

            orig_commit = topo1.commit_draft

            async def _commit_after_concurrent_mixin_write(*args: object, **kwargs: object) -> object:
                # rt2 mutates mixin-vm-extras to collide with brain-1 (.2) AFTER rt1 planned, BEFORE rt1 commits
                await prof2.upsert_mixin(
                    UpsertMixinInput(mixin=vm_mixin.model_copy(update={"values": {"management_ip": "192.168.2.2"}}))
                )
                return await orig_commit(*args, **kwargs)  # type: ignore[arg-type]

            with monkeypatch.context() as mp:
                mp.setattr(topo1, "commit_draft", _commit_after_concurrent_mixin_write)
                with pytest.raises(ActionError) as b2_err:
                    await rt1.invoke(
                        "planner",
                        "apply",
                        {"draft_id": "add-vm-1", "expected_topology_hash": sim_vm.topology_hash},
                        actor="operator",
                        channel="cli",
                        tier="full_operator",
                    )
            assert b2_err.value.status == 409
            assert "profiles/mixins changed concurrently" in b2_err.value.message
            assert "vm-1" not in (await topo1.reload_from_db()).node_map()

            # B3: Concurrent approved apply attaching mixin-tz to live hub brain-1 AFTER MCP's clean preflight MUST 409
            orig_put_mixin = rt2.db.put_profile_or_mixin_atomic

            async def _put_after_concurrent_brain_commit(*args: object, **kwargs: object) -> int:
                # Stage, approve, and commit brain-add-tz AFTER MCP's clean preflight snapshot, BEFORE MCP writes!
                await topo1.create_draft(CreateDraftInput(draft_id="brain-add-tz", title="Attach tz mixin to brain-1"))
                brain = topo1.committed.node_map()["brain-1"]
                await topo1.upsert_node(
                    UpsertNodeInput(
                        draft_id="brain-add-tz",
                        node=brain.model_copy(update={"mixins": [*brain.mixins, "mixin-tz"]}),
                    )
                )
                brain_plan = await planner1.simulate(SimulateInput(draft_id="brain-add-tz"))
                receipt = await rt1.invoke(
                    "planner",
                    "mint-approval",
                    {"draft_id": "brain-add-tz", "expected_topology_hash": brain_plan.topology_hash},
                    actor="operator",
                    channel="cli",
                    tier="full_operator",
                )
                assert hasattr(receipt, "approval_token")
                await rt1.invoke(
                    "planner",
                    "apply",
                    {
                        "draft_id": "brain-add-tz",
                        "expected_topology_hash": brain_plan.topology_hash,
                        "approval_token": receipt.approval_token,
                    },
                    actor="operator",
                    channel="cli",
                    tier="full_operator",
                )
                return await orig_put_mixin(*args, **kwargs)  # type: ignore[arg-type]

            mcp_full = FleetMcpServer(rt2, tier="full_operator", actor="agent-r8")
            with monkeypatch.context() as mp:
                mp.setattr(rt2.db, "put_profile_or_mixin_atomic", _put_after_concurrent_brain_commit)
                with pytest.raises(ActionError) as b3_err:
                    await mcp_full.call_tool(
                        "profiles__upsert_mixin",
                        {
                            "mixin": tz_mixin.model_copy(
                                update={"values": {"packages": ["ca-certificates", "netcat-openbsd"]}}
                            ).model_dump(mode="json")
                        },
                    )
            assert b3_err.value.status == 409
            assert "committed topology changed concurrently" in b3_err.value.message
            # And retrying now fails with 403 because brain-1 is live and uses mixin-tz!
            with pytest.raises(ActionError) as b3_retry_err:
                await mcp_full.call_tool(
                    "profiles__upsert_mixin",
                    {
                        "mixin": tz_mixin.model_copy(
                            update={"values": {"packages": ["ca-certificates", "netcat-openbsd"]}}
                        ).model_dump(mode="json")
                    },
                )
            assert b3_retry_err.value.status == 403

            # Profile upsert CAS also rejects concurrent profile version bumps with 409
            base_prof = prof1.profiles_map()["ubuntu-server-base"]
            orig_put_prof = rt1.db.put_profile_or_mixin_atomic

            async def _put_after_concurrent_profile_bump(*args: object, **kwargs: object) -> int:
                await rt2.db.put_profile_or_mixin_atomic(
                    "mixins",
                    "side-mixin",
                    HardwareMixin(
                        id="side-mixin",
                        title="Side Mixin",
                        applies_to=["linux_host"],
                        values={"timezone": "UTC"},
                    ).model_dump(mode="json"),
                    now=200.0,
                )
                return await orig_put_prof(*args, **kwargs)  # type: ignore[arg-type]

            with monkeypatch.context() as mp:
                mp.setattr(rt1.db, "put_profile_or_mixin_atomic", _put_after_concurrent_profile_bump)
                with pytest.raises(ActionError) as prof_cas_err:
                    await prof1.upsert_profile(
                        UpsertProfileInput(profile=base_prof.model_copy(update={"description": "Updated desc"}))
                    )
            assert prof_cas_err.value.status == 409
            assert "profiles/mixins changed concurrently" in prof_cas_err.value.message
        finally:
            await rt2.stop()
            await rt1.stop()

    asyncio.run(verify_races())


def test_security_mcp_dashboard_and_plan_invalidation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify Origin hardening, issued_by redaction, draft source derivation, MCP JSON-RPC 2.0, and Authelia URL."""
    from homelab_fleet.api.access import origin_scheme_host_port
    from homelab_fleet.domain.topology import HttpUpstreamEdgeData, PiholeDnsConfig

    # 1. Origin parser rejects ?, #, tabs, spaces, and control characters
    for bad_origin in (
        "http://127.0.0.1:8780?",
        "http://127.0.0.1:8780#",
        "http://127.0.0.1:8780\t",
        "http://127.0.0.1:8780 ",
        "http://127.0.0.1:8780\r\n",
    ):
        assert origin_scheme_host_port(bad_origin) is None, f"expected None for {bad_origin!r}"
    assert origin_scheme_host_port("http://127.0.0.1:8780") == ("http", "127.0.0.1", 8780)

    async def verify_runtime_hardening() -> None:
        rt = build_runtime(DataPaths(tmp_path / "r8-hardening"))
        await rt.start()
        topo = rt.services["topology"]
        prof = rt.services["profiles"]
        planner = rt.services["planner"]
        dash = rt.services["dashboard"]
        assert isinstance(topo, TopologyService)
        assert isinstance(prof, ProfilesService)
        assert isinstance(planner, PlannerService)
        assert isinstance(dash, DashboardService)
        try:
            # 2. PlannerService clears last_plan immediately when ProfilesService publishes a change
            await topo.create_draft(CreateDraftInput(draft_id="prof-inval", title="Plan invalidation test"))
            await planner.simulate(SimulateInput(draft_id="prof-inval"))
            assert planner.state.last_plan is not None
            await prof.upsert_mixin(
                UpsertMixinInput(
                    mixin=HardwareMixin(
                        id="mixin-inval-check",
                        title="Invalidation Check",
                        applies_to=["linux_host"],
                        values={"timezone": "UTC"},
                    )
                )
            )
            assert planner.state.last_plan is None

            # 3. Draft.source is derived authoritatively from invocation channel (MCP cannot spoof "ui")
            mcp_srv = FleetMcpServer(rt, tier="plan_only", actor="agent-src")
            created_mcp = await mcp_srv.call_tool(
                "topology__create_draft",
                {"draft_id": "mcp-src-draft", "title": "Spoof attempt", "source": "ui"},
            )
            assert created_mcp["source"] == "mcp"

            # 4. Approval receipt and SQLite issued_by redact secret-shaped actor headers
            plan_mcp = await planner.simulate(SimulateInput(draft_id="mcp-src-draft"))
            receipt_obj = await rt.invoke(
                "planner",
                "mint-approval",
                {"draft_id": "mcp-src-draft", "expected_topology_hash": plan_mcp.topology_hash},
                actor="ghp_1234567890abcdefghijklmnop",
                channel="api",
                tier="full_operator",
            )
            assert getattr(receipt_obj, "issued_by", None) == "[REDACTED]"

            # 5. MCP enforces jsonrpc == "2.0", includes HTTP status on ActionError, and sanitizes -32603
            bad_ver = await mcp_srv.handle_jsonrpc({"jsonrpc": "1.0", "id": 7, "method": "ping"})
            assert bad_ver is not None and bad_ver["error"]["code"] == -32600

            denied_resp = await mcp_srv.handle_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 8,
                    "method": "tools/call",
                    "params": {"name": "planner__mint_approval", "arguments": {}},
                }
            )
            assert denied_resp is not None
            assert denied_resp["result"]["isError"] is True
            assert "[HTTP 403]" in denied_resp["result"]["content"][0]["text"]

            async def _explode(_req: object) -> object:
                raise RuntimeError("secret-internal-path /var/lib/private")

            stdin_buf = io.StringIO('{"jsonrpc":"2.0","id":9,"method":"ping"}\n')
            stdout_buf = io.StringIO()
            with monkeypatch.context() as mp:
                mp.setattr(mcp_srv, "handle_jsonrpc", _explode)
                await mcp_srv.serve_stdio(stdin=stdin_buf, stdout=stdout_buf)
            err_line = json.loads(stdout_buf.getvalue().strip())
            assert err_line["error"]["code"] == -32603
            assert err_line["error"]["message"] == "Internal server error"
            assert "secret-internal-path" not in err_line["error"]["message"]

            # 6. Dashboard derives Authelia launch_url from explicit http_upstream route or pihole local_domain
            await topo.create_draft(CreateDraftInput(draft_id="auth-url-test", title="Custom Authelia domain"))
            pi = topo.committed.node_map()["pihole-1"]
            assert isinstance(pi.config, PiholeDnsConfig)
            await topo.upsert_node(
                UpsertNodeInput(
                    draft_id="auth-url-test",
                    node=pi.model_copy(
                        update={"config": pi.config.model_copy(update={"local_domain": "lab.internal"})}
                    ),
                )
            )
            await topo.commit_draft("auth-url-test")
            cards_local = {card.node_id: card for card in (await dash.refresh(NoInput())).cards}
            assert cards_local["authelia-1"].launch_url == "https://auth.lab.internal"

            await topo.create_draft(CreateDraftInput(draft_id="auth-edge-test", title="Explicit Authelia route"))
            await topo.upsert_edge(
                UpsertEdgeInput(
                    draft_id="auth-edge-test",
                    edge=TopologyEdge(
                        id="http-authelia-route",
                        source_node="caddy-1",
                        source_socket="upstreams",
                        target_node="authelia-1",
                        target_socket="http-in",
                        data=HttpUpstreamEdgeData(hostname="sso.lab.internal", upstream_port=9091),
                    ),
                )
            )
            await topo.commit_draft("auth-edge-test")
            cards_routed = {card.node_id: card for card in (await dash.refresh(NoInput())).cards}
            assert cards_routed["authelia-1"].launch_url == "https://sso.lab.internal"
            assert cards_routed["authelia-1"].port == 443
        finally:
            await rt.stop()

    asyncio.run(verify_runtime_hardening())


async def test_approval_tokens_invalidate_on_mixin_edit_and_mcp_cannot_edit_draft_mixin(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from homelab_fleet.services.planner import ApprovalReceipt

    rt = build_runtime(DataPaths(tmp_path / "r9-approval"))
    await rt.start()
    topo = rt.services["topology"]
    prof = rt.services["profiles"]
    planner = rt.services["planner"]
    assert isinstance(topo, TopologyService)
    assert isinstance(prof, ProfilesService)
    assert isinstance(planner, PlannerService)
    try:
        nic_mixin = prof.mixins_map()["mixin-10gbe-nic"]
        await topo.create_draft(CreateDraftInput(draft_id="nic-brain", title="Attach NIC mixin to brain-1"))
        brain = topo.committed.node_map()["brain-1"]
        await topo.upsert_node(
            UpsertNodeInput(
                draft_id="nic-brain",
                node=brain.model_copy(update={"mixins": [*brain.mixins, "mixin-10gbe-nic"]}),
            )
        )
        plan_before = await planner.simulate(SimulateInput(draft_id="nic-brain"))
        assert plan_before.blocked is False
        receipt = await rt.invoke(
            "planner",
            "mint-approval",
            {"draft_id": "nic-brain", "expected_topology_hash": plan_before.topology_hash},
            actor="operator",
            channel="cli",
            tier="full_operator",
        )
        assert isinstance(receipt, ApprovalReceipt)
        token = receipt.approval_token

        # MCP full_operator trying to rewrite mixin-10gbe-nic while open draft attaches it to brain-1 -> 403
        mcp_full = FleetMcpServer(rt, tier="full_operator", actor="agent-r9")
        with pytest.raises(ActionError) as mcp_draft_guard:
            await mcp_full.call_tool(
                "profiles__upsert_mixin",
                {
                    "mixin": nic_mixin.model_copy(
                        update={"values": {"hardware": {"nics": [{"id": "sfp0", "speed_mbps": 1000}]}}}
                    ).model_dump(mode="json")
                },
            )
        assert mcp_draft_guard.value.status == 403
        assert "draft nic-brain" in mcp_draft_guard.value.message

        # Concurrent draft creation during upsert_mixin triggers drafts-hash CAS (409)
        orig_put = rt.db.put_profile_or_mixin_atomic

        async def _put_after_concurrent_draft(*args: object, **kwargs: object) -> int:
            await topo.create_draft(CreateDraftInput(draft_id="concurrent-draft", title="Concurrent"))
            return await orig_put(*args, **kwargs)  # type: ignore[arg-type]

        with monkeypatch.context() as mp:
            mp.setattr(rt.db, "put_profile_or_mixin_atomic", _put_after_concurrent_draft)
            with pytest.raises(ActionError) as drafts_cas_err:
                await prof.upsert_mixin(
                    UpsertMixinInput(
                        mixin=HardwareMixin(
                            id="mixin-cas-check",
                            title="CAS Check",
                            applies_to=["linux_host"],
                            values={"timezone": "UTC"},
                        )
                    )
                )
        assert drafts_cas_err.value.status == 409
        assert "staged drafts changed concurrently" in drafts_cas_err.value.message

        # Even an interactive operator rewriting mixin-10gbe-nic invalidates the pre-edit approval token (409)
        await prof.upsert_mixin(
            UpsertMixinInput(
                mixin=nic_mixin.model_copy(
                    update={"values": {"hardware": {"nics": [{"id": "sfp0", "speed_mbps": 2500}]}}}
                )
            )
        )
        plan_after = await planner.simulate(SimulateInput(draft_id="nic-brain"))
        assert plan_after.plan_id != plan_before.plan_id
        with pytest.raises(ActionError) as stale_approval:
            await rt.invoke(
                "planner",
                "apply",
                {
                    "draft_id": "nic-brain",
                    "expected_topology_hash": plan_before.topology_hash,
                    "approval_token": token,
                },
                actor="operator",
                channel="cli",
                tier="full_operator",
            )
        assert stale_approval.value.status == 409
    finally:
        await rt.stop()


async def test_https_hub_url_pin_guard_and_enroll_allowlist(tmp_path: Path) -> None:
    from homelab_fleet.services.profiles import ProfilesConfig

    rt = build_runtime(DataPaths(tmp_path / "r9-enroll"))
    await rt.start()
    topo = rt.services["topology"]
    prof = rt.services["profiles"]
    assert isinstance(topo, TopologyService)
    assert isinstance(prof, ProfilesService)
    try:
        # Uppercase HTTPS:// hub_url canonicalizes to lowercase and refuses all-zero pin (422)
        await prof.update_config(
            ProfilesConfig(hub_url="HTTPS://Fleet.Home.Arpa/", hub_cert_sha256="0" * 64, enrollment_ttl_s=3600)
        )
        assert prof.config.hub_url == "https://fleet.home.arpa"
        with pytest.raises(ActionError) as upper_pin_err:
            await prof.build_usb_bundle(
                BuildUsbBundleInput(
                    node_id="truenas-r1-c2",
                    bundle=BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
                )
            )
        assert upper_pin_err.value.status == 422

        # /api/enroll redeem_enrollment_token returns strictly allowlisted resolved values
        await prof.update_config(
            ProfilesConfig(hub_url="https://fleet.home.arpa", hub_cert_sha256=DUMMY_SHA, enrollment_ttl_s=3600)
        )
        await prof.upsert_mixin(
            UpsertMixinInput(
                mixin=HardwareMixin(
                    id="mixin-extra-meta",
                    title="Extra Meta",
                    applies_to=["linux_host"],
                    values={"unlisted_internal_meta": "must-not-leave-hub"},
                )
            )
        )
        await topo.create_draft(CreateDraftInput(draft_id="linux-meta", title="Attach meta mixin"))
        brain = topo.committed.node_map()["brain-1"]
        await topo.upsert_node(
            UpsertNodeInput(
                draft_id="linux-meta",
                node=brain.model_copy(update={"mixins": [*brain.mixins, "mixin-extra-meta"]}),
            )
        )
        await topo.commit_draft("linux-meta")
        built = await prof.build_usb_bundle(
            BuildUsbBundleInput(
                node_id="brain-1",
                bundle=BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
            )
        )
        enr_doc = json.loads(built.files["enrollment.json"])
        redeemed = await prof.redeem_enrollment_token(
            RedeemEnrollmentInput(node_id="brain-1", one_time_token=enr_doc["one_time_token"])
        )
        assert "unlisted_internal_meta" not in redeemed.resolved.values
    finally:
        await rt.stop()


async def test_inventory_disambiguates_colliding_host_edges_and_authelia_uses_live_pihole(tmp_path: Path) -> None:
    from homelab_fleet.domain.topology import PiholeDnsConfig

    rt = build_runtime(DataPaths(tmp_path / "r9-inv"))
    await rt.start()
    topo = rt.services["topology"]
    planner = rt.services["planner"]
    dash = rt.services["dashboard"]
    inv = rt.services["inventory"]
    assert isinstance(topo, TopologyService)
    assert isinstance(planner, PlannerService)
    assert isinstance(dash, DashboardService)
    assert isinstance(inv, InventoryService)
    try:
        # Inventory import disambiguates colliding `host-*` edge IDs and scrubs secrets
        scan_root = tmp_path / "forge-scan"
        proj_dir = scan_root / "pc"
        proj_dir.mkdir(parents=True)
        (proj_dir / "forge.project.toml").write_text(
            '[project]\nid = "pc"\nname = "PC ghp_1234567890abcdefghijklmnop"\n\n'
            '[[services]]\nid = "sillytavern"\nlabel = "Extra Silly"\n'
            'open = "/?token=supersecret"\n[services.port]\npolicy = "pinned"\nport = 9199\n'
            '[services.ready]\nkind = "http"\npath = "/health?auth=secret123"\n',
            encoding="utf-8",
        )
        await inv.update_config(InventoryConfig(local_host_node_id="workstation-1", forge_scan_roots=[str(scan_root)]))
        scanned = await inv.scan(NoInput())
        assert len(scanned.discovered_services) == 1
        disc = scanned.discovered_services[0]
        assert "ghp_" not in disc.label
        assert "supersecret" not in disc.launch_url
        assert disc.health_path is None

        imp_draft = await inv.import_to_draft(ImportDiscoveredInput(draft_id="imp-collide"))
        host_edges = [
            e for e in imp_draft.graph.edges if e.target_node == "pc-sillytavern" and e.data.kind == "hosts_workload"
        ]
        assert len(host_edges) == 1 and host_edges[0].id != "host-pc-sillytavern"
        imp_plan = await planner.simulate(SimulateInput(draft_id="imp-collide"))
        assert not any(d.code == "CONTROL_PLANE_STRANDED" for d in imp_plan.diagnostics)
        await topo.delete_draft(DraftRef(draft_id="imp-collide"))

        # Authelia card ignores decommissioned Pi-hole local_domain and uses live Pi-hole domain
        await topo.create_draft(CreateDraftInput(draft_id="swap-pihole", title="Swap Pi-hole"))
        old_pi = topo.committed.node_map()["pihole-1"]
        await topo.upsert_node(
            UpsertNodeInput(draft_id="swap-pihole", node=old_pi.model_copy(update={"lifecycle": "decommissioned"}))
        )
        await topo.upsert_node(
            UpsertNodeInput(
                draft_id="swap-pihole",
                node=FleetNode(
                    id="pihole-2",
                    label="Pi-hole New",
                    lifecycle="live",
                    config=PiholeDnsConfig(
                        host_node_id="pihole-host",
                        management_ip="192.168.2.33",
                        local_domain="lab.example",
                        web_port=8080,
                    ),
                ),
            )
        )
        await topo.commit_draft("swap-pihole")
        cards_after_swap = {c.node_id: c for c in (await dash.refresh(NoInput())).cards}
        assert cards_after_swap["authelia-1"].launch_url == "https://auth.lab.example"

        # API create-draft cannot spoof source="inventory_import"
        api_draft = await rt.invoke(
            "topology",
            "create-draft",
            {"draft_id": "api-src-check", "title": "API Source", "source": "inventory_import"},
            actor="local",
            channel="api",
            tier="full_operator",
        )
        assert getattr(api_draft, "source", None) == "ui"
    finally:
        await rt.stop()


def test_sync_lock_mcp_live_enroll_guard_and_discovery_secret_scrub(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify R10 fixes: serialized sync_external_changes, MCP live USB block, WG rebind block, and discovery scrub."""

    async def verify_r10() -> None:
        from homelab_fleet.services.profiles import ProfilesConfig

        data_dir = tmp_path / "r10-services"
        rt1 = build_runtime(DataPaths(data_dir))
        rt2 = build_runtime(DataPaths(data_dir))
        await rt1.start()
        await rt2.start()
        topo1 = rt1.services["topology"]
        topo2 = rt2.services["topology"]
        prof1 = rt1.services["profiles"]
        inv1 = rt1.services["inventory"]
        assert isinstance(topo1, TopologyService)
        assert isinstance(topo2, TopologyService)
        assert isinstance(prof1, ProfilesService)
        assert isinstance(inv1, InventoryService)
        try:
            # 1. Neon B1: Concurrent sync_external_changes() serializes so second caller NEVER sees stale snapshot
            await topo2.create_draft(CreateDraftInput(draft_id="ext-sync-draft", title="External Draft"))
            orig_reload = topo1.reload_from_db
            entered = asyncio.Event()
            release = asyncio.Event()

            async def _slow_reload() -> object:
                entered.set()
                await release.wait()
                return await orig_reload()

            with monkeypatch.context() as mp:
                mp.setattr(topo1, "reload_from_db", _slow_reload)
                t1 = asyncio.create_task(rt1.sync_external_changes())
                await entered.wait()
                t2 = asyncio.create_task(rt1.sync_external_changes())
                await asyncio.sleep(0.02)
                assert not t2.done(), "second sync_external_changes caller must wait on _sync_lock"
                release.set()
                r1, r2 = await asyncio.gather(t1, t2)
            assert r1 is True and r2 is False
            snap_drafts = [d.draft_id for d in topo1.state.drafts]
            assert "ext-sync-draft" in snap_drafts

            # Transient mid-reload failure does NOT advance _last_data_version, so next sync retries cleanly
            await topo2.create_draft(CreateDraftInput(draft_id="ext-retry-draft", title="Retry Draft"))

            async def _fail_once() -> object:
                raise RuntimeError("transient reload failure")

            with monkeypatch.context() as mp:
                mp.setattr(topo1, "reload_from_db", _fail_once)
                with pytest.raises(RuntimeError, match="transient reload failure"):
                    await rt1.sync_external_changes()
            assert await rt1.sync_external_changes() is True
            assert "ext-retry-draft" in [d.draft_id for d in topo1.state.drafts]

            # 2. Claude B3: MCP full_operator CANNOT mint USB enrollment bundle for live hub brain-1 (403),
            #    and re-enrolling an already-bound node with a different WireGuard public key fails (409)!
            await prof1.update_config(
                ProfilesConfig(hub_url="https://fleet.home.arpa", hub_cert_sha256=DUMMY_SHA, enrollment_ttl_s=3600)
            )
            mcp_full = FleetMcpServer(rt1, tier="full_operator", actor="agent-r10")
            with pytest.raises(ActionError) as live_mcp_err:
                await mcp_full.call_tool(
                    "profiles__build_usb_bundle",
                    {
                        "node_id": "brain-1",
                        "bundle": {"ssh_authorized_keys": [DUMMY_PUBKEY], "arcus_sha256": DUMMY_SHA},
                    },
                )
            assert live_mcp_err.value.status == 403

            # Planned node enrolls once with key A; a second enrollment with different key B is rejected (409)
            bundle_a = await prof1.build_usb_bundle(
                BuildUsbBundleInput(
                    node_id="truenas-r1-c2",
                    bundle=BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
                )
            )
            tok_a = json.loads(bundle_a.files["enrollment.json"])["one_time_token"]
            res_a = await prof1.redeem_enrollment_token(
                RedeemEnrollmentInput(
                    node_id="truenas-r1-c2",
                    one_time_token=tok_a,
                    wireguard_public_key=DUMMY_WG_PUBKEY,
                )
            )
            assert res_a.wireguard_public_key_stored is True

            bundle_b = await prof1.build_usb_bundle(
                BuildUsbBundleInput(
                    node_id="truenas-r1-c2",
                    bundle=BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
                )
            )
            tok_b = json.loads(bundle_b.files["enrollment.json"])["one_time_token"]
            other_wg_pub = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
            with pytest.raises(ActionError) as rebind_err:
                await prof1.redeem_enrollment_token(
                    RedeemEnrollmentInput(
                        node_id="truenas-r1-c2",
                        one_time_token=tok_b,
                        wireguard_public_key=other_wg_pub,
                    )
                )
            assert rebind_err.value.status == 409

            # 3. Grok B1 + Grok B2 + Claude NB1 + Grok NB2: Discovery scrubs secrets in suggested_id/source_path,
            #    preserves colliding underscore/hyphen service slugs, and MCP errors never echo raw secrets!
            raw_wg = "yAnz5Rg+l3xK9mN2pQ8rS4tU6vW0xY1zA2bC3dE4fG0="
            secret_root = tmp_path / "r10-scan"
            secret_dir = secret_root / raw_wg
            secret_dir.mkdir(parents=True)
            (secret_dir / "forge.project.toml").write_text(
                '[project]\nid = "sk-ant-1234567890abcdef"\nname = "Benign"\n\n'
                '[[services]]\nid = "AKIAABCDEFGHIJKLMNOP"\nlabel = "API"\n'
                '[services.port]\npolicy = "pinned"\nport = 9180\n\n'
                '[[services]]\nid = "notes_app"\nlabel = "Notes Underscore"\n'
                '[services.port]\npolicy = "pinned"\nport = 9181\n\n'
                '[[services]]\nid = "notes-app"\nlabel = "Notes Hyphen"\n'
                '[services.port]\npolicy = "pinned"\nport = 9182\n',
                encoding="utf-8",
            )
            await inv1.update_config(
                InventoryConfig(local_host_node_id="workstation-1", forge_scan_roots=[str(secret_root)])
            )
            scanned = await inv1.scan(NoInput())
            assert len(scanned.discovered_services) == 3
            serialized_scan = json.dumps(scanned.model_dump(mode="json"))
            assert "sk-ant-" not in serialized_scan
            assert "AKIAABCDEFGHIJKLMNOP" not in serialized_scan
            assert "akiaabcdefghijklmnop" not in serialized_scan
            assert raw_wg not in serialized_scan
            assert len({s.suggested_id for s in scanned.discovered_services}) == 3

            # MCP tool validation error scrubs secret tokens rather than echoing them back
            mcp_plan = FleetMcpServer(rt1, tier="plan_only", actor="agent-scrub")
            await mcp_plan.call_tool("topology__create_draft", {"draft_id": "scrub-test", "title": "Scrub"})
            err_rpc = await mcp_plan.handle_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 99,
                    "method": "tools/call",
                    "params": {
                        "name": "topology__upsert_node",
                        "arguments": {
                            "draft_id": "scrub-test",
                            "node": {
                                "id": "lab-sk-ant-1234567890abcdef",
                                "label": "Leak",
                                "config": {
                                    "kind": "app_service",
                                    "host_node_id": "workstation-1",
                                    "port": 9990,
                                    "launch_url": "http://127.0.0.1:9990",
                                },
                            },
                        },
                    },
                }
            )
            assert err_rpc is not None and err_rpc["result"]["isError"] is True
            assert "sk-ant-1234567890abcdef" not in err_rpc["result"]["content"][0]["text"]
        finally:
            await rt2.stop()
            await rt1.stop()

    asyncio.run(verify_r10())


def test_api_origin_guard_422_redaction_wg_uniqueness_and_decommission_revoke(tmp_path: Path) -> None:
    import hashlib

    from pydantic import JsonValue
    from starlette.websockets import WebSocketDisconnect

    from homelab_fleet.core.db import EnrollmentError
    from homelab_fleet.services.profiles import RedeemEnrollmentInput

    app_data = tmp_path / "api-r11"
    app = build_app(paths=DataPaths(app_data), allowed_hosts=["127.0.0.1", "localhost"], trusted_proxies=["127.0.0.1"])
    ts_key = "tskey-auth-kQ9xYz1CNTRL-AbCdEfGhIjKlMnOpQrSt"
    fullwidth_pw = "\uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44"
    proxied_headers = {"Remote-User": "operator", "Remote-Groups": "admins"}
    bundle_req: dict[str, JsonValue] = {
        "ssh_authorized_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockTestKeyForHomelabFleetOnly operator@box"],
        "arcus_sha256": "a" * 64,
    }

    with TestClient(app, base_url="http://127.0.0.1", client=("127.0.0.1", 50000)) as client:
        for bad_xfh in (
            "127.0.0.1:80/evil",
            "attacker@127.0.0.1:80",
            "127.0.0.1/evil",
            "127.0.0.1:",
            "127.0.0.1:99999",
        ):
            r_xfh = client.get(
                "/api/services",
                headers={**proxied_headers, "Origin": "http://127.0.0.1", "X-Forwarded-Host": bad_xfh},
            )
            assert r_xfh.status_code == 403, f"expected 403 for XFH={bad_xfh!r}, got {r_xfh.status_code}"
        with (
            pytest.raises(WebSocketDisconnect),
            client.websocket_connect(
                "/api/events",
                headers={**proxied_headers, "Origin": "http://127.0.0.1", "X-Forwarded-Host": "127.0.0.1:80/evil"},
            ),
        ):
            pass

        r_cd = client.post(
            "/api/services/topology/actions/create-draft",
            headers=proxied_headers,
            json={"draft_id": "leak-r11", "title": "Leak test"},
        )
        assert r_cd.status_code == 200
        topo_state = client.get("/api/services/topology/state", headers=proxied_headers).json()["state"]
        bw_node = next(n for n in topo_state["committed"]["nodes"] if n["id"] == "bitwarden-app")
        bad_node = dict(bw_node)
        bad_node["overrides"] = {fullwidth_pw: "SuperHunter2Secret", "tailscale_authkey": ts_key}
        r_leak = client.post(
            "/api/services/topology/actions/upsert-node",
            headers=proxied_headers,
            json={"draft_id": "leak-r11", "node": bad_node},
        )
        assert r_leak.status_code == 422
        assert "SuperHunter2Secret" not in r_leak.text
        assert ts_key not in r_leak.text

        r_cfg = client.put(
            "/api/services/profiles/config",
            headers=proxied_headers,
            json={
                "hub_url": "https://192.168.2.2:8443",
                "hub_cert_sha256": "b" * 64,
                "enrollment_ttl_s": 3600,
            },
        )
        assert r_cfg.status_code == 200
        b_c2 = client.post(
            "/api/services/profiles/actions/build-usb-bundle",
            headers=proxied_headers,
            json={"node_id": "truenas-r1-c2", "bundle": bundle_req},
        )
        assert b_c2.status_code == 200
        tok_c2 = json.loads(b_c2.json()["files"]["enrollment.json"])["one_time_token"]

        b_r2c1 = client.post(
            "/api/services/profiles/actions/build-usb-bundle",
            headers=proxied_headers,
            json={"node_id": "truenas-r2-c1", "bundle": bundle_req},
        )
        assert b_r2c1.status_code == 200
        tok_r2c1 = json.loads(b_r2c1.json()["files"]["enrollment.json"])["one_time_token"]

        b_r2c2 = client.post(
            "/api/services/profiles/actions/build-usb-bundle",
            headers=proxied_headers,
            json={"node_id": "truenas-r2-c2", "bundle": bundle_req},
        )
        assert b_r2c2.status_code == 200
        tok_r2c2 = json.loads(b_r2c2.json()["files"]["enrollment.json"])["one_time_token"]

        shared_wg = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="
        enr1 = client.post(
            "/api/enroll",
            json={"node_id": "truenas-r1-c2", "one_time_token": tok_c2, "wireguard_public_key": shared_wg},
        )
        assert enr1.status_code == 200
        enr_dup_wg = client.post(
            "/api/enroll",
            json={"node_id": "truenas-r2-c1", "one_time_token": tok_r2c1, "wireguard_public_key": shared_wg},
        )
        assert enr_dup_wg.status_code == 409

        client.post(
            "/api/services/topology/actions/create-draft",
            headers=proxied_headers,
            json={"draft_id": "decom-r2c2", "title": "Decommission r2-c2"},
        )
        blade_r2c2 = next(n for n in topo_state["committed"]["nodes"] if n["id"] == "truenas-r2-c2")
        blade_r2c2_decom = dict(blade_r2c2, lifecycle="decommissioned")
        client.post(
            "/api/services/topology/actions/upsert-node",
            headers=proxied_headers,
            json={"draft_id": "decom-r2c2", "node": blade_r2c2_decom},
        )
        sim_decom = client.post(
            "/api/services/planner/actions/simulate",
            headers=proxied_headers,
            json={"draft_id": "decom-r2c2"},
        ).json()
        r_apply_decom = client.post(
            "/api/services/planner/actions/apply",
            headers=proxied_headers,
            json={"draft_id": "decom-r2c2", "expected_topology_hash": sim_decom["topology_hash"]},
        )
        assert r_apply_decom.status_code == 200
        enr_decom = client.post(
            "/api/enroll",
            json={
                "node_id": "truenas-r2-c2",
                "one_time_token": tok_r2c2,
                "wireguard_public_key": "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=",
            },
        )
        assert enr_decom.status_code in {403, 409}

    async def verify_unrevoked_decom_guard() -> None:
        rt = build_runtime(DataPaths(app_data))
        await rt.start()
        try:
            prof = rt.services["profiles"]
            assert isinstance(prof, ProfilesService)
            raw_tok = "direct-unrevoked-decom-token"
            tok_hash = hashlib.sha256(raw_tok.encode("utf-8")).hexdigest()
            await rt.db.execute(
                "INSERT INTO enrollment_tokens (token_id, node_id, token_hash, created_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?)",
                ("enr-direct-decom", "truenas-r2-c2", tok_hash, 1.0, 9999999999.0),
            )
            with pytest.raises(ActionError) as prof_decom_err:
                await prof.redeem_enrollment_token(
                    RedeemEnrollmentInput(node_id="truenas-r2-c2", one_time_token=raw_tok)
                )
            assert prof_decom_err.value.status == 409
            with pytest.raises(EnrollmentError) as db_decom_err:
                await rt.db.consume_enrollment_atomic(
                    token_hash=tok_hash,
                    node_id="truenas-r2-c2",
                    now=2.0,
                    wireguard_public_key=None,
                )
            assert db_decom_err.value.status == 409
        finally:
            await rt.stop()

    asyncio.run(verify_unrevoked_decom_guard())


async def test_cross_process_runtime_sync_and_mcp_live_blade_guards(tmp_path: Path) -> None:
    from pydantic import JsonValue

    from homelab_fleet.services.audit import AuditConfig, AuditService
    from homelab_fleet.services.profiles import ProfilesConfig, RedeemEnrollmentInput

    app_data = tmp_path / "sync-r11"
    bundle_req: dict[str, JsonValue] = {
        "ssh_authorized_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockTestKeyForHomelabFleetOnly operator@box"],
        "arcus_sha256": "a" * 64,
    }
    rt_a = build_runtime(DataPaths(app_data))
    rt_b = build_runtime(DataPaths(app_data))
    await rt_a.start()
    await rt_b.start()
    # Cancel background poll loop on rt_a to prove Runtime.invoke syncs deterministically WITHOUT waiting 150ms!
    assert rt_a._watch_task is not None
    rt_a._watch_task.cancel()
    try:
        prof_b = rt_b.services["profiles"]
        assert isinstance(prof_b, ProfilesService)
        await prof_b.update_config(
            ProfilesConfig(hub_url="https://192.168.2.2:8443", hub_cert_sha256="b" * 64, enrollment_ttl_s=3600)
        )
        # Enroll truenas-r1-c2 first via rt_b
        built_c2 = await prof_b.build_usb_bundle(
            BuildUsbBundleInput(
                node_id="truenas-r1-c2",
                bundle=BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
            )
        )
        tok_c2 = json.loads(built_c2.files["enrollment.json"])["one_time_token"]
        await prof_b.redeem_enrollment_token(
            RedeemEnrollmentInput(
                node_id="truenas-r1-c2",
                one_time_token=tok_c2,
                wireguard_public_key="AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
            )
        )

        mcp_full = FleetMcpServer(rt_a, tier="full_operator", actor="ops-agent")
        # Already-enrolled planned node truenas-r1-c2 CANNOT have a new bundle minted over MCP (403)
        enrolled_res = await mcp_full.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "profiles__build_usb_bundle",
                    "arguments": {"node_id": "truenas-r1-c2", "bundle": bundle_req},
                },
            }
        )
        assert enrolled_res is not None and enrolled_res["result"]["isError"] is True
        assert "403" in enrolled_res["result"]["content"][0]["text"]

        # Live truenas-r1-c1 demote -> planned is high-risk, so MCP full_operator CANNOT apply without approval!
        await mcp_full.call_tool("topology__create_draft", {"draft_id": "demote-r1c1", "title": "Demote"})
        topo_a = rt_a.services["topology"]
        assert isinstance(topo_a, TopologyService)
        live_blade = topo_a.committed.node_map()["truenas-r1-c1"]
        await mcp_full.call_tool(
            "topology__upsert_node",
            {
                "draft_id": "demote-r1c1",
                "node": live_blade.model_copy(update={"lifecycle": "planned"}).model_dump(mode="json"),
            },
        )
        sim_demote = await mcp_full.call_tool("planner__simulate", {"draft_id": "demote-r1c1"})
        assert sim_demote["highest_risk"] in {"high", "control_plane_critical"}
        with pytest.raises(ActionError) as demote_denied:
            await mcp_full.call_tool(
                "planner__apply",
                {"draft_id": "demote-r1c1", "expected_topology_hash": sim_demote["topology_hash"]},
            )
        assert demote_denied.value.status == 403

        # Rotate hub_cert_sha256 on rt_b -> immediate build-usb-bundle on rt_a embeds NEW pin
        await prof_b.update_config(
            ProfilesConfig(hub_url="https://192.168.2.2:8443", hub_cert_sha256="e" * 64, enrollment_ttl_s=3600)
        )
        bundle_fresh = await rt_a.invoke(
            "profiles",
            "build-usb-bundle",
            {"node_id": "truenas-r2-c1", "bundle": bundle_req},
            actor="operator",
            channel="api",
            tier="full_operator",
        )
        assert json.loads(bundle_fresh.model_dump()["files"]["enrollment.json"])["hub_cert_sha256"] == "e" * 64

        # rt_b creates d2 & toggles service -> rt_a upserts d1 -> snapshot keeps BOTH drafts and bumped revision
        await rt_a.invoke("topology", "create-draft", {"draft_id": "sync-d1", "title": "D1"})
        rt_a.states.flush()
        await rt_b.invoke("topology", "create-draft", {"draft_id": "sync-d2", "title": "D2"})
        await rt_b.invoke("dashboard", "toggle-service", {"node_id": "comfyui-app", "enabled": False})
        st_node = topo_a.committed.node_map()["sillytavern-app"].model_copy(update={"label": "SillyTavern Sync"})
        await rt_a.invoke(
            "topology",
            "upsert-node",
            {"draft_id": "sync-d1", "node": st_node.model_dump(mode="json")},
        )
        rt_a.states.flush()
        snap = rt_a.states.snapshot("topology").state
        assert isinstance(snap, dict)
        raw_drafts = snap["drafts"]
        raw_committed = snap["committed"]
        assert isinstance(raw_drafts, list) and isinstance(raw_committed, dict)
        draft_ids = {d["draft_id"] for d in raw_drafts if isinstance(d, dict)}
        assert {"sync-d1", "sync-d2"}.issubset(draft_ids)
        rev_val = raw_committed["revision"]
        assert isinstance(rev_val, int) and rev_val >= 2

        # AuditService.on_config_changed reloads recent rows when default_limit changes
        audit_a = rt_a.services["audit"]
        assert isinstance(audit_a, AuditService)
        for idx in range(5):
            await rt_a.record_audit(
                actor="operator",
                channel="cli",
                tier="full_operator",
                action=f"test.audit.{idx}",
                summary="Audit limit reload test",
                outcome="ok",
            )
        await audit_a.update_config(AuditConfig(default_limit=10))
        assert len(audit_a.state.recent) == 10
        await audit_a.update_config(AuditConfig(default_limit=50))
        assert len(audit_a.state.recent) > 10
    finally:
        await rt_b.stop()
        await rt_a.stop()


async def test_inventory_slug_disambiguation_and_authelia_dashboard_ports(tmp_path: Path) -> None:
    from homelab_fleet.domain.topology import CaddyProxyConfig, HttpUpstreamEdgeData, TopologyEdge
    from homelab_fleet.drivers.base import NodeObservation

    rt_a = build_runtime(DataPaths(tmp_path / "inv-dash-r11"))
    await rt_a.start()
    try:
        topo_a = rt_a.services["topology"]
        inv_a = rt_a.services["inventory"]
        dash_a = rt_a.services["dashboard"]
        assert isinstance(topo_a, TopologyService)
        assert isinstance(inv_a, InventoryService)
        assert isinstance(dash_a, DashboardService)

        inv_root = tmp_path / "inv-collision"
        ignored_git = inv_root / ".git"
        ignored_git.mkdir(parents=True)
        (ignored_git / "forge.project.toml").write_text("schema = 1\n[project]\nid = 'ignored'\n", encoding="utf-8")
        for idx, (sub, port) in enumerate((("one", 9911), ("two", 9912)), start=1):
            d = inv_root / "nest" / sub
            d.mkdir(parents=True)
            (d / "forge.project.toml").write_text(
                "schema = 1\n"
                f'[project]\nname = "Fresh {idx}"\nid = "fresh-svc"\nsummary = "S"\nkind = "app"\n'
                'languages = ["python"]\n[v1]\nsource = "github-milestone"\ngithub_milestone = "V1"\n'
                f'[[services]]\nid = "web"\nlabel = "Web {idx}"\nargv = ["python"]\n'
                f'port = {{ policy = "pinned", port = {port} }}\n'
                'ready = { kind = "http", path = "/health" }\nopen = "/"\n',
                encoding="utf-8",
            )
        await rt_a.invoke("topology", "create-draft", {"draft_id": "seed-col", "title": "Seed collision"})
        await rt_a.invoke(
            "topology",
            "upsert-node",
            {
                "draft_id": "seed-col",
                "node": FleetNode(
                    id="fresh-svc-web-2",
                    label="Unrelated Existing",
                    lifecycle="planned",
                    config=AppServiceConfig(
                        host_node_id="workstation-1",
                        port=19991,
                        launch_url="http://127.0.0.1:19991",
                    ),
                ).model_dump(mode="json"),
            },
        )
        sim_col = await rt_a.invoke("planner", "simulate", {"draft_id": "seed-col"})
        await rt_a.invoke(
            "planner",
            "apply",
            {"draft_id": "seed-col", "expected_topology_hash": sim_col.model_dump()["topology_hash"]},
        )
        await inv_a.update_config(InventoryConfig(local_host_node_id="workstation-1", forge_scan_roots=[str(inv_root)]))
        scanned = await inv_a.scan(NoInput())
        assert [s.suggested_id for s in scanned.discovered_services] == ["fresh-svc-web", "fresh-svc-web-2"]
        imported_draft = await inv_a.import_to_draft(ImportDiscoveredInput(draft_id="imp-col"))
        imported_nodes = imported_draft.graph.node_map()
        assert "fresh-svc-web" in imported_nodes
        assert "fresh-svc-web-3" in imported_nodes
        assert isinstance(imported_nodes["fresh-svc-web-3"].config, AppServiceConfig)
        assert imported_nodes["fresh-svc-web-3"].config.port == 9912

        # Authelia status honors listen port 9091 AND Caddy custom https_port 8443
        dash_a._on_observation(
            NodeObservation(node_id="brain-1", status="online", observed_at=1.0, listening_ports=[22, 443, 8222])
        )
        cards_no_9091 = {c.node_id: c for c in dash_a.state.cards}
        assert cards_no_9091["authelia-1"].status == "degraded"
        assert cards_no_9091["authelia-1"].port == 443
        dash_a._on_observation(
            NodeObservation(node_id="brain-1", status="online", observed_at=2.0, listening_ports=[22, 443, 8222, 9091])
        )
        cards_with_9091 = {c.node_id: c for c in dash_a.state.cards}
        assert cards_with_9091["authelia-1"].status == "online"

        custom_graph = topo_a.committed.model_copy(
            update={
                "nodes": [
                    n.model_copy(update={"config": CaddyProxyConfig(host_node_id="brain-1", https_port=8443)})
                    if n.id == "caddy-1"
                    else n
                    for n in topo_a.committed.nodes
                ],
                "edges": [
                    *topo_a.committed.edges,
                    TopologyEdge(
                        id="http-auth-8443",
                        source_node="caddy-1",
                        source_socket="upstreams",
                        target_node="authelia-1",
                        target_socket="http-in",
                        data=HttpUpstreamEdgeData(hostname="auth.home.arpa", upstream_port=9091),
                    ),
                ],
            }
        )
        dash_a._rebuild(custom_graph)
        cards_8443 = {c.node_id: c for c in dash_a.state.cards}
        assert cards_8443["authelia-1"].launch_url == "https://auth.home.arpa:8443"
        assert cards_8443["authelia-1"].port == 8443
    finally:
        await rt_a.stop()


def test_future_topology_schema_version_exits_cleanly_without_thread_leaks(tmp_path: Path) -> None:
    import sqlite3
    import threading

    from homelab_fleet.cli import main as cli_main

    future_dir = tmp_path / "future-schema-r11"
    assert cli_main(["--data-dir", str(future_dir), "plan"]) == 0
    conn = sqlite3.connect(DataPaths(future_dir).database)
    row = conn.execute("SELECT value FROM kv WHERE namespace = 'topology' AND key = 'committed'").fetchone()
    assert row is not None
    doc = json.loads(row[0])
    doc["schema_version"] = 2
    conn.execute(
        "UPDATE kv SET value = ? WHERE namespace = 'topology' AND key = 'committed'",
        (json.dumps(doc),),
    )
    conn.commit()
    conn.close()

    threads_before = {t.ident for t in threading.enumerate()}
    rc_plan = cli_main(["--data-dir", str(future_dir), "plan"])
    rc_mcp = cli_main(["--data-dir", str(future_dir), "mcp"])
    assert rc_plan == 1 and rc_mcp == 1
    leaked_sqlite_threads = [
        t for t in threading.enumerate() if t.ident not in threads_before and "connection_worker" in t.name
    ]
    assert leaked_sqlite_threads == []

    with pytest.raises(RuntimeError, match="failed validation"):
        TopologyService._validate_stored_graph({"schema_version": 1, "revision": "not-an-int"})
    with pytest.raises(RuntimeError, match="unsupported draft topology schema_version"):
        TopologyService._validate_stored_draft({"draft_id": "d", "graph": {"schema_version": 2}})
    with pytest.raises(RuntimeError, match="failed validation"):
        TopologyService._validate_stored_draft({"draft_id": "d", "graph": {"schema_version": 1}})


def test_api_xfh_validation_auth_precedence_secretref_422_and_reset_seed_revoke(tmp_path: Path) -> None:
    import base64

    from pydantic import JsonValue

    app = build_app(
        paths=DataPaths(tmp_path / "api-r12"),
        allowed_hosts=["127.0.0.1", "localhost", "fleet.home.arpa"],
        trusted_proxies=["192.168.2.2"],
    )
    proxied_headers = {"Remote-User": "operator", "Remote-Groups": "admins", "X-Forwarded-Proto": "https"}
    bundle_req: dict[str, JsonValue] = {
        "ssh_authorized_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockTestKeyForHomelabFleetOnly operator@box"],
        "arcus_sha256": "a" * 64,
    }

    with TestClient(app, base_url="http://127.0.0.1:8780", client=("192.168.2.2", 50000)) as client:
        for bad_xfh in (
            "evil.example:443",
            "evil.example",
            "not!a!host:443",
            "fleet.home.arpa, evil/bad",
            "fleet.home.arpa, ",
        ):
            r_bad = client.get(
                "/api/services",
                headers={**proxied_headers, "X-Forwarded-Host": bad_xfh, "Origin": "https://fleet.home.arpa"},
            )
            assert r_bad.status_code == 403, f"expected 403 for XFH={bad_xfh!r}, got {r_bad.status_code}"

        r_ok = client.get(
            "/api/services",
            headers={**proxied_headers, "X-Forwarded-Host": "fleet.home.arpa:443", "Origin": "https://fleet.home.arpa"},
        )
        assert r_ok.status_code == 200

        # Unauthenticated request with invalid body returns 401 BEFORE 422 body validation
        r_unauth_bad = client.post(
            "/api/services/topology/actions/upsert-node",
            json={"draft_id": "missing", "node": {"bad": True}},
        )
        assert r_unauth_bad.status_code == 401

        # HTTP 422 on raw string passed to SecretRef field (`api_secret`) omits raw secret
        r_cd = client.post(
            "/api/services/topology/actions/create-draft",
            headers=proxied_headers,
            json={"draft_id": "r12-sec", "title": "SecretRef 422"},
        )
        assert r_cd.status_code == 200
        topo_state = client.get("/api/services/topology/state", headers=proxied_headers).json()["state"]
        sw = dict(next(n for n in topo_state["committed"]["nodes"] if n["id"] == "unifi-sw-1"))
        sw_cfg = dict(sw["config"])
        sw_cfg["api_secret"] = "Tr0ub4dor&3-unifi-admin"
        sw["config"] = sw_cfg
        r_422 = client.post(
            "/api/services/topology/actions/upsert-node",
            headers=proxied_headers,
            json={"draft_id": "r12-sec", "node": sw},
        )
        assert r_422.status_code == 422
        assert "Tr0ub4dor&3-unifi-admin" not in r_422.text
        assert "input" not in r_422.json()["detail"][0]

        # Non-canonical WireGuard base64 trailing bits rejected with 422
        r_cfg = client.put(
            "/api/services/profiles/config",
            headers=proxied_headers,
            json={"hub_url": "https://fleet.home.arpa", "hub_cert_sha256": "b" * 64, "enrollment_ttl_s": 3600},
        )
        assert r_cfg.status_code == 200
        b_blade = client.post(
            "/api/services/profiles/actions/build-usb-bundle",
            headers=proxied_headers,
            json={"node_id": "truenas-r1-c2", "bundle": bundle_req},
        )
        assert b_blade.status_code == 200
        tok_blade = json.loads(b_blade.json()["files"]["enrollment.json"])["one_time_token"]
        canon_wg = base64.b64encode(bytes(range(32))).decode("ascii")
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        alt_char = alphabet[alphabet.index(canon_wg[42]) ^ 1]
        noncanon_wg = canon_wg[:42] + alt_char + "="
        assert base64.b64decode(noncanon_wg) == base64.b64decode(canon_wg)
        r_noncanon = client.post(
            "/api/enroll",
            json={"node_id": "truenas-r1-c2", "one_time_token": tok_blade, "wireguard_public_key": noncanon_wg},
        )
        assert r_noncanon.status_code == 422

        # reset-seed revokes active enrollment tokens and clears enrolled_nodes
        r_reset = client.post("/api/services/topology/actions/reset-seed", headers=proxied_headers, json={})
        assert r_reset.status_code == 200
        r_after_reset = client.post(
            "/api/enroll",
            json={"node_id": "truenas-r1-c2", "one_time_token": tok_blade},
        )
        assert r_after_reset.status_code == 403
        assert "revoked" in r_after_reset.text


async def test_keyless_enrollment_atomic_token_guards_and_mcp_secret_redaction(tmp_path: Path) -> None:
    import base64
    import hashlib
    import time

    from pydantic import JsonValue

    from homelab_fleet.core.db import EnrollmentError
    from homelab_fleet.domain.topology import Draft
    from homelab_fleet.services.profiles import ProfilesConfig, RedeemEnrollmentInput

    bundle_req: dict[str, JsonValue] = {
        "ssh_authorized_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockTestKeyForHomelabFleetOnly operator@box"],
        "arcus_sha256": "a" * 64,
    }
    canon_wg = base64.b64encode(bytes(range(32))).decode("ascii")
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    noncanon_wg = canon_wg[:42] + alphabet[alphabet.index(canon_wg[42]) ^ 1] + "="

    rt = build_runtime(DataPaths(tmp_path / "r12-enroll"))
    await rt.start()
    try:
        profs = rt.services["profiles"]
        topo = rt.services["topology"]
        assert isinstance(profs, ProfilesService)
        assert isinstance(topo, TopologyService)

        await profs.update_config(
            ProfilesConfig(hub_url="https://fleet.home.arpa", hub_cert_sha256="b" * 64, enrollment_ttl_s=3600)
        )
        mcp = FleetMcpServer(rt, tier="full_operator", actor="mcp-r12")

        # Keyless TrueNAS enrollment records enrolled_nodes -> MCP re-mint gets 403
        b1 = await mcp.call_tool("profiles__build_usb_bundle", {"node_id": "truenas-r1-c2", "bundle": bundle_req})
        b1_files = b1["files"]
        assert isinstance(b1_files, dict) and isinstance(b1_files["enrollment.json"], str)
        tok1 = json.loads(b1_files["enrollment.json"])["one_time_token"]
        redeemed = await profs.redeem_enrollment_token(
            RedeemEnrollmentInput(node_id="truenas-r1-c2", one_time_token=tok1)
        )
        assert redeemed.wireguard_public_key_stored is False
        assert await rt.db.kv_get("enrolled_nodes", "truenas-r1-c2") is not None
        with pytest.raises(ActionError) as re_mint_err:
            await mcp.call_tool("profiles__build_usb_bundle", {"node_id": "truenas-r1-c2", "bundle": bundle_req})
        assert re_mint_err.value.status == 403

        # ValidationError over MCP NEVER echoes plaintext SecretRef or `pin` values
        await mcp.call_tool("topology__create_draft", {"draft_id": "mcp-leak", "title": "MCP Leak"})
        sw_node = topo.committed.node_map()["unifi-sw-1"].model_dump(mode="json")
        assert isinstance(sw_node["config"], dict)
        sw_node["config"]["api_secret"] = "Tr0ub4dor&3-mcp-secret"
        sw_node["overrides"] = {"pin": "4815162342"}
        mcp_err_res = await mcp.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 77,
                "method": "tools/call",
                "params": {
                    "name": "topology__upsert_node",
                    "arguments": {"draft_id": "mcp-leak", "node": sw_node},
                },
            }
        )
        assert mcp_err_res is not None and mcp_err_res["result"]["isError"] is True
        err_text = mcp_err_res["result"]["content"][0]["text"]
        assert "Tr0ub4dor&3-mcp-secret" not in err_text
        assert "4815162342" not in err_text

        # insert_enrollment_token_atomic fails 404/403/409 atomically against concurrent state
        with pytest.raises(EnrollmentError) as missing_tok_err:
            await rt.db.insert_enrollment_token_atomic(
                token_id="enr-race-ghost",
                node_id="deleted-ghost-node",
                token_hash="f" * 64,
                created_at=1.0,
                expires_at=9999999999.0,
                forbid_live_or_enrolled=False,
            )
        assert missing_tok_err.value.status == 404

        with pytest.raises(EnrollmentError) as live_tok_err:
            await rt.db.insert_enrollment_token_atomic(
                token_id="enr-race-live",
                node_id="brain-1",
                token_hash="e" * 64,
                created_at=1.0,
                expires_at=9999999999.0,
                forbid_live_or_enrolled=True,
            )
        assert live_tok_err.value.status == 403

        with pytest.raises(EnrollmentError) as enrolled_tok_err:
            await rt.db.insert_enrollment_token_atomic(
                token_id="enr-race-enrolled",
                node_id="truenas-r1-c2",
                token_hash="d" * 64,
                created_at=1.0,
                expires_at=9999999999.0,
                forbid_live_or_enrolled=True,
            )
        assert enrolled_tok_err.value.status == 403

        # Direct DB check: non-canonical WireGuard key rejected inside consume_enrollment_atomic too
        b2 = await profs.build_usb_bundle(
            BuildUsbBundleInput(
                node_id="truenas-r2-c1",
                bundle=BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
            )
        )
        tok2 = json.loads(b2.files["enrollment.json"])["one_time_token"]
        tok2_hash = hashlib.sha256(tok2.encode("utf-8")).hexdigest()
        with pytest.raises(EnrollmentError) as noncanon_db_err:
            await rt.db.consume_enrollment_atomic(
                token_hash=tok2_hash,
                node_id="truenas-r2-c1",
                now=time.time(),
                wireguard_public_key=noncanon_wg,
            )
        assert noncanon_db_err.value.status == 422

        # Deleting an enrolled node clears its enrolled_nodes row & revokes active tokens atomically
        await rt.invoke("topology", "create-draft", {"draft_id": "del-c2", "title": "Delete enrolled blade"})
        remove_ids = {"truenas-r1-c2", "truenas-r1-c2-ipmi"}
        del_graph = topo.committed.model_copy(
            update={
                "nodes": [n for n in topo.committed.nodes if n.id not in remove_ids],
                "edges": [
                    e
                    for e in topo.committed.edges
                    if e.source_node not in remove_ids and e.target_node not in remove_ids
                ],
            }
        )
        await topo.save_draft(
            Draft(
                draft_id="del-c2",
                title="Delete enrolled blade",
                base_revision=topo.committed.revision,
                source="ui",
                created_at=time.time(),
                graph=del_graph,
            ),
            update_only=True,
        )
        sim_del = await rt.invoke("planner", "simulate", {"draft_id": "del-c2"})
        sim_del_dump = sim_del.model_dump()
        del_receipt = await rt.invoke(
            "planner",
            "mint-approval",
            {"draft_id": "del-c2", "expected_topology_hash": sim_del_dump["topology_hash"]},
            actor="operator",
            channel="cli",
            tier="full_operator",
        )
        await rt.invoke(
            "planner",
            "apply",
            {
                "draft_id": "del-c2",
                "expected_topology_hash": sim_del_dump["topology_hash"],
                "approval_token": del_receipt.model_dump()["approval_token"],
            },
            actor="operator",
            channel="cli",
            tier="full_operator",
        )
        assert await rt.db.kv_get("enrolled_nodes", "truenas-r1-c2") is None

        # Decommissioned node rejected atomically inside insert_enrollment_token_atomic
        await rt.invoke("topology", "create-draft", {"draft_id": "decom-r2c2-r12", "title": "Decom"})
        r2c2 = topo.committed.node_map()["truenas-r2-c2"]
        await rt.invoke(
            "topology",
            "upsert-node",
            {
                "draft_id": "decom-r2c2-r12",
                "node": r2c2.model_copy(update={"lifecycle": "decommissioned"}).model_dump(mode="json"),
            },
        )
        sim_dec = await rt.invoke("planner", "simulate", {"draft_id": "decom-r2c2-r12"})
        await rt.invoke(
            "planner",
            "apply",
            {"draft_id": "decom-r2c2-r12", "expected_topology_hash": sim_dec.model_dump()["topology_hash"]},
        )
        with pytest.raises(EnrollmentError) as decom_tok_err:
            await rt.db.insert_enrollment_token_atomic(
                token_id="enr-race-decom",
                node_id="truenas-r2-c2",
                token_hash="c" * 64,
                created_at=1.0,
                expires_at=9999999999.0,
                forbid_live_or_enrolled=False,
            )
        assert decom_tok_err.value.status == 409
    finally:
        await rt.stop()


async def test_audit_list_recent_stale_snapshot_guard_and_build_dir_skip(tmp_path: Path) -> None:
    from homelab_fleet.services.audit import AuditService, ListAuditInput

    rt = build_runtime(DataPaths(tmp_path / "r12-ops"))
    await rt.start()
    try:
        topo = rt.services["topology"]
        audit = rt.services["audit"]
        inv = rt.services["inventory"]
        assert isinstance(topo, TopologyService)
        assert isinstance(audit, AuditService)
        assert isinstance(inv, InventoryService)

        await rt.invoke("topology", "create-draft", {"draft_id": "aud-1", "title": "A1"})
        await rt.invoke("topology", "create-draft", {"draft_id": "aud-2", "title": "A2"})
        before_count = len(audit.state.recent)
        assert before_count >= 2
        queried = await audit.list_recent(ListAuditInput(limit=1))
        assert len(queried.recent) == 1
        assert len(audit.state.recent) == before_count

        # TopologyService.apply_snapshot ignores stale lower-revision snapshots
        curr_rev = topo.committed.revision
        stale_graph = topo.committed.model_copy(update={"revision": curr_rev - 1})
        topo.apply_snapshot(stale_graph, topo.drafts_map())
        assert topo.committed.revision == curr_rev

        # `build/` directory is skipped during forge.project.toml discovery
        scan_root = tmp_path / "skip-build-root"
        for rel in ("pkg", "pkg/build"):
            d = scan_root / rel
            d.mkdir(parents=True)
            (d / "forge.project.toml").write_text(
                'schema = 1\n[project]\nid = "built"\nname = "Built"\nsummary = "S"\nkind = "app"\n'
                'languages = ["python"]\n[v1]\nsource = "github-milestone"\ngithub_milestone = "V1"\n'
                '[[services]]\nid = "web"\nlabel = "Web"\nargv = ["python"]\n'
                'port = { policy = "pinned", port = 9903 }\nready = { kind = "http", path = "/health" }\n',
                encoding="utf-8",
            )
        await inv.update_config(InventoryConfig(local_host_node_id="workstation-1", forge_scan_roots=[str(scan_root)]))
        scanned = await inv.scan(NoInput())
        assert [s.suggested_id for s in scanned.discovered_services] == ["built-web"]
    finally:
        await rt.stop()


def test_api_and_ws_reject_escaped_secrets_and_duplicate_origin_headers(tmp_path: Path) -> None:
    from starlette.types import Message, Receive, Scope, Send

    from homelab_fleet.api.access import OriginGuard

    ant_key = "sk-ant-api03-Zq9Xw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0Fe"
    ghp_zwsp = "ghp_\u200bA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"

    app = build_app(paths=DataPaths(tmp_path / "r13-http"), static_dir=Path("/nonexistent"))
    with TestClient(app, base_url="http://127.0.0.1:8780", client=("127.0.0.1", 50000)) as client:
        for bad_title in (f"\t{ant_key}", f"\n{ghp_zwsp}", ghp_zwsp):
            resp = client.post(
                "/api/services/topology/actions/create-draft",
                json={"draft_id": "sec-r13", "title": bad_title},
            )
            assert resp.status_code == 422
            assert "Zq9Xw8Vu7Ts6" not in resp.text
            assert "A1b2C3d4E5f6" not in resp.text

        enroll_resp = client.post(
            "/api/enroll",
            json={"node_id": f"\t{ant_key}", "one_time_token": "tok-" + "a" * 32},
        )
        assert enroll_resp.status_code == 422
        assert "Zq9Xw8Vu7Ts6" not in enroll_resp.text

        dup_origin = client.get(
            "/api/services",
            headers=[("origin", "http://127.0.0.1:8780"), ("origin", "https://evil.example")],
        )
        assert dup_origin.status_code == 403

    async def verify_ws_dup_origin() -> None:
        sent: list[Message] = []

        async def _noop_app(_scope: Scope, _recv: Receive, _send: Send) -> None:
            return None

        async def _recv() -> Message:
            return {"type": "websocket.connect"}

        async def _send(msg: Message) -> None:
            sent.append(msg)

        guard = OriginGuard(_noop_app, allowed_hosts=frozenset({"127.0.0.1"}))
        ws_scope: Scope = {
            "type": "websocket",
            "scheme": "ws",
            "client": ("127.0.0.1", 50000),
            "server": ("127.0.0.1", 8780),
            "headers": [
                (b"host", b"127.0.0.1:8780"),
                (b"origin", b"http://127.0.0.1:8780"),
                (b"origin", b"https://evil.example"),
            ],
        }
        await guard(ws_scope, _recv, _send)
        assert sent == [{"type": "websocket.close", "code": 1008}]

    asyncio.run(verify_ws_dup_origin())


async def test_mcp_live_blade_guards_and_paired_bmc_deletion(tmp_path: Path) -> None:
    from homelab_fleet.domain.profiles import HardwareMixin
    from homelab_fleet.domain.topology import TrueNasBladeConfig

    ant_key = "sk-ant-api03-Zq9Xw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0Fe"
    ghp_zwsp = "ghp_\u200bA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"

    rt = build_runtime(DataPaths(tmp_path / "r13-mcp"))
    await rt.start()
    try:
        topo = rt.services["topology"]
        profs = rt.services["profiles"]
        assert isinstance(topo, TopologyService)
        assert isinstance(profs, ProfilesService)

        mcp = FleetMcpServer(rt, tier="full_operator", actor="agent-r13")

        # MCP errors never echo escaped/zero-width secrets
        for payload in (
            {"draft_id": "mcp-sec-1", "title": f"\t{ant_key}"},
            {"draft_id": "mcp-sec-2", "title": ghp_zwsp},
        ):
            rpc = await mcp.handle_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "topology__create_draft", "arguments": payload},
                }
            )
            assert rpc is not None
            assert rpc["result"]["isError"] is True
            txt = rpc["result"]["content"][0]["text"]
            assert "Zq9Xw8Vu7Ts6" not in txt
            assert "A1b2C3d4E5f6" not in txt

        # MCP full_operator CANNOT edit mixin-quiet-fans (attached to live truenas-r1-c1)
        quiet = profs.mixins_map()["mixin-quiet-fans"]
        assert isinstance(quiet, HardwareMixin)
        with pytest.raises(ActionError) as mixin_err:
            await mcp.call_tool(
                "profiles__upsert_mixin",
                {
                    "mixin": quiet.model_copy(
                        update={"values": {"hardware": {"fan_policy": "performance"}}}
                    ).model_dump(mode="json")
                },
            )
        assert mixin_err.value.status == 403

        # MCP full_operator CANNOT apply live truenas-r1-c1 zfs_pools change without approval
        live_blade = topo.committed.node_map()["truenas-r1-c1"]
        assert isinstance(live_blade.config, TrueNasBladeConfig)
        await mcp.call_tool("topology__create_draft", {"draft_id": "mcp-live-blade", "title": "Edit live blade"})
        await mcp.call_tool(
            "topology__upsert_node",
            {
                "draft_id": "mcp-live-blade",
                "node": live_blade.model_copy(
                    update={"config": live_blade.config.model_copy(update={"zfs_pools": ["tank", "extra"]})}
                ).model_dump(mode="json"),
            },
        )
        sim_live = await mcp.call_tool("planner__simulate", {"draft_id": "mcp-live-blade"})
        assert sim_live["highest_risk"] == "high"
        with pytest.raises(ActionError) as blade_apply_err:
            await mcp.call_tool(
                "planner__apply",
                {"draft_id": "mcp-live-blade", "expected_topology_hash": sim_live["topology_hash"]},
            )
        assert blade_apply_err.value.status == 403
        await topo.delete_draft(DraftRef(draft_id="mcp-live-blade"))

        # Deleting a planned BMC unlinks its blade, and cascade_paired_bmc deletes both atomically
        await topo.create_draft(CreateDraftInput(draft_id="del-pair-seq", title="Delete BMC then blade"))
        after_bmc_del = await topo.delete_node(DeleteNodeInput(draft_id="del-pair-seq", node_id="truenas-r2-c2-ipmi"))
        blade_r2c2 = after_bmc_del.graph.node_map()["truenas-r2-c2"]
        assert isinstance(blade_r2c2.config, TrueNasBladeConfig)
        assert blade_r2c2.config.bmc_node_id is None
        after_blade_del = await topo.delete_node(DeleteNodeInput(draft_id="del-pair-seq", node_id="truenas-r2-c2"))
        assert "truenas-r2-c2" not in after_blade_del.graph.node_map()
        await topo.delete_draft(DraftRef(draft_id="del-pair-seq"))

        await topo.create_draft(CreateDraftInput(draft_id="del-pair-cascade", title="Cascade delete blade+BMC"))
        after_cascade = await topo.delete_node(
            DeleteNodeInput(draft_id="del-pair-cascade", node_id="truenas-r2-c2", cascade_paired_bmc=True)
        )
        assert "truenas-r2-c2" not in after_cascade.graph.node_map()
        assert "truenas-r2-c2-ipmi" not in after_cascade.graph.node_map()
    finally:
        await rt.stop()


async def test_enrollment_superseding_reset_enrollment_and_kind_swap_revocation(tmp_path: Path) -> None:
    from homelab_fleet.services.profiles import ProfilesConfig, ResetEnrollmentInput

    rt = build_runtime(DataPaths(tmp_path / "r13-enroll"))
    await rt.start()
    try:
        topo = rt.services["topology"]
        profs = rt.services["profiles"]
        assert isinstance(topo, TopologyService)
        assert isinstance(profs, ProfilesService)

        await profs.update_config(
            ProfilesConfig(hub_url="https://fleet.home.arpa", hub_cert_sha256=DUMMY_SHA, enrollment_ttl_s=3600)
        )
        mcp = FleetMcpServer(rt, tier="full_operator", actor="agent-r13")

        # Re-minting a USB bundle supersedes (revokes) previous unused token for that node
        bundle_req = BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA)
        b1 = await profs.build_usb_bundle(BuildUsbBundleInput(node_id="truenas-r1-c2", bundle=bundle_req))
        tok1 = json.loads(b1.files["enrollment.json"])["one_time_token"]
        b2 = await profs.build_usb_bundle(BuildUsbBundleInput(node_id="truenas-r1-c2", bundle=bundle_req))
        tok2 = json.loads(b2.files["enrollment.json"])["one_time_token"]
        with pytest.raises(ActionError) as rev_old:
            await profs.redeem_enrollment_token(RedeemEnrollmentInput(node_id="truenas-r1-c2", one_time_token=tok1))
        assert rev_old.value.status == 403
        res2 = await profs.redeem_enrollment_token(
            RedeemEnrollmentInput(
                node_id="truenas-r1-c2",
                one_time_token=tok2,
                wireguard_public_key=DUMMY_WG_PUBKEY,
            )
        )
        assert res2.wireguard_public_key_stored is True

        # reset-enrollment is interactive-only (blocked over MCP) and unlocks OS reinstall re-enroll
        assert "profiles__reset_enrollment" not in {t.name for t in mcp.list_tools()}
        with pytest.raises(ActionError) as mcp_reset_err:
            await mcp.call_tool("profiles__reset_enrollment", {"node_id": "truenas-r1-c2"})
        assert mcp_reset_err.value.status == 403

        reset_done = await profs.reset_enrollment(ResetEnrollmentInput(node_id="truenas-r1-c2"))
        assert reset_done.ok is True
        with pytest.raises(ActionError) as unknown_reset_err:
            await profs.reset_enrollment(ResetEnrollmentInput(node_id="missing-node"))
        assert unknown_reset_err.value.status == 404
        b3 = await profs.build_usb_bundle(BuildUsbBundleInput(node_id="truenas-r1-c2", bundle=bundle_req))
        tok3 = json.loads(b3.files["enrollment.json"])["one_time_token"]
        fresh_wg = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
        res3 = await profs.redeem_enrollment_token(
            RedeemEnrollmentInput(
                node_id="truenas-r1-c2",
                one_time_token=tok3,
                wireguard_public_key=fresh_wg,
            )
        )
        assert res3.wireguard_public_key_stored is True

        # Swapping a node's kind revokes its active enrollment token AND clears enrolled_nodes
        b_kind = await profs.build_usb_bundle(BuildUsbBundleInput(node_id="truenas-r2-c1", bundle=bundle_req))
        tok_kind = json.loads(b_kind.files["enrollment.json"])["one_time_token"]
        await topo.create_draft(CreateDraftInput(draft_id="swap-r2c1-kind", title="Swap blade to linux"))
        await topo.delete_node(DeleteNodeInput(draft_id="swap-r2c1-kind", node_id="truenas-r2-c1-ipmi"))
        swapped = FleetNode(
            id="truenas-r2-c1",
            label="Swapped Linux Host",
            lifecycle="planned",
            profile_id="ubuntu-server-base",
            config=LinuxHostConfig(
                hostname="truenas-r2-c1",
                os_family="ubuntu",
                management_ip="192.168.2.8",
                ssh_user="operator",
            ),
        )
        await topo.upsert_node(UpsertNodeInput(draft_id="swap-r2c1-kind", node=swapped))
        sim_swap = await rt.invoke("planner", "simulate", {"draft_id": "swap-r2c1-kind"})
        swap_hash = sim_swap.model_dump()["topology_hash"]
        swap_apr = await rt.invoke(
            "planner",
            "mint-approval",
            {"draft_id": "swap-r2c1-kind", "expected_topology_hash": swap_hash},
            actor="operator",
            channel="cli",
            tier="full_operator",
        )
        await rt.invoke(
            "planner",
            "apply",
            {
                "draft_id": "swap-r2c1-kind",
                "expected_topology_hash": swap_hash,
                "approval_token": swap_apr.model_dump()["approval_token"],
            },
            actor="operator",
            channel="cli",
            tier="full_operator",
        )
        with pytest.raises(ActionError) as kind_rev_err:
            await profs.redeem_enrollment_token(RedeemEnrollmentInput(node_id="truenas-r2-c1", one_time_token=tok_kind))
        assert kind_rev_err.value.status == 403
    finally:
        await rt.stop()


def test_inventory_symlink_safety_and_cli_corrupt_database_exits(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import sqlite3

    async def verify_symlink_scan() -> None:
        rt = build_runtime(DataPaths(tmp_path / "r13-sym"))
        await rt.start()
        try:
            inv = rt.services["inventory"]
            assert isinstance(inv, InventoryService)
            sym_root = tmp_path / "sym-scan"
            (sym_root / "real-app").mkdir(parents=True)
            (sym_root / "node_modules" / "dep").mkdir(parents=True)
            toml_body = (
                'schema = 1\n[project]\nid = "{pid}"\nname = "{pid}"\nsummary = "S"\nkind = "app"\n'
                'languages = ["python"]\n[v1]\nsource = "github-milestone"\ngithub_milestone = "V1"\n'
                '[[services]]\nid = "svc"\nlabel = "Svc"\nargv = ["python"]\n'
                'port = {{ policy = "pinned", port = 9911 }}\nready = {{ kind = "http", path = "/health" }}\n'
            )
            (sym_root / "real-app" / "forge.project.toml").write_text(toml_body.format(pid="realapp"), encoding="utf-8")
            (sym_root / "node_modules" / "dep" / "forge.project.toml").write_text(
                toml_body.format(pid="hidden-dep"), encoding="utf-8"
            )
            (sym_root / "alias-modules").symlink_to(sym_root / "node_modules", target_is_directory=True)
            (sym_root / "self-loop").symlink_to(sym_root, target_is_directory=True)
            await inv.update_config(
                InventoryConfig(local_host_node_id="workstation-1", forge_scan_roots=[str(sym_root), str(sym_root)])
            )
            sym_scanned = await inv.scan(NoInput())
            assert [s.suggested_id for s in sym_scanned.discovered_services] == ["realapp-svc"]
        finally:
            await rt.stop()

    asyncio.run(verify_symlink_scan())

    # CLI clean error exits on corrupt DB, corrupt JSON, negative user_version, serve preflight
    corrupt_dir = tmp_path / "corrupt-sqlite"
    corrupt_dir.mkdir(parents=True)
    DataPaths(corrupt_dir).database.write_text("not a sqlite database file", encoding="utf-8")
    assert cli_main(["--data-dir", str(corrupt_dir), "plan"]) == 1
    out = capsys.readouterr()
    assert "error (500):" in out.err

    bad_json_dir = tmp_path / "bad-json-db"
    assert cli_main(["--data-dir", str(bad_json_dir), "plan"]) == 0
    capsys.readouterr()
    conn = sqlite3.connect(DataPaths(bad_json_dir).database)
    conn.execute("UPDATE kv SET value = '{not-json' WHERE namespace = 'topology' AND key = 'committed'")
    conn.commit()
    conn.close()
    assert cli_main(["--data-dir", str(bad_json_dir), "plan"]) == 1
    out = capsys.readouterr()
    assert "error (500):" in out.err

    neg_ver_dir = tmp_path / "neg-ver-db"
    assert cli_main(["--data-dir", str(neg_ver_dir), "plan"]) == 0
    capsys.readouterr()
    conn = sqlite3.connect(DataPaths(neg_ver_dir).database)
    conn.execute("PRAGMA user_version = -1")
    conn.commit()
    conn.close()
    assert cli_main(["--data-dir", str(neg_ver_dir), "plan"]) == 1
    out = capsys.readouterr()
    assert "outside supported range" in out.err

    assert cli_main(["--data-dir", str(neg_ver_dir), "serve"]) == 1
    out = capsys.readouterr()
    assert "error (500):" in out.err


async def test_enroll_mint_cas_rejects_concurrent_kind_change_and_profile_update(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Minting a USB bundle fails with 409 and stores zero tokens if a concurrent commit alters kind or profile."""
    from typing import Any

    from homelab_fleet.domain.profiles import NodeProfile
    from homelab_fleet.services.profiles import ProfilesConfig, UpsertProfileInput

    paths = DataPaths(tmp_path / "mint-cas")
    rt_mint = build_runtime(paths)
    rt_commit = build_runtime(paths)
    await rt_mint.start()
    await rt_commit.start()
    try:
        profs_mint = rt_mint.services["profiles"]
        topo_commit = rt_commit.services["topology"]
        profs_commit = rt_commit.services["profiles"]
        assert isinstance(profs_mint, ProfilesService)
        assert isinstance(topo_commit, TopologyService)
        assert isinstance(profs_commit, ProfilesService)

        await profs_mint.update_config(
            ProfilesConfig(hub_url="https://fleet.home.arpa", hub_cert_sha256=DUMMY_SHA, enrollment_ttl_s=3600)
        )
        await rt_commit.sync_external_changes()

        # 1. Race: while rt_mint compiles a truenas_blade bundle, rt_commit swaps truenas-r2-c1 to linux_host!
        orig_insert = rt_mint.db.insert_enrollment_token_atomic
        raced = False

        async def _interleave_kind_swap(**kwargs: Any) -> None:
            nonlocal raced
            if not raced:
                raced = True
                await topo_commit.create_draft(CreateDraftInput(draft_id="race-swap", title="Race kind swap"))
                await topo_commit.delete_node(DeleteNodeInput(draft_id="race-swap", node_id="truenas-r2-c1-ipmi"))
                swapped = FleetNode(
                    id="truenas-r2-c1",
                    label="Swapped During Mint",
                    lifecycle="planned",
                    profile_id="ubuntu-server-base",
                    config=LinuxHostConfig(
                        hostname="truenas-r2-c1",
                        os_family="ubuntu",
                        management_ip="192.168.2.8",
                        ssh_user="operator",
                    ),
                )
                await topo_commit.upsert_node(UpsertNodeInput(draft_id="race-swap", node=swapped))
                sim = await rt_commit.invoke("planner", "simulate", {"draft_id": "race-swap"})
                h = sim.model_dump()["topology_hash"]
                apr = await rt_commit.invoke(
                    "planner",
                    "mint-approval",
                    {"draft_id": "race-swap", "expected_topology_hash": h},
                    actor="operator",
                    channel="cli",
                    tier="full_operator",
                )
                await rt_commit.invoke(
                    "planner",
                    "apply",
                    {
                        "draft_id": "race-swap",
                        "expected_topology_hash": h,
                        "approval_token": apr.model_dump()["approval_token"],
                    },
                    actor="operator",
                    channel="cli",
                    tier="full_operator",
                )
            await orig_insert(**kwargs)

        with monkeypatch.context() as mp:
            mp.setattr(rt_mint.db, "insert_enrollment_token_atomic", _interleave_kind_swap)
            with pytest.raises(ActionError) as race_err:
                await profs_mint.build_usb_bundle(
                    BuildUsbBundleInput(
                        node_id="truenas-r2-c1",
                        bundle=BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
                    )
                )
            assert race_err.value.status == 409

        rows = await rt_mint.db.fetch_all(
            "SELECT token_id FROM enrollment_tokens WHERE node_id = 'truenas-r2-c1' AND revoked_at IS NULL"
        )
        assert rows == []

        # 2. Direct node_kind mismatch & profile_version mismatch checks inside insert_enrollment_token_atomic
        with pytest.raises(EnrollmentError) as kind_err:
            await rt_mint.db.insert_enrollment_token_atomic(
                token_id="enr-stale-kind",
                node_id="truenas-r2-c1",
                token_hash="d" * 64,
                created_at=1.0,
                expires_at=9999999999.0,
                expected_node_kind="truenas_blade",
            )
        assert kind_err.value.status == 409

        # Bump profiles_meta.version and verify stale expected_profile_version fails 409
        await profs_commit.upsert_profile(
            UpsertProfileInput(
                profile=NodeProfile(
                    id="custom-worker-cas",
                    title="Custom Worker CAS",
                    node_kind="linux_host",
                    extends="ubuntu-server-base",
                    values={"packages": ["htop"]},
                )
            )
        )
        with pytest.raises(EnrollmentError) as prof_ver_err:
            await rt_mint.db.insert_enrollment_token_atomic(
                token_id="enr-stale-profver",
                node_id="truenas-r2-c1",
                token_hash="e" * 64,
                created_at=1.0,
                expires_at=9999999999.0,
                expected_profile_version=0,
            )
        assert prof_ver_err.value.status == 409

        # 3. Clean mint uses unambiguous `enr_tok_` prefix
        ok_bundle = await profs_mint.build_usb_bundle(
            BuildUsbBundleInput(
                node_id="truenas-r2-c1",
                bundle=BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
            )
        )
        minted_tok = json.loads(ok_bundle.files["enrollment.json"])["one_time_token"]
        assert minted_tok.startswith("enr_tok_")
    finally:
        await rt_commit.stop()
        await rt_mint.stop()


def test_secret_ingress_rejects_escaped_tags_and_mcp_scrubs_errors(tmp_path: Path) -> None:
    """Escaped credentials and fleet tokens are rejected on ingress, scrubbed in audit actors and MCP errors."""
    app = build_app(
        paths=DataPaths(tmp_path / "sec-ingress"),
        static_dir=Path("/nonexistent"),
        allowed_hosts=("127.0.0.1", "fleet.home.arpa"),
        trusted_proxies=("127.0.0.1",),
        allow_local_operator=False,
    )
    ghp_escaped = "\\tghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    apr_tok = "apr_" + "Z" * 32
    enr_tok = "enr_tok_" + "Y" * 32
    headers = {"Remote-User": "passwort=GeheimXyz123", "Remote-Groups": "admins"}
    with TestClient(app, base_url="http://127.0.0.1:8780", client=("127.0.0.1", 50000)) as client:
        r_draft = client.post(
            "/api/services/topology/actions/create-draft",
            json={"draft_id": "esc-sec-check", "title": "Escaped secret check"},
            headers=headers,
        )
        assert r_draft.status_code == 200
        node_doc = next(n for n in r_draft.json()["graph"]["nodes"] if n["id"] == "sillytavern-app")

        for bad_tag in (ghp_escaped, apr_tok, enr_tok):
            mutated = {**node_doc, "tags": [bad_tag]}
            resp = client.post(
                "/api/services/topology/actions/upsert-node",
                json={"draft_id": "esc-sec-check", "node": mutated},
                headers=headers,
            )
            assert resp.status_code == 422
            assert "A1b2C3d4E5f6" not in resp.text
            assert apr_tok not in resp.text
            assert enr_tok not in resp.text

        # Audit log MUST NOT store raw `passwort=GeheimXyz123` Remote-User actor
        audit_resp = client.get("/api/services/audit/state", headers=headers)
        assert audit_resp.status_code == 200
        assert "GeheimXyz123" not in audit_resp.text

    # MCP unknown method & unknown service_id MUST scrub secret-shaped inputs
    async def verify_mcp_scrub() -> None:
        rt = build_runtime(DataPaths(tmp_path / "mcp-scrub"))
        await rt.start()
        try:
            mcp = FleetMcpServer(rt, tier="full_operator", actor="agent-sec")
            bad_method = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
            rpc_err = await mcp.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": bad_method})
            assert rpc_err is not None
            assert "A1b2C3d4E5f6" not in rpc_err["error"]["message"]
            assert "[REDACTED]" in rpc_err["error"]["message"]

            svc_err = await mcp.handle_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "fleet_state", "arguments": {"service_id": bad_method}},
                }
            )
            assert svc_err is not None
            assert "A1b2C3d4E5f6" not in svc_err["result"]["content"][0]["text"]
        finally:
            await rt.stop()

    asyncio.run(verify_mcp_scrub())


def test_origin_guard_rejects_multi_xfh_and_cross_host_proxied_origin(tmp_path: Path) -> None:
    """Every X-Forwarded-Host token must be allowed, and proxied Origin must match the effective proxied host."""
    app = build_app(
        paths=DataPaths(tmp_path / "xfh-strict"),
        static_dir=Path("/nonexistent"),
        allowed_hosts=("127.0.0.1", "fleet.home.arpa"),
        trusted_proxies=("127.0.0.1",),
        allow_local_operator=False,
    )
    auth = {"Remote-User": "operator", "Remote-Groups": "admins"}
    with TestClient(app, base_url="http://127.0.0.1:8780", client=("127.0.0.1", 50000)) as client:
        # Unauthorized second token in comma-separated X-Forwarded-Host -> 403
        r_multi = client.get(
            "/api/services",
            headers={**auth, "X-Forwarded-Proto": "https", "X-Forwarded-Host": "fleet.home.arpa, evil.example"},
        )
        assert r_multi.status_code == 403

        # Cross-allowed-host Origin mismatch against proxied X-Forwarded-Host -> 403
        r_cross = client.get(
            "/api/services",
            headers={
                **auth,
                "X-Forwarded-Proto": "https",
                "X-Forwarded-Host": "fleet.home.arpa",
                "Origin": "https://127.0.0.1",
            },
        )
        assert r_cross.status_code == 403

        # Matching proxied Origin succeeds -> 200
        r_ok = client.get(
            "/api/services",
            headers={
                **auth,
                "X-Forwarded-Proto": "https",
                "X-Forwarded-Host": "fleet.home.arpa",
                "Origin": "https://fleet.home.arpa",
            },
        )
        assert r_ok.status_code == 200


async def test_inventory_scan_surfaces_warnings_for_invalid_toml_and_deep_manifests(tmp_path: Path) -> None:
    """Inventory scan reports warnings for malformed forge.project.toml files and manifests deeper than depth 3."""
    rt = build_runtime(DataPaths(tmp_path / "inv-warn"))
    await rt.start()
    try:
        inv = rt.services["inventory"]
        assert isinstance(inv, InventoryService)
        scan_root = tmp_path / "projects"
        (scan_root / "good").mkdir(parents=True)
        (scan_root / "broken").mkdir(parents=True)
        (scan_root / "a" / "b" / "c" / "d").mkdir(parents=True)
        (scan_root / "good" / "forge.project.toml").write_text(
            'schema = 1\n[project]\nid = "goodapp"\nname = "Good"\nsummary = "S"\nkind = "app"\n'
            'languages = ["python"]\n[v1]\nsource = "github-milestone"\ngithub_milestone = "V1"\n'
            '[[services]]\nid = "web"\nlabel = "Web"\nargv = ["python"]\n'
            'port = { policy = "pinned", port = 9922 }\nready = { kind = "http", path = "/health" }\n',
            encoding="utf-8",
        )
        (scan_root / "broken" / "forge.project.toml").write_text("[[not valid toml", encoding="utf-8")
        (scan_root / "a" / "b" / "c" / "d" / "forge.project.toml").write_text(
            'schema = 1\n[project]\nid = "deep4"\nname = "Deep"\n',
            encoding="utf-8",
        )
        await inv.update_config(InventoryConfig(local_host_node_id="workstation-1", forge_scan_roots=[str(scan_root)]))
        scanned = await inv.scan(NoInput())
        assert [s.suggested_id for s in scanned.discovered_services] == ["goodapp-web"]
        assert any("TOMLDecodeError" in w for w in scanned.scan_warnings)
        assert any("max depth 3" in w for w in scanned.scan_warnings)
    finally:
        await rt.stop()


async def test_mcp_cannot_override_t3_manual_only_without_approval(tmp_path: Path) -> None:
    """MCP full_operator cannot flip workstation-1's manual_only T3 environment without human approval."""
    from homelab_fleet.domain.topology import T3EnvironmentConfig

    rt = build_runtime(DataPaths(tmp_path / "t3-manual-guard"))
    await rt.start()
    try:
        topo = rt.services["topology"]
        assert isinstance(topo, TopologyService)
        mcp = FleetMcpServer(rt, tier="full_operator", actor="agent-t3")
        t3_node = topo.committed.node_map()["t3-desktop"]
        assert isinstance(t3_node.config, T3EnvironmentConfig)
        await mcp.call_tool("topology__create_draft", {"draft_id": "flip-t3", "title": "Flip T3 weight"})
        await mcp.call_tool(
            "topology__upsert_node",
            {
                "draft_id": "flip-t3",
                "node": t3_node.model_copy(
                    update={"config": t3_node.config.model_copy(update={"balance_weight": "prefer"})}
                ).model_dump(mode="json"),
            },
        )
        sim = await mcp.call_tool("planner__simulate", {"draft_id": "flip-t3"})
        assert sim["highest_risk"] == "high"
        with pytest.raises(ActionError) as err:
            await mcp.call_tool(
                "planner__apply",
                {"draft_id": "flip-t3", "expected_topology_hash": sim["topology_hash"]},
            )
        assert err.value.status == 403
    finally:
        await rt.stop()


def test_all_registered_service_configs_and_observations_reject_inline_secrets(tmp_path: Path) -> None:
    """No registered Service.Config model or NodeObservation can accept, persist, or broadcast plaintext secrets."""
    from pydantic import ValidationError

    from homelab_fleet.drivers.base import NodeObservation

    app = build_app(
        paths=DataPaths(tmp_path / "cfg-secrets"),
        static_dir=Path("/nonexistent"),
        allowed_hosts=("127.0.0.1", "fleet.home.arpa"),
        trusted_proxies=("127.0.0.1",),
        allow_local_operator=False,
    )
    admin_headers = {
        "Host": "fleet.home.arpa",
        "X-Forwarded-Proto": "https",
        "Remote-User": "alice",
        "Remote-Groups": "admins",
    }
    reader_headers = {
        "Host": "fleet.home.arpa",
        "X-Forwarded-Proto": "https",
        "Remote-User": "bob",
    }
    secret_str = "password=hunter2Sup3rS3cret"
    aws_key = "AKIAABCDEFGHIJKLMNOP"
    with TestClient(app, base_url="http://127.0.0.1:8780", client=("127.0.0.1", 50000)) as client:
        # Reject secret in InventoryConfig local_host_node_id and forge_scan_roots with zero echo
        for bad_cfg in (
            {"local_host_node_id": secret_str, "forge_scan_roots": []},
            {"local_host_node_id": "workstation-1", "forge_scan_roots": [f"/srv?token={aws_key}", aws_key]},
        ):
            resp = client.put("/api/services/inventory/config", headers=admin_headers, json=bad_cfg)
            assert resp.status_code == 422
            assert "hunter2Sup3rS3cret" not in resp.text
            assert aws_key not in resp.text

        # Read-only viewer GET /config and WebSocket hello remain completely clean
        cfg_resp = client.get("/api/services/inventory/config", headers=reader_headers)
        assert cfg_resp.status_code == 200
        assert cfg_resp.json()["local_host_node_id"] == "workstation-1"
        assert cfg_resp.json()["forge_scan_roots"] == []

        with client.websocket_connect("/api/events", headers=reader_headers) as ws:
            hello = json.dumps(ws.receive_json())
            assert "hunter2Sup3rS3cret" not in hello
            assert aws_key not in hello

        # Loop over every registered service and verify string/list[str] config fields reject inline secrets
        for desc in client.get("/api/services", headers=admin_headers).json():
            props = desc.get("config_schema", {}).get("properties", {})
            current_cfg = client.get(f"/api/services/{desc['id']}/config", headers=admin_headers).json()
            for field_name, field_schema in props.items():
                payload = dict(current_cfg)
                if field_schema.get("type") == "string":
                    payload[field_name] = f"https://fleet.home.arpa?password={aws_key}"
                elif field_schema.get("type") == "array" and field_schema.get("items", {}).get("type") == "string":
                    payload[field_name] = [f"/tmp/{secret_str}"]
                else:
                    continue
                res = client.put(f"/api/services/{desc['id']}/config", headers=admin_headers, json=payload)
                assert res.status_code == 422, f"{desc['id']}.{field_name} accepted inline secret"
                assert aws_key not in res.text and "hunter2Sup3rS3cret" not in res.text

    # NodeObservation validates node_id slug and rejects inline secrets in detail/metrics
    with pytest.raises(ValidationError):
        NodeObservation(node_id=secret_str, status="online", observed_at=1.0)
    with pytest.raises(ValidationError):
        NodeObservation(node_id="workstation-1", status="online", observed_at=1.0, detail=secret_str)


async def test_service_load_config_rejects_tainted_db_row_and_falls_back(tmp_path: Path) -> None:
    """Defense-in-depth: base Service.load_config and update_config reject secrets even without model validators."""
    from pydantic import BaseModel

    from homelab_fleet.core.service import Service

    class _PlainConfig(BaseModel):
        note: str = "clean"

    class _PlainState(BaseModel):
        ok: bool = True

    class _PlainService(Service[_PlainConfig, _PlainState]):
        id = "plain"
        title = "Plain"
        description = "Test service without custom config validator."
        Config = _PlainConfig
        State = _PlainState

    rt = build_runtime(DataPaths(tmp_path / "tainted-cfg"))
    await rt.start()
    try:
        inv = rt.services["inventory"]
        assert isinstance(inv, InventoryService)
        await rt.db.kv_put(
            "config",
            "inventory",
            {"local_host_node_id": "workstation-1", "forge_scan_roots": ["/srv/password=TopSecret123"]},
        )
        assert await inv.load_config(notify=False) is False
        assert inv.config.forge_scan_roots == []

        plain = _PlainService(rt)
        with pytest.raises(ActionError) as err:
            await plain.update_config(_PlainConfig(note="password=BaseGuardSecret123"))
        assert err.value.status == 422
        assert "BaseGuardSecret123" not in err.value.message

        await rt.db.kv_put("config", "plain", {"note": "password=BaseGuardSecret123"})
        assert await plain.load_config(notify=False) is False
        assert plain.config.note == "clean"
    finally:
        await rt.stop()


def test_inventory_scan_recovers_from_unreadable_directories_and_invalid_manifest_schemas(tmp_path: Path) -> None:
    """Mode 000/0111 directories and malformed manifests emit scan_warnings without aborting sibling discovery."""
    scan_root = tmp_path / "scan-root"
    good_dir = scan_root / "good"
    locked_000 = scan_root / "locked-000"
    locked_0111 = scan_root / "locked-0111"
    missing_id_dir = scan_root / "missing-id"
    bad_services_dir = scan_root / "bad-services"
    for folder in (good_dir, locked_000, locked_0111, missing_id_dir, bad_services_dir):
        folder.mkdir(parents=True)

    (good_dir / "forge.project.toml").write_text(
        'schema = 1\n[project]\nid = "goodapp"\nname = "Good App"\n'
        '[[services]]\nid = "web"\nlabel = "Web"\nport = { policy = "pinned", port = 9933 }\n',
        encoding="utf-8",
    )
    (missing_id_dir / "forge.project.toml").write_text("[project]\nname = 'No ID'\n", encoding="utf-8")
    (bad_services_dir / "forge.project.toml").write_text(
        'services = "not-a-list"\n[project]\nid = "badsvc"\n', encoding="utf-8"
    )

    locked_000.chmod(0o000)
    locked_0111.chmod(0o111)
    try:
        app = build_app(paths=DataPaths(tmp_path / "inv-perm"), static_dir=Path("/nonexistent"))
        with TestClient(app, base_url="http://127.0.0.1:8780", client=("127.0.0.1", 50000)) as client:
            cfg = client.put(
                "/api/services/inventory/config",
                json={"local_host_node_id": "workstation-1", "forge_scan_roots": [str(scan_root)]},
            )
            assert cfg.status_code == 200
            scan_resp = client.post("/api/services/inventory/actions/scan", json={})
            assert scan_resp.status_code == 200
            body = scan_resp.json()
            assert [svc["suggested_id"] for svc in body["discovered_services"]] == ["goodapp-web"]
            warnings = body["scan_warnings"]
            assert any("locked-000" in w and "PermissionError" in w for w in warnings)
            assert any("locked-0111" in w and "PermissionError" in w for w in warnings)
            assert any("missing string project.id" in w for w in warnings)
            assert any("non-list services" in w for w in warnings)
    finally:
        locked_000.chmod(0o755)
        locked_0111.chmod(0o755)


def test_origin_guard_requires_direct_origin_host_match_and_bool_schema_version_fails(tmp_path: Path) -> None:
    """Direct requests reject cross-allowed-host Origin/Host mismatch, and boolean schema_version is rejected."""
    app = build_app(
        paths=DataPaths(tmp_path / "direct-origin"),
        static_dir=Path("/nonexistent"),
        allowed_hosts=("127.0.0.1", "fleet.home.arpa"),
    )
    with TestClient(app, base_url="http://127.0.0.1:8780", client=("127.0.0.1", 50000)) as client:
        # Cross-allowed-host Origin against direct Host: 127.0.0.1:8780 -> 403
        mismatch = client.get("/api/services", headers={"Origin": "http://fleet.home.arpa:8780"})
        assert mismatch.status_code == 403
        # Matching direct Origin -> 200
        matched = client.get("/api/services", headers={"Origin": "http://127.0.0.1:8780"})
        assert matched.status_code == 200

    with pytest.raises(RuntimeError, match="unsupported topology schema_version"):
        TopologyService._validate_stored_graph({"schema_version": True, "revision": 1, "racks": [], "nodes": []})
    with pytest.raises(RuntimeError, match="unsupported draft topology schema_version"):
        TopologyService._validate_stored_draft({"graph": {"schema_version": True}})


def test_inventory_scan_handles_split_component_secret_paths_and_symlink_manifests(tmp_path: Path) -> None:
    """Split-component secret paths and symlinked manifests never abort inventory discovery or leak secrets."""
    scan_root = tmp_path / "split-root"
    valid_dir = scan_root / "good"
    split_secret_dir = scan_root / "pass=" / "Hunter2-S3cret"
    symlink_dir = scan_root / "linked"
    external_manifest = tmp_path / "outside.toml"
    for folder in (valid_dir, split_secret_dir, symlink_dir):
        folder.mkdir(parents=True)

    valid_toml = (
        'schema = 1\n[project]\nid = "goodapp"\nname = "Good"\n'
        '[[services]]\nid = "web"\nlabel = "Web"\nport = { policy = "pinned", port = 9944 }\n'
    )
    (valid_dir / "forge.project.toml").write_text(valid_toml, encoding="utf-8")
    (split_secret_dir / "forge.project.toml").write_text(
        'schema = 1\n[project]\nid = "splitapp"\nname = "Split"\n'
        '[[services]]\nid = "api"\nlabel = "API"\nport = { policy = "pinned", port = 9945 }\n',
        encoding="utf-8",
    )
    external_manifest.write_text(valid_toml, encoding="utf-8")
    (symlink_dir / "forge.project.toml").symlink_to(external_manifest)

    app = build_app(paths=DataPaths(tmp_path / "inv-split"), static_dir=Path("/nonexistent"))
    with TestClient(app, base_url="http://127.0.0.1:8780", client=("127.0.0.1", 50000)) as client:
        assert (
            client.put(
                "/api/services/inventory/config",
                json={"local_host_node_id": "workstation-1", "forge_scan_roots": [str(scan_root)]},
            ).status_code
            == 200
        )
        scan_resp = client.post("/api/services/inventory/actions/scan", json={})
        assert scan_resp.status_code == 200
        assert "Hunter2-S3cret" not in scan_resp.text
        body = scan_resp.json()
        ids = {svc["suggested_id"] for svc in body["discovered_services"]}
        assert "goodapp-web" in ids
        assert any("symlinked manifest" in w for w in body["scan_warnings"])


def test_cli_apply_accepts_env_and_stdin_tokens_and_db_uses_owner_only_permissions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """SQLite data dirs/files use 0700/0600 permissions, and CLI apply reads approval tokens via env or stdin."""
    import io
    import stat

    from homelab_fleet.cli import main

    data_dir = tmp_path / "secure-cli"

    async def _prep_draft(draft_id: str, new_port: int) -> tuple[str, str]:
        rt = build_runtime(DataPaths(data_dir))
        await rt.start()
        try:
            topo = rt.services["topology"]
            assert isinstance(topo, TopologyService)
            brain = topo.committed.node_map()["brain-1"]
            assert isinstance(brain.config, LinuxHostConfig)
            await topo.create_draft(CreateDraftInput(draft_id=draft_id, title="SSH port edit", source="cli"))
            updated = await topo.upsert_node(
                UpsertNodeInput(
                    draft_id=draft_id,
                    node=brain.model_copy(update={"config": brain.config.model_copy(update={"ssh_port": new_port})}),
                )
            )
            return updated.draft_id, updated.topology_hash
        finally:
            await rt.stop()

    # 1. Mint and apply via HOMELAB_FLEET_APPROVAL_TOKEN env var
    d1, h1 = asyncio.run(_prep_draft("env-apply", 2222))
    assert (stat.S_IMODE(data_dir.stat().st_mode) & 0o077) == 0
    assert (stat.S_IMODE((data_dir / "fleet.sqlite").stat().st_mode) & 0o077) == 0

    assert main(["--data-dir", str(data_dir), "approve", "--draft-id", d1, "--topology-hash", h1]) == 0
    tok1 = json.loads(capsys.readouterr().out)["approval_token"]
    monkeypatch.setenv("HOMELAB_FLEET_APPROVAL_TOKEN", tok1)
    assert main(["--data-dir", str(data_dir), "apply", "--draft-id", d1, "--topology-hash", h1]) == 0
    out1 = json.loads(capsys.readouterr().out)
    assert out1["new_revision"] == 2
    monkeypatch.delenv("HOMELAB_FLEET_APPROVAL_TOKEN", raising=False)

    # 2. Mint and apply via --approval-token - (stdin)
    d2, h2 = asyncio.run(_prep_draft("stdin-apply", 2223))
    assert main(["--data-dir", str(data_dir), "approve", "--draft-id", d2, "--topology-hash", h2]) == 0
    tok2 = json.loads(capsys.readouterr().out)["approval_token"]
    monkeypatch.setattr("sys.stdin", io.StringIO(tok2 + "\n"))
    assert (
        main(
            [
                "--data-dir",
                str(data_dir),
                "apply",
                "--draft-id",
                d2,
                "--topology-hash",
                h2,
                "--approval-token",
                "-",
            ]
        )
        == 0
    )
    out2 = json.loads(capsys.readouterr().out)
    assert out2["new_revision"] == 3


async def test_mcp_rejects_spaced_multiword_secret_in_edge_justification(tmp_path: Path) -> None:
    """MCP edge upsert rejects multi-word spaced secrets like 'api key: <val>' before persisting to SQLite."""
    rt = build_runtime(DataPaths(tmp_path / "mcp-multiword"))
    await rt.start()
    try:
        topo = rt.services["topology"]
        assert isinstance(topo, TopologyService)
        mcp = FleetMcpServer(rt, tier="plan_only", actor="agent-sec")
        await mcp.call_tool("topology__create_draft", {"draft_id": "edge-secret", "title": "Edge edit"})
        bypass_edge = next(e for e in topo.committed.edges if e.id == "auth-vault-bypass")
        tainted_edge = bypass_edge.model_dump(mode="json")
        assert isinstance(tainted_edge["data"], dict)
        tainted_edge["data"]["justification"] = "Bitwarden native clients; api key: Hunter2S3cretXyz"
        with pytest.raises(ActionError) as err:
            await mcp.call_tool("topology__upsert_edge", {"draft_id": "edge-secret", "edge": tainted_edge})
        assert err.value.status == 422
        assert "Hunter2S3cretXyz" not in err.value.message
        raw_sqlite = (tmp_path / "mcp-multiword" / "fleet.sqlite").read_bytes()
        assert b"Hunter2S3cretXyz" not in raw_sqlite
    finally:
        await rt.stop()


async def test_mcp_and_audit_log_never_persist_authorization_headers_or_fat_arrow_identifiers(tmp_path: Path) -> None:
    """Authorization: Token headers and => credential identifiers are rejected or fully redacted across DB and audit."""
    rt = build_runtime(DataPaths(tmp_path / "mcp-auth-fat-arrow"))
    await rt.start()
    try:
        mcp = FleetMcpServer(rt, tier="plan_only", actor="agent-sec")
        tok_hex = "9944b09199c62bcf9418ad846dd0e4bbdfc6ee4b"

        # 1. Draft title with Authorization: Token <hex> is rejected (422) and never stored
        with pytest.raises(ActionError) as err1:
            await mcp.call_tool(
                "topology__create_draft",
                {"draft_id": "auth-hdr-draft", "title": f"Authorization: Token {tok_hex}"},
            )
        assert err1.value.status == 422
        assert tok_hex not in err1.value.message

        # 2. Unknown MCP tool carrying Authorization: Token <hex> is scrubbed from error and audit_log
        with pytest.raises(ActionError) as err2:
            await mcp.call_tool(f"x__Authorization: Token {tok_hex}", {})
        assert err2.value.status == 404
        assert tok_hex not in err2.value.message

        # 3. fleet_state and planner__simulate with PHP/Ruby => credential identifiers never leak raw secrets
        with pytest.raises(ActionError) as err3:
            await mcp.call_tool("fleet_state", {"service_id": "'password' => 'Hunter2-Leaked'"})
        assert err3.value.status == 404
        assert "Hunter2-Leaked" not in err3.value.message

        with pytest.raises(ActionError) as err4:
            await mcp.call_tool("planner__simulate", {"draft_id": "password => hunter2xyz"})
        assert err4.value.status == 404
        assert "hunter2xyz" not in err4.value.message

        # 4. Direct service unknown-identifier errors scrub secrets across dashboard, profiles, and topology
        dash = rt.services["dashboard"]
        profs = rt.services["profiles"]
        topo = rt.services["topology"]
        assert isinstance(dash, DashboardService)
        assert isinstance(profs, ProfilesService)
        assert isinstance(topo, TopologyService)
        with pytest.raises(ActionError) as err5:
            await dash.toggle_service(ToggleServiceInput(node_id="password => hunter2dash", enabled=True))
        assert err5.value.status == 404 and "hunter2dash" not in err5.value.message
        with pytest.raises(ActionError) as err6:
            await profs.resolve(ResolveProfileInput(profile_id="password => hunter2prof"))
        assert err6.value.status == 400 and "hunter2prof" not in err6.value.message
        from homelab_fleet.services.profiles import ProfilesConfig

        await profs.update_config(ProfilesConfig(hub_cert_sha256=DUMMY_SHA))
        with pytest.raises(ActionError) as err7:
            await profs.build_usb_bundle(
                BuildUsbBundleInput(
                    node_id="password => hunter2usb",
                    bundle=BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
                )
            )
        assert err7.value.status == 404 and "hunter2usb" not in err7.value.message
        with pytest.raises(ActionError) as err8:
            await topo.commit_draft("password => hunter2draft")
        assert err8.value.status == 404 and "hunter2draft" not in err8.value.message

        # Verify zero secret bytes anywhere in SQLite or live audit state
        audit_entries = await rt.db.list_audit(limit=50)
        audit_blob = json.dumps([e.model_dump(mode="json") for e in audit_entries])
        for leaked in (tok_hex, "Hunter2-Leaked", "hunter2xyz", "hunter2dash", "hunter2prof", "hunter2usb"):
            assert leaked not in audit_blob
            assert leaked.encode("utf-8") not in (tmp_path / "mcp-auth-fat-arrow" / "fleet.sqlite").read_bytes()
    finally:
        await rt.stop()


def test_cli_serve_rejects_out_of_range_port_and_db_ignores_bool_profile_version(tmp_path: Path) -> None:
    """`serve --port -1` exits 2 before uvicorn starts, and JSON boolean profile_version is ignored safely."""
    import stat

    from homelab_fleet.cli import _parse_port
    from homelab_fleet.core.db import Database

    assert _parse_port("8780") == 8780
    for bad_port in ("-1", "0", "70000", "abc"):
        with pytest.raises(SystemExit) as err:
            cli_main(["--data-dir", str(tmp_path / "bad-port"), "serve", "--port", bad_port])
        assert err.value.code == 2

    async def _check_bool_ver() -> None:
        paths = DataPaths(tmp_path / "bool-ver")
        paths.ensure()
        assert (stat.S_IMODE(paths.bundles_dir.stat().st_mode) & 0o077) == 0
        db = await Database.open(paths.database)
        try:
            await db.kv_put("profiles_meta", "version", True)
            _c, _d, _p, _m, prof_ver = await db.read_planning_snapshot()
            assert prof_ver == 0
        finally:
            await db.close()

    asyncio.run(_check_bool_ver())
