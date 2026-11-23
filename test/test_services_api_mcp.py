"""Integration tests for Runtime, services, FastAPI HTTP/WS, access guards, MCP tiers, and CLI."""

from __future__ import annotations

import asyncio
import io
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.datastructures import Headers

from homelab_fleet.api.access import origin_host, parse_host_name, resolve_actor, resolve_http_identity
from homelab_fleet.cli import main as cli_main
from homelab_fleet.core.paths import DataPaths
from homelab_fleet.core.service import ActionError, NoInput
from homelab_fleet.domain.profiles import HardwareMixin, NodeProfile
from homelab_fleet.domain.provisioning import BundleRequest
from homelab_fleet.domain.topology import (
    AppServiceConfig,
    DependsOnEdgeData,
    FleetNode,
    LinuxHostConfig,
    TopologyEdge,
)
from homelab_fleet.mcp_server.server import FleetMcpServer
from homelab_fleet.server import build_app, build_runtime
from homelab_fleet.services.audit import AuditService, ListAuditInput
from homelab_fleet.services.dashboard import DashboardService, ToggleServiceInput
from homelab_fleet.services.drivers import DriversService
from homelab_fleet.services.inventory import ImportDiscoveredInput, InventoryConfig, InventoryService
from homelab_fleet.services.planner import MintApprovalInput, PlannerService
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


def test_access_helpers_enforce_trusted_proxies_tiers_and_origins() -> None:
    assert parse_host_name("[::1]") == "::1"
    assert parse_host_name("Fleet.Home.Arpa") == "fleet.home.arpa"
    with pytest.raises(ValueError):
        parse_host_name("*.home.arpa")
    assert origin_host("http://127.0.0.1:5180") == "127.0.0.1"
    assert origin_host("null") is None

    headers = Headers({"remote-user": "operator"})
    assert resolve_actor(headers, "192.168.2.2", frozenset({"192.168.2.2"})) == "operator"
    assert resolve_actor(headers, "192.168.2.99", frozenset({"192.168.2.2"})) == "local"

    # Strict HTTP identity & tier resolution
    assert resolve_http_identity(Headers({}), "127.0.0.1", frozenset()) == ("local", "full_operator")
    assert resolve_http_identity(
        Headers({"remote-user": "operator", "remote-groups": "admins"}), "192.168.2.2", frozenset({"192.168.2.2"})
    ) == ("operator", "full_operator")
    assert resolve_http_identity(
        Headers({"remote-user": "viewer", "remote-groups": "fleet-readonly"}),
        "192.168.2.2",
        frozenset({"192.168.2.2"}),
    ) == ("viewer", "read_only")
    assert resolve_http_identity(
        Headers({"remote-user": "planner", "remote-groups": "fleet-planner"}),
        "192.168.2.2",
        frozenset({"192.168.2.2"}),
    ) == ("planner", "plan_only")
    with pytest.raises(ActionError) as missing_user:
        resolve_http_identity(Headers({}), "192.168.2.2", frozenset({"192.168.2.2"}))
    assert missing_user.value.status == 401
    with pytest.raises(ActionError) as untrusted_peer:
        resolve_http_identity(Headers({"remote-user": "spoof"}), "192.168.2.99", frozenset({"192.168.2.2"}))
    assert untrusted_peer.value.status == 403


def test_fastapi_http_websocket_spa_audit_and_origin_guard(tmp_path: Path) -> None:
    static_dir = tmp_path / "dist"
    (static_dir / "assets").mkdir(parents=True)
    (static_dir / "index.html").write_text("<!doctype html><html><body>fleet</body></html>", encoding="utf-8")
    (static_dir / "assets" / "app.js").write_text("console.log('ok');", encoding="utf-8")

    app = build_app(paths=DataPaths(tmp_path / "data"), static_dir=static_dir)
    with TestClient(app, base_url="http://127.0.0.1:8780") as client:
        assert client.get("/api/health").json() == {"status": "ok", "services": 8}

        assert "fleet" in client.get("/").text
        assert "console.log" in client.get("/assets/app.js").text
        assert client.get("/api/nonexistent").status_code == 404

        forbidden = client.get("/api/services", headers={"Origin": "https://evil.example"})
        assert forbidden.status_code == 403

        descriptors = client.get("/api/services").json()
        service_ids = {desc["id"] for desc in descriptors}
        assert {"dashboard", "topology", "rack", "profiles", "planner", "inventory", "drivers", "audit"} == service_ids

        # Config GET/PUT round-trip + audit trail recorded automatically
        cfg = client.get("/api/services/dashboard/config").json()
        assert cfg["show_planned_cards"] is True
        updated_cfg = client.put("/api/services/dashboard/config", json={**cfg, "show_planned_cards": False})
        assert updated_cfg.status_code == 200
        audit_state = client.get("/api/services/audit/state").json()["state"]
        assert any(entry["action"] == "dashboard.update-config" for entry in audit_state["recent"])

        # Dashboard cards seeded & controllable service toggles via API
        dash_state = client.get("/api/services/dashboard/state").json()["state"]
        assert dash_state["total_count"] >= 5
        toggled = client.post(
            "/api/services/dashboard/actions/toggle-service",
            json={"node_id": "sillytavern-app", "enabled": False},
        )
        assert toggled.status_code == 200
        assert toggled.json()["enabled"] is False
        assert toggled.json()["status"] == "stopped"

        # Non-controllable service rejected with 403
        denied = client.post(
            "/api/services/dashboard/actions/toggle-service",
            json={"node_id": "bitwarden-app", "enabled": False},
        )
        assert denied.status_code == 403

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
        assert any(item.node_kind == "truenas_blade" for item in (await drivers.catalog(NoInput())).drivers)

        # Dashboard toggle_service runs build_plan and blocks HOST_PORT_CONFLICT (409)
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
        await topology.commit_draft("add-shadow-8000")
        with pytest.raises(ActionError) as conflict_toggle:
            await dashboard.toggle_service(ToggleServiceInput(node_id="shadow-app", enabled=True))
        assert conflict_toggle.value.status == 409
        assert "HOST_PORT_CONFLICT" in conflict_toggle.value.message

        # Topology draft CRUD + monotonic reset_seed (revision MUST increase, never go backwards!)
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

        # Stale draft commit rejection
        await topology.create_draft(CreateDraftInput(draft_id="draft-a", title="A"))
        await topology.create_draft(CreateDraftInput(draft_id="draft-b", title="B"))
        await topology.commit_draft("draft-a")
        with pytest.raises(ActionError) as stale:
            await topology.commit_draft("draft-b")
        assert stale.value.status == 409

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

        custom_mixin = HardwareMixin(
            id="mixin-nvme-slog",
            title="NVMe SLOG",
            applies_to=["truenas_blade"],
            values={"slog_device": "/dev/nvme0n1"},
        )
        await profiles.upsert_mixin(UpsertMixinInput(mixin=custom_mixin))

        # USB bundle minting -> redeem burns atomically -> replay blocked; revoke blocks redemption
        bundle_req = BuildUsbBundleInput(
            node_id="truenas-r1-c2",
            bundle=BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
        )
        built = await profiles.build_usb_bundle(bundle_req)
        ticket_data = json.loads(built.files["enrollment.json"])
        redeemed = await profiles.redeem_enrollment(
            RedeemEnrollmentInput(node_id="truenas-r1-c2", one_time_token=ticket_data["one_time_token"])
        )
        assert redeemed.token_id == built.enrollment_token_id
        with pytest.raises(ActionError) as replay_enr:
            await profiles.redeem_enrollment(
                RedeemEnrollmentInput(node_id="truenas-r1-c2", one_time_token=ticket_data["one_time_token"])
            )
        assert replay_enr.value.status == 403

        built2 = await profiles.build_usb_bundle(bundle_req)
        ticket2 = json.loads(built2.files["enrollment.json"])
        await profiles.revoke_enrollment(RevokeEnrollmentInput(token_id=built2.enrollment_token_id))
        with pytest.raises(ActionError) as revoked_enr:
            await profiles.redeem_enrollment(
                RedeemEnrollmentInput(node_id="truenas-r1-c2", one_time_token=ticket2["one_time_token"])
            )
        assert revoked_enr.value.status == 403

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

        # 1. Even `full_operator` MCP CANNOT list or call interactive-only actions (self-approval blocked!)
        mcp_full = FleetMcpServer(runtime, tier="full_operator", actor="ops-agent")
        full_tools = {tool.name for tool in mcp_full.list_tools()}
        assert "planner__mint_approval" not in full_tools
        assert "topology__reset_seed" not in full_tools
        assert "profiles__revoke_enrollment" not in full_tools

        for forbidden_tool, args in (
            ("planner__mint_approval", {"draft_id": "import-sample", "issued_by": "ops-agent"}),
            ("topology__reset_seed", {}),
            ("profiles__revoke_enrollment", {"token_id": "enr-12345678"}),
        ):
            with pytest.raises(ActionError) as denied_interactive:
                await mcp_full.call_tool(forbidden_tool, args)
            assert denied_interactive.value.status == 403

        # 2. `apply_safe` MCP CANNOT stop non-controllable `bitwarden-app` via draft + planner__apply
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
        with pytest.raises(ActionError) as denied_bw:
            await mcp_safe.call_tool("planner__apply", {"draft_id": "stop-bw"})
        assert denied_bw.value.status == 403

        # 3. Critical draft: human mints approval via CLI/UI -> MCP full_operator can apply once, replay fails
        await topology.create_draft(CreateDraftInput(draft_id="edit-brain", title="Edit Brain"))
        brain = topology.committed.node_map()["brain-1"]
        assert isinstance(brain.config, LinuxHostConfig)
        await topology.upsert_node(
            UpsertNodeInput(
                draft_id="edit-brain",
                node=brain.model_copy(update={"config": brain.config.model_copy(update={"ssh_port": 2222})}),
            )
        )
        # Same-actor separation of duties: token issued by "ops-agent" cannot be spent by MCP "ops-agent"
        same_actor_receipt = await planner.mint_approval(
            MintApprovalInput(draft_id="edit-brain", issued_by="ops-agent")
        )
        with pytest.raises(ActionError) as same_actor_err:
            await mcp_full.call_tool(
                "planner__apply", {"draft_id": "edit-brain", "approval_token": same_actor_receipt.approval_token}
            )
        assert same_actor_err.value.status == 403

        human_receipt = await planner.mint_approval(MintApprovalInput(draft_id="edit-brain", issued_by="operator"))
        applied = await mcp_full.call_tool(
            "planner__apply", {"draft_id": "edit-brain", "approval_token": human_receipt.approval_token}
        )
        assert applied["new_revision"] == 2

        # 4. MCP stdio handles malformed JSON (-32700), id-less notifications (silent), and keeps serving!
        mcp_plan = FleetMcpServer(runtime, tier="plan_only", actor="reader-agent")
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
        ]
        stdout = io.StringIO()
        await mcp_plan.serve_stdio(stdin=io.StringIO("\n".join(rpc_lines) + "\n"), stdout=stdout)
        responses = [json.loads(line) for line in stdout.getvalue().splitlines()]
        assert responses[0]["error"]["code"] == -32700
        assert responses[1]["id"] == 1 and responses[1]["result"]["serverInfo"]["name"] == "homelab-fleet"
        assert responses[2]["id"] == 2 and responses[2]["result"]["isError"] is False
        assert responses[3]["id"] == 3 and responses[3]["result"]["isError"] is False
        assert responses[4]["id"] == 4 and responses[4]["error"]["code"] == -32601

        # Audit log recorded BOTH read/query MCP calls AND denied interactive attempts
        audit_rows = await runtime.db.list_audit(50)
        actions = {(row.channel, row.action, row.outcome) for row in audit_rows}
        assert ("mcp", "fleet.state", "ok") in actions
        assert ("mcp", "planner.simulate", "ok") in actions
        assert ("mcp", "planner.mint-approval", "denied:403") in actions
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

    # Applying critical draft without token fails (exit 1); approving then applying succeeds (exit 0)
    assert cli_main(["--data-dir", str(cli_data), "apply", "--draft-id", "cli-brain"]) == 1
    capsys.readouterr()

    assert cli_main(["--data-dir", str(cli_data), "approve", "--draft-id", "cli-brain", "--issued-by", "operator"]) == 0
    receipt = json.loads(capsys.readouterr().out)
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
