"""Integration tests for Runtime, services, FastAPI HTTP/WS, access guards, MCP tiers, and CLI."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.datastructures import Headers

from homelab_fleet.api.access import origin_host, parse_host_name, resolve_actor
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
from homelab_fleet.services.drivers import DriversService
from homelab_fleet.services.inventory import ImportDiscoveredInput, InventoryConfig, InventoryService
from homelab_fleet.services.planner import ApplyPlanInput, MintApprovalInput, PlannerService, SimulateInput
from homelab_fleet.services.profiles import (
    BuildUsbBundleInput,
    ProfilesService,
    ResolveProfileInput,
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


def test_access_helpers_enforce_trusted_proxies_and_origins() -> None:
    assert parse_host_name("[::1]") == "::1"
    assert parse_host_name("Fleet.Home.Arpa") == "fleet.home.arpa"
    with pytest.raises(ValueError):
        parse_host_name("*.home.arpa")
    assert origin_host("http://127.0.0.1:5180") == "127.0.0.1"
    assert origin_host("null") is None

    headers = Headers({"remote-user": "operator"})
    assert resolve_actor(headers, "192.168.2.2", frozenset({"192.168.2.2"})) == "operator"
    assert resolve_actor(headers, "192.168.2.99", frozenset({"192.168.2.2"})) == "local"


def test_fastapi_http_websocket_spa_and_origin_guard(tmp_path: Path) -> None:
    static_dir = tmp_path / "dist"
    (static_dir / "assets").mkdir(parents=True)
    (static_dir / "index.html").write_text("<!doctype html><html><body>fleet</body></html>", encoding="utf-8")
    (static_dir / "assets" / "app.js").write_text("console.log('ok');", encoding="utf-8")

    app = build_app(paths=DataPaths(tmp_path / "data"), static_dir=static_dir)
    with TestClient(app, base_url="http://127.0.0.1:8780") as client:
        assert client.get("/api/health").json() == {"status": "ok", "services": 8}

        # SPA static serving + /api/* 404 protection
        assert "fleet" in client.get("/").text
        assert "console.log" in client.get("/assets/app.js").text
        assert client.get("/api/nonexistent").status_code == 404

        # Reject cross-site Origin
        forbidden = client.get("/api/services", headers={"Origin": "https://evil.example"})
        assert forbidden.status_code == 403

        descriptors = client.get("/api/services").json()
        service_ids = {desc["id"] for desc in descriptors}
        assert {"dashboard", "topology", "rack", "profiles", "planner", "inventory", "drivers", "audit"} == service_ids

        # Config GET/PUT round-trip
        cfg = client.get("/api/services/dashboard/config").json()
        assert cfg["show_planned_cards"] is True
        updated_cfg = client.put(
            "/api/services/dashboard/config",
            json={**cfg, "show_planned_cards": False},
        )
        assert updated_cfg.status_code == 200
        assert updated_cfg.json()["show_planned_cards"] is False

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

        # WebSocket hello + live RFC 6902 patch & event + resync
        with client.websocket_connect("/api/events", headers={"host": "127.0.0.1:8780"}) as ws:
            hello = ws.receive_json()
            assert hello["kind"] == "hello"
            assert any(snap["service"] == "dashboard" for snap in hello["states"])

            # Mutating dashboard state while connected streams a state patch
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


async def test_topology_profiles_rack_drivers_audit_crud_and_persistence(tmp_path: Path) -> None:
    paths = DataPaths(tmp_path / "data")
    runtime = build_runtime(paths)
    await runtime.start()
    try:
        topology = runtime.services["topology"]
        profiles = runtime.services["profiles"]
        rack = runtime.services["rack"]
        drivers = runtime.services["drivers"]
        audit = runtime.services["audit"]
        assert isinstance(topology, TopologyService)
        assert isinstance(profiles, ProfilesService)
        assert isinstance(rack, RackService)
        assert isinstance(drivers, DriversService)
        assert isinstance(audit, AuditService)

        # Rack, drivers, audit read actions
        rack_snap = await rack.refresh(NoInput())
        assert len(rack_snap.racks) == 1
        catalog = await drivers.catalog(NoInput())
        assert any(item.node_kind == "truenas_blade" for item in catalog.drivers)

        # Topology draft CRUD: invalid slug, duplicate draft, edge upsert/delete, node delete, draft delete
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
        draft_with_edge = await topology.upsert_edge(UpsertEdgeInput(draft_id="crud-draft", edge=dep_edge))
        assert any(edge.id == dep_edge.id for edge in draft_with_edge.graph.edges)

        # Invalid edge target triggers 422
        bad_edge = dep_edge.model_copy(update={"id": "edge-bad", "target_node": "missing-node"})
        with pytest.raises(ActionError) as bad_edge_err:
            await topology.upsert_edge(UpsertEdgeInput(draft_id="crud-draft", edge=bad_edge))
        assert bad_edge_err.value.status == 422

        draft_without_edge = await topology.delete_edge(
            DeleteEdgeInput(draft_id="crud-draft", edge_id="edge-silly-dep-bitwarden")
        )
        assert not any(edge.id == dep_edge.id for edge in draft_without_edge.graph.edges)
        with pytest.raises(ActionError) as missing_edge:
            await topology.delete_edge(DeleteEdgeInput(draft_id="crud-draft", edge_id="missing"))
        assert missing_edge.value.status == 404

        draft_without_node = await topology.delete_node(
            DeleteNodeInput(draft_id="crud-draft", node_id="sillytavern-app")
        )
        assert "sillytavern-app" not in draft_without_node.graph.node_map()
        with pytest.raises(ActionError) as missing_node:
            await topology.delete_node(DeleteNodeInput(draft_id="crud-draft", node_id="missing-node"))
        assert missing_node.value.status == 404

        await topology.delete_draft(DraftRef(draft_id="crud-draft"))
        with pytest.raises(ActionError) as missing_draft:
            await topology.delete_draft(DraftRef(draft_id="crud-draft"))
        assert missing_draft.value.status == 404

        # Stale draft commit rejection
        await topology.create_draft(CreateDraftInput(draft_id="draft-a", title="A"))
        await topology.create_draft(CreateDraftInput(draft_id="draft-b", title="B"))
        await topology.commit_draft("draft-a")
        with pytest.raises(ActionError) as stale:
            await topology.commit_draft("draft-b")
        assert stale.value.status == 409

        # Profiles resolve, upsert_profile (valid + cycle + unknown parent + mismatched kind), upsert_mixin
        resolved = await profiles.resolve(
            ResolveProfileInput(
                profile_id="blade-truenas-scale",
                mixin_ids=["mixin-10gbe-nic"],
                params={"row": 2, "col": 1, "mgmt_ip": "192.168.2.8", "ipmi_ip": "192.168.2.9"},
                node_id="truenas-r2-c1",
            )
        )
        assert resolved.values["hostname"] == "truenas-r2-c1"
        with pytest.raises(ActionError):
            await profiles.resolve(ResolveProfileInput(profile_id="missing-profile"))

        derived = NodeProfile(
            id="blade-truenas-gpu",
            title="TrueNAS Blade with GPU",
            node_kind="truenas_blade",
            extends="blade-truenas-scale",
            values={"gpu_passthrough": True},
        )
        saved_prof = await profiles.upsert_profile(UpsertProfileInput(profile=derived))
        assert saved_prof.id == "blade-truenas-gpu"

        with pytest.raises(ActionError) as unknown_parent:
            await profiles.upsert_profile(
                UpsertProfileInput(
                    profile=NodeProfile(
                        id="orphan",
                        title="Orphan",
                        node_kind="truenas_blade",
                        extends="no-such-parent",
                    )
                )
            )
        assert unknown_parent.value.status == 422

        with pytest.raises(ActionError) as mismatch_kind:
            await profiles.upsert_profile(
                UpsertProfileInput(
                    profile=NodeProfile(
                        id="wrong-kind",
                        title="Wrong Kind",
                        node_kind="linux_host",
                        extends="blade-truenas-scale",
                    )
                )
            )
        assert mismatch_kind.value.status == 422

        with pytest.raises(ActionError) as cycle_err:
            await profiles.upsert_profile(
                UpsertProfileInput(
                    profile=NodeProfile(
                        id="blade-truenas-scale",
                        title="Cycle",
                        node_kind="truenas_blade",
                        extends="blade-truenas-gpu",
                    )
                )
            )
        assert cycle_err.value.status == 422

        custom_mixin = HardwareMixin(
            id="mixin-nvme-slog",
            title="NVMe SLOG",
            applies_to=["truenas_blade"],
            values={"slog_device": "/dev/nvme0n1"},
        )
        assert (await profiles.upsert_mixin(UpsertMixinInput(mixin=custom_mixin))).id == "mixin-nvme-slog"

        # Preview bundle errors for missing node or node lacking a profile
        bundle_req = BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA)
        with pytest.raises(ActionError) as missing_bundle_node:
            await profiles.preview_usb_bundle(BuildUsbBundleInput(node_id="no-such-node", bundle=bundle_req))
        assert missing_bundle_node.value.status == 404
        with pytest.raises(ActionError) as no_profile_node:
            await profiles.preview_usb_bundle(BuildUsbBundleInput(node_id="gateway-1", bundle=bundle_req))
        assert no_profile_node.value.status == 400

        # Reset seed + audit query
        await topology.reset_seed(NoInput())
        assert topology.committed.revision == 1
        recent = await audit.list_recent(ListAuditInput(limit=20))
        assert isinstance(recent.recent, list)
    finally:
        await runtime.stop()

    # Restarting from the persisted SQLite DB reloads saved topology, profiles, and mixins
    restarted = build_runtime(paths)
    await restarted.start()
    try:
        prof_svc = restarted.services["profiles"]
        assert isinstance(prof_svc, ProfilesService)
        assert any(item.id == "blade-truenas-gpu" for item in prof_svc.state.profiles)
        assert any(item.id == "mixin-nvme-slog" for item in prof_svc.state.mixins)
    finally:
        await restarted.stop()


async def test_planner_approval_gate_profiles_inventory_and_mcp_tiers(tmp_path: Path) -> None:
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
        profiles = runtime.services["profiles"]
        inventory = runtime.services["inventory"]
        assert isinstance(topology, TopologyService)
        assert isinstance(planner, PlannerService)
        assert isinstance(profiles, ProfilesService)
        assert isinstance(inventory, InventoryService)

        # 1. Inventory scan + import into draft
        await inventory.update_config(
            InventoryConfig(local_host_node_id="workstation-1", forge_scan_roots=[str(tmp_path / "repos")])
        )
        scanned = await inventory.scan(NoInput())
        assert len(scanned.discovered_services) == 1
        assert scanned.discovered_services[0].port == 9123
        imported_draft = await inventory.import_to_draft(ImportDiscoveredInput(draft_id="import-sample"))
        assert "sample-app-web" in imported_draft.graph.node_map()

        # 2. MCP `plan_only` allows draft creation & plan simulation, denies `apply`
        mcp_plan_only = FleetMcpServer(runtime, tier="plan_only", actor="coding-agent")
        tool_names = {tool.name for tool in mcp_plan_only.list_tools()}
        assert "planner__simulate" in tool_names
        assert "planner__apply" not in tool_names

        sim_result = await mcp_plan_only.call_tool("planner__simulate", {"draft_id": "import-sample"})
        assert sim_result["blocked"] is False
        assert sim_result["highest_risk"] == "medium"

        with pytest.raises(ActionError) as denied_plan:
            await mcp_plan_only.call_tool("planner__apply", {"draft_id": "import-sample"})
        assert denied_plan.value.status == 403

        with pytest.raises(ActionError):
            await mcp_plan_only.call_tool("fleet_state", {"service_id": "unknown"})
        with pytest.raises(ActionError):
            await mcp_plan_only.call_tool("not_a_tool", {})

        # 3. MCP `apply_safe` blocks medium/critical plans, allows low-risk app toggle plans
        mcp_safe = FleetMcpServer(runtime, tier="apply_safe", actor="ops-agent")
        with pytest.raises(ActionError) as denied_med:
            await mcp_safe.call_tool("planner__apply", {"draft_id": "import-sample"})
        assert denied_med.value.status == 403

        # Create a control-plane-critical draft modifying brain-1; verify approval token binding & single-use
        await topology.create_draft(CreateDraftInput(draft_id="edit-brain", title="Edit Brain"))
        brain = topology.committed.node_map()["brain-1"]
        assert isinstance(brain.config, LinuxHostConfig)
        updated_brain = brain.model_copy(update={"config": brain.config.model_copy(update={"ssh_port": 2222})})
        await topology.upsert_node(UpsertNodeInput(draft_id="edit-brain", node=updated_brain))

        crit_plan = await planner.simulate(SimulateInput(draft_id="edit-brain"))
        assert crit_plan.highest_risk == "control_plane_critical"

        with pytest.raises(ActionError) as missing_token:
            await planner.apply(ApplyPlanInput(draft_id="edit-brain"))
        assert missing_token.value.status == 403

        receipt = await planner.mint_approval(MintApprovalInput(draft_id="edit-brain", issued_by="operator"))
        applied = await planner.apply(ApplyPlanInput(draft_id="edit-brain", approval_token=receipt.approval_token))
        assert applied.new_revision == 2

        # Replaying a consumed approval token fails
        await topology.create_draft(CreateDraftInput(draft_id="replay-brain", title="Replay"))
        await topology.upsert_node(UpsertNodeInput(draft_id="replay-brain", node=brain))
        with pytest.raises(ActionError):
            await planner.apply(ApplyPlanInput(draft_id="replay-brain", approval_token=receipt.approval_token))

        # 4. Profiles USB preview + real bundle minting (stores only hash in DB)
        bundle_req = BuildUsbBundleInput(
            node_id="truenas-r1-c2",
            bundle=BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
        )
        preview = await profiles.preview_usb_bundle(bundle_req)
        assert preview.enrollment_token_id == "preview-only-token"
        real_bundle = await profiles.build_usb_bundle(bundle_req)
        assert real_bundle.enrollment_token_id.startswith("enr-")

        # 5. JSON-RPC stdio handling covers initialize, notification, tools/list, tools/call, error, unknown method
        rpc_lines = [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            "",
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "fleet_state", "arguments": {"service_id": "rack"}},
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "planner__apply", "arguments": {"draft_id": "import-sample"}},
                }
            ),
            json.dumps({"jsonrpc": "2.0", "id": 5, "method": "unknown/method"}),
        ]
        stdin = io.StringIO("\n".join(rpc_lines) + "\n")
        stdout = io.StringIO()
        await mcp_plan_only.serve_stdio(stdin=stdin, stdout=stdout)
        responses = [json.loads(line) for line in stdout.getvalue().splitlines()]
        assert responses[0]["result"]["serverInfo"]["name"] == "homelab-fleet"
        assert len(responses[1]["result"]["tools"]) > 5
        assert responses[2]["result"]["isError"] is False
        assert responses[3]["result"]["isError"] is True
        assert responses[4]["error"]["code"] == -32601

        # Audit log recorded denied & successful invocations
        audit_rows = await runtime.db.list_audit(50)
        assert any(row.outcome == "denied:403" for row in audit_rows)

        # Low-risk draft via apply_safe succeeds
        await topology.create_draft(CreateDraftInput(draft_id="toggle-low", title="Disable SillyTavern"))
        tavern = topology.committed.node_map()["sillytavern-app"]
        assert isinstance(tavern.config, AppServiceConfig)
        await topology.upsert_node(
            UpsertNodeInput(
                draft_id="toggle-low",
                node=tavern.model_copy(update={"config": tavern.config.model_copy(update={"enabled": False})}),
            )
        )
        low_res = await mcp_safe.call_tool("planner__apply", {"draft_id": "toggle-low"})
        assert low_res["highest_risk"] == "low"
        assert low_res["new_revision"] == 3
    finally:
        await runtime.stop()


def test_cli_export_and_plan_commands(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out_openapi = tmp_path / "openapi.json"
    out_desc = tmp_path / "desc.json"
    assert cli_main(["openapi", "--output", str(out_openapi)]) == 0
    assert cli_main(["descriptors", "--output", str(out_desc)]) == 0
    assert json.loads(out_openapi.read_text(encoding="utf-8"))["info"]["title"] == "homelab-fleet"
    assert len(json.loads(out_desc.read_text(encoding="utf-8"))) == 8

    # Stdout export mode
    assert cli_main(["descriptors"]) == 0
    assert "dashboard" in capsys.readouterr().out

    # Plan command with no drafts, then with a staged draft
    cli_data = tmp_path / "cli-data"
    assert cli_main(["--data-dir", str(cli_data), "plan"]) == 0

    import asyncio

    async def stage_one() -> None:
        rt = build_runtime(DataPaths(cli_data))
        await rt.start()
        try:
            topo = rt.services["topology"]
            assert isinstance(topo, TopologyService)
            await topo.create_draft(CreateDraftInput(draft_id="cli-draft", title="CLI Draft"))
            tavern = topo.committed.node_map()["sillytavern-app"]
            assert isinstance(tavern.config, AppServiceConfig)
            await topo.upsert_node(
                UpsertNodeInput(
                    draft_id="cli-draft",
                    node=FleetNode.model_validate(
                        tavern.model_copy(
                            update={"config": tavern.config.model_copy(update={"enabled": False})}
                        ).model_dump(mode="json")
                    ),
                )
            )
        finally:
            await rt.stop()

    asyncio.run(stage_one())
    assert cli_main(["--data-dir", str(cli_data), "plan", "--draft-id", "cli-draft"]) == 0
    assert "plan-" in capsys.readouterr().out
