"""CLI workflows, forge.project.toml inventory discovery/import, and MCP JSON-RPC security boundaries."""

from __future__ import annotations

import asyncio
import io
import json
import os
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from pathlib import Path
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient

from homelab_fleet.cli import main as cli_main
from homelab_fleet.core.paths import DataPaths
from homelab_fleet.core.service import ActionError, NoInput
from homelab_fleet.domain.topology import (
    AppServiceConfig,
    FleetNode,
    LinuxHostConfig,
)
from homelab_fleet.drivers import catalog
from homelab_fleet.mcp_server.server import FleetMcpServer
from homelab_fleet.server import build_app, build_runtime
from homelab_fleet.services.dashboard import DashboardService
from homelab_fleet.services.inventory import ImportDiscoveredInput, InventoryConfig, InventoryService
from homelab_fleet.services.planner import PlannerService, SimulateInput
from homelab_fleet.services.profiles import (
    ProfilesService,
)
from homelab_fleet.services.topology import (
    CreateDraftInput,
    DeleteEdgeInput,
    DeleteNodeInput,
    DraftRef,
    TopologyService,
    UpsertNodeInput,
)

DUMMY_SHA = "b" * 64
DUMMY_PUBKEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForIntegrationTests operator@test"
DUMMY_WG_PUBKEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="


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
    assert len(json.loads(out_desc.read_text(encoding="utf-8"))) == 10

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
            'schema = 1\n[project]\nid = "pc"\nname = "PC ghp_1234567890abcdefghijklmnop"\n\n'
            '[[services]]\nid = "forge"\nlabel = "Extra Forge"\n'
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
            e for e in imp_draft.graph.edges if e.target_node == "pc-forge" and e.data.kind == "hosts_workload"
        ]
        assert len(host_edges) == 1 and host_edges[0].id != "host-pc-forge"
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
        assert cards_no_9091["authelia-1"].status == "offline"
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


def _leaked_sqlite_worker_threads(
    threads_before: set[threading.Thread],
    *,
    timeout_seconds: float = 1.0,
) -> list[threading.Thread]:
    """Wait up to a bounded deadline for newly started aiosqlite worker threads to exit and return any still alive."""
    candidates = [
        thread
        for thread in threading.enumerate()
        if thread not in threads_before and "connection_worker" in thread.name
    ]
    budget = max(0.0, timeout_seconds)
    deadline = time.monotonic() + budget
    for thread in candidates:
        # A clock that has not moved can make `deadline - now` round just above the budget.
        remaining = min(budget, deadline - time.monotonic())
        if remaining > 0:
            thread.join(timeout=remaining)
    return [thread for thread in candidates if thread.is_alive()]


def test_future_topology_schema_version_exits_cleanly_without_thread_leaks(tmp_path: Path) -> None:
    import sqlite3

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

    threads_before = set(threading.enumerate())
    rc_plan = cli_main(["--data-dir", str(future_dir), "plan"])
    rc_mcp = cli_main(["--data-dir", str(future_dir), "mcp"])
    assert rc_plan == 1 and rc_mcp == 1
    assert _leaked_sqlite_worker_threads(threads_before) == []

    with pytest.raises(RuntimeError, match="failed validation"):
        TopologyService._validate_stored_graph({"schema_version": 1, "revision": "not-an-int"})
    with pytest.raises(RuntimeError, match="unsupported draft topology schema_version"):
        TopologyService._validate_stored_draft({"draft_id": "d", "graph": {"schema_version": 2}})
    with pytest.raises(RuntimeError, match="failed validation"):
        TopologyService._validate_stored_draft({"draft_id": "d", "graph": {"schema_version": 1}})


class _HeldWorkerThread(threading.Thread):
    """Real thread held on an Event, optionally releasing on join() or reporting a reused ident."""

    def __init__(
        self,
        *,
        name: str,
        release_on_join: bool = False,
        reused_ident: int | None = None,
    ) -> None:
        self._started_event = threading.Event()
        self._release_event = threading.Event()
        self._release_on_join = release_on_join
        self._reused_ident = reused_ident
        self.join_timeouts: list[float | None] = []
        super().__init__(target=self._run_held, name=name, daemon=True)

    def _run_held(self) -> None:
        self._started_event.set()
        self._release_event.wait(timeout=5.0)

    @property
    def ident(self) -> int | None:
        if self._reused_ident is not None:
            return self._reused_ident
        return super().ident

    def release(self) -> None:
        self._release_event.set()

    def join(self, timeout: float | None = None) -> None:
        self.join_timeouts.append(timeout)
        if self._release_on_join:
            self._release_event.set()
        super().join(timeout=timeout)

    def wait_until_running(self) -> None:
        assert self._started_event.wait(timeout=2.0)

    def cleanup(self) -> None:
        self._release_event.set()
        super().join(timeout=2.0)


@contextmanager
def _managed_held_threads() -> Iterator[Callable[..., _HeldWorkerThread]]:
    started: list[_HeldWorkerThread] = []

    def spawn(*, name: str, release_on_join: bool = False, reused_ident: int | None = None) -> _HeldWorkerThread:
        thread = _HeldWorkerThread(name=name, release_on_join=release_on_join, reused_ident=reused_ident)
        thread.start()
        started.append(thread)
        thread.wait_until_running()
        return thread

    try:
        yield spawn
    finally:
        for thread in started:
            thread.cleanup()
    assert all(not thread.is_alive() for thread in started)


def test_sqlite_worker_leak_check_allows_delayed_teardown() -> None:
    with _managed_held_threads() as spawn:
        threads_before = set(threading.enumerate())
        delayed_worker = spawn(name="Thread-delayed (_connection_worker_thread)", release_on_join=True)
        assert delayed_worker in threading.enumerate() and delayed_worker.is_alive()

        assert _leaked_sqlite_worker_threads(threads_before, timeout_seconds=1.0) == []
        assert not delayed_worker.is_alive()
        assert len(delayed_worker.join_timeouts) == 1
        assert delayed_worker.join_timeouts[0] is not None
        assert 0.0 < delayed_worker.join_timeouts[0] <= 1.0


def test_sqlite_worker_leak_check_reports_never_exiting_workers_within_bounded_budget() -> None:
    with _managed_held_threads() as spawn:
        threads_before = set(threading.enumerate())
        leaked_a = spawn(name="Thread-leaked-a (_connection_worker_thread)")
        leaked_b = spawn(name="Thread-leaked-b (_connection_worker_thread)")

        budget_seconds = 0.05
        leaked = _leaked_sqlite_worker_threads(threads_before, timeout_seconds=budget_seconds)
        assert set(leaked) == {leaked_a, leaked_b}

        recorded = leaked_a.join_timeouts + leaked_b.join_timeouts
        assert 1 <= len(recorded) <= 2
        assert all(timeout is not None and 0.0 < timeout <= budget_seconds for timeout in recorded)
        # Shared deadline ensures the second worker does not receive a fresh full budget after expiry.
        total_budget_requested = sum(timeout for timeout in recorded if timeout is not None)
        assert total_budget_requested < budget_seconds * 1.5


def test_sqlite_worker_leak_check_never_waits_past_its_budget_when_the_clock_stands_still(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Windows' coarse monotonic clock can read the same value twice, and (t0 + b) - t0 may round above b."""
    frozen = 123456.789
    budget_seconds = 0.05
    assert (frozen + budget_seconds) - frozen > budget_seconds
    with _managed_held_threads() as spawn:
        threads_before = set(threading.enumerate())
        leaked = spawn(name="Thread-leaked (_connection_worker_thread)")
        monkeypatch.setattr(time, "monotonic", lambda: frozen)

        assert _leaked_sqlite_worker_threads(threads_before, timeout_seconds=budget_seconds) == [leaked]
        monkeypatch.undo()

        assert leaked.join_timeouts == [budget_seconds]


def test_sqlite_worker_leak_check_scopes_to_new_workers_even_when_ident_is_reused() -> None:
    with _managed_held_threads() as spawn:
        preexisting_worker = spawn(name="Thread-preexisting (_connection_worker_thread)")
        prior_thread = spawn(name="Thread-prior-exited")
        prior_ident = prior_thread.ident
        assert prior_ident is not None

        threads_before = set(threading.enumerate())
        assert preexisting_worker in threads_before
        assert prior_thread in threads_before

        prior_thread.release()
        prior_thread.join(timeout=2.0)
        assert not prior_thread.is_alive()

        spawn(name="Thread-unrelated-background")
        reused_ident_worker = spawn(name="Thread-reused (_connection_worker_thread)", reused_ident=prior_ident)
        assert reused_ident_worker.ident == prior_ident
        assert reused_ident_worker.ident in {thread.ident for thread in threads_before}

        assert _leaked_sqlite_worker_threads(threads_before, timeout_seconds=0.05) == [reused_ident_worker]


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


def test_inventory_scan_recovers_from_unreadable_directories_and_invalid_manifest_schemas(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unreadable directories and malformed manifests emit warnings without aborting sibling discovery."""
    scan_root = tmp_path / "scan-root"
    good_dir = scan_root / "good"
    locked_dir = scan_root / "locked"
    missing_id_dir = scan_root / "missing-id"
    bad_services_dir = scan_root / "bad-services"
    for folder in (good_dir, locked_dir, missing_id_dir, bad_services_dir):
        folder.mkdir(parents=True)

    (good_dir / "forge.project.toml").write_text(
        'schema = 1\n[project]\nid = "goodapp"\nname = "Good App"\n'
        '[[services]]\nid = "web"\nlabel = "Web"\nport = { policy = "pinned", port = 9933 }\n',
        encoding="utf-8",
    )
    (missing_id_dir / "forge.project.toml").write_text("schema = 1\n[project]\nname = 'No ID'\n", encoding="utf-8")
    (bad_services_dir / "forge.project.toml").write_text(
        'schema = 1\nservices = "not-a-list"\n[project]\nid = "badsvc"\n', encoding="utf-8"
    )

    def scandir(path: Path) -> AbstractContextManager[Iterator[os.DirEntry[str]]]:
        if path == locked_dir:
            raise PermissionError(path)
        return os.scandir(path)

    monkeypatch.setattr(catalog, "os", Mock(wraps=os, scandir=scandir))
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
        assert any("locked" in w and "PermissionError" in w for w in warnings)
        assert any("missing string project.id" in w for w in warnings)
        assert any("non-list services" in w for w in warnings)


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
    if os.name == "posix":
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
        assert err4.value.status == 422
        assert "hunter2xyz" not in err4.value.message

        # 4. Slug-validated action inputs reject secret-bearing IDs at 422 without leaking raw values
        dash = rt.services["dashboard"]
        profs = rt.services["profiles"]
        topo = rt.services["topology"]
        assert isinstance(dash, DashboardService)
        assert isinstance(profs, ProfilesService)
        assert isinstance(topo, TopologyService)
        with pytest.raises(ActionError) as err5:
            await rt.invoke("dashboard", "toggle-service", {"node_id": "password => hunter2dash", "enabled": True})
        assert err5.value.status == 422 and "hunter2dash" not in err5.value.message
        with pytest.raises(ActionError) as err6:
            await rt.invoke("profiles", "resolve", {"profile_id": "password => hunter2prof"})
        assert err6.value.status == 422 and "hunter2prof" not in err6.value.message
        from homelab_fleet.services.profiles import ProfilesConfig

        await profs.update_config(ProfilesConfig(hub_cert_sha256=DUMMY_SHA))
        with pytest.raises(ActionError) as err7:
            await rt.invoke(
                "profiles",
                "build-usb-bundle",
                {
                    "node_id": "password => hunter2usb",
                    "bundle": {
                        "ssh_authorized_keys": [DUMMY_PUBKEY],
                        "arcus_sha256": DUMMY_SHA,
                    },
                },
            )
        assert err7.value.status == 422 and "hunter2usb" not in err7.value.message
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
        if os.name == "posix":
            assert (stat.S_IMODE(paths.bundles_dir.stat().st_mode) & 0o077) == 0
        db = await Database.open(paths.database)
        try:
            await db.kv_put("profiles_meta", "version", True)
            _c, _d, _p, _m, prof_ver = await db.read_planning_snapshot()
            assert prof_ver == 0
        finally:
            await db.close()

    asyncio.run(_check_bool_ver())


async def test_inventory_scan_warns_on_unsupported_schema_and_missing_services(tmp_path: Path) -> None:
    """Discovery warns and skips manifests with unsupported schema version (!=1 or bool) or missing services."""
    scan_root = tmp_path / "schema-warn-scan"
    (scan_root / "future").mkdir(parents=True)
    (scan_root / "future" / "forge.project.toml").write_text(
        'schema = 99\n[project]\nid = "future"\nname = "Future"\n'
        '[[services]]\nid = "web"\nlabel = "Web"\nport = { policy = "pinned", port = 9111 }\n',
        encoding="utf-8",
    )
    (scan_root / "bool-schema").mkdir(parents=True)
    (scan_root / "bool-schema" / "forge.project.toml").write_text(
        'schema = true\n[project]\nid = "bools"\nname = "Bools"\n'
        '[[services]]\nid = "web"\nlabel = "Web"\nport = { policy = "pinned", port = 9112 }\n',
        encoding="utf-8",
    )
    (scan_root / "no-services").mkdir(parents=True)
    (scan_root / "no-services" / "forge.project.toml").write_text(
        'schema = 1\n[project]\nid = "nosvc"\nname = "No Services"\n',
        encoding="utf-8",
    )
    (scan_root / "float-schema").mkdir(parents=True)
    (scan_root / "float-schema" / "forge.project.toml").write_text(
        'schema = 1.0\n[project]\nid = "floatproj"\nname = "Float"\n'
        '[[services]]\nid = "web"\nlabel = "Web"\nport = { policy = "pinned", port = 9113 }\n',
        encoding="utf-8",
    )
    (scan_root / "missing-schema").mkdir(parents=True)
    (scan_root / "missing-schema" / "forge.project.toml").write_text(
        '[project]\nid = "missproj"\nname = "Miss"\n'
        '[[services]]\nid = "web"\nlabel = "Web"\nport = { policy = "pinned", port = 9114 }\n',
        encoding="utf-8",
    )
    (scan_root / "bad-port").mkdir(parents=True)
    (scan_root / "bad-port" / "forge.project.toml").write_text(
        'schema = 1\n[project]\nid = "badport"\nname = "BadPort"\n'
        '[[services]]\nid = "static-svc"\nlabel = "Static"\nport = { policy = "static" }\n'
        '[[services]]\nid = "bool-svc"\nlabel = "Bool"\nport = true\n',
        encoding="utf-8",
    )
    rt = build_runtime(DataPaths(tmp_path / "schema-warn-rt"))
    await rt.start()
    try:
        inv = rt.services["inventory"]
        assert isinstance(inv, InventoryService)
        await inv.update_config(InventoryConfig(local_host_node_id="workstation-1", forge_scan_roots=[str(scan_root)]))
        scanned = await inv.scan(NoInput())
        assert scanned.discovered_services == []
        assert any("unsupported schema version 99" in w for w in scanned.scan_warnings)
        assert any("unsupported schema version True" in w for w in scanned.scan_warnings)
        assert any("unsupported schema version 1.0" in w for w in scanned.scan_warnings)
        assert any("missing integer schema = 1" in w for w in scanned.scan_warnings)
        assert any("missing services section" in w for w in scanned.scan_warnings)
        assert any("badport/static-svc" in w and "unsupported or missing port" in w for w in scanned.scan_warnings)
        assert any("badport/bool-svc" in w and "unsupported or missing port" in w for w in scanned.scan_warnings)
    finally:
        await rt.stop()


async def test_mcp_never_leaks_multiword_or_htpasswd_secrets_into_audit_or_responses(tmp_path: Path) -> None:
    """Unknown MCP tools/actions/methods containing multi-word or htpasswd secrets leave zero fragments in SQLite."""
    from homelab_fleet.mcp_server.server import FleetMcpServer

    data_dir = tmp_path / "mcp-secret-leak"
    rt = build_runtime(DataPaths(data_dir))
    await rt.start()
    try:
        server = FleetMcpServer(rt, tier="read_only", actor="mcp-test")
        resp1 = await server.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "password: correct horse battery staple", "arguments": {}},
            }
        )
        resp2 = await server.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": 'topology__x {"password":"one two three"}', "arguments": {}},
            }
        )
        resp3 = await server.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "htpasswd -b /etc/h admin Hunter2Secret", "arguments": {}},
            }
        )
        resp4 = await server.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "password: correct horse battery staple",
            }
        )
        all_resp = json.dumps([resp1, resp2, resp3, resp4])
        for marker in ("horse", "battery", "staple", "three", "Hunter2Secret"):
            assert marker not in all_resp, f"leaked {marker!r} in MCP response: {all_resp}"

        audit_snap = rt.states.snapshot("audit").model_dump_json()
        for marker in ("horse", "battery", "staple", "three", "Hunter2Secret"):
            assert marker not in audit_snap, f"leaked {marker!r} in audit snapshot: {audit_snap}"

        db_bytes = (data_dir / "fleet.sqlite").read_bytes()
        for raw_marker in (b"horse", b"battery", b"staple", b"Hunter2Secret"):
            assert raw_marker not in db_bytes
    finally:
        await rt.stop()


def test_static_dir_resolution_and_cli_serve_flag(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`default_static_dir` honors `HOMELAB_FLEET_STATIC_DIR` and CWD fallback, and `serve --static-dir` passes it."""
    import uvicorn

    from homelab_fleet import cli as cli_mod
    from homelab_fleet import server as server_mod

    env_dist = tmp_path / "env-dist"
    env_dist.mkdir()
    (env_dist / "index.html").write_text("<!doctype html><html></html>", encoding="utf-8")

    monkeypatch.setenv(server_mod.STATIC_DIR_ENV, str(env_dist))
    assert server_mod.default_static_dir() == env_dist.resolve()

    empty_dir = tmp_path / "empty-dist"
    empty_dir.mkdir()
    monkeypatch.setenv(server_mod.STATIC_DIR_ENV, str(empty_dir))
    assert server_mod.default_static_dir() is None

    monkeypatch.delenv(server_mod.STATIC_DIR_ENV, raising=False)
    fake_pkg = tmp_path / "site-packages" / "homelab_fleet" / "server.py"
    fake_pkg.parent.mkdir(parents=True)
    fake_pkg.write_text("", encoding="utf-8")
    monkeypatch.setattr(server_mod, "__file__", str(fake_pkg))

    cwd_root = tmp_path / "app-cwd"
    cwd_dist = cwd_root / "web" / "dist"
    cwd_dist.mkdir(parents=True)
    monkeypatch.chdir(cwd_root)
    assert server_mod.default_static_dir() is None
    (cwd_dist / "index.html").write_text("<!doctype html><html></html>", encoding="utf-8")
    assert server_mod.default_static_dir() == cwd_dist.resolve()

    captured: dict[str, object] = {}

    def _fake_build_app(**kwargs: object) -> object:
        captured.update(kwargs)
        return object()

    monkeypatch.setattr(cli_mod, "build_app", _fake_build_app)
    monkeypatch.setattr(uvicorn, "run", lambda *_a, **_kw: None)
    cli_dist = tmp_path / "cli-dist"
    cli_dist.mkdir()
    rc = cli_main(
        [
            "--data-dir",
            str(tmp_path / "serve-data"),
            "serve",
            "--static-dir",
            str(cli_dist),
            "--allow-host",
            "brain-1.home.arpa",
            "--trusted-proxy",
            "172.29.0.2",
            "--no-local-operator",
        ]
    )
    assert rc == 0
    assert captured["static_dir"] == cli_dist.resolve()
    assert captured["allow_local_operator"] is False
    assert captured["trusted_proxies"] == ["172.29.0.2"]
