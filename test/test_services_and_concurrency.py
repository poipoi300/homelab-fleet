"""Runtime sync, cross-process SQLite CAS concurrency, approval binding, enrollment lifecycle, and services."""

from __future__ import annotations

import asyncio
import io
import json
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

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
from homelab_fleet.server import build_runtime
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
        # The server's own watcher may consume the change first; either way, state is current once this returns.
        await rt_server.sync_external_changes()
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
        noop_card = await dashboard.toggle_service(ToggleServiceInput(node_id="forge-dashboard-app", enabled=True))
        assert noop_card.enabled is True
        assert topology.committed.revision == rev_before_noop

        await topology.create_draft(CreateDraftInput(draft_id="add-shadow-8760", title="Add disabled shadow :8760"))
        shadow = FleetNode(
            id="shadow-app",
            label="Shadow App",
            config=AppServiceConfig(
                host_node_id="workstation-1",
                port=8760,
                launch_url="http://192.168.2.10:8760",
                enabled=False,
                controllable=True,
            ),
        )
        await topology.upsert_node(UpsertNodeInput(draft_id="add-shadow-8760", node=shadow))
        await topology.upsert_edge(
            UpsertEdgeInput(
                draft_id="add-shadow-8760",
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
        await topology.commit_draft("add-shadow-8760")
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
        assert cards_by_id["pihole-1"].launch_url == "http://[fd00::3]:8080/admin"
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
        # Restore local_host_node_id after earlier missing-host scan test so local workstation-1 quick-toggle succeeds
        await inv.update_config(InventoryConfig(local_host_node_id="workstation-1"))
        # Live toggle commits directly without leaving any temporary toggle-* drafts; stale commit_direct 409s
        await dash1.toggle_service(ToggleServiceInput(node_id="forge-dashboard-app", enabled=True))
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
        # Only the explicit callers should be able to consume these database changes.
        monkeypatch.setattr(rt1, "_watch_db_loop", AsyncMock(return_value=None))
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
            second_started = asyncio.Event()

            async def _slow_reload() -> object:
                entered.set()
                await release.wait()
                return await orig_reload()

            async def _second_sync() -> bool:
                second_started.set()
                return await rt1.sync_external_changes()

            with monkeypatch.context() as mp:
                mp.setattr(topo1, "reload_from_db", _slow_reload)
                async with asyncio.TaskGroup() as tasks:
                    t1 = tasks.create_task(rt1.sync_external_changes())
                    await entered.wait()
                    t2 = tasks.create_task(_second_sync())
                    await second_started.wait()
                    assert not t2.done(), "second sync_external_changes caller must wait on _sync_lock"
                    release.set()
            assert t1.result() is True and t2.result() is False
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
                'schema = 1\n[project]\nid = "sk-ant-1234567890abcdef"\nname = "Benign"\n\n'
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

        # Live truenas-r1-c1 demote -> planned is high-risk (shared NC-SI BMC stays reachable via switch!), MCP -> 403!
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
        assert sim_demote["blocked"] is False
        assert sim_demote["highest_risk"] == "high"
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
        await rt_b.invoke("dashboard", "toggle-service", {"node_id": "forge-dashboard-app", "enabled": False})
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
