"""Milestone 2.4 Step 3 tests: offline fleet.service.json capability schema, B1/B2 security, S4/S6/S7 lifecycle."""

from __future__ import annotations

import json
import os
import socket
import stat
import sys
import tempfile
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager
from pathlib import Path
from unittest.mock import Mock

import pytest
from pydantic import ValidationError

from homelab_fleet.core.paths import DataPaths
from homelab_fleet.core.service import ActionError, NoInput
from homelab_fleet.domain.planner import build_plan
from homelab_fleet.domain.seed import default_topology
from homelab_fleet.domain.service_contract import (
    ExposureCapability,
    ServiceActionSpec,
    ServiceCapabilities,
    ServiceDescriptorDocument,
    build_exposure_draft_graph,
    build_exposure_form_schema,
    canonical_descriptor_hash,
    infer_exposure_mode,
    service_contract_json_schema,
    validate_sha256_hex,
    validate_systemd_unit,
)
from homelab_fleet.domain.topology import (
    AppServiceConfig,
    Draft,
    HostsWorkloadEdgeData,
    HttpUpstreamEdgeData,
    TopologyEdge,
    TopologyGraph,
)
from homelab_fleet.drivers import service_contract
from homelab_fleet.drivers.base import NodeObservation
from homelab_fleet.drivers.protocol import DriverContext, DriverError
from homelab_fleet.drivers.service_contract import (
    discover_service_contracts,
    resolve_verified_contract,
    systemd_user_bus_available,
)
from homelab_fleet.server import build_runtime
from homelab_fleet.services.capabilities import (
    CapabilitiesService,
    InvokeServiceActionInput,
    StageExposureInput,
    StagePinInput,
)
from homelab_fleet.services.dashboard import DashboardService, ToggleServiceInput
from homelab_fleet.services.inventory import InventoryConfig, InventoryService
from homelab_fleet.services.planner import (
    ApplyPlanInput,
    MintApprovalInput,
    PlannerConfig,
    PlannerService,
    SimulateInput,
)
from homelab_fleet.services.topology import CreateDraftInput, TopologyService


class _StubRunner:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.fail_rc: int = 0

    async def run(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        stdin_bytes: bytes | None = None,
        timeout_s: float = 30.0,
    ) -> tuple[int, str, str]:
        del env, stdin_bytes, timeout_s
        self.calls.append(list(argv))
        return (self.fail_rc, "", "err" if self.fail_rc else "")


def _with_workstation_sillytavern_contract(graph: TopologyGraph) -> TopologyGraph:
    """Return a graph with `sillytavern-app` modeled as a local workstation systemd on-demand contract."""
    nodes = [
        n.model_copy(
            update={
                "config": n.config.model_copy(
                    update={
                        "host_node_id": "workstation-1",
                        "runtime": "systemd",
                        "bind_host": "127.0.0.1",
                        "launch_url": "http://127.0.0.1:8000",
                        "lifecycle_policy": "on_demand",
                        "service_contract_id": "sillytavern",
                        "compose_service": None,
                    }
                )
            }
        )
        if n.id == "sillytavern-app" and isinstance(n.config, AppServiceConfig)
        else n
        for n in graph.nodes
    ]
    edges = [e for e in graph.edges if e.id not in {"host-brain-sillytavern", "http-sillytavern"}] + [
        TopologyEdge(
            id="host-pc-sillytavern",
            source_node="workstation-1",
            source_socket="workloads",
            target_node="sillytavern-app",
            target_socket="hosted-on",
            data=HostsWorkloadEdgeData(isolation="native"),
        )
    ]
    return TopologyGraph(racks=graph.racks, nodes=nodes, edges=edges)


def _sillytavern_contract_dict() -> dict[str, object]:
    return {
        "schema_version": 1,
        "id": "sillytavern",
        "name": "SillyTavern",
        "summary": "Local LLM chat frontend supervised via user systemd unit sillytavern.service",
        "category": "AI & Creative",
        "port": 8000,
        "protocol": "tcp",
        "bind_host": "127.0.0.1",
        "open_path": "/",
        "health_path": "/",
        "capabilities": {
            "lifecycle": {
                "enabled": True,
                "policy": "on_demand",
                "supervisor": {"kind": "systemd-user", "unit": "sillytavern.service"},
                "startup_timeout_s": 120,
            },
            "exposure": {
                "enabled": True,
                "supported_modes": ["loopback", "reverse_proxy"],
                "default_mode": "loopback",
                "lan_bind_host": "0.0.0.0",
                "reverse_proxy_hostname": "tavern.home.arpa",
                "auth_required": True,
            },
            "actions": [
                {
                    "id": "restart",
                    "title": "Restart SillyTavern",
                    "description": "Restart sillytavern.service via user systemd bus",
                    "kind": "systemctl_restart",
                    "confirm": True,
                }
            ],
        },
    }


def test_service_contract_schema_validation_and_exposure_transforms() -> None:
    """Domain contract schema enforces strict validation, R2 auth/bind policy, R10 regex, and R11 scoped edges."""
    raw_doc = _sillytavern_contract_dict()
    doc = ServiceDescriptorDocument.model_validate(raw_doc)
    digest = canonical_descriptor_hash(raw_doc)
    assert len(digest) == 64
    assert validate_sha256_hex(digest) == digest
    assert validate_systemd_unit("sillytavern.service") == "sillytavern.service"

    schema = service_contract_json_schema()
    assert schema["title"] == "fleet.service.json"
    assert "capabilities" in schema["properties"]  # type: ignore[operator]

    # R10: Reject unsafe unit names, leading punctuation, empty template units, bad hashes, and R2 lan+auth矛盾
    for bad_unit in (
        "../evil.service",
        "-flag.service",
        ".hidden.service",
        "@leading.service",
        "_under.service",
        "tpl@.service",
        "foo.timer",
        "a b.service",
    ):
        with pytest.raises(ValueError):
            validate_systemd_unit(bad_unit)
    with pytest.raises(ValueError):
        validate_sha256_hex("not-a-sha256")
    with pytest.raises(ValidationError):
        ExposureCapability(
            enabled=True, supported_modes=["loopback", "lan"], auth_required=False, lan_bind_host="127.0.0.1"
        )
    with pytest.raises(ValidationError):
        ExposureCapability(enabled=True, supported_modes=["loopback", "lan"], auth_required=True)
    with pytest.raises(ValidationError):
        ExposureCapability(enabled=True, supported_modes=["loopback"], default_mode="lan")
    with pytest.raises(ValidationError):
        ServiceCapabilities(
            actions=[
                ServiceActionSpec(id="dup", title="A", kind="systemctl_restart"),
                ServiceActionSpec(id="dup", title="B", kind="systemctl_reload"),
            ]
        )
    with pytest.raises(ValidationError):
        ServiceDescriptorDocument.model_validate({**_sillytavern_contract_dict(), "unknown_extra_key": 1})
    with pytest.raises(ValidationError):
        ServiceDescriptorDocument.model_validate({**_sillytavern_contract_dict(), "summary": "ghp_" + "A" * 36})

    assert doc.capabilities.exposure is not None
    form_schema = build_exposure_form_schema(doc.capabilities.exposure)
    assert "mode" in form_schema["properties"]  # type: ignore[operator]
    assert "hostname" in form_schema["properties"]  # type: ignore[operator]
    # R2: auth_required=True is mandatory in contract so toggle is omitted from form schema and refused server-side
    assert "auth_required" not in form_schema["properties"]  # type: ignore[operator]

    graph = _with_workstation_sillytavern_contract(default_topology())
    assert infer_exposure_mode(graph.node_map()["sillytavern-app"], graph) == "loopback"

    # R2: Refuses disabling auth_required when contract requires it
    with pytest.raises(ValueError, match="mandates auth_required=true"):
        build_exposure_draft_graph(
            graph,
            node_id="sillytavern-app",
            descriptor=doc,
            mode="reverse_proxy",
            hostname="tavern.home.arpa",
            auth_required=False,
        )

    # R2: Explicit auth_required=False contract allows LAN exposure bound specifically to host management_ip + high risk
    lan_doc = ServiceDescriptorDocument.model_validate(
        {
            **raw_doc,
            "capabilities": {
                **raw_doc["capabilities"],  # type: ignore[dict-item]
                "exposure": {
                    "enabled": True,
                    "supported_modes": ["loopback", "lan", "reverse_proxy"],
                    "default_mode": "loopback",
                    "lan_bind_host": "0.0.0.0",
                    "reverse_proxy_hostname": "tavern.home.arpa",
                    "auth_required": False,
                },
            },
        }
    )
    assert lan_doc.capabilities.exposure is not None
    assert "auth_required" in build_exposure_form_schema(lan_doc.capabilities.exposure)["properties"]  # type: ignore[operator]
    lan_graph = build_exposure_draft_graph(graph, node_id="sillytavern-app", descriptor=lan_doc, mode="lan")
    lan_node = lan_graph.node_map()["sillytavern-app"]
    assert isinstance(lan_node.config, AppServiceConfig)
    assert lan_node.config.bind_host == "192.168.2.10"
    assert lan_node.config.launch_url == "http://192.168.2.10:8000"
    assert infer_exposure_mode(lan_node, lan_graph) == "lan"
    lan_plan = build_plan(
        graph,
        Draft(draft_id="exp-lan", title="Expose LAN", base_revision=1, created_at=1.0, graph=lan_graph),
    )
    assert lan_plan.highest_risk == "high"

    # R2: Cross-host reverse_proxy binds specifically to host IP (192.168.2.10) instead of 0.0.0.0!
    proxy_graph = build_exposure_draft_graph(
        graph,
        node_id="sillytavern-app",
        descriptor=doc,
        mode="reverse_proxy",
        hostname="tavern.home.arpa",
    )
    proxy_node = proxy_graph.node_map()["sillytavern-app"]
    assert isinstance(proxy_node.config, AppServiceConfig)
    assert proxy_node.config.bind_host == "192.168.2.10"
    assert proxy_node.config.launch_url == "https://tavern.home.arpa"
    assert infer_exposure_mode(proxy_node, proxy_graph) == "reverse_proxy"
    assert any(
        isinstance(e.data, HttpUpstreamEdgeData) and e.data.hostname == "tavern.home.arpa" and e.data.auth_required
        for e in proxy_graph.edges
    )
    proxy_plan = build_plan(
        graph,
        Draft(draft_id="exp-proxy", title="Expose proxy", base_revision=1, created_at=1.0, graph=proxy_graph),
    )
    assert proxy_plan.blocked is False
    st_proxy_step = next(s for s in proxy_plan.all_steps() if s.node_id == "sillytavern-app")
    assert st_proxy_step.risk == "high"

    # R2: Wildcard 0.0.0.0 bind behind an auth-required Caddy route emits WILDCARD_APP_BIND warning
    wildcard_nodes = [
        n.model_copy(update={"config": n.config.model_copy(update={"bind_host": "0.0.0.0"})})
        if n.id == "sillytavern-app" and isinstance(n.config, AppServiceConfig)
        else n
        for n in proxy_graph.nodes
    ]
    wildcard_plan = build_plan(
        graph,
        Draft(
            draft_id="exp-wild",
            title="Wildcard bind",
            base_revision=1,
            created_at=1.0,
            graph=proxy_graph.model_copy(update={"nodes": wildcard_nodes}),
        ),
    )
    assert any(d.code == "WILDCARD_APP_BIND" and d.severity == "warning" for d in wildcard_plan.diagnostics)

    # R11: Switching back to loopback removes only contract-owned edges and preserves hand-added custom routes!
    from homelab_fleet.domain.topology import TopologyEdge

    custom_edge = TopologyEdge(
        id="custom-alt-st",
        source_node="caddy-1",
        source_socket="upstreams",
        target_node="sillytavern-app",
        target_socket="http-in",
        data=HttpUpstreamEdgeData(hostname="alt-st.home.arpa", upstream_port=8000, auth_required=True),
    )
    with_custom = proxy_graph.model_copy(update={"edges": [*proxy_graph.edges, custom_edge]})
    back_graph = build_exposure_draft_graph(with_custom, node_id="sillytavern-app", descriptor=doc, mode="loopback")
    remaining_http = [
        e for e in back_graph.edges if isinstance(e.data, HttpUpstreamEdgeData) and e.target_node == "sillytavern-app"
    ]
    assert [e.id for e in remaining_http] == ["custom-alt-st"]


def test_service_contract_loader_b2_security_and_user_bus_s7(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, descriptor_chmod: Callable[[Path, int], None]
) -> None:
    """B2: Reject symlinks, traversal, oversized, group/world-writable descriptors, and hash drift; S7 user bus."""
    root = tmp_path / "repos"
    root.mkdir(mode=0o755)
    # 1. Valid descriptor under clean directory
    good_dir = root / "sillytavern"
    good_dir.mkdir(mode=0o755)
    good_file = good_dir / "fleet.service.json"
    good_file.write_text(json.dumps(_sillytavern_contract_dict()), encoding="utf-8")
    good_file.chmod(0o644)

    # 2. Symlinked descriptor -> skipped
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps({**_sillytavern_contract_dict(), "id": "symlink-svc"}), encoding="utf-8")
    sym_dir = root / "sym"
    sym_dir.mkdir(mode=0o755)
    (sym_dir / "fleet.service.json").symlink_to(outside)

    # 3. Group-writable descriptor -> skipped
    gw_dir = root / "gw"
    gw_dir.mkdir(mode=0o755)
    gw_file = gw_dir / "fleet.service.json"
    gw_file.write_text(json.dumps({**_sillytavern_contract_dict(), "id": "gw-svc"}), encoding="utf-8")
    descriptor_chmod(gw_file, 0o664)

    # 4. Group-writable parent directory -> skipped
    gw_parent = root / "gw-dir"
    gw_parent.mkdir()
    descriptor_chmod(gw_parent, 0o775)
    gw_parent_file = gw_parent / "fleet.service.json"
    gw_parent_file.write_text(json.dumps({**_sillytavern_contract_dict(), "id": "gw-dir-svc"}), encoding="utf-8")
    gw_parent_file.chmod(0o644)

    # 5. Oversized descriptor (>64 KiB) -> skipped
    big_dir = root / "big"
    big_dir.mkdir(mode=0o755)
    big_file = big_dir / "fleet.service.json"
    big_file.write_text("{" + " " * 70_000 + "}", encoding="utf-8")
    big_file.chmod(0o644)

    # 6. F1/R7: Unreadable subdirectory -> warning must NOT leak absolute host path
    locked_dir = root / "locked-sub"
    locked_dir.mkdir(mode=0o755)
    real_scandir = os.scandir

    def scandir(path: Path) -> AbstractContextManager[Iterator[os.DirEntry[str]]]:
        if path == locked_dir:
            raise PermissionError(path)
        return real_scandir(path)

    monkeypatch.setattr("homelab_fleet.drivers.service_contract.os.scandir", scandir)
    warnings: list[str] = []
    found = discover_service_contracts([root], warnings=warnings)
    assert [item.descriptor.id for item in found] == ["sillytavern"]
    # R7/F1: source_path and warnings use root-relative paths, never leaking absolute host paths
    assert Path(found[0].source_path) == Path("repos/sillytavern/fleet.service.json")
    assert str(tmp_path) not in found[0].source_path
    assert all(str(tmp_path) not in w and "/home/" not in w for w in warnings)
    assert any("locked-sub" in w for w in warnings)
    assert len(warnings) >= 5

    # Verify exact SHA-256 passes; 1-byte tamper raises DriverError!
    expected_sha = found[0].descriptor_sha256
    verified = resolve_verified_contract([root], contract_id="sillytavern", expected_sha256=expected_sha)
    assert verified.id == "sillytavern"

    tampered = _sillytavern_contract_dict()
    tampered["summary"] = "Tampered summary"
    good_file.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(DriverError, match="changed since review"):
        resolve_verified_contract([root], contract_id="sillytavern", expected_sha256=expected_sha)

    # Duplicate contract IDs across two dirs are refused
    dup_dir = root / "dup"
    dup_dir.mkdir(mode=0o755)
    dup_file = dup_dir / "fleet.service.json"
    dup_file.write_text(json.dumps(_sillytavern_contract_dict()), encoding="utf-8")
    dup_file.chmod(0o644)
    with pytest.raises(DriverError, match="ambiguous"):
        resolve_verified_contract([root], contract_id="sillytavern", expected_sha256=expected_sha)

    # S7: systemd_user_bus_available verifies real Unix domain socket
    assert systemd_user_bus_available({}) is False
    assert systemd_user_bus_available({"XDG_RUNTIME_DIR": str(tmp_path / "no-such-dir")}) is False
    if sys.platform == "win32":
        return
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="fl-") as short_tmp:
        sock_dir = Path(short_tmp)
        sock_dir.chmod(0o700)
        sock_path = sock_dir / "bus"
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv.bind(str(sock_path))
            assert systemd_user_bus_available({"XDG_RUNTIME_DIR": str(sock_dir)}) is True
            assert systemd_user_bus_available({"DBUS_SESSION_BUS_ADDRESS": f"unix:path={sock_path}"}) is True
        finally:
            srv.close()


async def test_capabilities_service_pin_ondemand_toggle_exposure_and_actions(tmp_path: Path) -> None:
    """End-to-end Step 3 flow: offline capabilities endpoint, high-risk pin, S4/S6 on-demand toggle, S7 bus, actions."""
    repos = tmp_path / "scan-root"
    repos.mkdir(mode=0o755)
    st_dir = repos / "SillyTavern-local"
    st_dir.mkdir(mode=0o755)
    st_file = st_dir / "fleet.service.json"
    st_file.write_text(json.dumps(_sillytavern_contract_dict()), encoding="utf-8")
    st_file.chmod(0o644)

    extra_dir = repos / "other-tool"
    extra_dir.mkdir(mode=0o755)
    extra_file = extra_dir / "fleet.service.json"
    extra_doc = {
        "schema_version": 1,
        "id": "extra-tool",
        "name": "Extra Tool",
        "port": 9333,
        "capabilities": {
            "lifecycle": {
                "enabled": True,
                "policy": "on_demand",
                "supervisor": {"kind": "systemd-user", "unit": "extra-tool.service"},
            }
        },
    }
    extra_file.write_text(json.dumps(extra_doc), encoding="utf-8")
    extra_file.chmod(0o644)

    runner = _StubRunner()
    rt = build_runtime(
        DataPaths(tmp_path / "fleet-data"),
        driver_context=DriverContext(
            cmd=runner,
            observed_hostname="workstation-1.home.arpa",
            user_bus_available=True,
        ),
    )
    await rt.start()
    try:
        inv = rt.services["inventory"]
        topo = rt.services["topology"]
        caps = rt.services["capabilities"]
        planner = rt.services["planner"]
        dash = rt.services["dashboard"]
        assert isinstance(inv, InventoryService)
        assert isinstance(topo, TopologyService)
        assert isinstance(caps, CapabilitiesService)
        assert isinstance(planner, PlannerService)
        assert isinstance(dash, DashboardService)

        await topo.commit_direct(
            expected_revision=topo.committed.revision,
            next_graph=_with_workstation_sillytavern_contract(topo.committed),
            label="setup-ws-contract",
        )
        await inv.update_config(InventoryConfig(local_host_node_id="workstation-1", forge_scan_roots=[str(repos)]))
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))

        # 1. Single capabilities endpoint lists SillyTavern as 'unpinned' + extra-tool as 'unimported' + JSON Schema
        cap_state = await caps.refresh(NoInput())
        assert cap_state.contract_schema_version == 1
        assert "capabilities" in cap_state.contract_json_schema["properties"]  # type: ignore[operator]
        by_cid = {item.contract_id: item for item in cap_state.services}
        assert by_cid["sillytavern"].verification == "unpinned"
        assert by_cid["extra-tool"].verification == "unimported"

        # 2. Unpinned contract fails closed on live toggle (B2)
        with pytest.raises(ActionError) as unpinned_err:
            await dash.toggle_service(ToggleServiceInput(node_id="sillytavern-app", enabled=True))
        assert unpinned_err.value.status == 502
        assert runner.calls == []

        # 3. Stage contract pin -> high risk -> approve -> apply! (Zero filesystem paths & R1: ZERO systemctl calls!)
        pin_draft = await caps.stage_pin(
            StagePinInput(node_id="sillytavern-app", contract_id="sillytavern", draft_id="pin-st")
        )
        assert str(repos) not in pin_draft.model_dump_json()
        # R6: Draft title exposes supervisor unit & actions explicitly for human approval
        assert "unit=sillytavern.service" in pin_draft.title
        assert "actions=restart" in pin_draft.title
        pin_plan = await planner.simulate(SimulateInput(draft_id="pin-st"))
        assert pin_plan.highest_risk == "high"
        assert any(d.code == "SERVICE_CONTRACT_PIN_CHANGED" for d in pin_plan.diagnostics)
        receipt = await planner.mint_approval(
            MintApprovalInput(
                draft_id="pin-st",
                expected_topology_hash=pin_plan.topology_hash,
                expected_plan_id=pin_plan.plan_id,
            )
        )
        await planner.apply(
            ApplyPlanInput(
                draft_id="pin-st",
                expected_topology_hash=pin_plan.topology_hash,
                expected_plan_id=pin_plan.plan_id,
                approval_token=receipt.approval_token,
            )
        )
        # R1: Pinning a service contract MUST NOT start or stop the unit!
        assert runner.calls == []
        cap_verified = await caps.refresh(NoInput())
        st_cap = next(item for item in cap_verified.services if item.contract_id == "sillytavern")
        assert st_cap.verification == "verified"
        assert st_cap.exposure_form_schema is not None
        assert st_cap.source_path is not None and str(tmp_path) not in st_cap.source_path

        # 4. S4 + S6: On-demand Start runs non-blocking systemctl without bumping committed.revision -> 'starting'!
        await topo.create_draft(CreateDraftInput(draft_id="open-draft", title="Unrelated open draft"))
        rev_before = topo.committed.revision
        start_card = await dash.toggle_service(ToggleServiceInput(node_id="sillytavern-app", enabled=True))
        assert topo.committed.revision == rev_before
        assert start_card.status == "starting"
        assert runner.calls[-1] == ["systemctl", "--user", "start", "--no-block", "sillytavern.service"]

        # Live local psutil observation showing port 8000 listening clears 'starting' -> 'online'!
        dash._on_observation(
            NodeObservation(node_id="workstation-1", status="online", observed_at=10.0, listening_ports=[8000])
        )
        assert {c.node_id: c for c in dash.state.cards}["sillytavern-app"].status == "online"

        # R4: On-demand Stop -> 'stopping' -> clears to neutral 'stopped' (NOT red 'offline'), no drift!
        stop_card = await dash.toggle_service(ToggleServiceInput(node_id="sillytavern-app", enabled=False))
        assert topo.committed.revision == rev_before
        assert stop_card.status == "stopping"
        assert runner.calls[-1] == ["systemctl", "--user", "stop", "--no-block", "sillytavern.service"]
        dash._on_observation(
            NodeObservation(node_id="workstation-1", status="online", observed_at=11.0, listening_ports=[8760])
        )
        stopped_card = {c.node_id: c for c in dash.state.cards}["sillytavern-app"]
        assert stopped_card.status == "stopped"
        assert stopped_card.drift is False

        # R3: On-demand service with no execution binding fails closed with 409 instead of hanging in 'starting'
        unbound_nodes = [
            n.model_copy(
                update={
                    "config": n.config.model_copy(
                        update={"lifecycle_policy": "on_demand", "service_contract_id": None, "descriptor_sha256": None}
                    )
                }
            )
            if n.id == "forge-dashboard-app" and isinstance(n.config, AppServiceConfig)
            else n
            for n in topo.committed.nodes
        ]
        await topo.commit_direct(
            expected_revision=topo.committed.revision,
            expected_profile_version=None,
            next_graph=topo.committed.model_copy(update={"nodes": unbound_nodes}),
            label="unbound-ondemand",
        )
        with pytest.raises(ActionError) as unbound_err:
            await dash.toggle_service(ToggleServiceInput(node_id="forge-dashboard-app", enabled=True))
        assert unbound_err.value.status == 409
        rev_before = topo.committed.revision

        # 5. Allowlisted contract action ('restart') executes under _apply_lock without bumping revision
        act_out = await caps.invoke_action(InvokeServiceActionInput(node_id="sillytavern-app", action_id="restart"))
        assert act_out.status == "ok"
        assert runner.calls[-1] == ["systemctl", "--user", "restart", "--no-block", "sillytavern.service"]
        assert topo.committed.revision == rev_before

        # Unknown action fails closed
        with pytest.raises(ActionError) as bad_act:
            await caps.invoke_action(InvokeServiceActionInput(node_id="sillytavern-app", action_id="shell-exec"))
        assert bad_act.value.status == 502

        # 6. Opt-in exposure staging via capabilities.stage-exposure
        exp_draft = await caps.stage_exposure(
            StageExposureInput(
                node_id="sillytavern-app",
                mode="reverse_proxy",
                hostname="tavern.home.arpa",
                auth_required=True,
                draft_id="exp-st-proxy",
            )
        )
        exp_plan = await planner.simulate(SimulateInput(draft_id=exp_draft.draft_id))
        assert exp_plan.blocked is False

        # 7. B2 tamper test: editing fleet.service.json after pinning -> hash_mismatch + execution/exposure refuse!
        tampered = _sillytavern_contract_dict()
        tampered["summary"] = "Post-pin tamper"
        st_file.write_text(json.dumps(tampered), encoding="utf-8")
        cap_tampered = await caps.refresh(NoInput())
        assert next(i for i in cap_tampered.services if i.contract_id == "sillytavern").verification == "hash_mismatch"
        with pytest.raises(ActionError) as exp_err:
            await caps.stage_exposure(
                StageExposureInput(node_id="sillytavern-app", mode="lan", draft_id="exp-tampered")
            )
        assert exp_err.value.status == 409
        with pytest.raises(ActionError) as toggle_err:
            await dash.toggle_service(ToggleServiceInput(node_id="sillytavern-app", enabled=True))
        assert toggle_err.value.status == 502

        # 8. S7: Unavailable systemd user bus hides card controllability in live_driver_apply mode
        st_file.write_text(json.dumps(_sillytavern_contract_dict()), encoding="utf-8")
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(planner._base_driver_ctx, "user_bus_available", False)
            dash._rebuild(topo.committed)
            assert {c.node_id: c for c in dash.state.cards}["sillytavern-app"].controllable is False
            with pytest.raises(ActionError) as bus_err:
                await dash.toggle_service(ToggleServiceInput(node_id="sillytavern-app", enabled=True))
            assert bus_err.value.status == 502

        # 9. Guardrails for execute_contract_action and systemctl non-zero exit
        runner.fail_rc = 1
        with pytest.raises(ActionError) as toggle_fail:
            await dash.toggle_service(ToggleServiceInput(node_id="sillytavern-app", enabled=True))
        assert toggle_fail.value.status == 502
        with pytest.raises(ActionError) as act_fail:
            await caps.invoke_action(InvokeServiceActionInput(node_id="sillytavern-app", action_id="restart"))
        assert act_fail.value.status == 502
        runner.fail_rc = 0

        with pytest.raises(ActionError) as e_unknown:
            await planner.execute_contract_action(node_id="no-such-node", action_id="restart")
        assert e_unknown.value.status == 404
        with pytest.raises(ActionError) as e_not_app:
            await planner.execute_contract_action(node_id="workstation-1", action_id="restart")
        assert e_not_app.value.status == 400
        with pytest.raises(ActionError) as e_non_ctrl:
            await planner.execute_contract_action(node_id="comfyui-app", action_id="restart")
        assert e_non_ctrl.value.status == 403
        with pytest.raises(ActionError) as e_remote:
            await planner.execute_contract_action(node_id="bitwarden-app", action_id="restart")
        assert e_remote.value.status == 403
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(planner, "_observed_local_hostname", lambda: "wrong-box")
            with pytest.raises(ActionError) as e_mismatch:
                await planner.execute_contract_action(node_id="sillytavern-app", action_id="restart")
            assert e_mismatch.value.status == 403
        await planner.update_config(PlannerConfig(execution_mode="desired_state_commit_only"))
        with pytest.raises(ActionError) as e_dry:
            await planner.execute_contract_action(node_id="sillytavern-app", action_id="restart")
        assert e_dry.value.status == 409
    finally:
        await rt.stop()


def test_seed_corrections_migrates_legacy_sillytavern_and_loader_edge_cases(
    tmp_path: Path, descriptor_chmod: Callable[[Path, int], None]
) -> None:
    """Seed corrections upgrade legacy external SillyTavern; loader rejects malformed/ancestor-writable/missing."""
    from homelab_fleet.domain.seed import build_seed_corrections_graph

    graph = _with_workstation_sillytavern_contract(default_topology())
    legacy_nodes = []
    for n in graph.nodes:
        if n.id == "sillytavern-app" and isinstance(n.config, AppServiceConfig):
            legacy_nodes.append(
                n.model_copy(
                    update={
                        "config": n.config.model_copy(
                            update={
                                "runtime": "external",
                                "lifecycle_policy": "desired_state",
                                "service_contract_id": None,
                                "bind_host": "0.0.0.0",
                                "launch_url": "http://192.168.2.50:8000",
                            }
                        )
                    }
                )
            )
        else:
            legacy_nodes.append(n)
    legacy_graph = graph.model_copy(update={"nodes": legacy_nodes})
    migrated, changes = build_seed_corrections_graph(legacy_graph)
    assert any("docker on brain-1" in c for c in changes)
    st_after = migrated.node_map()["sillytavern-app"]
    assert isinstance(st_after.config, AppServiceConfig)
    assert st_after.config.host_node_id == "brain-1"
    assert st_after.config.runtime == "docker"
    assert st_after.config.lifecycle_policy == "desired_state"
    assert st_after.config.service_contract_id is None
    assert st_after.config.compose_service == "sillytavern"

    # Loader edge cases: nonexistent root, malformed JSON, schema-invalid JSON, group-writable ancestor, missing ID
    root = tmp_path / "scan"
    root.mkdir(mode=0o755)
    bad_json_dir = root / "bad-json"
    bad_json_dir.mkdir(mode=0o755)
    bad_json_file = bad_json_dir / "fleet.service.json"
    bad_json_file.write_text("{not json", encoding="utf-8")
    bad_json_file.chmod(0o644)
    bad_schema_dir = root / "bad-schema"
    bad_schema_dir.mkdir(mode=0o755)
    bad_schema_file = bad_schema_dir / "fleet.service.json"
    bad_schema_file.write_text(json.dumps({"schema_version": 1, "id": "BAD ID!"}), encoding="utf-8")
    bad_schema_file.chmod(0o644)
    ancestor_gw = root / "gw-ancestor"
    ancestor_gw.mkdir()
    descriptor_chmod(ancestor_gw, 0o775)
    nested_ok = ancestor_gw / "nested"
    nested_ok.mkdir(mode=0o755)
    nested_file = nested_ok / "fleet.service.json"
    nested_file.write_text(json.dumps(_sillytavern_contract_dict()), encoding="utf-8")
    nested_file.chmod(0o644)

    warnings: list[str] = []
    found = discover_service_contracts([tmp_path / "does-not-exist", root, root], warnings=warnings)
    assert found == []
    assert any("JSONDecodeError" in w for w in warnings)
    assert any("ValidationError" in w for w in warnings)
    assert any("group/world-writable" in w for w in warnings)
    with pytest.raises(DriverError, match="not found"):
        resolve_verified_contract([root], contract_id="missing-id", expected_sha256="a" * 64)
    assert systemd_user_bus_available({"DBUS_SESSION_BUS_ADDRESS": "unix:path=/nonexistent/bus"}) is False
    assert systemd_user_bus_available({"DBUS_SESSION_BUS_ADDRESS": "tcp:host=127.0.0.1,port=1234"}) is False


async def test_driver_disabled_lifecycle_and_unpinned_action_refusal(tmp_path: Path) -> None:
    """B1/B2: AppServiceDriver refuses disabled lifecycle contracts and unpinned actions."""
    from homelab_fleet.drivers.brain import AppServiceDriver

    root = tmp_path / "scan"
    root.mkdir(mode=0o755)
    svc_dir = root / "no-lc"
    svc_dir.mkdir(mode=0o755)
    doc_payload = {
        "schema_version": 1,
        "id": "no-lc",
        "name": "No Lifecycle",
        "port": 8100,
        "capabilities": {
            "lifecycle": {
                "enabled": False,
                "policy": "on_demand",
                "supervisor": {"kind": "systemd-user", "unit": "nolc.service"},
            },
            "actions": [{"id": "restart", "title": "Restart", "kind": "systemctl_restart"}],
        },
    }
    f = svc_dir / "fleet.service.json"
    f.write_text(json.dumps(doc_payload), encoding="utf-8")
    f.chmod(0o644)
    loaded = discover_service_contracts([root])
    assert len(loaded) == 1
    assert "LoadedServiceContract" in repr(loaded[0])
    sha = loaded[0].descriptor_sha256

    graph = _with_workstation_sillytavern_contract(default_topology())
    st_node = graph.node_map()["sillytavern-app"]
    assert isinstance(st_node.config, AppServiceConfig)
    disabled_node = st_node.model_copy(
        update={"config": st_node.config.model_copy(update={"service_contract_id": "no-lc", "descriptor_sha256": sha})}
    )
    unpinned_node = st_node.model_copy(
        update={"config": st_node.config.model_copy(update={"service_contract_id": "no-lc", "descriptor_sha256": None})}
    )
    driver = AppServiceDriver()
    ctx = DriverContext(
        local_host_node_id="workstation-1",
        observed_hostname="workstation-1.home.arpa",
        contract_scan_roots=(root,),
        user_bus_available=True,
    )
    with pytest.raises(DriverError, match="not opted into lifecycle"):
        await driver._toggle_runtime(disabled_node, graph, True, ctx)
    with pytest.raises(DriverError, match="no enabled lifecycle supervisor"):
        await driver.invoke_contract_action(disabled_node, graph, "restart", ctx)
    with pytest.raises(DriverError, match=r"pinned fleet\.service\.json"):
        await driver.invoke_contract_action(unpinned_node, graph, "restart", ctx)
    with pytest.raises(DriverError, match="not an app_service"):
        await driver.invoke_contract_action(graph.node_map()["workstation-1"], graph, "restart", ctx)


@pytest.fixture(autouse=True)
def descriptor_chmod(monkeypatch: pytest.MonkeyPatch) -> Callable[[Path, int], None]:
    if sys.platform != "win32":
        return Path.chmod

    # The loader's permission policy uses POSIX bits, which Windows chmod cannot set.
    modes: dict[Path, int] = {}

    def lstat(path: Path) -> os.stat_result:
        result = os.lstat(path)
        file_type = stat.S_IFMT(result.st_mode)
        permissions = modes.get(path, 0o755 if stat.S_ISDIR(result.st_mode) else 0o644)
        return os.stat_result((file_type | permissions, *result[1:]))

    monkeypatch.setattr(service_contract, "os", Mock(wraps=os, lstat=lstat))

    def set_mode(path: Path, mode: int) -> None:
        modes[path.resolve()] = mode

    return set_mode
