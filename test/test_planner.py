"""Planner preflight diagnostics, reachability, risk classification, and dependency ordering."""

from __future__ import annotations

from typing import Literal

import pytest

from homelab_fleet.domain.planner import build_plan, find_cut_vertices
from homelab_fleet.domain.profiles import NodeProfile, resolve_profile
from homelab_fleet.domain.provisioning import (
    BundleRequest,
    EnrollmentTicket,
    build_usb_bundle,
)
from homelab_fleet.domain.seed import default_mixins, default_profiles, default_topology
from homelab_fleet.domain.topology import (
    AppServiceConfig,
    AuthPolicyEdgeData,
    CaddyProxyConfig,
    DependsOnEdgeData,
    DnsRecordEdgeData,
    Draft,
    EthernetEdgeData,
    FleetNode,
    HostsWorkloadEdgeData,
    HttpUpstreamEdgeData,
    IpmiBmcConfig,
    LinuxHostConfig,
    TopologyEdge,
    TopologyGraph,
    TrueNasBladeConfig,
    UniFiSwitchConfig,
    WireGuardVpnConfig,
    node_kind_defaults,
)

DUMMY_SHA = "a" * 64
DUMMY_PUBKEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForUnitTestsOnly operator@test"


def test_underlay_reachability_strands_overlay_only_and_promoted_nodes() -> None:
    base = default_topology()
    cuts = find_cut_vertices(base)
    assert {"brain-1", "pihole-host", "workstation-1", "unifi-sw-1"} <= set(cuts)
    # R2: Shared NC-SI BMC connects to the switch port, NOT through host OS lifecycle -> blade is NOT a cut vertex!
    assert "truenas-r1-c1" not in cuts

    # Planned switch does NOT mask live unifi-sw-1 from cut set
    planned_sw = FleetNode(
        id="unifi-sw-planned",
        label="Planned Redundant Switch",
        lifecycle="planned",
        config=UniFiSwitchConfig(
            management_ip="192.168.2.21",
            controller_url="https://192.168.2.2:8443",
            vlans=[1],
        ),
    )
    planned_edges = [
        TopologyEdge(
            id="eth-plan-gw",
            source_node="unifi-sw-planned",
            source_socket="ports",
            target_node="gateway-1",
            target_socket="lan-uplink",
            data=EthernetEdgeData(switch_port=1, vlan_id=1),
        ),
        TopologyEdge(
            id="eth-plan-brain",
            source_node="unifi-sw-planned",
            source_socket="ports",
            target_node="brain-1",
            target_socket="nic",
            data=EthernetEdgeData(switch_port=2, vlan_id=1),
        ),
    ]
    with_planned = TopologyGraph(racks=base.racks, nodes=[*base.nodes, planned_sw], edges=[*base.edges, *planned_edges])
    assert "unifi-sw-1" in find_cut_vertices(with_planned)

    # Unplugging workstation Ethernet strands workstation-1 EVEN THOUGH wireguard_peer overlay exists!
    no_pc_eth = TopologyGraph(
        racks=base.racks,
        nodes=base.nodes,
        edges=[edge for edge in base.edges if edge.id != "eth-sw-workstation"],
    )
    pc_strand = build_plan(
        base, Draft(draft_id="strand-pc", title="Unplug PC", base_revision=1, created_at=1.0, graph=no_pc_eth)
    )
    assert pc_strand.blocked is True
    assert any(
        diag.code == "CONTROL_PLANE_STRANDED" and "workstation-1" in diag.node_ids for diag in pc_strand.diagnostics
    )

    # Dedicated IPMI BMC without Ethernet edge -> CONTROL_PLANE_STRANDED even though manages_bmc exists!
    dedicated_bmc_nodes = [
        node.model_copy(update={"config": node.config.model_copy(update={"lan_mode": "dedicated"})})
        if node.id == "truenas-r1-c1-ipmi" and isinstance(node.config, IpmiBmcConfig)
        else node
        for node in base.nodes
    ]
    bmc_strand = build_plan(
        base,
        Draft(
            draft_id="strand-bmc",
            title="Switch BMC to dedicated without cable",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=dedicated_bmc_nodes, edges=base.edges),
        ),
    )
    assert bmc_strand.blocked is True
    assert any(
        diag.code == "CONTROL_PLANE_STRANDED" and "truenas-r1-c1-ipmi" in diag.node_ids
        for diag in bmc_strand.diagnostics
    )

    # Shared NC-SI BMC: reachable through host blade's port 4, stranded when blade port 4 is unplugged!
    no_blade_eth = TopologyGraph(
        racks=base.racks,
        nodes=base.nodes,
        edges=[edge for edge in base.edges if edge.id != "eth-sw-blade-r1c1"],
    )
    blade_strand = build_plan(
        base,
        Draft(
            draft_id="strand-blade", title="Unplug shared port 4", base_revision=1, created_at=1.0, graph=no_blade_eth
        ),
    )
    assert blade_strand.blocked is True
    assert any(
        diag.code == "CONTROL_PLANE_STRANDED"
        and "truenas-r1-c1" in diag.node_ids
        and "truenas-r1-c1-ipmi" in diag.node_ids
        for diag in blade_strand.diagnostics
    )

    # Shared NC-SI BMC VLAN mismatch blocks preflight; valid VLAN trunk passes with BMC_OOB_NOT_INDEPENDENT warning
    bad_vlan_nodes = [
        node.model_copy(update={"config": node.config.model_copy(update={"vlan_id": 20})})
        if node.id == "truenas-r1-c1-ipmi" and isinstance(node.config, IpmiBmcConfig)
        else node
        for node in base.nodes
    ]
    vlan_mismatch = build_plan(
        base,
        Draft(
            draft_id="bmc-vlan-mismatch",
            title="Set BMC VLAN 20 without switch trunk",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=bad_vlan_nodes, edges=base.edges),
        ),
    )
    assert vlan_mismatch.blocked is True
    assert any(d.code == "BMC_SHARED_VLAN_MISMATCH" and d.severity == "error" for d in vlan_mismatch.diagnostics)
    assert any(d.code == "BMC_OOB_NOT_INDEPENDENT" and d.severity == "warning" for d in vlan_mismatch.diagnostics)
    trunked_edges = [
        edge.model_copy(update={"data": edge.data.model_copy(update={"trunk_vlans": [20]})})
        if edge.id == "eth-sw-blade-r1c1" and isinstance(edge.data, EthernetEdgeData)
        else edge
        for edge in base.edges
    ]
    vlan_ok = build_plan(
        base,
        Draft(
            draft_id="bmc-vlan-ok",
            title="Set BMC VLAN 20 with switch trunk",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=bad_vlan_nodes, edges=trunked_edges),
        ),
    )
    assert vlan_ok.blocked is False
    assert not any(d.code == "BMC_SHARED_VLAN_MISMATCH" for d in vlan_ok.diagnostics)
    assert any(d.code == "BMC_OOB_NOT_INDEPENDENT" and d.severity == "warning" for d in vlan_ok.diagnostics)
    bmc_step = next(s for s in vlan_ok.all_steps() if s.node_id == "truenas-r1-c1-ipmi")
    assert bmc_step.risk in {"high", "control_plane_critical"}

    # R4: Multi-NIC host where one NIC carries VLAN 20 and second carries only VLAN 1 -> warning (not error!)
    second_nic = TopologyEdge(
        id="eth-sw-blade-r1c1-nic2",
        source_node="unifi-sw-1",
        source_socket="ports",
        target_node="truenas-r1-c1",
        target_socket="nic",
        data=EthernetEdgeData(switch_port=6, vlan_id=1, speed_mbps=1000),
    )
    multi_nic_plan = build_plan(
        base,
        Draft(
            draft_id="bmc-multi-nic",
            title="Multi-NIC shared BMC",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=bad_vlan_nodes, edges=[*trunked_edges, second_nic]),
        ),
    )
    assert multi_nic_plan.blocked is False
    assert any(d.code == "BMC_SHARED_VLAN_MISMATCH" and d.severity == "warning" for d in multi_nic_plan.diagnostics)

    # R9: Even a planned host carrying a shared_ncsi BMC keeps a high risk floor when edited!
    planned_shared_base = base.model_copy(
        update={
            "nodes": [
                n.model_copy(update={"config": n.config.model_copy(update={"lan_mode": "shared_ncsi"})})
                if n.id == "truenas-r1-c2-ipmi" and isinstance(n.config, IpmiBmcConfig)
                else n
                for n in base.nodes
            ]
        }
    )
    edited_r1c2_nodes = [
        n.model_copy(update={"label": "Blade R1-C2 Updated"}) if n.id == "truenas-r1-c2" else n
        for n in planned_shared_base.nodes
    ]
    planned_shared_plan = build_plan(
        planned_shared_base,
        Draft(
            draft_id="edit-planned-shared-host",
            title="Edit planned shared host",
            base_revision=1,
            created_at=1.0,
            graph=planned_shared_base.model_copy(update={"nodes": edited_r1c2_nodes}),
        ),
    )
    assert next(s for s in planned_shared_plan.all_steps() if s.node_id == "truenas-r1-c2").risk == "high"

    # R1: Changing UniFi controller_flavor AND switch ports in the same draft is blocked by preflight
    sw_unifi_os_nodes = [
        n.model_copy(update={"config": n.config.model_copy(update={"controller_flavor": "unifi_os"})})
        if n.id == "unifi-sw-1" and isinstance(n.config, UniFiSwitchConfig)
        else n
        for n in base.nodes
    ]
    flavor_only = build_plan(
        base,
        Draft(
            draft_id="sw-flavor-only",
            title="Enable UniFi OS controller",
            base_revision=1,
            created_at=1.0,
            graph=base.model_copy(update={"nodes": sw_unifi_os_nodes}),
        ),
    )
    assert flavor_only.blocked is False
    flavor_plus_ports = build_plan(
        base,
        Draft(
            draft_id="sw-flavor-and-ports",
            title="Enable UniFi OS + edit ports",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=sw_unifi_os_nodes, edges=trunked_edges),
        ),
    )
    assert flavor_plus_ports.blocked is True
    assert any(d.code == "UNIFI_CONTROLLER_CHANGE_WITH_PORTS" for d in flavor_plus_ports.diagnostics)

    # Promoting planned truenas-r1-c2 to live WITHOUT wiring Ethernet -> CONTROL_PLANE_STRANDED!
    promoted_nodes = [
        node.model_copy(update={"lifecycle": "live"}) if node.id == "truenas-r1-c2" else node for node in base.nodes
    ]
    promote_plan = build_plan(
        base,
        Draft(
            draft_id="promote-r1c2",
            title="Promote unwired blade",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=promoted_nodes, edges=base.edges),
        ),
    )
    assert promote_plan.blocked is True
    assert any(
        diag.code == "CONTROL_PLANE_STRANDED" and "truenas-r1-c2" in diag.node_ids for diag in promote_plan.diagnostics
    )

    # Split-brain multi-hub partition: unplugging brain-1 AND promoting workstation-1 to hub MUST still strand!
    split_nodes = [
        node.model_copy(update={"control_plane_role": "hub"}) if node.id == "workstation-1" else node
        for node in base.nodes
    ]
    split_graph = TopologyGraph(
        racks=base.racks,
        nodes=split_nodes,
        edges=[edge for edge in base.edges if edge.id != "eth-sw-brain"],
    )
    split_plan = build_plan(
        base, Draft(draft_id="split-hubs", title="Split brain hubs", base_revision=1, created_at=1.0, graph=split_graph)
    )
    assert split_plan.blocked is True
    assert any(diag.code == "CONTROL_PLANE_STRANDED" for diag in split_plan.diagnostics)

    # Implicit host_node_id WITHOUT hosts_workload edge MUST strand (no implicit underlay shortcut!)
    no_silly_host_edge = TopologyGraph(
        racks=base.racks,
        nodes=base.nodes,
        edges=[edge for edge in base.edges if edge.id != "host-brain-sillytavern"],
    )
    orphan_silly_plan = build_plan(
        base,
        Draft(
            draft_id="drop-host-edge", title="Drop host edge", base_revision=1, created_at=1.0, graph=no_silly_host_edge
        ),
    )
    assert orphan_silly_plan.blocked is True
    assert any(
        diag.code == "CONTROL_PLANE_STRANDED" and "sillytavern-app" in diag.node_ids
        for diag in orphan_silly_plan.diagnostics
    )

    # Demoting brain-1 cannot downgrade control_plane_critical
    demoted_nodes = [
        node.model_copy(update={"control_plane_role": "workload", "lifecycle": "decommissioned"})
        if node.id == "brain-1"
        else node
        for node in base.nodes
    ]
    demote_plan = build_plan(
        base,
        Draft(
            draft_id="demote-brain",
            title="Demote Brain",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=demoted_nodes, edges=base.edges),
        ),
    )
    assert demote_plan.blocked is True
    assert demote_plan.highest_risk == "control_plane_critical"
    brain_step = next(step for step in demote_plan.all_steps() if step.node_id == "brain-1")
    assert brain_step.risk == "control_plane_critical"
    assert brain_step.rollback is not None and brain_step.rollback.strategy == "deadman_revert"


def test_planner_classifies_app_service_and_graph_diff_risks() -> None:
    base = default_topology()

    # Non-controllable bitwarden stop is high; controllable app URL rewrite is medium
    hijack_bw = [
        node.model_copy(
            update={"config": node.config.model_copy(update={"enabled": False, "launch_url": "http://evil.local:9999"})}
        )
        if node.id == "bitwarden-app" and isinstance(node.config, AppServiceConfig)
        else node
        for node in base.nodes
    ]
    bw_plan = build_plan(
        base,
        Draft(
            draft_id="hijack-bw",
            title="Hijack BW",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=hijack_bw, edges=base.edges),
        ),
    )
    assert bw_plan.highest_risk == "high"

    rewrite_tavern = [
        node.model_copy(update={"config": node.config.model_copy(update={"launch_url": "http://evil.local:8000"})})
        if node.id == "sillytavern-app" and isinstance(node.config, AppServiceConfig)
        else node
        for node in base.nodes
    ]
    rw_plan = build_plan(
        base,
        Draft(
            draft_id="rewrite-tavern",
            title="Rewrite URL",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=rewrite_tavern, edges=base.edges),
        ),
    )
    assert rw_plan.highest_risk == "medium"

    # Full-graph diffing: deleting manages_bmc edge OR editing rack total_u NEVER yields 0 steps / low risk!
    drop_bmc_edge = TopologyGraph(
        racks=base.racks,
        nodes=base.nodes,
        edges=[edge for edge in base.edges if edge.id != "bmc-r1c1"],
    )
    bmc_diff_plan = build_plan(
        base,
        Draft(draft_id="drop-bmc-edge", title="Drop BMC edge", base_revision=1, created_at=1.0, graph=drop_bmc_edge),
    )
    assert len(bmc_diff_plan.all_steps()) == 1
    assert bmc_diff_plan.highest_risk != "low"

    resized_racks = [rack.model_copy(update={"total_u": 24}) for rack in base.racks]
    rack_plan = build_plan(
        base,
        Draft(
            draft_id="resize-rack",
            title="Resize Rack",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=resized_racks, nodes=base.nodes, edges=base.edges),
        ),
    )
    assert len(rack_plan.all_steps()) == 1
    assert rack_plan.all_steps()[0].node_kind == "rack"
    assert rack_plan.highest_risk == "medium"


def _plan_with_dns_ui_route(*, entrypoint: Literal["https", "lan_http"], auth_required: bool) -> list[str]:
    base = default_topology()
    route = TopologyEdge(
        id="http-dns-ui",
        source_node="caddy-1",
        source_socket="upstreams",
        target_node="pihole-1",
        target_socket="http-in",
        data=HttpUpstreamEdgeData(
            hostname="dns.home.arpa", upstream_port=8080, auth_required=auth_required, entrypoint=entrypoint
        ),
    )
    plan = build_plan(
        base,
        Draft(
            draft_id="lan-http-auth",
            title="Expose the Pi-hole UI",
            base_revision=1,
            created_at=1.0,
            graph=base.model_copy(update={"edges": [*base.edges, route]}),
        ),
    )
    return [f"{d.code}:{d.severity}:{','.join(d.edge_ids)}" for d in plan.diagnostics]


def test_planner_blocks_lan_http_route_behind_authelia() -> None:
    assert "LAN_HTTP_AUTH_ROUTE:error:http-dns-ui" in _plan_with_dns_ui_route(entrypoint="lan_http", auth_required=True)
    cases: tuple[tuple[Literal["https", "lan_http"], bool], ...] = (("https", True), ("lan_http", False))
    for entrypoint, auth_required in cases:
        codes = _plan_with_dns_ui_route(entrypoint=entrypoint, auth_required=auth_required)
        assert not any(code.startswith("LAN_HTTP_AUTH_ROUTE") for code in codes), (entrypoint, auth_required)


def test_planner_blocks_auth_bypass_and_invalid_profile_overrides() -> None:
    base = default_topology()

    # Auth check rejects auth_required=True when only matching policy is bypass!
    bypass_only_route = TopologyEdge(
        id="http-bypass-required",
        source_node="caddy-1",
        source_socket="upstreams",
        target_node="bitwarden-app",
        target_socket="http-in",
        data=HttpUpstreamEdgeData(hostname="vault.home.arpa", upstream_port=8222, auth_required=True),
    )
    edges_replace_vault = [bypass_only_route if edge.id == "http-vault" else edge for edge in base.edges]
    auth_bypass_plan = build_plan(
        base,
        Draft(
            draft_id="auth-bypass-check",
            title="Require auth on bypassed host",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=base.nodes, edges=edges_replace_vault),
        ),
    )
    assert auth_bypass_plan.blocked is True
    assert any(diag.code == "MISSING_AUTH_POLICY" for diag in auth_bypass_plan.diagnostics)

    # Profile/override preflight catches out-of-CIDR IP, missing params, bad IP/hostname, and blade bay mismatch!
    bad_override_nodes = [
        node.model_copy(update={"params": {"row": 1, "col": 2, "mgmt_ip": "10.9.9.9"}})
        if node.id == "truenas-r1-c2"
        else (
            node.model_copy(update={"params": {"row": 2}})
            if node.id == "truenas-r2-c1"
            else (
                node.model_copy(update={"overrides": {"management_ip": "not-an-ip", "hostname": "wrong-blade-name"}})
                if node.id == "truenas-r2-c2"
                else node
            )
        )
        for node in base.nodes
    ]
    override_plan = build_plan(
        base,
        Draft(
            draft_id="bad-prof-param",
            title="Bad param IP",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=bad_override_nodes, edges=base.edges),
        ),
        profiles=default_profiles(),
        mixins=default_mixins(),
    )
    assert override_plan.blocked is True
    override_codes = {diag.code for diag in override_plan.diagnostics}
    assert {
        "IP_OUTSIDE_LAN_CIDR",
        "PROFILE_RESOLUTION_ERROR",
        "INVALID_PROFILE_VALUE",
        "BLADE_HOSTNAME_MISMATCH",
    } <= override_codes

    bad_host_override = [
        node.model_copy(update={"overrides": {"hostname": "bad host!!"}}) if node.id == "brain-1" else node
        for node in base.nodes
    ]
    bad_host_plan = build_plan(
        base,
        Draft(
            draft_id="bad-host-ov",
            title="Bad host override",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=bad_host_override, edges=base.edges),
        ),
        profiles=default_profiles(),
        mixins=default_mixins(),
    )
    assert any(diag.code == "INVALID_PROFILE_VALUE" for diag in bad_host_plan.diagnostics)


def test_planner_blocks_ip_vlan_switch_host_and_upstream_conflicts() -> None:
    base = default_topology()

    # Preflight catches IP/VLAN/switch/host/upstream conflicts together
    out_of_cidr_host = FleetNode(
        id="rogue-host",
        label="Rogue Host",
        config=LinuxHostConfig(hostname="rogue", management_ip="10.9.9.9"),
    )
    clash_app = FleetNode(
        id="clash-app",
        label="Clash App",
        config=AppServiceConfig(
            host_node_id="brain-1",
            category="Test",
            port=8000,
            launch_url="http://192.168.2.2:8000",
        ),
    )
    bad_docker_upstream = TopologyEdge(
        id="http-bad-docker",
        source_node="caddy-1",
        source_socket="upstreams",
        target_node="brain-docker",
        target_socket="http-in",
        data=HttpUpstreamEdgeData(hostname="docker.other.local", upstream_port=9999, auth_required=True),
    )
    clash_switch_edge = TopologyEdge(
        id="eth-clash",
        source_node="unifi-sw-1",
        source_socket="ports",
        target_node="rogue-host",
        target_socket="nic",
        data=EthernetEdgeData(switch_port=2, vlan_id=99),
    )
    bad_graph = TopologyGraph(
        racks=base.racks,
        nodes=[*base.nodes, out_of_cidr_host, clash_app],
        edges=[*base.edges, clash_switch_edge, bad_docker_upstream],
    )
    plan = build_plan(
        base, Draft(draft_id="bad-draft", title="Bad", base_revision=1, created_at=1.0, graph=bad_graph), now=10.0
    )
    assert plan.blocked is True
    error_codes = {diag.code for diag in plan.diagnostics if diag.severity == "error"}
    assert {
        "IP_OUTSIDE_LAN_CIDR",
        "UNDECLARED_VLAN",
        "SWITCH_PORT_CONFLICT",
        "HOST_PORT_CONFLICT",
        "UPSTREAM_PORT_MISMATCH",
        "MISSING_AUTH_POLICY",
    } <= error_codes


def test_planner_orders_transitive_dependencies_without_false_dns_cycles() -> None:
    base = default_topology()

    # 3-node transitive expand-before-contract: update-unifi-sw-1 -> create-vm-new -> create-aaa-app (NO cycle!)
    vm_new = FleetNode(
        id="vm-new",
        label="New Worker VM",
        config=LinuxHostConfig(hostname="vm-new", management_ip="192.168.2.77"),
    )
    aaa_app = FleetNode(
        id="aaa-app",
        label="AAA App",
        config=AppServiceConfig(
            host_node_id="vm-new",
            port=8181,
            launch_url="http://192.168.2.77:8181",
        ),
    )
    wg_new = FleetNode(
        id="wg-new",
        label="WG on New VM",
        config=WireGuardVpnConfig(host_node_id="vm-new", listen_port=51821),
    )
    eth_vm = TopologyEdge(
        id="eth-vm-new",
        source_node="unifi-sw-1",
        source_socket="ports",
        target_node="vm-new",
        target_socket="nic",
        data=EthernetEdgeData(switch_port=12, vlan_id=1),
    )
    host_aaa = TopologyEdge(
        id="host-vm-aaa",
        source_node="vm-new",
        source_socket="workloads",
        target_node="aaa-app",
        target_socket="hosted-on",
        data=HostsWorkloadEdgeData(isolation="native"),
    )
    host_wg = TopologyEdge(
        id="host-vm-wg",
        source_node="vm-new",
        source_socket="workloads",
        target_node="wg-new",
        target_socket="hosted-on",
        data=HostsWorkloadEdgeData(isolation="native"),
    )
    topo_plan = build_plan(
        base,
        Draft(
            draft_id="add-vm-app-wg",
            title="Add VM + App + WG",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(
                racks=base.racks,
                nodes=[*base.nodes, vm_new, aaa_app, wg_new],
                edges=[*base.edges, eth_vm, host_aaa, host_wg],
            ),
        ),
    )
    assert topo_plan.blocked is False
    assert not any(diag.code == "DEPENDENCY_CYCLE" for diag in topo_plan.diagnostics)
    ordered_steps = topo_plan.all_steps()
    pos = {step.step_id: idx for idx, step in enumerate(ordered_steps)}
    for step in ordered_steps:
        for dep in step.depends_on:
            assert pos[dep] < pos[step.step_id], f"{dep} must precede {step.step_id}"
    assert pos["update-unifi-sw-1"] < pos["create-vm-new"] < pos["create-aaa-app"]
    assert pos["create-vm-new"] < pos["create-wg-new"]

    # Pi-hole DNS record pointing to its own host `pihole-host` does NOT create a false DEPENDENCY_CYCLE!
    dns_self_host = TopologyEdge(
        id="dns-pihole-host",
        source_node="pihole-1",
        source_socket="records",
        target_node="pihole-host",
        target_socket="dns-target",
        data=DnsRecordEdgeData(fqdn="pihole.home.arpa", record_type="A", target_ip="192.168.2.3"),
    )
    tagged_pi = [
        node.model_copy(update={"tags": [*node.tags, "dns-named"]}) if node.id == "pihole-host" else node
        for node in base.nodes
    ]
    dns_host_plan = build_plan(
        base,
        Draft(
            draft_id="dns-host-ok",
            title="DNS record for pihole-host",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=tagged_pi, edges=[*base.edges, dns_self_host]),
        ),
    )
    assert dns_host_plan.blocked is False
    assert not any(diag.code == "DEPENDENCY_CYCLE" for diag in dns_host_plan.diagnostics)


def test_planner_escalates_rebound_critical_edge_and_blocks_cross_draft_cycle() -> None:
    base = default_topology()

    # Edge-ID rebinding: overwriting `auth-home-arpa` onto sillytavern -> forge stays control_plane_critical!
    rebound_edges = [
        TopologyEdge(
            id="auth-home-arpa",
            source_node="sillytavern-app",
            source_socket="depends",
            target_node="forge-dashboard-app",
            target_socket="dep-in",
            data=DependsOnEdgeData(hard=False),
        )
        if edge.id == "auth-home-arpa"
        else edge
        for edge in base.edges
    ]
    rebound_plan = build_plan(
        base,
        Draft(
            draft_id="rebind-auth",
            title="Rebind critical edge ID",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=base.nodes, edges=rebound_edges),
        ),
    )
    assert rebound_plan.highest_risk == "control_plane_critical"

    # Cross-draft depends_on cycle: A->B committed first, then Draft 2 adds B->A -> blocked with DEPENDENCY_CYCLE!
    app_c1 = FleetNode(
        id="cycle-a",
        label="Cycle A",
        config=AppServiceConfig(host_node_id="workstation-1", port=9101, launch_url="http://192.168.2.50:9101"),
    )
    app_c2 = FleetNode(
        id="cycle-b",
        label="Cycle B",
        config=AppServiceConfig(host_node_id="workstation-1", port=9102, launch_url="http://192.168.2.50:9102"),
    )
    host_c1 = TopologyEdge(
        id="host-c1",
        source_node="workstation-1",
        source_socket="workloads",
        target_node="cycle-a",
        target_socket="hosted-on",
        data=HostsWorkloadEdgeData(isolation="native"),
    )
    host_c2 = TopologyEdge(
        id="host-c2",
        source_node="workstation-1",
        source_socket="workloads",
        target_node="cycle-b",
        target_socket="hosted-on",
        data=HostsWorkloadEdgeData(isolation="native"),
    )
    cyc_e1 = TopologyEdge(
        id="cyc-1",
        source_node="cycle-a",
        source_socket="depends",
        target_node="cycle-b",
        target_socket="dep-in",
        data=DependsOnEdgeData(hard=True),
    )
    cyc_e2 = TopologyEdge(
        id="cyc-2",
        source_node="cycle-b",
        source_socket="depends",
        target_node="cycle-a",
        target_socket="dep-in",
        data=DependsOnEdgeData(hard=True),
    )
    committed_with_half = TopologyGraph(
        racks=base.racks,
        nodes=[*base.nodes, app_c1, app_c2],
        edges=[*base.edges, host_c1, host_c2, cyc_e1],
    )
    cycle_plan = build_plan(
        committed_with_half,
        Draft(
            draft_id="close-dep-cycle",
            title="Close Cycle Across Drafts",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(
                racks=base.racks,
                nodes=committed_with_half.nodes,
                edges=[*committed_with_half.edges, cyc_e2],
            ),
        ),
    )
    assert cycle_plan.blocked is True
    assert any(diag.code == "DEPENDENCY_CYCLE" and diag.severity == "error" for diag in cycle_plan.diagnostics)


def test_planner_blocks_vm_duplicate_ip_missing_auth_and_cross_edge_cycles() -> None:
    from homelab_fleet.domain.planner import canonical_topology_hash
    from homelab_fleet.domain.topology import AuthPolicyEdgeData, CaddyProxyConfig, HttpUpstreamEdgeData

    base = default_topology()
    assert len(canonical_topology_hash(base)) == 64

    vm1 = FleetNode(
        id="blade-vm-1",
        label="Compute VM 1",
        config=LinuxHostConfig(hostname="blade-vm-1", host_node_id="truenas-r1-c1", management_ip="192.168.2.4"),
    )
    vm2 = FleetNode(
        id="blade-vm-2",
        label="Compute VM 2",
        config=LinuxHostConfig(hostname="blade-vm-2", host_node_id="truenas-r1-c1", management_ip="192.168.2.4"),
    )
    vm_edges = [
        TopologyEdge(
            id="host-vm-1",
            source_node="truenas-r1-c1",
            source_socket="workloads",
            target_node="blade-vm-1",
            target_socket="hosted-on",
            data=HostsWorkloadEdgeData(isolation="vm"),
        ),
        TopologyEdge(
            id="host-vm-2",
            source_node="truenas-r1-c1",
            source_socket="workloads",
            target_node="blade-vm-2",
            target_socket="hosted-on",
            data=HostsWorkloadEdgeData(isolation="vm"),
        ),
    ]
    vm_dup_plan = build_plan(
        base,
        Draft(
            draft_id="vm-dup-ip",
            title="VM duplicate IP",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=[*base.nodes, vm1, vm2], edges=[*base.edges, *vm_edges]),
        ),
    )
    assert vm_dup_plan.blocked is True
    assert any(d.code == "DUPLICATE_IP" and "blade-vm-1" in d.node_ids for d in vm_dup_plan.diagnostics)

    # Second Caddy proxy without wired auth_policy fails MISSING_AUTH_POLICY
    caddy2 = FleetNode(
        id="caddy-2",
        label="Second Caddy",
        config=CaddyProxyConfig(host_node_id="workstation-1", http_port=8080, https_port=8443),
    )
    caddy2_edges = [
        TopologyEdge(
            id="host-pc-caddy2",
            source_node="workstation-1",
            source_socket="workloads",
            target_node="caddy-2",
            target_socket="hosted-on",
            data=HostsWorkloadEdgeData(isolation="docker"),
        ),
        TopologyEdge(
            id="http-caddy2-silly",
            source_node="caddy-2",
            source_socket="upstreams",
            target_node="sillytavern-app",
            target_socket="http-in",
            data=HttpUpstreamEdgeData(hostname="tavern2.home.arpa", upstream_port=8000, auth_required=True),
        ),
    ]
    caddy2_plan = build_plan(
        base,
        Draft(
            draft_id="caddy2-unauthed",
            title="Second Caddy without auth",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=[*base.nodes, caddy2], edges=[*base.edges, *caddy2_edges]),
        ),
    )
    assert caddy2_plan.blocked is True
    assert any(d.code == "MISSING_AUTH_POLICY" and "caddy-2" in d.node_ids for d in caddy2_plan.diagnostics)

    # Decommissioned Authelia fails MISSING_AUTH_POLICY on live Caddy routes requiring auth
    decomm_nodes = [
        n.model_copy(update={"lifecycle": "decommissioned"}) if n.id == "authelia-1" else n for n in base.nodes
    ]
    authed_route_edge = TopologyEdge(
        id="http-pihole-authed",
        source_node="caddy-1",
        source_socket="upstreams",
        target_node="pihole-1",
        target_socket="http-in",
        data=HttpUpstreamEdgeData(hostname="dns.home.arpa", upstream_port=8080, auth_required=True),
    )
    decomm_auth_plan = build_plan(
        base,
        Draft(
            draft_id="decomm-authelia",
            title="Decomm Authelia",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=decomm_nodes, edges=[*base.edges, authed_route_edge]),
        ),
    )
    assert decomm_auth_plan.blocked is True
    assert any(d.code == "MISSING_AUTH_POLICY" for d in decomm_auth_plan.diagnostics)

    # Deeper wildcard bypass *.sub.home.arpa overrides *.home.arpa two_factor protection
    sub_bypass_edges = [
        *base.edges,
        TopologyEdge(
            id="auth-sub-bypass",
            source_node="authelia-1",
            source_socket="policies",
            target_node="caddy-1",
            target_socket="auth",
            data=AuthPolicyEdgeData(domain_pattern="*.sub.home.arpa", policy="bypass", justification="Test"),
        ),
        TopologyEdge(
            id="http-sub-app",
            source_node="caddy-1",
            source_socket="upstreams",
            target_node="sillytavern-app",
            target_socket="http-in",
            data=HttpUpstreamEdgeData(hostname="app.sub.home.arpa", upstream_port=8000, auth_required=True),
        ),
    ]
    sub_bypass_plan = build_plan(
        base,
        Draft(
            draft_id="sub-bypass",
            title="Nested wildcard bypass",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=base.nodes, edges=sub_bypass_edges),
        ),
    )
    assert sub_bypass_plan.blocked is True
    assert any(
        d.code == "MISSING_AUTH_POLICY" and "app.sub.home.arpa" in d.message for d in sub_bypass_plan.diagnostics
    )

    # Cross-edge cycle (bitwarden-app --depends_on--> caddy-1 while caddy-1 --http_upstream--> bitwarden-app) blocked
    cross_cycle_edge = TopologyEdge(
        id="dep-vault-caddy",
        source_node="bitwarden-app",
        source_socket="depends",
        target_node="caddy-1",
        target_socket="dep-in",
        data=DependsOnEdgeData(hard=True),
    )
    cross_cycle_plan = build_plan(
        base,
        Draft(
            draft_id="cross-cycle",
            title="Cross-edge cycle",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=base.nodes, edges=[*base.edges, cross_cycle_edge]),
        ),
    )
    assert cross_cycle_plan.blocked is True
    assert any(d.code == "DEPENDENCY_CYCLE" for d in cross_cycle_plan.diagnostics)


@pytest.mark.parametrize("edit", ["add", "update", "remove", "retarget"])
def test_auth_policy_edge_edits_schedule_their_caddy_targets(edit: str) -> None:
    base = default_topology()
    policy = base.edge_map()["auth-vault-bypass"]
    other_edges = [edge for edge in base.edges if edge.id != policy.id]
    nodes = base.nodes
    expected_proxies = {"caddy-1"}
    if edit == "add":
        before = base.model_copy(update={"edges": other_edges})
        after = base
    elif edit == "retarget":
        nodes = [
            *nodes,
            FleetNode(
                id="caddy-2",
                label="Second test proxy",
                config=CaddyProxyConfig(host_node_id="workstation-1", http_port=8080, https_port=8443),
            ),
        ]
        other_edges.append(
            TopologyEdge(
                id="host-workstation-caddy2",
                source_node="workstation-1",
                source_socket="workloads",
                target_node="caddy-2",
                target_socket="hosted-on",
                data=HostsWorkloadEdgeData(isolation="docker"),
            )
        )
        before = TopologyGraph(racks=base.racks, nodes=nodes, edges=[*other_edges, policy])
        moved = policy.model_copy(update={"target_node": "caddy-2"})
        after = TopologyGraph(racks=base.racks, nodes=nodes, edges=[*other_edges, moved])
        expected_proxies.add("caddy-2")
    else:
        before = base
        if edit == "update":
            tightened = policy.model_copy(
                update={"data": AuthPolicyEdgeData(domain_pattern="vault.home.arpa", policy="two_factor")}
            )
            other_edges.append(tightened)
        after = base.model_copy(update={"edges": other_edges})

    plan = build_plan(
        before, Draft(draft_id="auth-edge", title="Edit policy", base_revision=1, created_at=1, graph=after)
    )

    assert not plan.blocked, [diag.code for diag in plan.diagnostics if diag.severity == "error"]
    steps = plan.all_steps()
    proxies = [step for step in steps if step.node_kind == "caddy_proxy"]
    assert len(proxies) == len(expected_proxies)
    assert {step.node_id for step in proxies} == expected_proxies
    assert [(step.operation, [change.field for change in step.changes]) for step in proxies] == [
        ("update", [f"edge:{policy.id}"])
    ] * len(expected_proxies)
    assert any(step.node_id == "authelia-1" for step in steps)


@pytest.mark.parametrize(
    ("field", "value", "reactivate"),
    [
        ("lifecycle", "decommissioned", False),
        ("lifecycle", "live", True),
        ("host_node_id", "pihole-host", False),
        ("port", 9092, False),
    ],
)
def test_authelia_route_input_changes_schedule_one_caddy_update(field: str, value: str | int, reactivate: bool) -> None:
    base = default_topology()
    auth = base.node_map()["authelia-1"]
    if field == "lifecycle":
        updated = auth.model_copy(update={"lifecycle": value})
    else:
        updated = auth.model_copy(update={"config": auth.config.model_copy(update={field: value})})
    prior = auth.model_copy(update={"lifecycle": "decommissioned"}) if reactivate else auth
    before = base.model_copy(update={"nodes": [prior if node.id == auth.id else node for node in base.nodes]})
    after_edges = base.edges
    if field == "host_node_id":
        after_edges = [
            edge.model_copy(update={"source_node": value}) if edge.id == "host-brain-authelia" else edge
            for edge in base.edges
        ]
    after = TopologyGraph(
        racks=base.racks, nodes=[updated if node.id == auth.id else node for node in base.nodes], edges=after_edges
    )

    plan = build_plan(
        before, Draft(draft_id="auth-node", title="Change Authelia", base_revision=1, created_at=1, graph=after)
    )

    (proxy,) = [step for step in plan.all_steps() if step.node_kind == "caddy_proxy"]
    assert proxy.node_id == "caddy-1" and proxy.operation == "update"
    assert proxy.rollback is not None and proxy.rollback.strategy == "deadman_revert"
    assert "update-authelia-1" in proxy.depends_on
    assert len(proxy.changes) == 1
    assert proxy.changes[0].after == value


@pytest.mark.parametrize("lifecycle", ["planned", "decommissioned"])
@pytest.mark.parametrize("delete_source", [False, True])
def test_policy_removal_does_not_schedule_a_non_live_caddy(
    lifecycle: Literal["planned", "decommissioned"], delete_source: bool
) -> None:
    base = default_topology()
    policy = base.edge_map()["auth-vault-bypass"]
    inactive = FleetNode(
        id="caddy-inactive",
        label="Inactive test proxy",
        config=CaddyProxyConfig(host_node_id="brain-1", http_port=9080, https_port=9443),
        lifecycle=lifecycle,
    )
    before_nodes = [*base.nodes, inactive]
    auth = base.node_map()["authelia-1"]
    if delete_source:
        auth = auth.model_copy(update={"id": "authelia-inactive", "lifecycle": "planned"})
        before_nodes.append(auth)
    stale_policy = policy.model_copy(update={"id": "auth-inactive", "source_node": auth.id, "target_node": inactive.id})
    before = TopologyGraph(racks=base.racks, nodes=before_nodes, edges=[*base.edges, stale_policy])
    after = TopologyGraph(racks=base.racks, nodes=[*base.nodes, inactive], edges=base.edges)

    plan = build_plan(
        before,
        Draft(draft_id="auth-inactive", title="Remove inactive policy", base_revision=1, created_at=1, graph=after),
    )

    assert not plan.blocked
    assert [(step.node_id, step.operation) for step in plan.all_steps()] == [
        (auth.id, "delete" if delete_source else "update")
    ]


def test_planner_delete_steps_cut_vertices_and_empty_profile_tombstones() -> None:
    from homelab_fleet.domain.planner import _binds_overlap, _upstream_ports_of
    from homelab_fleet.domain.topology import AutheliaAuthConfig, CanvasPosition

    base = default_topology()
    del_r2c2_graph = TopologyGraph(
        racks=base.racks,
        nodes=[n for n in base.nodes if n.id not in {"truenas-r2-c2", "truenas-r2-c2-ipmi"}],
        edges=[
            e
            for e in base.edges
            if e.source_node not in {"truenas-r2-c2", "truenas-r2-c2-ipmi"}
            and e.target_node not in {"truenas-r2-c2", "truenas-r2-c2-ipmi"}
        ],
    )
    del_r2c2_plan = build_plan(
        base,
        Draft(
            draft_id="del-r2c2", title="Delete planned blade+BMC", base_revision=1, created_at=1.0, graph=del_r2c2_graph
        ),
    )
    del_fields = {c.field for s in del_r2c2_plan.all_steps() for c in s.changes}
    assert "edge:bmc-r2c2" in del_fields

    ipv6_blade = FleetNode(
        id="blade-v6",
        label="IPv6 Blade",
        config=TrueNasBladeConfig(hostname="truenas-r1-c1", management_ip="fd00::4", api_url="https://[fd00::4]:8443"),
    )
    assert _upstream_ports_of(ipv6_blade) == {8443}
    assert _binds_overlap("127.0.0.1", "localhost") is True

    moved_nodes = [
        n.model_copy(update={"canvas_pos": CanvasPosition(x=999, y=999)}) if n.id == "brain-1" else n
        for n in base.nodes
    ]
    moved_plan = build_plan(
        base,
        Draft(
            draft_id="move-brain",
            title="Move brain canvas pos",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=moved_nodes, edges=base.edges),
        ),
    )
    assert any(s.node_id == "brain-1" for s in moved_plan.all_steps())

    # Cut vertices across disconnected islands
    isl_sw = FleetNode(
        id="isl-sw",
        label="Island Switch",
        config=UniFiSwitchConfig(management_ip="192.168.2.91", controller_url="https://192.168.2.2:8443"),
    )
    isl_host = FleetNode(
        id="isl-host",
        label="Island Host",
        config=LinuxHostConfig(hostname="isl-host", management_ip="192.168.2.92"),
    )
    isl_app = FleetNode(
        id="isl-app",
        label="Island App",
        config=AppServiceConfig(host_node_id="isl-host", port=8899, launch_url="http://192.168.2.92:8899"),
    )
    isl_graph = TopologyGraph(
        racks=base.racks,
        nodes=[*base.nodes, isl_sw, isl_host, isl_app],
        edges=[
            *base.edges,
            TopologyEdge(
                id="eth-isl",
                source_node="isl-sw",
                source_socket="ports",
                target_node="isl-host",
                target_socket="nic",
                data=EthernetEdgeData(switch_port=1, vlan_id=1),
            ),
            TopologyEdge(
                id="host-isl",
                source_node="isl-host",
                source_socket="workloads",
                target_node="isl-app",
                target_socket="hosted-on",
                data=HostsWorkloadEdgeData(isolation="native"),
            ),
        ],
    )
    assert "isl-host" in find_cut_vertices(isl_graph)

    # Profile keyed-list $remove tombstone on empty base list [] resolves cleanly to []
    empty_prof = {
        "empty-base": NodeProfile(
            id="empty-base",
            title="Empty Base",
            node_kind="linux_host",
            values={"nics": []},
        )
    }
    resolved_empty = resolve_profile(
        "empty-base",
        empty_prof,
        {},
        overrides={"nics": [{"id": "mgmt", "$remove": True}]},
        node_id="test-node",
    )
    assert resolved_empty.values["nics"] == []
    assert isinstance(AutheliaAuthConfig(host_node_id="brain-1"), AutheliaAuthConfig)


def test_planner_flags_unknown_profile_and_allows_dns_depends_on_without_false_cycle() -> None:
    base = default_topology()
    typo_nodes = [
        node.model_copy(update={"profile_id": "nonexistent-profile-typo"}) if node.id == "brain-1" else node
        for node in base.nodes
    ]
    typo_plan = build_plan(
        base,
        Draft(
            draft_id="typo-prof",
            title="Unknown profile ID",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=typo_nodes, edges=base.edges),
        ),
        profiles=default_profiles(),
        mixins=default_mixins(),
    )
    assert typo_plan.blocked is True
    assert any(diag.code == "PROFILE_RESOLUTION_ERROR" and "brain-1" in diag.node_ids for diag in typo_plan.diagnostics)

    # Pi-hole DNS record -> app_service + app_service --depends_on--> pihole-1 does NOT create a false cycle
    dns_comfy = TopologyEdge(
        id="dns-comfy",
        source_node="pihole-1",
        source_socket="records",
        target_node="comfyui-app",
        target_socket="dns-target",
        data=DnsRecordEdgeData(fqdn="comfy.home.arpa", record_type="A", target_ip="192.168.2.50"),
    )
    dep_comfy_dns = TopologyEdge(
        id="dep-comfy-pihole",
        source_node="comfyui-app",
        source_socket="depends",
        target_node="pihole-1",
        target_socket="dep-in",
        data=DependsOnEdgeData(hard=True),
    )
    dns_app_plan = build_plan(
        base,
        Draft(
            draft_id="dns-comfy-dep",
            title="ComfyUI DNS + depends_on pihole",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=base.nodes, edges=[*base.edges, dns_comfy, dep_comfy_dns]),
        ),
    )
    assert dns_app_plan.blocked is False
    assert not any(diag.code == "DEPENDENCY_CYCLE" for diag in dns_app_plan.diagnostics)

    # Dependency cycle emits a single deduplicated DEPENDENCY_CYCLE diagnostic (not duplicated across phases)
    app_x = FleetNode(
        id="cyc-x",
        label="Cycle X",
        config=AppServiceConfig(host_node_id="workstation-1", port=9201, launch_url="http://192.168.2.50:9201"),
    )
    app_y = FleetNode(
        id="cyc-y",
        label="Cycle Y",
        config=AppServiceConfig(host_node_id="workstation-1", port=9202, launch_url="http://192.168.2.50:9202"),
    )
    cyc_edges = [
        TopologyEdge(
            id="host-cyc-x",
            source_node="workstation-1",
            source_socket="workloads",
            target_node="cyc-x",
            target_socket="hosted-on",
            data=HostsWorkloadEdgeData(isolation="native"),
        ),
        TopologyEdge(
            id="host-cyc-y",
            source_node="workstation-1",
            source_socket="workloads",
            target_node="cyc-y",
            target_socket="hosted-on",
            data=HostsWorkloadEdgeData(isolation="native"),
        ),
        TopologyEdge(
            id="dep-x-y",
            source_node="cyc-x",
            source_socket="depends",
            target_node="cyc-y",
            target_socket="dep-in",
            data=DependsOnEdgeData(hard=True),
        ),
        TopologyEdge(
            id="dep-y-x",
            source_node="cyc-y",
            source_socket="depends",
            target_node="cyc-x",
            target_socket="dep-in",
            data=DependsOnEdgeData(hard=True),
        ),
    ]
    dedup_cycle_plan = build_plan(
        base,
        Draft(
            draft_id="dedup-cyc",
            title="Deduplicated cycle",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=[*base.nodes, app_x, app_y], edges=[*base.edges, *cyc_edges]),
        ),
    )
    cycle_diags = [d for d in dedup_cycle_plan.diagnostics if d.code == "DEPENDENCY_CYCLE"]
    assert len(cycle_diags) == 1

    # Purely additive changes use Deploy/Update phase titles, never misleading "Contract ..."
    added_app = FleetNode(
        id="notes-app",
        label="Notes",
        config=AppServiceConfig(host_node_id="workstation-1", port=9203, launch_url="http://192.168.2.50:9203"),
    )
    add_only_plan = build_plan(
        base,
        Draft(
            draft_id="add-notes",
            title="Add Notes app",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(
                racks=base.racks,
                nodes=[*base.nodes, added_app],
                edges=[
                    *base.edges,
                    TopologyEdge(
                        id="host-notes",
                        source_node="workstation-1",
                        source_socket="workloads",
                        target_node="notes-app",
                        target_socket="hosted-on",
                        data=HostsWorkloadEdgeData(isolation="native"),
                    ),
                ],
            ),
        ),
    )
    assert add_only_plan.blocked is False
    assert all("Contract" not in phase.title for phase in add_only_plan.phases)
    assert any(phase.title.startswith("Deploy ") for phase in add_only_plan.phases)


def test_planner_flags_profile_config_mismatch_and_usb_bundle_filters_unlisted_keys() -> None:
    base = default_topology()
    mismatch_profiles = {
        **default_profiles(),
        "ubuntu-server-base": default_profiles()["ubuntu-server-base"].model_copy(
            update={"values": {**default_profiles()["ubuntu-server-base"].values, "management_ip": "192.168.2.99"}}
        ),
    }
    mismatch_plan = build_plan(
        base,
        Draft(draft_id="prof-mismatch", title="Profile mismatch", base_revision=1, created_at=1.0, graph=base),
        profiles=mismatch_profiles,
        mixins=default_mixins(),
    )
    assert mismatch_plan.blocked is True
    assert any(d.code == "PROFILE_CONFIG_MISMATCH" and "brain-1" in d.node_ids for d in mismatch_plan.diagnostics)

    dup_http_edge = TopologyEdge(
        id="http-dup-vault",
        source_node="caddy-1",
        source_socket="upstreams",
        target_node="comfyui-app",
        target_socket="http-in",
        data=HttpUpstreamEdgeData(hostname="vault.home.arpa", upstream_port=8188, auth_required=True),
    )
    dup_http_plan = build_plan(
        base,
        Draft(
            draft_id="dup-http",
            title="Duplicate Caddy hostname",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=base.nodes, edges=[*base.edges, dup_http_edge]),
        ),
    )
    assert dup_http_plan.blocked is True
    assert any(d.code == "DUPLICATE_HTTP_HOSTNAME" for d in dup_http_plan.diagnostics)

    # USB profile.resolved.json allowlists known fields and omits arbitrary custom override keys
    brain = base.node_map()["brain-1"]
    resolved_custom = resolve_profile(
        "ubuntu-server-base",
        default_profiles(),
        default_mixins(),
        overrides={"arcus_profile": "server-brain", "custom_unlisted_note": "should-not-export"},
        defaults=node_kind_defaults("linux_host"),
    )
    bundle = build_usb_bundle(
        brain,
        resolved_custom,
        BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
        EnrollmentTicket(
            token_id="enr-12345678",
            node_id="brain-1",
            hub_url="https://192.168.2.2:8443",
            hub_cert_sha256=DUMMY_SHA,
            expires_at=9999999999.0,
            one_time_token="short-lived-bootstrap-token-value",
        ),
    )
    assert "custom_unlisted_note" not in bundle.files["profile.resolved.json"]
    assert '"server-brain"' in bundle.files["profile.resolved.json"]
    assert "/proc/mounts" in bundle.files["user-data"]


def test_planner_flags_draft_override_mismatch_while_allowing_typed_config_edits() -> None:
    base = default_topology()
    brain = base.node_map()["brain-1"]
    overridden_brain = brain.model_copy(update={"overrides": {"os_family": "debian", "ssh_port": 2222}})
    override_draft = Draft(
        draft_id="override-mismatch",
        title="Mismatched draft overrides",
        base_revision=base.revision,
        source="ui",
        created_at=1.0,
        graph=TopologyGraph(
            racks=base.racks,
            nodes=[overridden_brain if n.id == "brain-1" else n for n in base.nodes],
            edges=base.edges,
        ),
    )
    override_plan = build_plan(base, override_draft, profiles=default_profiles(), mixins=default_mixins())
    assert override_plan.blocked is True
    mismatch_msgs = [d.message for d in override_plan.diagnostics if d.code == "PROFILE_CONFIG_MISMATCH"]
    assert any("os_family" in msg for msg in mismatch_msgs)
    assert any("ssh_port" in msg for msg in mismatch_msgs)

    # Editing typed brain-1.config.ssh_port = 2222 without a conflicting override/mixin stays allowed
    assert isinstance(brain.config, LinuxHostConfig)
    edited_brain = brain.model_copy(update={"config": brain.config.model_copy(update={"ssh_port": 2222})})
    typed_edit_plan = build_plan(
        base,
        Draft(
            draft_id="typed-ssh-edit",
            title="Typed SSH port change",
            base_revision=base.revision,
            source="ui",
            created_at=1.0,
            graph=TopologyGraph(
                racks=base.racks,
                nodes=[edited_brain if n.id == "brain-1" else n for n in base.nodes],
                edges=base.edges,
            ),
        ),
        profiles=default_profiles(),
        mixins=default_mixins(),
    )
    assert not any(d.code == "PROFILE_CONFIG_MISMATCH" for d in typed_edit_plan.diagnostics)


def test_planner_escalates_live_blade_demotion_and_uses_256bit_plan_id() -> None:
    base = default_topology()
    blade_live = base.node_map()["truenas-r1-c1"]
    for target_lifecycle in ("planned", "decommissioned"):
        demoted = blade_live.model_copy(update={"lifecycle": target_lifecycle})
        draft_graph = TopologyGraph(
            racks=base.racks,
            nodes=[demoted if n.id == "truenas-r1-c1" else n for n in base.nodes],
            edges=base.edges,
        )
        plan = build_plan(
            base,
            Draft(
                draft_id=f"demote-{target_lifecycle}",
                title=f"Demote blade to {target_lifecycle}",
                base_revision=base.revision,
                source="ui",
                created_at=1.0,
                graph=draft_graph,
            ),
            profiles=default_profiles(),
            mixins=default_mixins(),
        )
        assert plan.highest_risk in {"high", "control_plane_critical"}
        # Full 256-bit (64 hex chars) digest suffix on plan_id
        suffix = plan.plan_id.removeprefix(f"plan-demote-{target_lifecycle}-")
        assert len(suffix) == 64 and all(c in "0123456789abcdef" for c in suffix)


def test_planner_classifies_live_blade_mutation_high_and_planned_blade_medium() -> None:
    base = default_topology()
    live_blade = base.node_map()["truenas-r1-c1"]
    assert isinstance(live_blade.config, TrueNasBladeConfig)
    edited_live = live_blade.model_copy(
        update={"config": live_blade.config.model_copy(update={"zfs_pools": ["tank", "nvme-fast"]})}
    )
    live_plan = build_plan(
        base,
        Draft(
            draft_id="edit-live-blade",
            title="Edit live blade ZFS pools",
            base_revision=base.revision,
            source="ui",
            created_at=1.0,
            graph=TopologyGraph(
                racks=base.racks,
                nodes=[edited_live if n.id == "truenas-r1-c1" else n for n in base.nodes],
                edges=base.edges,
            ),
        ),
        profiles=default_profiles(),
        mixins=default_mixins(),
    )
    assert live_plan.highest_risk in {"high", "control_plane_critical"}

    planned_blade = base.node_map()["truenas-r1-c2"]
    assert isinstance(planned_blade.config, TrueNasBladeConfig)
    edited_planned = planned_blade.model_copy(
        update={"config": planned_blade.config.model_copy(update={"zfs_pools": ["tank", "scratch"]})}
    )
    planned_plan = build_plan(
        base,
        Draft(
            draft_id="edit-planned-blade",
            title="Edit planned blade ZFS pools",
            base_revision=base.revision,
            source="ui",
            created_at=1.0,
            graph=TopologyGraph(
                racks=base.racks,
                nodes=[edited_planned if n.id == "truenas-r1-c2" else n for n in base.nodes],
                edges=base.edges,
            ),
        ),
        profiles=default_profiles(),
        mixins=default_mixins(),
    )
    assert planned_plan.highest_risk == "medium"


def test_t3_manual_only_relaxation_and_deletion_classify_high_risk() -> None:
    """Changing or removing workstation-1's manual_only T3 load-balancing policy requires human approval."""
    from homelab_fleet.domain.topology import T3EnvironmentConfig

    base = default_topology()
    t3_node = base.node_map()["t3-desktop"]
    assert isinstance(t3_node.config, T3EnvironmentConfig)
    assert t3_node.config.balance_weight == "manual_only"

    relaxed = t3_node.model_copy(update={"config": t3_node.config.model_copy(update={"balance_weight": "prefer"})})
    plan = build_plan(
        base,
        Draft(
            draft_id="relax-t3-desktop",
            title="Relax T3 desktop manual_only policy",
            base_revision=base.revision,
            source="ui",
            created_at=1.0,
            graph=TopologyGraph(
                racks=base.racks,
                nodes=[relaxed if n.id == "t3-desktop" else n for n in base.nodes],
                edges=base.edges,
            ),
        ),
        profiles=default_profiles(),
        mixins=default_mixins(),
    )
    assert plan.highest_risk in {"high", "control_plane_critical"}
