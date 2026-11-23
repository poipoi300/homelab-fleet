"""Domain tests: topology invariants, rack projection, layered profiles, planner, secrets, and USB bundles."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from homelab_fleet.domain.planner import build_plan, find_cut_vertices
from homelab_fleet.domain.profiles import HardwareMixin, NodeProfile, ProfileError, resolve_profile
from homelab_fleet.domain.provisioning import (
    BundleRequest,
    BundleSecurityError,
    EnrollmentTicket,
    build_usb_bundle,
    scan_bundle_for_secrets,
)
from homelab_fleet.domain.rack import project_racks
from homelab_fleet.domain.secrets import assert_no_inline_secrets, redact_sensitive
from homelab_fleet.domain.seed import default_mixins, default_profiles, default_topology
from homelab_fleet.domain.topology import (
    AppServiceConfig,
    BladeBayPlacement,
    DependsOnEdgeData,
    DnsRecordEdgeData,
    Draft,
    EthernetEdgeData,
    FleetNode,
    GatewayConfig,
    HostsWorkloadEdgeData,
    HttpUpstreamEdgeData,
    IpmiBmcConfig,
    LinuxHostConfig,
    SecretRef,
    TopologyEdge,
    TopologyGraph,
    TrueNasBladeConfig,
    UniFiSwitchConfig,
    UUnitPlacement,
    WireGuardVpnConfig,
    node_kind_defaults,
)
from homelab_fleet.domain.ui import ui, with_hints

DUMMY_SHA = "a" * 64
DUMMY_PUBKEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForUnitTestsOnly operator@test"


def test_seed_topology_validates_and_projects_rack_and_blades() -> None:
    graph = default_topology()
    snapshot = project_racks(graph)
    assert len(snapshot.racks) == 1
    rack_view = snapshot.racks[0]
    assert rack_view.rack.id == "rack-main"
    assert len(rack_view.blade_cells) == 4
    by_host = {cell.expected_hostname: cell for cell in rack_view.blade_cells}
    assert by_host["truenas-r1-c1"].lifecycle == "live"
    assert by_host["truenas-r1-c1"].management_ip == "192.168.2.4"
    assert by_host["truenas-r1-c1"].bmc_ip == "192.168.2.5"
    assert by_host["truenas-r1-c2"].lifecycle == "planned"
    assert by_host["truenas-r1-c2"].management_ip == "192.168.2.6"
    assert by_host["truenas-r1-c2"].bmc_ip == "192.168.2.7"
    assert by_host["truenas-r2-c1"].management_ip == "192.168.2.8"
    assert by_host["truenas-r2-c1"].bmc_ip == "192.168.2.9"
    assert by_host["truenas-r2-c2"].management_ip == "192.168.2.10"
    assert by_host["truenas-r2-c2"].bmc_ip == "192.168.2.11"
    assert len(rack_view.switch_ports) == 24
    assert "workstation-1" in snapshot.off_rack_nodes

    noop_draft = Draft(draft_id="noop", title="Noop", base_revision=1, created_at=1.0, graph=graph)
    noop_plan = build_plan(graph, noop_draft, profiles=default_profiles(), mixins=default_mixins(), now=1.0)
    assert noop_plan.blocked is False
    assert noop_plan.diagnostics == []


def test_secret_ref_inline_secret_rejection_and_real_redaction() -> None:
    ref = SecretRef(provider="bitwarden", ref="bw://homelab/test")
    assert ref.ref == "bw://homelab/test"
    with pytest.raises(ValidationError):
        SecretRef(provider="env", ref="-----BEGIN " + "OPENSSH PRIVATE KEY-----")
    with pytest.raises(ValidationError):
        SecretRef(provider="env", ref="   ")

    # Normalized secret key names are ALL blocked across overrides, params, and profiles
    for secret_key in (
        "PrivateKey",
        "WEBPASSWORD",
        "token",
        "apiToken",
        "api_token",
        "pihole_token",
        "api-key",
        "adminPassword",
        "bearer",
        "credentials",
    ):
        with pytest.raises(ValidationError, match="inline secret"):
            FleetNode(
                id="leak-node",
                label="Leak",
                config=LinuxHostConfig(hostname="leak-box", management_ip="192.168.2.99"),
                overrides={secret_key: "secret-value-123"},
            )

    with pytest.raises(ValidationError, match="inline secret"):
        NodeProfile(
            id="bad-prof",
            title="Bad",
            node_kind="linux_host",
            values={"api_key": "plaintext-key"},
        )
    with pytest.raises(ValueError, match="raw secret material"):
        assert_no_inline_secrets({"note": "PrivateKey = abcdefghijklmnopqrstuvwxyz123456"})

    # Template-substituted secrets in resolve_profile are caught after substitution too
    profiles = {
        "tpl": NodeProfile(
            id="tpl",
            title="Template",
            node_kind="linux_host",
            values={"note": "{prefix} = {val}"},
        )
    }
    with pytest.raises(ValueError, match="raw secret material"):
        resolve_profile("tpl", profiles, {}, params={"prefix": "PrivateKey", "val": "abcdefghijklmnopqrstuvwxyz123456"})

    # URL embedded credentials, query secrets, and string-value secret tokens/tags are rejected & redacted
    for bad_secret_str in (
        "pihole_token=secret123",
        "credentials=hunter2",
        "token=abcdef123456",
        "webhook_secret=mysecret",
        "http://admin:Hunter2Hunter2@192.168.2.50:8000",
        "https://192.168.2.2:8443?token=abc123def",
    ):
        with pytest.raises(ValueError, match="raw secret material"):
            assert_no_inline_secrets(bad_secret_str)
        assert redact_sensitive(bad_secret_str) == "[REDACTED]"

    with pytest.raises(ValidationError, match="raw secret material"):
        FleetNode(
            id="tag-leak",
            label="Tag Leak",
            config=LinuxHostConfig(hostname="tag-leak", management_ip="192.168.2.99"),
            tags=["pihole_token=super_secret_pihole_token"],
        )
    with pytest.raises(ValidationError, match="raw secret material"):
        AppServiceConfig(
            host_node_id="workstation-1",
            port=9898,
            launch_url="http://admin:Hunter2Hunter2@192.168.2.50:9898",
        )
    with pytest.raises(ValidationError, match="default route"):
        GatewayConfig(management_ip="192.168.2.21", lan_cidr="0.0.0.0/0")

    # redact_sensitive scrubs secret keys and secret values while preserving SecretRef metadata
    scrubbed = redact_sensitive(
        {
            "adminPassword": "hunter2",
            "apiToken": "tok_secret_value",
            "api_secret": {"provider": "bitwarden", "ref": "bw://homelab/unifi"},
            "nested": ["ok", "ghp_1234567890abcdef1234567890"],
        }
    )
    assert scrubbed == {
        "adminPassword": "[REDACTED]",
        "apiToken": "[REDACTED]",
        "api_secret": {"provider": "bitwarden", "ref": "bw://homelab/unifi"},
        "nested": ["ok", "[REDACTED]"],
    }

    base = ui(format="code", group="Net")
    extended = with_hints(base, order=1)
    assert extended == {"x-ui": {"format": "code", "group": "Net", "order": 1}}


def test_topology_rejects_invalid_sockets_cycles_asymmetric_bmc_and_supports_blade_vms() -> None:
    graph = default_topology()
    with pytest.raises(ValidationError):
        TopologyEdge(
            id="self-loop",
            source_node="brain-1",
            source_socket="workloads",
            target_node="brain-1",
            target_socket="nic",
            data=HostsWorkloadEdgeData(),
        )
    bad_edge = TopologyEdge(
        id="bad-kind",
        source_node="unifi-sw-1",
        source_socket="ports",
        target_node="brain-1",
        target_socket="nic",
        data=HostsWorkloadEdgeData(),
    )
    with pytest.raises(ValidationError, match="socket kind mismatch"):
        TopologyGraph(racks=graph.racks, nodes=graph.nodes, edges=[*graph.edges, bad_edge])

    # Blade -> linux_host compute VM wires cleanly via hosted-on socket
    blade_vm = FleetNode(
        id="blade-r1c1-vm1",
        label="Blade R1-C1 Worker VM",
        config=LinuxHostConfig(
            hostname="blade-r1c1-vm1",
            management_ip="192.168.2.61",
            host_node_id="truenas-r1-c1",
        ),
    )
    vm_host_edge = TopologyEdge(
        id="host-r1c1-vm1",
        source_node="truenas-r1-c1",
        source_socket="workloads",
        target_node="blade-r1c1-vm1",
        target_socket="hosted-on",
        data=HostsWorkloadEdgeData(isolation="vm"),
    )
    vm_graph = TopologyGraph(racks=graph.racks, nodes=[*graph.nodes, blade_vm], edges=[*graph.edges, vm_host_edge])
    assert "blade-r1c1-vm1" in vm_graph.node_map()

    # Reject self-hosting and host_node_id cycles (vm-a -> vm-b -> vm-a)
    vm_self = FleetNode(
        id="vm-self",
        label="VM Self",
        config=LinuxHostConfig(hostname="vm-self", management_ip="192.168.2.64", host_node_id="vm-self"),
    )
    with pytest.raises(ValidationError, match="cannot set host_node_id to itself"):
        TopologyGraph(racks=graph.racks, nodes=[*graph.nodes, vm_self], edges=graph.edges)

    vm_a = FleetNode(
        id="vm-a",
        label="VM A",
        config=LinuxHostConfig(hostname="vm-a", management_ip="192.168.2.62", host_node_id="vm-b"),
    )
    vm_b = FleetNode(
        id="vm-b",
        label="VM B",
        config=LinuxHostConfig(hostname="vm-b", management_ip="192.168.2.63", host_node_id="vm-a"),
    )
    with pytest.raises(ValidationError, match="hosting cycle"):
        TopologyGraph(racks=graph.racks, nodes=[*graph.nodes, vm_a, vm_b], edges=graph.edges)

    # Reject hosts_workload targeting a bare-metal linux_host with host_node_id=None (prevents cycles/spoofing)
    bad_hw = TopologyEdge(
        id="hw-bare-metal",
        source_node="brain-1",
        source_socket="workloads",
        target_node="workstation-1",
        target_socket="hosted-on",
        data=HostsWorkloadEdgeData(isolation="vm"),
    )
    with pytest.raises(ValidationError, match="conflicts with"):
        TopologyGraph(racks=graph.racks, nodes=graph.nodes, edges=[*graph.edges, bad_hw])

    # Reject unplaced blade with non-conforming hostname when custom_hostname=False
    unplaced_bad_blade = FleetNode(
        id="unplaced-blade",
        label="Unplaced Blade",
        config=TrueNasBladeConfig(
            hostname="nas-whatever",
            management_ip="192.168.2.94",
            api_url="https://192.168.2.94",
        ),
    )
    with pytest.raises(ValidationError, match="truenas-r"):
        TopologyGraph(racks=graph.racks, nodes=[*graph.nodes, unplaced_bad_blade], edges=graph.edges)

    # Reject asymmetric bmc_node_id <-> target_node_id pair AND duplicate BMCs targeting same blade
    asym_bmc = FleetNode(
        id="asym-bmc",
        label="Asymmetric BMC",
        config=IpmiBmcConfig(management_ip="192.168.2.93", target_node_id="truenas-r1-c1"),
    )
    with pytest.raises(ValidationError, match="claimed by multiple BMCs"):
        TopologyGraph(racks=graph.racks, nodes=[*graph.nodes, asym_bmc], edges=graph.edges)
    wrong_blade_nodes = [
        node.model_copy(update={"config": node.config.model_copy(update={"bmc_node_id": "truenas-r1-c1-ipmi"})})
        if node.id == "truenas-r1-c2" and isinstance(node.config, TrueNasBladeConfig)
        else node
        for node in graph.nodes
    ]
    with pytest.raises(ValidationError, match="targets 'truenas-r1-c1'"):
        TopologyGraph(racks=graph.racks, nodes=wrong_blade_nodes, edges=graph.edges)

    # custom_hostname=True allows a blade hostname outside truenas-r{row}-c{col}
    custom_blade = FleetNode(
        id="custom-blade",
        label="Custom Blade",
        config=TrueNasBladeConfig(
            hostname="storage-special",
            custom_hostname=True,
            management_ip="192.168.2.91",
            api_url="https://192.168.2.91",
        ),
        rack_placement=BladeBayPlacement(rack_id="rack-main", chassis_id="chassis-blades-1", row=2, col=2),
    )
    nodes_without_r2c2 = [node for node in graph.nodes if node.id not in {"truenas-r2-c2", "truenas-r2-c2-ipmi"}]
    edges_without_r2c2 = [
        edge
        for edge in graph.edges
        if edge.source_node not in {"truenas-r2-c2", "truenas-r2-c2-ipmi"}
        and edge.target_node not in {"truenas-r2-c2", "truenas-r2-c2-ipmi"}
    ]
    custom_graph = TopologyGraph(racks=graph.racks, nodes=[*nodes_without_r2c2, custom_blade], edges=edges_without_r2c2)
    assert "custom-blade" in custom_graph.node_map()

    bad_name_blade = custom_blade.model_copy(
        update={"config": custom_blade.config.model_copy(update={"custom_hostname": False})}
    )
    with pytest.raises(ValidationError, match="must use hostname 'truenas-r2-c2'"):
        TopologyGraph(racks=graph.racks, nodes=[*nodes_without_r2c2, bad_name_blade], edges=edges_without_r2c2)

    # Dangling host_node_id, target_node_id, hosts_workload mismatch, and U-unit collision rejected
    orphan_app = FleetNode(
        id="orphan-app",
        label="Orphan",
        config=AppServiceConfig(
            host_node_id="nonexistent-host",
            port=9999,
            launch_url="http://192.168.2.99:9999",
        ),
    )
    with pytest.raises(ValidationError, match="missing host_node_id"):
        TopologyGraph(racks=graph.racks, nodes=[*graph.nodes, orphan_app], edges=graph.edges)

    bad_bmc = FleetNode(
        id="bad-bmc",
        label="Bad BMC",
        config=IpmiBmcConfig(management_ip="192.168.2.92", target_node_id="missing-target"),
    )
    with pytest.raises(ValidationError, match="missing target_node_id"):
        TopologyGraph(racks=graph.racks, nodes=[*graph.nodes, bad_bmc], edges=graph.edges)

    wrong_host_edge = TopologyEdge(
        id="wrong-host-edge",
        source_node="brain-1",
        source_socket="workloads",
        target_node="sillytavern-app",
        target_socket="hosted-on",
        data=HostsWorkloadEdgeData(),
    )
    with pytest.raises(ValidationError, match="conflicts with"):
        TopologyGraph(racks=graph.racks, nodes=graph.nodes, edges=[*graph.edges, wrong_host_edge])

    overlapping = FleetNode(
        id="overlap-box",
        label="Overlap",
        config=LinuxHostConfig(hostname="overlap", management_ip="192.168.2.88"),
        rack_placement=UUnitPlacement(rack_id="rack-main", u_start=12, u_height=1),
    )
    with pytest.raises(ValidationError, match="U12 collision"):
        TopologyGraph(racks=graph.racks, nodes=[*graph.nodes, overlapping], edges=graph.edges)


def test_profile_resolution_defaults_provenance_pruning_and_validation() -> None:
    profiles = default_profiles()
    mixins = default_mixins()
    resolved = resolve_profile(
        "blade-truenas-scale",
        profiles,
        mixins,
        mixin_ids=["mixin-10gbe-nic", "mixin-nvme-cache"],
        overrides={"hardware": {"nics": [{"id": "mgmt", "$remove": True}], "fan_policy": "balanced"}},
        params={"row": 1, "col": 2, "mgmt_ip": "192.168.2.6"},
        node_id="truenas-r1-c2",
        defaults=node_kind_defaults("truenas_blade"),
    )
    assert resolved.values["hostname"] == "truenas-r1-c2"
    assert resolved.values["custom_hostname"] is False
    assert resolved.values["zfs_pools"] == ["tank", "nvme-fast"]
    hw = resolved.values["hardware"]
    assert isinstance(hw, dict)
    assert hw["nics"] == [{"id": "sfp0", "speed_mbps": 10000}]
    prov = {entry.path: entry for entry in resolved.provenance}
    assert prov["custom_hostname"].layer_kind == "default"
    assert prov["hostname"].layer_kind == "profile"
    assert prov["zfs_pools"].source_id == "mixin-nvme-cache"
    assert prov["hardware.fan_policy"].layer_kind == "override"
    # Removing `mgmt` prunes both children AND ghost tombstones `hardware.nics[mgmt]`
    assert "hardware.nics[mgmt].speed_mbps" not in prov
    assert "hardware.nics[mgmt]" not in prov
    assert prov["hardware.nics"].layer_kind == "override"

    scalar_override = resolve_profile(
        "blade-truenas-scale",
        profiles,
        mixins,
        overrides={"hardware": "custom-scalar"},
        params={"row": 1, "col": 2, "mgmt_ip": "192.168.2.6"},
        node_id="truenas-r1-c2",
    )
    scalar_paths = {entry.path for entry in scalar_override.provenance}
    assert "hardware" in scalar_paths
    assert not any(path.startswith("hardware.") for path in scalar_paths)

    cyclic = {
        "a": NodeProfile(id="a", title="A", node_kind="linux_host", extends="b"),
        "b": NodeProfile(id="b", title="B", node_kind="linux_host", extends="a"),
    }
    with pytest.raises(ProfileError, match="cycle"):
        resolve_profile("a", cyclic, {})
    with pytest.raises(ProfileError, match="missing template parameter"):
        resolve_profile("blade-truenas-scale", profiles, mixins, params={"row": 1})
    wrong_mixin = {
        "only-blade": HardwareMixin(id="only-blade", title="Blade Only", applies_to=["truenas_blade"], values={})
    }
    with pytest.raises(ProfileError, match="does not apply"):
        resolve_profile("ubuntu-server-base", profiles, wrong_mixin, mixin_ids=["only-blade"])


def test_underlay_reachability_strands_overlay_only_and_promoted_nodes() -> None:
    base = default_topology()
    cuts = find_cut_vertices(base)
    assert {"brain-1", "pihole-host", "workstation-1", "unifi-sw-1"} <= set(cuts)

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
    assert any(diag.code == "CONTROL_PLANE_STRANDED" and "workstation-1" in diag.node_ids for diag in pc_strand.diagnostics)

    # Unplugging IPMI Ethernet strands truenas-r1-c1-ipmi EVEN THOUGH manages_bmc edge exists!
    no_bmc_eth = TopologyGraph(
        racks=base.racks,
        nodes=base.nodes,
        edges=[edge for edge in base.edges if edge.id != "eth-sw-ipmi-r1c1"],
    )
    bmc_strand = build_plan(
        base, Draft(draft_id="strand-bmc", title="Unplug BMC", base_revision=1, created_at=1.0, graph=no_bmc_eth)
    )
    assert bmc_strand.blocked is True
    assert any(
        diag.code == "CONTROL_PLANE_STRANDED" and "truenas-r1-c1-ipmi" in diag.node_ids
        for diag in bmc_strand.diagnostics
    )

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
        node.model_copy(update={"control_plane_role": "hub"}) if node.id == "workstation-1" else node for node in base.nodes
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
        edges=[edge for edge in base.edges if edge.id != "host-pc-sillytavern"],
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
            host_node_id="workstation-1",
            category="Test",
            port=8000,
            launch_url="http://192.168.2.50:8000",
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


def test_usb_bundle_builder_hardening_resolved_values_and_secret_scanner() -> None:
    graph = default_topology()
    profiles = default_profiles()
    mixins = default_mixins()
    req = BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_version="v0.4.0", arcus_sha256=DUMMY_SHA)

    # Ubuntu host bundle emits valid YAML autoinstall + positional-arg su + /api/enroll + CIDATA copy
    brain = graph.node_map()["brain-1"]
    resolved_ubuntu = resolve_profile("ubuntu-server-base", profiles, mixins, defaults=node_kind_defaults("linux_host"))
    ticket_ubuntu = EnrollmentTicket(
        token_id="enr-12345678",
        node_id="brain-1",
        hub_url="https://192.168.2.2:8443",
        hub_cert_sha256=DUMMY_SHA,
        expires_at=9999999999.0,
        one_time_token="short-lived-bootstrap-token-value",
    )
    ubuntu_bundle = build_usb_bundle(brain, resolved_ubuntu, req, ticket_ubuntu)
    assert ubuntu_bundle.target_os == "ubuntu"
    assert {
        "meta-data",
        "user-data",
        "network-config",
        "bootstrap/install.sh",
        "bootstrap/homelab-fleet-bootstrap.service",
        "enrollment.json",
        "SHA256SUMS",
    } <= set(ubuntu_bundle.files)
    parsed_userdata = yaml.safe_load(ubuntu_bundle.files["user-data"])
    assert "autoinstall" in parsed_userdata
    assert "identity" not in parsed_userdata["autoinstall"]
    assert parsed_userdata["autoinstall"]["interactive-sections"] == []
    ubuntu_users = parsed_userdata["autoinstall"]["user-data"]["users"]
    assert ubuntu_users[0]["name"] == "operator"
    assert ubuntu_users[0]["lock_passwd"] is True
    assert ubuntu_users[0]["sudo"] == "ALL=(ALL) NOPASSWD:ALL"
    late_copy = parsed_userdata["autoinstall"]["late-commands"][0]
    assert "blkid -L CIDATA" in late_copy
    assert "exit 1" in late_copy
    assert ubuntu_bundle.files["network-config"].startswith("version: 2\n")
    assert "cloud-config.service" in ubuntu_bundle.files["bootstrap/homelab-fleet-bootstrap.service"]
    install_sh = ubuntu_bundle.files["bootstrap/install.sh"]
    assert "/api/enroll" in install_sh
    assert "192.168.2.2:8443" in install_sh
    assert "192.168.2.2:8443:443" not in install_sh
    assert "releases/download/v0.4.0/arcus" in install_sh
    assert '"$1"' in install_sh
    assert "timers.target.wants/agents-sync.timer" in install_sh
    assert "loginctl enable-linger" in install_sh
    assert "launch.py" in install_sh
    assert "LEAF_SPKI_SHA" in install_sh

    # Debian target emits native cloud-init user-data (not Ubuntu Subiquity autoinstall)
    resolved_debian = resolve_profile(
        "ubuntu-server-base",
        profiles,
        mixins,
        overrides={"os_family": "debian"},
        defaults=node_kind_defaults("linux_host"),
    )
    debian_bundle = build_usb_bundle(brain, resolved_debian, req, ticket_ubuntu)
    assert debian_bundle.target_os == "debian"
    parsed_debian = yaml.safe_load(debian_bundle.files["user-data"])
    assert "autoinstall" not in parsed_debian
    assert parsed_debian["users"][0]["lock_passwd"] is True
    assert parsed_debian["ssh_pwauth"] is False
    assert any("blkid -L CIDATA" in str(cmd) for cmd in parsed_debian["runcmd"])

    # Loopback HTTP test hub URL skips openssl s_client TLS pin; remote HTTP and malformed hub URLs fail
    local_ticket = ticket_ubuntu.model_copy(update={"hub_url": "http://127.0.0.1:8780"})
    local_bundle = build_usb_bundle(brain, resolved_ubuntu, req, local_ticket)
    assert "openssl s_client" not in local_bundle.files["bootstrap/install.sh"]
    with pytest.raises(ValidationError):
        EnrollmentTicket(
            token_id="enr-12345678",
            node_id="brain-1",
            hub_url="http://192.168.2.2:8780",
            hub_cert_sha256=DUMMY_SHA,
            expires_at=9999999999.0,
            one_time_token="short-lived-bootstrap-token-value",
        )
    with pytest.raises(ValidationError):
        EnrollmentTicket(
            token_id="enr-12345678",
            node_id="brain-1",
            hub_url="ftp://invalid.local",
            hub_cert_sha256=DUMMY_SHA,
            expires_at=9999999999.0,
            one_time_token="short-lived-bootstrap-token-value",
        )

    # Raspbian host is refused for Ubuntu autoinstall bundle
    pihole_host = graph.node_map()["pihole-host"]
    resolved_pi = resolve_profile(
        "ubuntu-server-base",
        profiles,
        mixins,
        overrides={"os_family": "raspbian"},
        defaults=node_kind_defaults("linux_host"),
    )
    with pytest.raises(ValueError, match="raspbian"):
        build_usb_bundle(pihole_host, resolved_pi, req, ticket_ubuntu.model_copy(update={"node_id": "pihole-host"}))

    # TrueNAS SCALE blade bundle uses resolved.values (including mixin-nvme-cache -> nvme-fast!)
    blade = graph.node_map()["truenas-r1-c2"]
    resolved_blade = resolve_profile(
        "blade-truenas-scale",
        profiles,
        mixins,
        mixin_ids=["mixin-nvme-cache"],
        params={"row": 1, "col": 2, "mgmt_ip": "192.168.2.6"},
        defaults=node_kind_defaults("truenas_blade"),
    )
    ticket_blade = ticket_ubuntu.model_copy(update={"node_id": "truenas-r1-c2"})
    blade_bundle = build_usb_bundle(blade, resolved_blade, req, ticket_blade)
    assert blade_bundle.target_os == "truenas_scale"
    assert '"nvme-fast"' in blade_bundle.files["truenas-seed.json"]
    assert '"post_install_seed"' in blade_bundle.files["truenas-seed.json"]
    assert "/api/enroll" in blade_bundle.files["bootstrap/register-blade.sh"]
    assert "network.configuration.update" in blade_bundle.files["bootstrap/register-blade.sh"]
    assert "user.update" in blade_bundle.files["bootstrap/register-blade.sh"]

    # Injection regressions: dotfiles_repo_url command sub, multiline SSH key, bad hostname, unpinned version
    with pytest.raises(ValidationError):
        BundleRequest(
            ssh_authorized_keys=[DUMMY_PUBKEY],
            arcus_sha256=DUMMY_SHA,
            dotfiles_repo_url="https://example.com/x$(touch${IFS}/tmp/pwned)",
        )
    with pytest.raises(ValidationError):
        BundleRequest(ssh_authorized_keys=[f"{DUMMY_PUBKEY}\nbootcmd: [sh]"], arcus_sha256=DUMMY_SHA)
    with pytest.raises(ValidationError):
        BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_version="latest", arcus_sha256=DUMMY_SHA)
    with pytest.raises(ValidationError):
        LinuxHostConfig(hostname="vm1\nwrite_files: []", management_ip="192.168.2.70")
    with pytest.raises(ValidationError):
        LinuxHostConfig(hostname="vm1", management_ip="192.168.2.70", arcus_profile="x'$(touch /tmp/pwned)")

    # Secret scanner blocks private keys, passwords, WireGuard PrivateKey, and JSON secret keys
    fake_openssh_marker = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
    with pytest.raises(BundleSecurityError):
        scan_bundle_for_secrets({"leak.txt": f"{fake_openssh_marker}\nabc"})
    with pytest.raises(BundleSecurityError):
        scan_bundle_for_secrets({"wg0.conf": "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="})
    with pytest.raises(BundleSecurityError):
        scan_bundle_for_secrets({"creds.yml": "password: SuperSecret123"})
    with pytest.raises(BundleSecurityError):
        scan_bundle_for_secrets({"profile.resolved.json": '{"apiToken": "secret-token-leak"}'})
    # Non-JSON content in a .json file with no secret tokens does not crash the scanner
    scan_bundle_for_secrets({"note.json": "not-json-plain-text"})

    # Default Ubuntu bundle includes wireguard-tools + openssl + curl, pins TLS on curl, rejects ssh_user=root
    assert "wireguard-tools" in parsed_userdata["autoinstall"]["packages"]
    assert "openssl" in parsed_userdata["autoinstall"]["packages"]
    assert "--cacert" in install_sh and "--pinnedpubkey" in install_sh
    assert "getent passwd" in install_sh

    root_resolved = resolve_profile(
        "ubuntu-server-base",
        profiles,
        mixins,
        overrides={"ssh_user": "root"},
        defaults=node_kind_defaults("linux_host"),
    )
    with pytest.raises(ValueError, match="non-root admin ssh_user"):
        build_usb_bundle(brain, root_resolved, req, ticket_ubuntu)

    # Rejects apt CLI flag injection in packages, leading-hyphen hosts, and invalid ports
    bad_pkg_resolved = resolve_profile(
        "ubuntu-server-base",
        profiles,
        mixins,
        overrides={"packages": ["-oDPkg::Pre-Invoke::=id"]},
        defaults=node_kind_defaults("linux_host"),
    )
    with pytest.raises(ValueError, match="Debian package"):
        build_usb_bundle(brain, bad_pkg_resolved, req, ticket_ubuntu)
    for bad_hub in ("https://-evil.com", "https://fleet.home.arpa:0", "https://fleet.home.arpa:99999"):
        with pytest.raises(ValidationError):
            EnrollmentTicket(
                token_id="enr-12345678",
                node_id="brain-1",
                hub_url=bad_hub,
                hub_cert_sha256=DUMMY_SHA,
                expires_at=9999999999.0,
                one_time_token="short-lived-bootstrap-token-value",
            )
    with pytest.raises(ValidationError):
        BundleRequest(
            ssh_authorized_keys=[DUMMY_PUBKEY],
            arcus_sha256=DUMMY_SHA,
            dotfiles_repo_url="https://-evil.com/repo.git",
        )


def test_secret_scanner_blocks_url_credentials_and_prefixed_tokens() -> None:
    from homelab_fleet.domain.secrets import assert_no_inline_secrets, redact_sensitive

    for bad_obj in (
        {"secret_ref": "PlaintextMasterPassword123"},
        {"api_token_id": "MyPlaintextApiTokenValue!"},
        {"password_token_id": "Hunter2Plaintext!"},
        {"token_id": "NotValidLowercase!"},
        {"url": "https://:SuperSecretPass@192.168.2.50:8000"},
        {"db": "postgres://admin:SuperSecretPass@192.168.2.2:5432/db"},
        {"ssh": "ssh://root:SuperSecretPass@192.168.2.2"},
        {"ws": "wss://admin:SuperSecretPass@192.168.2.4/websocket"},
        {"redis": "redis://:SuperSecretPass@192.168.2.2:6379"},
        {"action": "badtool_sk-ant-1234567890abcdef1234567890"},
    ):
        with pytest.raises(ValueError):
            assert_no_inline_secrets(bad_obj)

    redacted_ref = redact_sensitive({"provider": "env", "ref": "sk-ant-1234567890abcdef1234567890"})
    assert redacted_ref == {"provider": "env", "ref": "[REDACTED]"}
    assert redact_sensitive("badtool_sk-ant-1234567890abcdef1234567890") == "[REDACTED]"
    assert redact_sensitive({"secret_ref": "PlaintextMasterPassword123"}) == {"secret_ref": "[REDACTED]"}
    assert redact_sensitive({"token_id": "Bad Secret!"}) == {"token_id": "[REDACTED]"}


def test_models_reject_inline_secrets_and_non_http_urls() -> None:
    from homelab_fleet.domain.topology import (
        AuthPolicyEdgeData,
        DnsRecordEdgeData,
        DockerStackConfig,
        HttpUpstreamEdgeData,
        RackDefinition,
        T3EnvironmentConfig,
        bounded_slug,
    )

    with pytest.raises(ValidationError):
        AppServiceConfig(host_node_id="workstation-1", port=8080, launch_url="javascript:alert(1)")
    with pytest.raises(ValidationError):
        TrueNasBladeConfig(hostname="truenas-r1-c1", management_ip="192.168.2.4", api_url="javascript:alert(1)")
    with pytest.raises(ValidationError):
        UniFiSwitchConfig(management_ip="192.168.2.20", controller_url="data:text/html,xss")
    with pytest.raises(ValidationError):
        FleetNode(
            id="bad-label",
            label="MyApp sk-ant-1234567890abcdef1234567890",
            config=AppServiceConfig(host_node_id="workstation-1", port=8080, launch_url="http://192.168.2.50:8080"),
        )
    with pytest.raises(ValidationError):
        AppServiceConfig(
            host_node_id="workstation-1",
            port=8080,
            launch_url="http://192.168.2.50:8080",
            health_path="/health?token=RealPlaintext123",
        )
    with pytest.raises(ValidationError):
        T3EnvironmentConfig(host_node_id="workstation-1", environment_label="password=Secret123")
    with pytest.raises(ValidationError):
        DockerStackConfig(
            host_node_id="brain-1", compose_project="p", compose_path="/opt/sk-ant-1234567890abcdef1234567890"
        )
    with pytest.raises(ValidationError):
        DnsRecordEdgeData(fqdn="sk-ant-1234567890abcdef1234567890.home.arpa")
    with pytest.raises(ValidationError):
        HttpUpstreamEdgeData(hostname="password=Secret123", upstream_port=8000)
    with pytest.raises(ValidationError):
        AuthPolicyEdgeData(domain_pattern="*.home.arpa", policy="bypass", justification="password=Secret123")
    with pytest.raises(ValidationError):
        RackDefinition(id="rack-bad", name="Rack sk-ant-1234567890abcdef1234567890")
    with pytest.raises(ValidationError):
        Draft(
            draft_id="bad-title",
            title="Secret sk-ant-1234567890abcdef1234567890",
            base_revision=1,
            created_at=1.0,
            graph=default_topology(),
        )
    assert len(bounded_slug("toggle-", "a" * 60, "-1700000000000")) <= 63
    assert len(bounded_slug("host-", "b" * 62)) <= 63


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

    # Decommissioned Authelia fails MISSING_AUTH_POLICY on live Caddy routes
    decomm_nodes = [
        n.model_copy(update={"lifecycle": "decommissioned"}) if n.id == "authelia-1" else n for n in base.nodes
    ]
    decomm_auth_plan = build_plan(
        base,
        Draft(
            draft_id="decomm-authelia",
            title="Decomm Authelia",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=decomm_nodes, edges=base.edges),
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

    # Cross-edge cycle (sillytavern --depends_on--> caddy-1 while caddy-1 --http_upstream--> sillytavern) blocked
    cross_cycle_edge = TopologyEdge(
        id="dep-silly-caddy",
        source_node="sillytavern-app",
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


def test_secret_scanner_blocks_cli_headers_webhooks_and_token_metadata_smuggling() -> None:
    fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0b21teSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    for secret_sample in (
        "[Peer]\nPresharedKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "Authorization: Basic dG9tbXk6aHVudGVyMnNlY3JldA==",
        "Authorization: Basic QURNSU46QURNSU4=",
        "Authorization: Basic QURNSU46QURNSU4",
        "Authorization: Bearer shorttok",
        "Basic YWRtaW46YWRtaW4=",
        "Basic YTpi",
        "ipmitool -I lanplus -H 192.168.2.5 -U ADMIN -P ADMIN power status",
        "mysql -u root -pSuperSecret123",
        "sshpass -p hunter2-ssh ssh root@192.168.2.10",
        "curl -u admin:hunter2-curl https://nas.lan",
        "wg set wg0 private-key /tmp/secretkey",
        "xoxb-1234567890-1234567890-abcdefghijklmnopqrstuvwx",
        "-----BEGIN PGP PRIVATE KEY BLOCK-----\nabc",
        "$2b$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234",
        "passphrase=my-disk-passphrase",
        "123456789:AAH_abcdefghijklmnopqrstuvwxyz123456",
        "https://192.168.2.50:8000/api?auth=SuperSecret123",
        fake_jwt,
        "https://hooks.slack.com/services/T00000001/B00000002/XXXXXXXXXXXXXXXXXXXXXXXX",
        "https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz1234",
        "https://192.168.2.50:8000#token=SuperSecret123456",
        "nopasswd=hunter2secret",
    ):
        with pytest.raises(ValueError, match="raw secret material"):
            assert_no_inline_secrets(secret_sample)
        assert redact_sensitive(secret_sample) == "[REDACTED]"

    for bad_key in (
        "preshared_key",
        "authorization",
        "psk",
        "cookie",
        "auth",
        "DB_PASS",
        "pwd",
        "user_pw",
        "wifi_pin",
        "snmp_community",
        "passphrase",
        "privkey",
    ):
        with pytest.raises(ValueError, match="inline secret"):
            assert_no_inline_secrets({bad_key: "raw-secret-value"})

    # Token-metadata fields reject lowercase secret patterns (PATs, API keys, service tokens)
    for meta_key in ("token_id", "enrollment_token_id", "approval_token_id"):
        for smuggled in (
            "ghp_1234567890abcdef1234567890",
            "sk-ant-api03-1234567890abcdef1234567890",
            "sk-proj-1234567890abcdef1234567890",
            "xai-1234567890abcdef1234567890",
            "op_service_account_1234567890abcdef",
        ):
            with pytest.raises(ValueError, match="opaque lowercase token identifier"):
                assert_no_inline_secrets({meta_key: smuggled})
            assert redact_sensitive({meta_key: smuggled}) == {meta_key: "[REDACTED]"}

    # Benign prose and non-secret keys (including gpu_passthrough, pinned, bypass, valid token_id) pass cleanly
    assert_no_inline_secrets(
        {
            "sudo": "ALL=(ALL) NOPASSWD:ALL",
            "note": "Basic documentation for homelab setup",
            "author": "operator",
            "auth_required": True,
            "gpu_passthrough": True,
            "bypass": False,
            "pinned": True,
            "token_id": "enr-12345678",
        }
    )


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


def test_seed_canvas_positions_never_overlap_and_edges_flow_left_to_right() -> None:
    base = default_topology()
    node_map = base.node_map()
    card_w, card_h = 208.0, 160.0
    for node in base.nodes:
        assert node.canvas_pos is not None, f"{node.id} missing canvas_pos"
    for idx, left in enumerate(base.nodes):
        assert left.canvas_pos is not None
        for right in base.nodes[idx + 1 :]:
            assert right.canvas_pos is not None
            x_overlap = abs(left.canvas_pos.x - right.canvas_pos.x) < card_w
            y_overlap = abs(left.canvas_pos.y - right.canvas_pos.y) < card_h
            assert not (x_overlap and y_overlap), f"canvas cards overlap: {left.id} and {right.id}"
    for edge in base.edges:
        src = node_map[edge.source_node]
        dst = node_map[edge.target_node]
        assert src.canvas_pos is not None and dst.canvas_pos is not None
        assert src.canvas_pos.x < dst.canvas_pos.x, f"seed edge {edge.id} is not left-to-right"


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
        id="http-dup-tavern",
        source_node="caddy-1",
        source_socket="upstreams",
        target_node="comfyui-app",
        target_socket="http-in",
        data=HttpUpstreamEdgeData(hostname="tavern.home.arpa", upstream_port=8188, auth_required=True),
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


def test_usb_tls_pin_snippet_enforces_ca_chain_verification_live(tmp_path: pytest.TempPathFactory) -> None:
    """Execute generated _tls_pin_snippet against real TLS servers: CA pin must reject spoofed self-signed leaves."""
    import hashlib
    import http.server
    import ssl
    import subprocess
    import threading
    from pathlib import Path

    from homelab_fleet.domain.provisioning import _tls_pin_snippet

    work = Path(str(tmp_path))
    # Generate internal CA, valid hub leaf signed by CA, and attacker self-signed leaf
    ext_cfg = work / "san.cnf"
    ext_cfg.write_text("subjectAltName=IP:127.0.0.1\n", encoding="utf-8")
    # Generate internal Root CA -> Intermediate CA (Caddy `tls internal` / ACME chain) + attacker CA
    ca_ext = work / "ca.cnf"
    ca_ext.write_text("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n", encoding="utf-8")
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(work / "ca.key"),
            "-out",
            str(work / "ca.crt"),
            "-days",
            "1",
            "-subj",
            "/CN=Homelab-Test-Root-CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(work / "inter.key"),
            "-out",
            str(work / "inter.csr"),
            "-subj",
            "/CN=Homelab-Test-Intermediate-CA",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(work / "inter.csr"),
            "-CA",
            str(work / "ca.crt"),
            "-CAkey",
            str(work / "ca.key"),
            "-CAcreateserial",
            "-out",
            str(work / "inter.crt"),
            "-days",
            "1",
            "-extfile",
            str(ca_ext),
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(work / "inter-leaf.key"),
            "-out",
            str(work / "inter-leaf.csr"),
            "-subj",
            "/CN=127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(work / "inter-leaf.csr"),
            "-CA",
            str(work / "inter.crt"),
            "-CAkey",
            str(work / "inter.key"),
            "-CAcreateserial",
            "-out",
            str(work / "inter-leaf.crt"),
            "-days",
            "1",
            "-extfile",
            str(ext_cfg),
        ],
        check=True,
        capture_output=True,
    )
    # Attacker CA (injected via SSL_CERT_FILE / SSL_CERT_DIR to simulate a rogue system-store CA)
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(work / "sys-ca.key"),
            "-out",
            str(work / "sys-ca.crt"),
            "-days",
            "1",
            "-subj",
            "/CN=Simulated-System-Store-CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(work / "sys-leaf.key"),
            "-out",
            str(work / "sys-leaf.csr"),
            "-subj",
            "/CN=127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(work / "sys-leaf.csr"),
            "-CA",
            str(work / "sys-ca.crt"),
            "-CAkey",
            str(work / "sys-ca.key"),
            "-CAcreateserial",
            "-out",
            str(work / "sys-leaf.crt"),
            "-days",
            "1",
            "-extfile",
            str(ext_cfg),
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(work / "hub.key"),
            "-out",
            str(work / "hub.csr"),
            "-subj",
            "/CN=127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(work / "hub.csr"),
            "-CA",
            str(work / "ca.crt"),
            "-CAkey",
            str(work / "ca.key"),
            "-CAcreateserial",
            "-out",
            str(work / "hub.crt"),
            "-days",
            "1",
            "-extfile",
            str(ext_cfg),
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(work / "evil.key"),
            "-out",
            str(work / "evil.crt"),
            "-days",
            "1",
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )

    hub_chain = work / "hub-chain.pem"
    hub_chain.write_text(
        (work / "hub.crt").read_text(encoding="utf-8") + (work / "ca.crt").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    evil_chain = work / "evil-chain.pem"
    evil_chain.write_text(
        (work / "evil.crt").read_text(encoding="utf-8") + (work / "ca.crt").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    caddy_inter_chain = work / "caddy-inter-chain.pem"
    caddy_inter_chain.write_text(
        (work / "inter-leaf.crt").read_text(encoding="utf-8") + (work / "inter.crt").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    sys_spoof_chain = work / "sys-spoof-chain.pem"
    sys_spoof_chain.write_text(
        (work / "sys-leaf.crt").read_text(encoding="utf-8") + (work / "ca.crt").read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    ca_der = subprocess.run(
        ["openssl", "x509", "-in", str(work / "ca.crt"), "-outform", "DER"], check=True, capture_output=True
    ).stdout
    ca_sha = hashlib.sha256(ca_der).hexdigest()
    inter_der = subprocess.run(
        ["openssl", "x509", "-in", str(work / "inter.crt"), "-outform", "DER"], check=True, capture_output=True
    ).stdout
    inter_sha = hashlib.sha256(inter_der).hexdigest()
    inter_pub = subprocess.run(
        ["openssl", "x509", "-in", str(work / "inter.crt"), "-pubkey", "-noout"], check=True, capture_output=True
    ).stdout
    inter_spki_der = subprocess.run(
        ["openssl", "pkey", "-pubin", "-outform", "DER"], input=inter_pub, check=True, capture_output=True
    ).stdout
    inter_spki_sha = hashlib.sha256(inter_spki_der).hexdigest()
    hub_pub = subprocess.run(
        ["openssl", "x509", "-in", str(work / "hub.crt"), "-pubkey", "-noout"], check=True, capture_output=True
    ).stdout
    hub_spki_der = subprocess.run(
        ["openssl", "pkey", "-pubin", "-outform", "DER"], input=hub_pub, check=True, capture_output=True
    ).stdout
    hub_spki_sha = hashlib.sha256(hub_spki_der).hexdigest()

    fake_sys_capath = work / "sys-capath"
    fake_sys_capath.mkdir()
    sys_hash = subprocess.run(
        ["openssl", "x509", "-hash", "-noout", "-in", str(work / "sys-ca.crt")],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    (fake_sys_capath / f"{sys_hash}.0").write_text((work / "sys-ca.crt").read_text(encoding="utf-8"), encoding="utf-8")

    class _OkHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = b"ENROLL_OK"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            del format, args

    def _run_probe(
        chain_file: Path,
        key_file: Path,
        pin_sha: str,
        *,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        import os

        httpd = http.server.HTTPServer(("127.0.0.1", 0), _OkHandler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(chain_file), keyfile=str(key_file))
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"https://127.0.0.1:{port}"
            snippet = _tls_pin_snippet(url, pin_sha)
            script = (
                "set -euo pipefail\n"
                "TLS_DIR=$(mktemp -d)\n"
                "trap 'rm -rf \"$TLS_DIR\"' EXIT\n"
                f"{snippet}"
                f'curl -fsSL "${{CURL_TLS_ARGS[@]}}" "{url}/api/enroll"\n'
            )
            env = {**os.environ, **(extra_env or {})}
            return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=15, env=env)
        finally:
            httpd.shutdown()
            httpd.server_close()

    # 1. Attacker self-signed leaf + real CA MUST be rejected under CA pin (never sends curl!)
    evil_res = _run_probe(evil_chain, work / "evil.key", ca_sha)
    assert evil_res.returncode != 0
    assert "ENROLL_OK" not in evil_res.stdout

    # 2. Attacker leaf signed by a system-trusted CA (SSL_CERT_FILE/SSL_CERT_DIR) + real CA MUST be rejected!
    sys_spoof_res = _run_probe(
        sys_spoof_chain,
        work / "sys-leaf.key",
        ca_sha,
        extra_env={"SSL_CERT_FILE": str(work / "sys-ca.crt"), "SSL_CERT_DIR": str(fake_sys_capath)},
    )
    assert sys_spoof_res.returncode != 0
    assert "ENROLL_OK" not in sys_spoof_res.stdout

    # 3. Valid hub leaf signed by pinned root CA MUST succeed (survives Caddy leaf renewal)
    ca_ok = _run_probe(hub_chain, work / "hub.key", ca_sha)
    assert ca_ok.returncode == 0, ca_ok.stderr
    assert "ENROLL_OK" in ca_ok.stdout

    # 4. Caddy `tls internal` / ACME [leaf, intermediate] chain pinned by intermediate cert OR SPKI MUST succeed!
    inter_cert_ok = _run_probe(caddy_inter_chain, work / "inter-leaf.key", inter_sha)
    assert inter_cert_ok.returncode == 0, inter_cert_ok.stderr
    assert "ENROLL_OK" in inter_cert_ok.stdout

    inter_spki_ok = _run_probe(caddy_inter_chain, work / "inter-leaf.key", inter_spki_sha)
    assert inter_spki_ok.returncode == 0, inter_spki_ok.stderr
    assert "ENROLL_OK" in inter_spki_ok.stdout

    # 5. Valid hub leaf under direct leaf SPKI pin MUST succeed
    spki_ok = _run_probe(hub_chain, work / "hub.key", hub_spki_sha)
    assert spki_ok.returncode == 0, spki_ok.stderr
    assert "ENROLL_OK" in spki_ok.stdout

    # 6. Reissued leaf with a brand-new keypair signed by intermediate CA succeeds under intermediate pin
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(work / "reissued.key"),
            "-out",
            str(work / "reissued.csr"),
            "-subj",
            "/CN=127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(work / "reissued.csr"),
            "-CA",
            str(work / "inter.crt"),
            "-CAkey",
            str(work / "inter.key"),
            "-CAcreateserial",
            "-out",
            str(work / "reissued.crt"),
            "-days",
            "1",
            "-extfile",
            str(ext_cfg),
        ],
        check=True,
        capture_output=True,
    )
    reissued_chain = work / "reissued-chain.pem"
    reissued_chain.write_text(
        (work / "reissued.crt").read_text(encoding="utf-8") + (work / "inter.crt").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    reissued_inter_ok = _run_probe(reissued_chain, work / "reissued.key", inter_spki_sha)
    assert reissued_inter_ok.returncode == 0, reissued_inter_ok.stderr
    assert "ENROLL_OK" in reissued_inter_ok.stdout
    # Old leaf SPKI pin MUST reject the reissued new-key leaf
    old_leaf_pub = subprocess.run(
        ["openssl", "x509", "-in", str(work / "inter-leaf.crt"), "-pubkey", "-noout"],
        check=True,
        capture_output=True,
    ).stdout
    old_leaf_spki_sha = hashlib.sha256(
        subprocess.run(
            ["openssl", "pkey", "-pubin", "-outform", "DER"], input=old_leaf_pub, check=True, capture_output=True
        ).stdout
    ).hexdigest()
    reissued_old_leaf = _run_probe(reissued_chain, work / "reissued.key", old_leaf_spki_sha)
    assert reissued_old_leaf.returncode != 0
    assert "ENROLL_OK" not in reissued_old_leaf.stdout


def test_secret_scanner_blocks_phc_hashes_truenas_keys_and_raw_wg_private_keys() -> None:
    from homelab_fleet.domain.secrets import assert_no_inline_secrets, find_secret_violation, redact_sensitive

    raw_wg_priv = "yAnz5Rg+l3xK9mN2pQ8rS4tU6vW0xY1zA2bC3dE4fG0="
    secret_samples = [
        "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG",
        "$scrypt$ln=16384,r=8,p=1$c29tZXNhbHQ$hashvalue123456",
        "pbkdf2_sha256$260000$somesalt$hashedoutputvalue123456",
        "1-" + "AbCdEf0123456789" * 4,
        "smbclient //192.168.2.4/tank -U operator%SuperSecret99",
        "pihole setpassword SuperSecret99",
        "pihole -a -p SuperSecret99",
    ]
    for sample in secret_samples:
        assert find_secret_violation(sample) is not None, f"missed secret sample: {sample}"
        assert redact_sensitive(sample) == "[REDACTED]"

    with pytest.raises(ValueError, match="raw cryptographic key material"):
        assert_no_inline_secrets({"wg": {"key": raw_wg_priv}}, "hardware")
    assert redact_sensitive({"wg": {"key": raw_wg_priv}}) == {"wg": {"key": "[REDACTED]"}}
    # Public keys remain permitted
    assert_no_inline_secrets({"wireguard_public_key": raw_wg_priv, "ssh_authorized_keys": [DUMMY_PUBKEY]}, "enroll")


def test_usb_bundle_sanitizes_hardware_allowlist_and_validates_zfs_pools() -> None:
    base = default_topology()
    blade = base.node_map()["truenas-r1-c2"]
    resolved_blade = resolve_profile(
        "blade-truenas-scale",
        default_profiles(),
        default_mixins(),
        overrides={
            "hardware": {
                "fan_policy": "balanced",
                "nics": [{"id": "sfp0", "speed_mbps": 10000, "extra_field": "drop-me"}],
                "unlisted_section": {"note": "should-be-stripped"},
            },
            "slog_device": "/dev/nvme0n1",
        },
        params={"row": 1, "col": 2, "mgmt_ip": "192.168.2.6"},
        defaults=node_kind_defaults("truenas_blade"),
    )
    blade_bundle = build_usb_bundle(
        blade,
        resolved_blade,
        BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
        EnrollmentTicket(
            token_id="enr-blade-r8",
            node_id="truenas-r1-c2",
            hub_url="https://192.168.2.2:8443",
            hub_cert_sha256=DUMMY_SHA,
            expires_at=9999999999.0,
            one_time_token="short-lived-bootstrap-token-value",
        ),
    )
    assert "unlisted_section" not in blade_bundle.files["profile.resolved.json"]
    assert "extra_field" not in blade_bundle.files["profile.resolved.json"]
    assert "unlisted_section" not in blade_bundle.files["truenas-seed.json"]
    assert "extra_field" not in blade_bundle.files["truenas-seed.json"]
    assert '"fan_policy": "balanced"' in blade_bundle.files["truenas-seed.json"]

    # Invalid ZFS pool name rejected cleanly
    bad_pool_resolved = resolve_profile(
        "blade-truenas-scale",
        default_profiles(),
        default_mixins(),
        overrides={"zfs_pools": ["tank; rm -rf /"]},
        params={"row": 1, "col": 2, "mgmt_ip": "192.168.2.6"},
        defaults=node_kind_defaults("truenas_blade"),
    )
    with pytest.raises(ValueError, match="invalid ZFS pool name"):
        build_usb_bundle(
            blade,
            bad_pool_resolved,
            BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
            EnrollmentTicket(
                token_id="enr-blade-bad",
                node_id="truenas-r1-c2",
                hub_url="https://192.168.2.2:8443",
                hub_cert_sha256=DUMMY_SHA,
                expires_at=9999999999.0,
                one_time_token="short-lived-bootstrap-token-value",
            ),
        )


def test_http_upstream_normalizes_trailing_dots_and_blocks_duplicate_hostnames() -> None:
    base = default_topology()
    edge_dot = HttpUpstreamEdgeData(hostname="Tavern.Home.Arpa.", upstream_port=8000)
    assert edge_dot.hostname == "tavern.home.arpa"
    with pytest.raises(ValueError, match="RFC 1123"):
        HttpUpstreamEdgeData(hostname="bad host/name", upstream_port=8000)

    dup_dot_edge = TopologyEdge(
        id="http-dup-dot",
        source_node="caddy-1",
        source_socket="upstreams",
        target_node="comfyui-app",
        target_socket="http-in",
        data=HttpUpstreamEdgeData(hostname="tavern.home.arpa.", upstream_port=8188),
    )
    dup_plan = build_plan(
        base,
        Draft(
            draft_id="dup-dot",
            title="Duplicate trailing-dot hostname",
            base_revision=base.revision,
            source="ui",
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=base.nodes, edges=[*base.edges, dup_dot_edge]),
        ),
    )
    assert any(d.code == "DUPLICATE_HTTP_HOSTNAME" for d in dup_plan.diagnostics)


def test_cidata_mount_script_unescapes_proc_mounts_octal_sequences(tmp_path: pytest.TempPathFactory) -> None:
    import subprocess
    from pathlib import Path

    from homelab_fleet.domain.provisioning import _cidata_copy_script

    work = Path(str(tmp_path))
    fake_mounts = work / "mounts"
    fake_mounts.write_text("/dev/sdb1 /mnt/ci\\040data\\011tab\\134dir vfat ro 0 0\n", encoding="utf-8")
    script = _cidata_copy_script("/target")
    assert "\\040" in script and "\\011" in script and "\\134" in script
    # Execute the exact awk extraction from `_cidata_copy_script` against `fake_mounts`
    start = script.index("awk -v d=")
    end = script.index(" /proc/mounts", start)
    awk_cmd = f"REAL_DEV=/dev/sdb1; {script[start:end]} {fake_mounts}"
    awk_out = subprocess.run(
        ["/bin/sh", "-c", awk_cmd],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    assert awk_out == "/mnt/ci data\ttab\\dirX"
    assert awk_out.removesuffix("X") == "/mnt/ci data\ttab\\dir"


def test_secret_scanner_checks_profile_text_yescrypt_wg_keys_and_ssh_comments() -> None:
    from homelab_fleet.domain.secrets import assert_no_inline_secrets, find_secret_violation, redact_sensitive
    from homelab_fleet.domain.topology import SecretRef

    raw_wg_priv = "yAnz5Rg+l3xK9mN2pQ8rS4tU6vW0xY1zA2bC3dE4fG0="
    yescrypt = "$y$j9T$AbCdEfGhIjKlMnOpQrStUv$1234567890abcdefghijklmnopqrstuvwxYZ0123456"
    md5crypt = "$1$salt1234$abcdefghijklmnopqrstuv"

    # Profile & mixin title/description reject raw secrets
    with pytest.raises(ValueError, match="raw secret material"):
        NodeProfile(
            id="bad-prof",
            title="Profile",
            node_kind="linux_host",
            description="PAT ghp_1234567890abcdefghijklmnop",
        )
    with pytest.raises(ValueError, match="raw secret material"):
        HardwareMixin(
            id="bad-mixin",
            title="ghp_1234567890abcdefghijklmnop",
            applies_to=["linux_host"],
        )
    with pytest.raises(ValueError, match="raw secret material"):
        HardwareMixin(
            id="bad-mixin-desc",
            title="Clean",
            applies_to=["linux_host"],
            description=f"[Interface]\nPrivateKey = {raw_wg_priv}",
        )

    # Yescrypt, md5-crypt, standalone WG key (even under non-`key` field or SecretRef.ref), and SSH comments
    for sample in (yescrypt, md5crypt, raw_wg_priv):
        assert find_secret_violation(sample) is not None, f"missed {sample}"
        assert redact_sensitive(sample) == "[REDACTED]"

    with pytest.raises(ValueError, match="raw-base64-key"):
        assert_no_inline_secrets({"wireguard": {"private": raw_wg_priv}}, "profile.values")
    with pytest.raises(ValueError, match="never raw secret material"):
        SecretRef(provider="env", ref=raw_wg_priv)
    with pytest.raises(ValueError, match="password-hash"):
        BundleRequest(
            ssh_authorized_keys=[f"{DUMMY_PUBKEY} {yescrypt}"],
            arcus_sha256=DUMMY_SHA,
        )
    with pytest.raises(ValueError, match="raw-base64-key"):
        BundleRequest(
            ssh_authorized_keys=[f"{DUMMY_PUBKEY} {raw_wg_priv}"],
            arcus_sha256=DUMMY_SHA,
        )
    # Public key fields remain permitted
    assert_no_inline_secrets({"wireguard_public_key": raw_wg_priv}, "enroll")
    assert redact_sensitive({"wireguard_public_key": raw_wg_priv}) == {"wireguard_public_key": raw_wg_priv}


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


def test_hub_url_and_dns_fqdn_canonicalize_case_and_trailing_dots() -> None:
    from homelab_fleet.domain.provisioning import validate_hub_url

    assert validate_hub_url("HTTPS://Fleet.Home.Arpa/") == "https://fleet.home.arpa"
    assert validate_hub_url("HTTP://127.0.0.1:8780/") == "http://127.0.0.1:8780"
    assert DnsRecordEdgeData(fqdn="App.Home.Arpa.").fqdn == "app.home.arpa"
    with pytest.raises(ValueError, match="RFC 1123"):
        DnsRecordEdgeData(fqdn="bad fqdn/slash")


def test_secret_scanner_blocks_secret_dict_keys_cli_flags_and_fullwidth_unicode() -> None:
    from pydantic import JsonValue

    from homelab_fleet.domain.secrets import (
        assert_no_inline_secrets,
        find_secret_violation,
        redact_sensitive,
        scrub_secrets_in_text,
    )

    raw_wg_priv = "yAnz5Rg+l3xK9mN2pQ8rS4tU6vW0xY1zA2bC3dE4fG0="
    truenas_key = "1-" + "Ab3Cd4Ef5Gh6Ij7K" * 4
    yescrypt = "$y$j9T$AbCdEfGhIjKlMnOpQrStUv$1234567890abcdefghijklmnopqrstuvwxYZ0123456"
    age_key = "AGE-SECRET-KEY-1" + "Q" * 58

    # Secret-bearing dict keys (even with null values or nested inside lists) rejected & redacted
    key_payloads: tuple[JsonValue, ...] = (
        {raw_wg_priv: True},
        {truenas_key: 1},
        {yescrypt: "x"},
        {"password=hunter2": None},
        {"hardware": {"nics": [{"id": "sfp0", raw_wg_priv: 1}]}},
    )
    for payload in key_payloads:
        with pytest.raises(ValueError, match="raw secret material"):
            assert_no_inline_secrets(payload, "overrides")
        redacted = redact_sensitive(payload)
        assert raw_wg_priv not in str(redacted)
        assert truenas_key not in str(redacted)
        assert yescrypt not in str(redacted)
        assert "hunter2" not in str(redacted)

    # Hyphen-prefixed tokens, expanded CLI flags, AGE keys, JSON-escaped, and fullwidth Unicode NFKC
    for sample in (
        "lab-sk-ant-1234567890abcdef",
        "proj-ghp_1234567890abcdefghijklmnop",
        "ipmitool -I lanplus -H 192.168.2.5 -U ADMIN -PADMIN power status",
        "redis-cli -h 127.0.0.1 -a hunter2 ping",
        "docker login -u operator -p hunter2 ghcr.io",
        "htpasswd -nb admin hunter2",
        "echo 'admin:hunter2' | chpasswd",
        "snmpwalk -v2c -c s3cretcomm 192.168.2.20",
        age_key,
        '{\\"password\\": \\"hunter2\\"}',
        "\uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44=hunter2",
    ):
        assert find_secret_violation(sample) is not None, f"missed secret sample: {sample}"

    scrubbed = scrub_secrets_in_text(f"err: key lab-sk-ant-1234567890abcdef and {raw_wg_priv}")
    assert "sk-ant-" not in scrubbed and raw_wg_priv not in scrubbed and "[REDACTED]" in scrubbed


def test_typed_node_config_precedence_in_planner_and_debian_usb_bundles() -> None:
    import json

    from homelab_fleet.domain.provisioning import _cidata_copy_script
    from homelab_fleet.domain.topology import AuthPolicyEdgeData

    base = default_topology()
    vm_bad = FleetNode(
        id="vm-worker-1",
        label="Worker VM",
        lifecycle="planned",
        profile_id="ubuntu-server-base",
        config=LinuxHostConfig(
            hostname="vm-worker-1",
            os_family="debian",
            management_ip="192.168.2.61",
            ssh_user="root",
            host_node_id="truenas-r1-c1",
        ),
    )
    vm_plan = build_plan(
        base,
        Draft(
            draft_id="vm-mismatch",
            title="Mismatched VM config",
            base_revision=base.revision,
            source="ui",
            created_at=1.0,
            graph=TopologyGraph(racks=base.racks, nodes=[*base.nodes, vm_bad], edges=base.edges),
        ),
        profiles=default_profiles(),
        mixins=default_mixins(),
    )
    assert vm_plan.blocked is True
    mismatch_msgs = [d.message for d in vm_plan.diagnostics if d.code == "PROFILE_CONFIG_MISMATCH"]
    assert any("os_family" in m for m in mismatch_msgs)
    assert any("ssh_user" in m for m in mismatch_msgs)

    resolved_base_ubuntu = resolve_profile(
        "ubuntu-server-base",
        default_profiles(),
        default_mixins(),
        defaults=node_kind_defaults("linux_host"),
    )
    req = BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA)
    ticket_vm = EnrollmentTicket(
        token_id="enr-vm-r10",
        node_id="vm-worker-1",
        hub_url="https://192.168.2.2:8443",
        hub_cert_sha256=DUMMY_SHA,
        expires_at=9999999999.0,
        one_time_token="short-lived-bootstrap-token-value",
    )
    with pytest.raises(ValueError, match="non-root"):
        build_usb_bundle(vm_bad, resolved_base_ubuntu, req, ticket_vm)

    vm_debian = vm_bad.model_copy(update={"config": vm_bad.config.model_copy(update={"ssh_user": "debian"})})
    deb_bundle = build_usb_bundle(vm_debian, resolved_base_ubuntu, req, ticket_vm)
    assert deb_bundle.target_os == "debian"
    assert "autoinstall:" not in deb_bundle.files["user-data"]
    assert "SSH_USER=debian" in deb_bundle.files["bootstrap/install.sh"]
    resolved_json = json.loads(deb_bundle.files["profile.resolved.json"])
    assert resolved_json["values"]["os_family"] == "debian"
    assert resolved_json["values"]["ssh_user"] == "debian"
    assert any(p["path"] == "os_family" and p["source_id"] == "node.config" for p in resolved_json["provenance"])

    assert AuthPolicyEdgeData(domain_pattern="vault.home.arpa.").domain_pattern == "vault.home.arpa"
    assert "\\012" in _cidata_copy_script("/target")


def test_secret_scanner_blocks_unicode_zwsp_keys_and_provider_tokens() -> None:
    from pydantic import JsonValue

    from homelab_fleet.domain.secrets import (
        assert_no_inline_secrets,
        find_secret_violation,
        redact_sensitive,
        scrub_secrets_in_text,
    )

    ts_key = "tskey-auth-kQ9xYz1CNTRL-AbCdEfGhIjKlMnOpQrSt"
    fullwidth_pw = "\uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44"
    fullwidth_tok = "\uff41\uff50\uff49_\uff54\uff4f\uff4b\uff45\uff4e"
    zwsp_pw = "pass\u200bword"

    bad_dicts: tuple[JsonValue, ...] = (
        {fullwidth_pw: "hunter2"},
        {fullwidth_tok: "abc123def456ghi"},
        {zwsp_pw: "hunter2"},
        {"auth_key": "abcdef0123456789"},
        {"tailscale_authkey": ts_key},
        {"note": ts_key},
        {"passcode": "948271"},
        {"totp_seed": "JBSWY3DPEHPK3PXP"},
        {"recovery_codes": "AAAA-BBBB-CCCC"},
        {"wifi_key": "MyHomeWifiPass"},
    )
    for payload in bad_dicts:
        with pytest.raises(ValueError):
            assert_no_inline_secrets(payload, "overrides")
        redacted = redact_sensitive(payload)
        assert "hunter2" not in str(redacted)
        assert ts_key not in str(redacted)
        assert "abcdef0123456789" not in str(redacted)

    for sample in (
        ts_key,
        "sk_live_1234567890abcdef1234",
        "glpat-1234567890abcdefghij",
        "hf_abcdefghijklmnopqrstuvwxyz1234",
        "https://host/login?password%3Dhunter2",
        "POSTGRES_PASSWORD hunter2",
        f"{zwsp_pw}=hunter2",
    ):
        assert find_secret_violation(sample) is not None, f"missed secret sample: {sample!r}"

    scrubbed = scrub_secrets_in_text(f"bad psk=TopSecretPsk cookie=sess123 {fullwidth_pw}=hunter2 {ts_key}")
    assert "TopSecretPsk" not in scrubbed
    assert "sess123" not in scrubbed
    assert "hunter2" not in scrubbed
    assert ts_key not in scrubbed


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


def test_secret_scanner_blocks_short_query_keys_confusables_and_pem_bodies() -> None:
    from pydantic import JsonValue

    from homelab_fleet.domain.secrets import (
        assert_no_inline_secrets,
        find_secret_violation,
        redact_sensitive,
        scrub_secrets_in_text,
    )

    for sample in (
        "https://nas.lan/api?user=admin&pass=hunter2",
        "https://router.lan/login?pin=4829",
        "user=admin pass=hunter2",
        "operator pin=4815162342",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey operator pass=Secret99",
        "user:MyPass99@db.home.arpa:5432",
        "g\u0301hp_1234567890abcdefghijklmnop",
    ):
        assert find_secret_violation(sample) is not None, f"missed secret sample: {sample!r}"
        scrubbed = scrub_secrets_in_text(sample)
        assert "hunter2" not in scrubbed and "4829" not in scrubbed and "4815162342" not in scrubbed
        assert "Secret99" not in scrubbed and "MyPass99" not in scrubbed

    # Non-secret words containing short-key substrings MUST NOT trigger false positives
    for safe in (
        "https://vault.home.arpa/?policy=bypass&compass=north&alpine=3",
        "operator@box",
    ):
        assert find_secret_violation(safe) is None, f"false positive on {safe!r}"

    raw_wg = "A" * 43 + "="
    bad_dicts: tuple[JsonValue, ...] = (
        {"passw\u043erd": "hunter2"},
        {"bot_tokens": ["x"]},
        {"pincode": "1234"},
        {"mfa_seed": "SEED"},
        {"luks_key": "LUKS"},
        {"mot_de_passe": "secret"},
        {"public_key": [raw_wg]},
    )
    for payload in bad_dicts:
        with pytest.raises(ValueError):
            assert_no_inline_secrets(payload, "overrides")
        assert "hunter2" not in str(redact_sensitive(payload))

    pem_tag = "PRIVATE KEY"
    pem = (
        f"-----BEGIN {pem_tag}-----\n"
        "MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA\n"
        "SUPERSECRETBODYLINE1234567890ABCDEF\n"
        f"-----END {pem_tag}-----"
    )
    scrubbed_pem = scrub_secrets_in_text(f"err: {pem}")
    assert "SUPERSECRETBODYLINE" not in scrubbed_pem and "[REDACTED]" in scrubbed_pem


def test_profile_kind_mismatch_and_node_kind_swap_escalate_safely() -> None:
    from homelab_fleet.domain.provisioning import _cidata_copy_script

    base = default_topology()
    blade = base.node_map()["truenas-r1-c1"]
    bad_profile_blade = blade.model_copy(update={"profile_id": "ubuntu-server-base"})
    with pytest.raises(ProfileError, match="incompatible with node kind"):
        resolve_profile(
            "ubuntu-server-base",
            default_profiles(),
            default_mixins(),
            expected_kind="truenas_blade",
        )
    bad_prof_plan = build_plan(
        base,
        Draft(
            draft_id="blade-linux-prof",
            title="Incompatible profile kind",
            base_revision=base.revision,
            source="ui",
            created_at=1.0,
            graph=TopologyGraph(
                racks=base.racks,
                nodes=[bad_profile_blade if n.id == "truenas-r1-c1" else n for n in base.nodes],
                edges=base.edges,
            ),
        ),
        profiles=default_profiles(),
        mixins=default_mixins(),
    )
    assert bad_prof_plan.blocked is True
    assert any(d.code == "PROFILE_RESOLUTION_ERROR" for d in bad_prof_plan.diagnostics)

    # Swapping a node's kind under the same ID (truenas_blade -> linux_host) MUST classify >= high
    swapped_node = FleetNode(
        id="truenas-r1-c1",
        label="Swapped Blade",
        lifecycle="live",
        profile_id="ubuntu-server-base",
        config=LinuxHostConfig(
            hostname="truenas-r1-c1",
            os_family="ubuntu",
            management_ip="192.168.2.4",
            ssh_user="operator",
        ),
    )
    swap_plan = build_plan(
        base,
        Draft(
            draft_id="swap-kind",
            title="Swap kind",
            base_revision=base.revision,
            source="ui",
            created_at=1.0,
            graph=TopologyGraph(
                racks=base.racks,
                nodes=[swapped_node if n.id == "truenas-r1-c1" else n for n in base.nodes],
                edges=base.edges,
            ),
        ),
        profiles=default_profiles(),
        mixins=default_mixins(),
    )
    assert swap_plan.highest_risk in {"high", "control_plane_critical"}

    # CIDATA mount path preserves trailing newline via sentinel X stripping
    assert 'printf "%sX", p' in _cidata_copy_script("/target")
    assert "${EXISTING_MNT%X}" in _cidata_copy_script("/target")

    # build_usb_bundle directly rejects a ResolvedProfile whose node_kind mismatches node.kind
    resolved_linux = resolve_profile(
        "ubuntu-server-base",
        default_profiles(),
        default_mixins(),
        defaults=node_kind_defaults("linux_host"),
    )
    with pytest.raises(ValueError, match="incompatible with node"):
        build_usb_bundle(
            blade,
            resolved_linux,
            BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
            EnrollmentTicket(
                token_id="enr-mismatch-kind",
                node_id=blade.id,
                hub_url="https://192.168.2.2:8443",
                hub_cert_sha256=DUMMY_SHA,
                expires_at=9999999999.0,
                one_time_token="short-lived-bootstrap-token-value",
            ),
        )


def test_secret_scrubber_handles_escaped_sequences_and_confusable_keys() -> None:
    from pydantic import JsonValue

    from homelab_fleet.domain.secrets import scrub_secrets_in_text

    ant_key = "sk-ant-api03-Zq9Xw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0Fe"
    ghp_tok = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    ghp_zwsp_repr = "ghp_\\u200bA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"

    for leaky_text in (
        f"input_value='\\t{ant_key}'",
        f"input_value='\\n{ghp_tok}'",
        f"input_value='{ghp_zwsp_repr}'",
        f"input_value='ghp_\\U0000200b{ghp_tok[4:]}'",
        f"input_value='ghp_\u200b{ghp_tok[4:]}'",
        f"input_value='\\x09{ant_key}'",
        "url: ?pass=hunter2\\n",
    ):
        scrubbed = scrub_secrets_in_text(leaky_text)
        assert "Zq9Xw8Vu7Ts6" not in scrubbed
        assert "A1b2C3d4E5f6" not in scrubbed
        assert "hunter2" not in scrubbed
        assert "[REDACTED]" in scrubbed

    # Non-secret shadow cases stay untouched
    assert scrub_secrets_in_text("") == ""
    assert scrub_secrets_in_text("Basic not-b64!!") == "Basic not-b64!!"
    assert "NOPASSWD: ALL" in scrub_secrets_in_text("ALL=(ALL) NOPASSWD: ALL")
    ssh_line = f"ssh-ed25519 {'A' * 43}= operator@box"
    assert scrub_secrets_in_text(ssh_line) == ssh_line

    confusable_dict: dict[str, JsonValue] = {"passwor\u0501": "hunter2"}
    with pytest.raises(ValueError):
        assert_no_inline_secrets(confusable_dict, "overrides")
    assert redact_sensitive(confusable_dict) == {"passwor\u0501": "[REDACTED]"}


def test_domain_validators_never_echo_raw_secrets_in_errors() -> None:
    from homelab_fleet.domain.secrets import format_validation_error
    from homelab_fleet.domain.topology import (
        parse_http_url,
        validate_cidr,
        validate_hostname,
        validate_ip,
        validate_linux_user,
        validate_slug,
    )

    ant_key = "sk-ant-api03-Zq9Xw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0Fe"
    raw_secret = f"\t{ant_key}"
    for validator_call in (
        lambda: validate_slug(raw_secret, "node_id"),
        lambda: parse_http_url(f"not-a-url-{ant_key}", "api_url"),
        lambda: parse_http_url(f"https://example.com/{ant_key} trailing", "api_url"),
        lambda: parse_http_url(f"https://user:{ant_key}@192.168.2.4/", "api_url"),
        lambda: parse_http_url(f"https://[bad:{ant_key}]/", "api_url"),
        lambda: parse_http_url(f"https://192.168.2.4:abc{ant_key}/", "api_url"),
        lambda: validate_hostname(f"bad host {ant_key}", "hostname"),
        lambda: validate_linux_user(f"1{ant_key}"),
        lambda: validate_ip(raw_secret),
        lambda: validate_cidr(raw_secret),
    ):
        with pytest.raises(ValueError) as exc:
            validator_call()
        assert "Zq9Xw8Vu7Ts6" not in str(exc.value)

    for bad_repo in (
        f"https://github.com/org/repo?token={ant_key}",
        "https://github.com/",
    ):
        with pytest.raises(ValidationError) as repo_exc:
            BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA, dotfiles_repo_url=bad_repo)
        assert "Zq9Xw8Vu7Ts6" not in format_validation_error(repo_exc.value)

    with pytest.raises(ValidationError) as pub_exc:
        BundleRequest(ssh_authorized_keys=[ant_key], arcus_sha256=DUMMY_SHA)
    formatted = format_validation_error(pub_exc.value)
    assert "Zq9Xw8Vu7Ts6" not in formatted
    assert "invalid OpenSSH public key format" in formatted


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


def test_secret_ingress_egress_parity_own_tokens_and_localized_keywords() -> None:
    """Every secret redacted by egress scrubbing must also be rejected on ingress, including fleet tokens."""
    from homelab_fleet.domain.secrets import find_secret_violation, scrub_secrets_in_text

    samples = (
        "\\tghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
        "\\nsk-ant-api03-Zq9Xw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0Fe",
        "ghp_\\u200bA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
        "\\x09sk-ant-api03-Zq9Xw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0Fe",
        "apr_" + "A" * 32,
        "enr_tok_" + "B" * 32,
        "passwort=GeheimXyz123",
        "mdp=SecretQuebec123",
        "contrasena=ClaveSecreta123",
        "PuTTY-User-Key-File-3: ssh-ed25519",
        "Private-Lines: 2",
    )
    for sample in samples:
        scrubbed = scrub_secrets_in_text(sample)
        assert scrubbed != sample and "[REDACTED]" in scrubbed, f"egress missed {sample!r}"
        assert find_secret_violation(sample) is not None, f"ingress/egress mismatch on {sample!r}"

    # Enrollment tokens are permitted strictly inside allow_keys={"one_time_token"} (enrollment.json)
    enr_tok = "enr_tok_" + "B" * 32
    assert find_secret_violation(f'{{"one_time_token": "{enr_tok}"}}', allow_keys=frozenset({"one_time_token"})) is None
    assert find_secret_violation(enr_tok) == "fleet-enrollment-token"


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


def test_truenas_register_blade_fails_loudly_when_admin_ssh_lookup_fails(tmp_path: Path) -> None:
    """register-blade.sh must exit non-zero before enrollment if TrueNAS admin SSH user lookup fails."""
    import subprocess

    base = default_topology()
    blade = base.node_map()["truenas-r1-c2"]
    resolved = resolve_profile(
        "blade-truenas-scale",
        default_profiles(),
        default_mixins(),
        params=blade.params,
        defaults=node_kind_defaults("truenas_blade"),
        expected_kind="truenas_blade",
    )
    bundle = build_usb_bundle(
        blade,
        resolved,
        BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
        EnrollmentTicket(
            token_id="enr-ssh-fail-check",
            node_id=blade.id,
            hub_url="http://127.0.0.1:18789",
            hub_cert_sha256=DUMMY_SHA,
            expires_at=9999999999.0,
            one_time_token="enr_tok_" + "C" * 32,
        ),
    )
    reg_script = bundle.files["bootstrap/register-blade.sh"]
    assert "|| true" not in reg_script

    # Live execution with stub midclt where user.query returns [] -> must exit 1 BEFORE network update or curl
    bundle_dir = tmp_path / "bundle"
    (bundle_dir / "bootstrap").mkdir(parents=True)
    for rel, content in bundle.files.items():
        (bundle_dir / rel).write_text(content, encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    net_marker = tmp_path / "net-called"
    midclt_stub = bin_dir / "midclt"
    midclt_stub.write_text(
        f'#!/usr/bin/env bash\nif [[ "$2" == "user.query" ]]; then echo "[]"; exit 0; fi\n'
        f'if [[ "$2" == "network.configuration.update" ]]; then touch "{net_marker}"; fi\nexit 0\n',
        encoding="utf-8",
    )
    midclt_stub.chmod(0o755)
    curl_marker = tmp_path / "curl-called"
    curl_stub = bin_dir / "curl"
    curl_stub.write_text(f'#!/usr/bin/env bash\ntouch "{curl_marker}"\nexit 0\n', encoding="utf-8")
    curl_stub.chmod(0o755)
    res = subprocess.run(
        ["bash", str(bundle_dir / "bootstrap/register-blade.sh")],
        env={"PATH": f"{bin_dir}:/usr/bin:/bin"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode != 0
    assert "Failed to resolve TrueNAS admin user" in res.stderr
    assert not net_marker.exists()
    assert not curl_marker.exists()


def test_secret_scanner_covers_html_entities_localized_keywords_chpasswd_and_query_params() -> None:
    """HTML entities, localized keywords, chpasswd here-strings, ?key=/?sig=, and prose secrets are blocked."""
    from homelab_fleet.domain.secrets import assert_no_inline_secrets, find_secret_violation, scrub_secrets_in_text

    secret_samples = (
        "password&#61;Hunter2Secret",
        "password&#x3d;Hunter2Secret",
        "password&equals;Hunter2Secret",
        "password&colon;Hunter2Secret",
        "the password is Hunter2Secret",
        "chpasswd <<< 'root:Hunter2Secret'",
        "https://api.example/v1?key=Hunter2Secret",
        "https://api.example/v1?foo=1&sig=Hunter2Secret",
        "senha=Segredo123",
        "\u043f\u0430\u0440\u043e\u043b\u044c=Secret123",
        "wachtwoord=Geheim123",
        "parola=Segreto123",
        "has\u0142o=Tajne123",
        "l\u00f6senord=Hemligt123",
        "\u30d1\u30b9\u30ef\u30fc\u30c9: Secret123",
        "\u5bc6\u7801=Secret123",
        "salasana=Salainen123",
    )
    for sample in secret_samples:
        assert find_secret_violation(sample) is not None, f"ingress missed {sample!r}"
        scrubbed = scrub_secrets_in_text(sample)
        assert scrubbed != sample and "[REDACTED]" in scrubbed, f"egress missed {sample!r}"

    for key in (
        "\u043f\u0430\u0440\u043e\u043b\u044c",
        "\u30d1\u30b9\u30ef\u30fc\u30c9",
        "\u5bc6\u7801",
        "has\u0142o",
        "l\u00f6senord",
        "senha",
        "wachtwoord",
        "salasana",
    ):
        with pytest.raises(ValueError, match="inline secret"):
            assert_no_inline_secrets({key: "plain-value"}, "cfg")

    # Benign English error/doc sentences must NOT trigger false positives on ingress or egress scrubbing
    for benign in (
        "password is required for SSH fallback",
        "approval token is expired",
        "secret is stored in Bitwarden",
        "passphrase is optional",
    ):
        assert find_secret_violation(benign) is None, f"false positive on {benign!r}"
        assert scrub_secrets_in_text(benign) == benign, f"egress corrupted benign text {benign!r}"


def test_truenas_appliance_guardrail_blocks_mutable_os_keys_everywhere() -> None:
    """TrueNAS SCALE blades forbid apt/arcus/mutable-OS keys across profiles, mixins, overrides, and bundles."""
    from homelab_fleet.domain.profiles import HardwareMixin, NodeProfile, ProfileError, ResolvedProfile
    from homelab_fleet.domain.provisioning import allowlisted_resolved_profile
    from homelab_fleet.domain.topology import TrueNasBladeConfig

    with pytest.raises(ValidationError, match="non-appliance"):
        NodeProfile(
            id="bad-truenas-prof",
            title="Bad TrueNAS Profile",
            node_kind="truenas_blade",
            values={"packages": ["nginx"], "arcus_profile": "server-worker"},
        )

    with pytest.raises(ValidationError, match="non-appliance"):
        HardwareMixin(
            id="bad-truenas-mixin",
            title="Bad TrueNAS Mixin",
            applies_to=["truenas_blade"],
            values={"os_family": "ubuntu"},
        )

    base_blade = default_topology().node_map()["truenas-r1-c2"]
    assert isinstance(base_blade.config, TrueNasBladeConfig)
    with pytest.raises(ValidationError, match="non-appliance"):
        FleetNode.model_validate(
            {
                **base_blade.model_dump(mode="json"),
                "overrides": {"packages": ["nginx"], "arcus_profile": "server-worker", "ssh_user": "root"},
            }
        )

    with pytest.raises(ProfileError, match="non-appliance"):
        resolve_profile(
            "blade-truenas-scale",
            default_profiles(),
            default_mixins(),
            overrides={"packages": ["nginx"], "os_family": "ubuntu"},
            params=base_blade.params,
            expected_kind="truenas_blade",
        )

    # Defense-in-depth bundle allowlist strips mutable-OS keys even from a manually constructed ResolvedProfile
    manual_resolved = ResolvedProfile(
        profile_id="blade-truenas-scale",
        node_kind="truenas_blade",
        chain=["blade-truenas-scale"],
        applied_mixins=[],
        values={
            "hostname": "truenas-r1-c2",
            "management_ip": "192.168.2.6",
            "packages": ["nginx"],
            "arcus_profile": "server-worker",
            "os_family": "ubuntu",
            "ssh_user": "root",
        },
        provenance=[],
    )
    filtered = allowlisted_resolved_profile(manual_resolved)
    assert set(filtered.values) == {"hostname", "management_ip"}


def test_topology_graph_rejects_boolean_schema_version_and_planner_emits_key_level_config_diffs() -> None:
    """TopologyGraph rejects JSON boolean schema_version and planner emits pinpointed config.<key> diffs."""
    with pytest.raises(ValidationError, match="boolean"):
        TopologyGraph.model_validate({"schema_version": True, "revision": 1, "racks": [], "nodes": [], "edges": []})

    base = default_topology()
    sw = base.node_map()["unifi-sw-1"]
    assert isinstance(sw.config, UniFiSwitchConfig)
    edited_sw = sw.model_copy(update={"config": sw.config.model_copy(update={"vlans": [1, 10, 20, 30]})})
    plan = build_plan(
        base,
        Draft(
            draft_id="vlan-30",
            title="Add VLAN 30",
            base_revision=base.revision,
            source="ui",
            created_at=1.0,
            graph=TopologyGraph(
                racks=base.racks,
                nodes=[edited_sw if n.id == "unifi-sw-1" else n for n in base.nodes],
                edges=base.edges,
            ),
        ),
        profiles=default_profiles(),
        mixins=default_mixins(),
    )
    sw_steps = [step for phase in plan.phases for step in phase.steps if step.node_id == "unifi-sw-1"]
    assert len(sw_steps) == 1
    assert [(c.field, c.before, c.after) for c in sw_steps[0].changes] == [
        ("config.vlans", [1, 10, 20], [1, 10, 20, 30])
    ]


def test_secret_scanner_blocks_multiword_keys_percent_octal_double_entities_cli_flags_and_yaml_blocks() -> None:
    """Multi-word spaced keys, %XX/octal/nested HTML encodings, CLI --password flags, and YAML blocks are caught."""
    from homelab_fleet.domain.secrets import find_secret_violation, scrub_secrets_in_text

    samples = (
        ("api key: Hunter2S3cretXyz", "Hunter2S3cretXyz"),
        ("API Key = Hunter2S3cretXyz", "Hunter2S3cretXyz"),
        ("auth key: Hunter2S3cretXyz", "Hunter2S3cretXyz"),
        ("pre-shared key: Hunter2S3cretXyz", "Hunter2S3cretXyz"),
        ("secret key: Hunter2S3cretXyz", "Hunter2S3cretXyz"),
        ("access key: Hunter2S3cretXyz", "Hunter2S3cretXyz"),
        ("parola d'ordine: Hunter2S3cretXyz", "Hunter2S3cretXyz"),
        ("authelia_session=Hunter2S3cretXyz", "Hunter2S3cretXyz"),
        ("%70assword=Hunter2S3cretXyz", "Hunter2S3cretXyz"),
        ("pwd%3DHunter2S3cretXyz", "Hunter2S3cretXyz"),
        ("password\\075Hunter2S3cretXyz", "Hunter2S3cretXyz"),
        ("password&amp;#61;Hunter2S3cretXyz", "Hunter2S3cretXyz"),
        ("tool --password Hunter2S3cretXyz", "Hunter2S3cretXyz"),
        ("password: |\n  Hunter2S3cretXyz", "Hunter2S3cretXyz"),
    )
    for sample, secret_value in samples:
        assert find_secret_violation(sample) is not None, f"ingress missed {sample!r}"
        scrubbed = scrub_secrets_in_text(sample)
        assert secret_value not in scrubbed and "[REDACTED]" in scrubbed, f"egress leaked {sample!r} -> {scrubbed!r}"


def test_truenas_register_blade_prefers_truenas_admin_and_pipes_enroll_via_stdin(tmp_path: Path) -> None:
    """register-blade.sh prefers truenas_admin over admin, fails cleanly on midclt error, and uses curl stdin."""
    import subprocess

    base = default_topology()
    blade = base.node_map()["truenas-r1-c2"]
    resolved_blade = resolve_profile(
        "blade-truenas-scale",
        default_profiles(),
        default_mixins(),
        params=blade.params,
        defaults=node_kind_defaults("truenas_blade"),
        expected_kind="truenas_blade",
    )
    bundle = build_usb_bundle(
        blade,
        resolved_blade,
        BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
        EnrollmentTicket(
            token_id="enr-admin-pref",
            node_id=blade.id,
            hub_url="http://127.0.0.1:18789",
            hub_cert_sha256=DUMMY_SHA,
            expires_at=9999999999.0,
            one_time_token="enr_tok_" + "D" * 32,
        ),
    )
    reg_sh = bundle.files["bootstrap/register-blade.sh"]
    assert "--data-binary @-" in reg_sh
    assert '-d "$ENROLL_PAYLOAD"' not in reg_sh

    # Also verify Ubuntu install.sh pipes enrollment payload via stdin
    hub = base.node_map()["brain-1"]
    resolved_hub = resolve_profile(
        "ubuntu-server-base",
        default_profiles(),
        default_mixins(),
        overrides=hub.overrides,
        defaults=node_kind_defaults("linux_host"),
        expected_kind="linux_host",
    )
    hub_bundle = build_usb_bundle(
        hub,
        resolved_hub,
        BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
        EnrollmentTicket(
            token_id="enr-hub-stdin",
            node_id=hub.id,
            hub_url="http://127.0.0.1:18789",
            hub_cert_sha256=DUMMY_SHA,
            expires_at=9999999999.0,
            one_time_token="enr_tok_" + "E" * 32,
        ),
    )
    assert "--data-binary @-" in hub_bundle.files["bootstrap/install.sh"]
    assert '-d "$ENROLL_PAYLOAD"' not in hub_bundle.files["bootstrap/install.sh"]

    # Live stub test 1: legacy admin listed before truenas_admin -> must update UID 300, not UID 1
    bundle_dir = tmp_path / "bundle"
    (bundle_dir / "bootstrap").mkdir(parents=True)
    for rel, content in bundle.files.items():
        (bundle_dir / rel).write_text(content, encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    uid_log = tmp_path / "updated-uid.txt"
    curl_stdin_log = tmp_path / "curl-stdin.txt"
    midclt_stub = bin_dir / "midclt"
    midclt_stub.write_text(
        f"#!/usr/bin/env bash\n"
        f'if [[ "$2" == "user.query" ]]; then '
        f'echo \'[{{"username":"admin","id":1}},{{"username":"truenas_admin","id":300}}]\'; exit 0; fi\n'
        f'if [[ "$2" == "user.update" ]]; then echo "$3" > "{uid_log}"; exit 0; fi\n'
        f"exit 0\n",
        encoding="utf-8",
    )
    midclt_stub.chmod(0o755)
    curl_stub = bin_dir / "curl"
    curl_stub.write_text(f'#!/usr/bin/env bash\ncat > "{curl_stdin_log}"\nexit 0\n', encoding="utf-8")
    curl_stub.chmod(0o755)
    res_ok = subprocess.run(
        ["bash", str(bundle_dir / "bootstrap/register-blade.sh")],
        env={"PATH": f"{bin_dir}:/usr/bin:/bin"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_ok.returncode == 0, res_ok.stderr
    assert uid_log.read_text(encoding="utf-8").strip() == "300"
    assert ("enr_tok_" + "D" * 32) in curl_stdin_log.read_text(encoding="utf-8")

    # Live stub test 2: failing midclt user.query exits non-zero WITHOUT Python traceback
    (bundle_dir / "enrollment.json").write_text(bundle.files["enrollment.json"], encoding="utf-8")
    midclt_stub.write_text("#!/usr/bin/env bash\nexit 1\n", encoding="utf-8")
    res_fail = subprocess.run(
        ["bash", str(bundle_dir / "bootstrap/register-blade.sh")],
        env={"PATH": f"{bin_dir}:/usr/bin:/bin"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_fail.returncode != 0
    assert "Traceback" not in res_fail.stderr


def test_secret_scanner_blocks_auth_headers_fat_arrows_ruby_double_percent_and_postcondition(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Authorization headers, => assignments, Ruby symbols, %2570, CLI flags, and scrub postcondition hold."""
    import homelab_fleet.domain.secrets as secrets_mod
    from homelab_fleet.domain.secrets import (
        assert_no_inline_secrets,
        find_secret_violation,
        scrub_identifier,
        scrub_secrets_in_text,
    )

    samples = (
        ("Authorization: Token 9944b09199c62bcf9418ad846dd0e4bbdfc6ee4b", "9944b09199c62bcf9418ad846dd0e4bbdfc6ee4b"),
        (
            'curl -H "Authorization: Token 9944b09199c62bcf9418ad846dd0e4bbdfc6ee4b"',
            "9944b09199c62bcf9418ad846dd0e4bbdfc6ee4b",
        ),
        ("Proxy-Authorization: Token Hunter2ProxySecret", "Hunter2ProxySecret"),
        ("Authorization=Digest Hunter2DigestSecret", "Hunter2DigestSecret"),
        ("'password' => 'Hunter2Leaked'", "Hunter2Leaked"),
        ("password => Hunter2Leaked", "Hunter2Leaked"),
        ('{:password => "Hunter2RubySecret"}', "Hunter2RubySecret"),
        ("Bearer abc123", "abc123"),
        ("SSHPASS=Hunter2Sshpass", "Hunter2Sshpass"),
        ("cmd --auth-token Hunter2Tok --client-secret Hunter2Cs", "Hunter2Tok"),
        ("cmd --pass Hunter2Short --pw Hunter2Pw", "Hunter2Short"),
        ("%2570assword=Hunter2DoublePct", "Hunter2DoublePct"),
        ("https://s3.local/obj?X-Amz-Signature=Hunter2Sig", "Hunter2Sig"),
    )
    for sample, secret_val in samples:
        assert find_secret_violation(sample) is not None, f"ingress missed {sample!r}"
        scrubbed = scrub_secrets_in_text(sample)
        assert secret_val not in scrubbed, f"egress leaked {secret_val!r} in {scrubbed!r}"
        assert find_secret_violation(scrubbed) is None, f"postcondition violated for {sample!r} -> {scrubbed!r}"

    with pytest.raises(ValueError, match="inline secret"):
        assert_no_inline_secrets({"access_key": "plain-value"}, "cfg")

    assert scrub_identifier("'password' => 'Hunter2Leaked'") == "'[REDACTED]'"
    assert scrub_identifier("safe-node-id") == "'safe-node-id'"

    # Postcondition fallback scrubs only offending lines (and collapses whole text if multi-line match remains)
    with monkeypatch.context() as mp:
        mp.setattr(secrets_mod, "_scrub_single_form", lambda s: s)
        mp.setattr(secrets_mod, "_scrub_shadow_spans", lambda s: s)
        assert scrub_secrets_in_text("safe line\npassword=Hunter2Fallback\n") == "safe line\n[REDACTED]\n"
        assert scrub_secrets_in_text("password:\n  Hunter2Multiline") == "[REDACTED]"


def test_truenas_allowlist_t3_override_sync_and_register_blade_non_json_safety(tmp_path: Path) -> None:
    """TrueNAS allowlist rejects case/extra keys, t3 overrides sync with config, and register-blade handles bad JSON."""
    import json
    import subprocess

    from homelab_fleet.domain.profiles import NodeProfile

    # 1. Case-variant / unlisted keys blocked on TrueNAS profiles
    for bad_key in ("Packages", "apt_packages", "post_init_script", "init_scripts"):
        with pytest.raises(ValidationError, match="non-appliance"):
            NodeProfile(
                id="bad-tn-key",
                title="Bad TrueNAS Key",
                node_kind="truenas_blade",
                values={bad_key: "nope"},
            )

    # 2. Override on t3-desktop contradicting typed balance_weight triggers PROFILE_CONFIG_MISMATCH error
    base = default_topology()
    t3_node = base.node_map()["t3-desktop"]
    conflicting_t3 = t3_node.model_copy(update={"overrides": {"balance_weight": "prefer"}})
    plan = build_plan(
        base,
        Draft(
            draft_id="t3-override-mismatch",
            title="Conflicting T3 override",
            base_revision=base.revision,
            source="ui",
            created_at=1.0,
            graph=TopologyGraph(
                racks=base.racks,
                nodes=[conflicting_t3 if n.id == "t3-desktop" else n for n in base.nodes],
                edges=base.edges,
            ),
        ),
        profiles=default_profiles(),
        mixins=default_mixins(),
    )
    assert plan.blocked
    assert any(d.code == "PROFILE_CONFIG_MISMATCH" and "balance_weight" in d.message for d in plan.diagnostics)

    # 3. brain-1 seed profile resolution & USB bundle agree on keep_lightweight=True
    brain = base.node_map()["brain-1"]
    resolved_brain = resolve_profile(
        "ubuntu-server-base",
        default_profiles(),
        default_mixins(),
        overrides=brain.overrides,
        defaults=node_kind_defaults("linux_host"),
        expected_kind="linux_host",
    )
    assert resolved_brain.values["keep_lightweight"] is True
    hub_bundle = build_usb_bundle(
        brain,
        resolved_brain,
        BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
        EnrollmentTicket(
            token_id="enr-brain-lw",
            node_id=brain.id,
            hub_url="http://127.0.0.1:18789",
            hub_cert_sha256=DUMMY_SHA,
            expires_at=9999999999.0,
            one_time_token="enr_tok_" + "F" * 32,
        ),
    )
    assert json.loads(hub_bundle.files["profile.resolved.json"])["values"]["keep_lightweight"] is True

    # 4. register-blade.sh checks TLS pin before midclt and handles non-JSON midclt stdout without traceback
    blade = base.node_map()["truenas-r1-c2"]
    resolved_blade = resolve_profile(
        "blade-truenas-scale",
        default_profiles(),
        default_mixins(),
        params=blade.params,
        defaults=node_kind_defaults("truenas_blade"),
        expected_kind="truenas_blade",
    )
    https_bundle = build_usb_bundle(
        blade,
        resolved_blade,
        BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
        EnrollmentTicket(
            token_id="enr-blade-tls-order",
            node_id=blade.id,
            hub_url="https://fleet.home.arpa",
            hub_cert_sha256=DUMMY_SHA,
            expires_at=9999999999.0,
            one_time_token="enr_tok_" + "G" * 32,
        ),
    )
    https_script = https_bundle.files["bootstrap/register-blade.sh"]
    assert https_script.index("openssl s_client") < https_script.index("network.configuration.update")

    http_bundle = build_usb_bundle(
        blade,
        resolved_blade,
        BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA),
        EnrollmentTicket(
            token_id="enr-blade-badjson",
            node_id=blade.id,
            hub_url="http://127.0.0.1:18789",
            hub_cert_sha256=DUMMY_SHA,
            expires_at=9999999999.0,
            one_time_token="enr_tok_" + "H" * 32,
        ),
    )
    bundle_dir = tmp_path / "badjson-bundle"
    (bundle_dir / "bootstrap").mkdir(parents=True)
    for rel, content in http_bundle.files.items():
        (bundle_dir / rel).write_text(content, encoding="utf-8")
    bin_dir = tmp_path / "badjson-bin"
    bin_dir.mkdir()
    midclt_stub = bin_dir / "midclt"
    midclt_stub.write_text('#!/usr/bin/env bash\necho "Error: not authenticated"\nexit 0\n', encoding="utf-8")
    midclt_stub.chmod(0o755)
    res_bad = subprocess.run(
        ["bash", str(bundle_dir / "bootstrap/register-blade.sh")],
        env={"PATH": f"{bin_dir}:/usr/bin:/bin"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_bad.returncode != 0
    assert "Invalid JSON returned by midclt user.query" in res_bad.stderr
    assert "Traceback" not in res_bad.stderr
