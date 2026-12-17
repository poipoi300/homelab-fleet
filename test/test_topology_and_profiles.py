"""Topology invariants, rack projection, profile layering, and TrueNAS appliance guardrails."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from homelab_fleet.domain.planner import build_plan
from homelab_fleet.domain.profiles import HardwareMixin, NodeProfile, ProfileError, resolve_profile
from homelab_fleet.domain.provisioning import (
    BundleRequest,
    EnrollmentTicket,
    build_usb_bundle,
)
from homelab_fleet.domain.rack import project_racks
from homelab_fleet.domain.seed import default_mixins, default_profiles, default_topology
from homelab_fleet.domain.topology import (
    AppServiceConfig,
    BladeBayPlacement,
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
    UUnitPlacement,
    node_kind_defaults,
)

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
    assert by_host["truenas-r2-c2"].management_ip == "192.168.2.12"
    assert by_host["truenas-r2-c2"].bmc_ip == "192.168.2.13"
    assert len(rack_view.switch_ports) == 24
    by_port = {p.port: p for p in rack_view.switch_ports}
    assert by_port[4].target_node_id == "truenas-r1-c1"
    assert by_port[4].shared_bmc_id == "truenas-r1-c1-ipmi"
    assert by_port[4].shared_bmc_ip == "192.168.2.5"
    assert by_port[4].shared_bmc_mode == "shared_ncsi"
    assert by_port[5].target_node_id is None
    assert "workstation-1" in snapshot.off_rack_nodes

    noop_draft = Draft(draft_id="noop", title="Noop", base_revision=1, created_at=1.0, graph=graph)
    noop_plan = build_plan(graph, noop_draft, profiles=default_profiles(), mixins=default_mixins(), now=1.0)
    assert noop_plan.blocked is False
    assert noop_plan.diagnostics == []

    # R6: Legacy UniFiSwitchConfig with api_secret and omitted controller_flavor defaults to 'unifi_os'
    legacy_sw = UniFiSwitchConfig.model_validate(
        {
            "management_ip": "192.168.2.19",
            "controller_url": "https://192.168.2.2:8443",
            "api_secret": {"provider": "bitwarden", "ref": "bw://homelab/unifi/api-token"},
        }
    )
    assert legacy_sw.controller_flavor == "unifi_os"

    # R2: manages_bmc edge target must match source BMC's target_node_id
    from homelab_fleet.domain.topology import ManagesBmcEdgeData

    bad_bmc_edges = [
        TopologyEdge(
            id="bmc-r1c1",
            source_node="truenas-r1-c1-ipmi",
            source_socket="manages",
            target_node="truenas-r1-c2",
            target_socket="bmc",
            data=ManagesBmcEdgeData(channel="lanplus"),
        )
        if e.id == "bmc-r1c1"
        else e
        for e in graph.edges
    ]
    with pytest.raises(ValidationError, match="manages_bmc target"):
        TopologyGraph(racks=graph.racks, nodes=graph.nodes, edges=bad_bmc_edges)

    # Step 4 seed corrections: legacy dedicated truenas-r1-c1-ipmi + exact seed eth-sw-ipmi-r1c1 migrates to shared_ncsi
    from homelab_fleet.domain.seed import build_seed_corrections_graph

    legacy_bmc_nodes = [
        n.model_copy(update={"config": n.config.model_copy(update={"lan_mode": "dedicated"})})
        if n.id == "truenas-r1-c1-ipmi" and isinstance(n.config, IpmiBmcConfig)
        else n
        for n in graph.nodes
    ]
    legacy_bmc_edge = TopologyEdge(
        id="eth-sw-ipmi-r1c1",
        source_node="unifi-sw-1",
        source_socket="ports",
        target_node="truenas-r1-c1-ipmi",
        target_socket="nic",
        data=EthernetEdgeData(switch_port=5, vlan_id=1, speed_mbps=1000),
    )
    legacy_bmc_graph = graph.model_copy(update={"nodes": legacy_bmc_nodes, "edges": [*graph.edges, legacy_bmc_edge]})
    migrated_bmc, bmc_changes = build_seed_corrections_graph(legacy_bmc_graph)
    assert any("shared_ncsi" in c for c in bmc_changes)
    assert any("eth-sw-ipmi-r1c1" in c for c in bmc_changes)
    assert not any(e.id == "eth-sw-ipmi-r1c1" for e in migrated_bmc.edges)
    r1_bmc = migrated_bmc.node_map()["truenas-r1-c1-ipmi"]
    assert isinstance(r1_bmc.config, IpmiBmcConfig) and r1_bmc.config.lan_mode == "shared_ncsi"

    # R3: Customized dedicated port-5 edge OR missing host blade edge is NOT migrated/removed!
    custom_bmc_edge = legacy_bmc_edge.model_copy(
        update={"data": EthernetEdgeData(switch_port=7, vlan_id=10, speed_mbps=1000)}
    )
    custom_graph = graph.model_copy(update={"nodes": legacy_bmc_nodes, "edges": [*graph.edges, custom_bmc_edge]})
    kept_custom, custom_changes = build_seed_corrections_graph(custom_graph)
    assert custom_changes == []
    assert any(e.id == "eth-sw-ipmi-r1c1" for e in kept_custom.edges)
    no_host_eth_graph = graph.model_copy(
        update={
            "nodes": legacy_bmc_nodes,
            "edges": [e for e in graph.edges if e.id != "eth-sw-blade-r1c1"] + [legacy_bmc_edge],
        }
    )
    kept_no_host, no_host_changes = build_seed_corrections_graph(no_host_eth_graph)
    assert no_host_changes == []
    assert any(e.id == "eth-sw-ipmi-r1c1" for e in kept_no_host.edges)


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
        source_node="workstation-1",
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

    linux_profiles = {
        **profiles,
        "ubuntu-with-hw": NodeProfile(
            id="ubuntu-with-hw",
            title="Ubuntu With Hardware Dict",
            node_kind="linux_host",
            extends="ubuntu-server-base",
            values={"hardware": {"fan_policy": "quiet", "nics": [{"id": "eth0", "speed_mbps": 1000}]}},
        ),
    }
    scalar_override = resolve_profile(
        "ubuntu-with-hw",
        linux_profiles,
        mixins,
        overrides={"hardware": "custom-scalar"},
        node_id="worker-1",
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
        data=HttpUpstreamEdgeData(hostname="vault.home.arpa.", upstream_port=8188),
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


def test_hub_url_and_dns_fqdn_canonicalize_case_and_trailing_dots() -> None:
    from homelab_fleet.domain.provisioning import validate_hub_url

    assert validate_hub_url("HTTPS://Fleet.Home.Arpa/") == "https://fleet.home.arpa"
    assert validate_hub_url("HTTP://127.0.0.1:8780/") == "http://127.0.0.1:8780"
    assert DnsRecordEdgeData(fqdn="App.Home.Arpa.").fqdn == "app.home.arpa"
    with pytest.raises(ValueError, match="RFC 1123"):
        DnsRecordEdgeData(fqdn="bad fqdn/slash")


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


def test_truenas_allowlist_blocks_nested_hardware_mutable_os_keys() -> None:
    """TrueNAS appliance guardrail validates nested `hardware` keys across FleetNode, profiles, and mixins."""
    base = default_topology()
    blade = base.node_map()["truenas-r2-c2"]
    for bad_hw in (
        {"packages": ["htop"], "apt_sources": ["deb ..."], "arcus_profile": "blade", "post_install": "apt-get -y"},
        {"nics": [{"id": "sfp0", "speed_mbps": 10000, "extra_field": "nope"}]},
        "not-a-dict",
    ):
        with pytest.raises(ValidationError, match="non-appliance"):
            FleetNode.model_validate({**blade.model_dump(mode="python"), "overrides": {"hardware": bad_hw}})
        with pytest.raises(ValidationError, match="non-appliance"):
            NodeProfile(
                id="bad-nested-hw",
                title="Bad Nested HW",
                node_kind="truenas_blade",
                values={"hardware": bad_hw},
            )
    # Valid canonical TrueNAS hardware structure passes cleanly
    valid_blade = FleetNode.model_validate(
        {
            **blade.model_dump(mode="python"),
            "overrides": {"hardware": {"fan_policy": "balanced", "nics": [{"id": "sfp0", "speed_mbps": 10000}]}},
        }
    )
    assert valid_blade.overrides["hardware"] == {
        "fan_policy": "balanced",
        "nics": [{"id": "sfp0", "speed_mbps": 10000}],
    }
