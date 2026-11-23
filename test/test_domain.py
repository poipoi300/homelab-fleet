"""Domain tests: topology invariants, rack projection, layered profiles, planner, and USB bundles."""

from __future__ import annotations

import pytest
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
from homelab_fleet.domain.seed import default_mixins, default_profiles, default_topology
from homelab_fleet.domain.topology import (
    AppServiceConfig,
    AuthPolicyEdgeData,
    BladeBayPlacement,
    Draft,
    EthernetEdgeData,
    FleetNode,
    HostsWorkloadEdgeData,
    HttpUpstreamEdgeData,
    LinuxHostConfig,
    SecretRef,
    TopologyEdge,
    TopologyGraph,
    TrueNasBladeConfig,
    UUnitPlacement,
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
    assert by_host["truenas-r2-c1"].lifecycle == "planned"
    assert by_host["truenas-r2-c2"].lifecycle == "planned"
    assert len(rack_view.switch_ports) == 24
    assert "workstation-1" in snapshot.off_rack_nodes


def test_secret_ref_rejects_inline_secrets_and_ui_hints_extend() -> None:
    ref = SecretRef(provider="bitwarden", ref="bw://homelab/test")
    assert ref.ref == "bw://homelab/test"
    with pytest.raises(ValidationError):
        SecretRef(provider="env", ref="-----BEGIN " + "OPENSSH PRIVATE KEY-----")
    with pytest.raises(ValidationError):
        SecretRef(provider="env", ref="   ")
    base = ui(format="code", group="Net")
    extended = with_hints(base, order=1)
    assert extended == {"x-ui": {"format": "code", "group": "Net", "order": 1}}


def test_topology_rejects_invalid_sockets_self_loops_and_rack_collisions() -> None:
    graph = default_topology()
    # Self-loop rejected
    with pytest.raises(ValidationError):
        TopologyEdge(
            id="self-loop",
            source_node="brain-1",
            source_socket="workloads",
            target_node="brain-1",
            target_socket="nic",
            data=HostsWorkloadEdgeData(),
        )
    # Wrong socket kind rejected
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

    # Blade bay hostname mismatch rejected
    wrong_name_blade = FleetNode(
        id="bad-blade",
        label="Wrong Blade",
        config=TrueNasBladeConfig(
            hostname="truenas-r9-c9", management_ip="192.168.2.99", api_url="https://192.168.2.99"
        ),
        rack_placement=BladeBayPlacement(rack_id="rack-main", chassis_id="chassis-blades-1", row=1, col=1),
    )
    with pytest.raises(ValidationError, match="collision"):
        TopologyGraph(racks=graph.racks, nodes=[*graph.nodes, wrong_name_blade], edges=graph.edges)

    # Overlapping U-unit rejected
    overlapping = FleetNode(
        id="overlap-box",
        label="Overlap",
        config=LinuxHostConfig(hostname="overlap", management_ip="192.168.2.88"),
        rack_placement=UUnitPlacement(rack_id="rack-main", u_start=12, u_height=1),
    )
    with pytest.raises(ValidationError, match="U12 collision"):
        TopologyGraph(racks=graph.racks, nodes=[*graph.nodes, overlapping], edges=graph.edges)


def test_profile_resolution_merges_extends_mixins_keyed_lists_and_tracks_provenance() -> None:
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
    )
    assert resolved.values["hostname"] == "truenas-r1-c2"
    assert resolved.values["api_url"] == "https://192.168.2.6"
    assert resolved.values["zfs_pools"] == ["tank", "nvme-fast"]
    hw = resolved.values["hardware"]
    assert isinstance(hw, dict)
    assert hw["fan_policy"] == "balanced"
    assert hw["nics"] == [{"id": "sfp0", "speed_mbps": 10000}]
    prov = {entry.path: entry for entry in resolved.provenance}
    assert prov["hostname"].layer_kind == "profile"
    assert prov["zfs_pools"].source_id == "mixin-nvme-cache"
    assert prov["hardware.fan_policy"].layer_kind == "override"
    assert prov["hardware.nics[mgmt]"].layer_kind == "override"

    worker = resolve_profile("ubuntu-t3-worker", profiles, mixins)
    assert worker.chain == ["ubuntu-server-base", "ubuntu-t3-worker"]
    assert worker.values["packages"] == ["curl", "git", "htop", "tmux", "build-essential", "sccache", "podman"]


def test_profile_resolution_rejects_cycles_missing_params_and_kind_mismatch() -> None:
    cyclic = {
        "a": NodeProfile(id="a", title="A", node_kind="linux_host", extends="b"),
        "b": NodeProfile(id="b", title="B", node_kind="linux_host", extends="a"),
    }
    with pytest.raises(ProfileError, match="cycle"):
        resolve_profile("a", cyclic, {})

    profiles = default_profiles()
    mixins = default_mixins()
    with pytest.raises(ProfileError, match="missing template parameter"):
        resolve_profile("blade-truenas-scale", profiles, mixins, params={"row": 1})

    wrong_mixin = {
        "only-blade": HardwareMixin(id="only-blade", title="Blade Only", applies_to=["truenas_blade"], values={})
    }
    with pytest.raises(ProfileError, match="does not apply"):
        resolve_profile("ubuntu-server-base", profiles, wrong_mixin, mixin_ids=["only-blade"])


def test_planner_detects_conflicts_cut_vertices_and_orders_phases() -> None:
    base = default_topology()
    cuts = find_cut_vertices(base)
    assert "unifi-sw-1" in cuts
    assert "brain-1" in cuts

    # Build a draft with intentional errors: duplicate IP, host port clash, switch port clash, missing auth/DNS.
    dup_host = FleetNode(
        id="rogue-host",
        label="Rogue Host",
        config=LinuxHostConfig(hostname="rogue", management_ip="192.168.2.2"),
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
    clash_switch_edge = TopologyEdge(
        id="eth-clash",
        source_node="unifi-sw-1",
        source_socket="ports",
        target_node="rogue-host",
        target_socket="nic",
        data=EthernetEdgeData(switch_port=2, vlan_id=99),
    )
    bad_http = TopologyEdge(
        id="http-unprotected",
        source_node="caddy-1",
        source_socket="upstreams",
        target_node="clash-app",
        target_socket="http-in",
        data=HttpUpstreamEdgeData(hostname="exposed.other.local", upstream_port=9999, auth_required=True),
    )
    bypass_auth = TopologyEdge(
        id="auth-unjustified",
        source_node="authelia-1",
        source_socket="policies",
        target_node="caddy-1",
        target_socket="auth",
        data=AuthPolicyEdgeData(domain_pattern="bypass.test", policy="bypass"),
    )
    bad_graph = TopologyGraph(
        racks=base.racks,
        nodes=[*base.nodes, dup_host, clash_app],
        edges=[*base.edges, clash_switch_edge, bad_http, bypass_auth],
    )
    draft = Draft(draft_id="bad-draft", title="Broken Draft", base_revision=1, created_at=1.0, graph=bad_graph)
    plan = build_plan(base, draft, now=10.0)
    codes = {diag.code for diag in plan.diagnostics}
    assert plan.blocked is True
    assert {
        "DUPLICATE_IP",
        "UNDECLARED_VLAN",
        "SWITCH_PORT_CONFLICT",
        "HOST_PORT_CONFLICT",
        "UPSTREAM_PORT_MISMATCH",
        "MISSING_DNS_RECORD",
        "MISSING_AUTH_POLICY",
        "UNJUSTIFIED_AUTH_BYPASS",
    } <= codes
    assert plan.highest_risk == "control_plane_critical"

    # Clean draft modifying only a controllable app is low-risk and unblocked.
    updated_nodes = [
        node.model_copy(update={"config": node.config.model_copy(update={"enabled": False})})
        if node.id == "sillytavern-app" and isinstance(node.config, AppServiceConfig)
        else node
        for node in base.nodes
    ]
    clean_draft = Draft(
        draft_id="stop-tavern",
        title="Stop SillyTavern",
        base_revision=1,
        created_at=2.0,
        graph=TopologyGraph(racks=base.racks, nodes=updated_nodes, edges=base.edges),
    )
    clean_plan = build_plan(base, clean_draft, now=20.0)
    assert clean_plan.blocked is False
    assert clean_plan.highest_risk == "low"
    steps = clean_plan.all_steps()
    assert len(steps) == 1
    assert steps[0].operation == "stop"


def test_usb_bundle_builder_for_ubuntu_and_truenas_and_secret_scanner() -> None:
    graph = default_topology()
    profiles = default_profiles()
    mixins = default_mixins()
    req = BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA)

    # Ubuntu host bundle
    brain = graph.node_map()["brain-1"]
    resolved_ubuntu = resolve_profile("ubuntu-server-base", profiles, mixins)
    ticket_ubuntu = EnrollmentTicket(
        token_id="enr-12345678",
        node_id="brain-1",
        hub_url="https://fleet.home.arpa",
        hub_cert_sha256=DUMMY_SHA,
        expires_at=9999999999.0,
        one_time_token="short-lived-bootstrap-token-value",
    )
    ubuntu_bundle = build_usb_bundle(brain, resolved_ubuntu, req, ticket_ubuntu)
    assert ubuntu_bundle.target_os == "ubuntu"
    assert {"meta-data", "user-data", "network-config", "bootstrap/install.sh", "enrollment.json", "SHA256SUMS"} <= set(
        ubuntu_bundle.files
    )
    assert "192.168.2.2/24" in ubuntu_bundle.files["network-config"]

    # TrueNAS SCALE blade bundle
    blade = graph.node_map()["truenas-r1-c2"]
    resolved_blade = resolve_profile(
        "blade-truenas-scale", profiles, mixins, params={"row": 1, "col": 2, "mgmt_ip": "192.168.2.6"}
    )
    ticket_blade = ticket_ubuntu.model_copy(update={"node_id": "truenas-r1-c2"})
    blade_bundle = build_usb_bundle(blade, resolved_blade, req, ticket_blade)
    assert blade_bundle.target_os == "truenas_scale"
    assert "truenas-seed.json" in blade_bundle.files
    assert "truenas-r1-c2" in blade_bundle.files["truenas-seed.json"]

    # Secret scanner blocks private keys and API tokens
    fake_openssh_marker = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
    fake_pem_marker = "-----BEGIN " + "PRIVATE KEY-----"
    with pytest.raises(BundleSecurityError):
        scan_bundle_for_secrets({"leak.txt": f"{fake_openssh_marker}\nabc"})
    with pytest.raises(ValidationError):
        BundleRequest(ssh_authorized_keys=[fake_pem_marker], arcus_sha256=DUMMY_SHA)
