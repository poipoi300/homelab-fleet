"""Domain tests: topology invariants, rack projection, layered profiles, planner, secrets, and USB bundles."""

from __future__ import annotations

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
    AuthPolicyEdgeData,
    BladeBayPlacement,
    Draft,
    EthernetEdgeData,
    FleetNode,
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
    assert by_host["truenas-r2-c1"].lifecycle == "planned"
    assert by_host["truenas-r2-c2"].lifecycle == "planned"
    assert len(rack_view.switch_ports) == 24
    assert "workstation-1" in snapshot.off_rack_nodes

    # Seed preflight against itself is completely clean (Bitwarden uses justified native-client bypass)
    noop_draft = Draft(draft_id="noop", title="Noop", base_revision=1, created_at=1.0, graph=graph)
    noop_plan = build_plan(graph, noop_draft, now=1.0)
    assert noop_plan.blocked is False
    assert noop_plan.diagnostics == []


def test_secret_ref_inline_secret_rejection_and_real_redaction() -> None:
    ref = SecretRef(provider="bitwarden", ref="bw://homelab/test")
    assert ref.ref == "bw://homelab/test"
    with pytest.raises(ValidationError):
        SecretRef(provider="env", ref="-----BEGIN " + "OPENSSH PRIVATE KEY-----")
    with pytest.raises(ValidationError):
        SecretRef(provider="env", ref="   ")

    # Inline secrets in node overrides/params/profiles are rejected at validation time
    with pytest.raises(ValidationError, match="inline secret"):
        FleetNode(
            id="leak-node",
            label="Leak",
            config=LinuxHostConfig(hostname="leak-box", management_ip="192.168.2.99"),
            overrides={"admin_password": "hunter2-plaintext"},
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

    # redact_sensitive actually scrubs secret keys and secret values while preserving SecretRef metadata
    scrubbed = redact_sensitive(
        {
            "admin_password": "hunter2",
            "api_secret": {"provider": "bitwarden", "ref": "bw://homelab/unifi"},
            "nested": ["ok", "ghp_1234567890abcdef1234567890"],
        }
    )
    assert scrubbed == {
        "admin_password": "[REDACTED]",
        "api_secret": {"provider": "bitwarden", "ref": "bw://homelab/unifi"},
        "nested": ["ok", "[REDACTED]"],
    }

    base = ui(format="code", group="Net")
    extended = with_hints(base, order=1)
    assert extended == {"x-ui": {"format": "code", "group": "Net", "order": 1}}


def test_topology_rejects_invalid_sockets_dangling_refs_and_honors_custom_hostname() -> None:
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
    nodes_without_r2c2 = [node for node in graph.nodes if node.id != "truenas-r2-c2"]
    custom_graph = TopologyGraph(racks=graph.racks, nodes=[*nodes_without_r2c2, custom_blade], edges=graph.edges)
    assert "custom-blade" in custom_graph.node_map()

    # Without custom_hostname=True, mismatch fails validation
    bad_name_blade = custom_blade.model_copy(
        update={"config": custom_blade.config.model_copy(update={"custom_hostname": False})}
    )
    with pytest.raises(ValidationError, match="must use hostname 'truenas-r2-c2'"):
        TopologyGraph(racks=graph.racks, nodes=[*nodes_without_r2c2, bad_name_blade], edges=graph.edges)

    # Dangling host_node_id, bmc_node_id, target_node_id, and hosts_workload mismatch are rejected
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

    # Overlapping U-unit rejected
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
    # Removing `mgmt` prunes stale child provenance `hardware.nics[mgmt].speed_mbps`
    assert "hardware.nics[mgmt].speed_mbps" not in prov
    assert prov["hardware.nics[mgmt]"].layer_kind == "override"

    # Replacing a dict with a scalar prunes stale child provenance paths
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


def test_cut_vertices_ignore_planned_switches_and_dns_edges_and_detect_stranding() -> None:
    base = default_topology()
    cuts = find_cut_vertices(base)
    # Without logical dns_record cycles, pihole-host IS properly recognized as a live cut vertex
    assert {"brain-1", "pihole-host", "workstation-1", "unifi-sw-1"} <= set(cuts)

    # Adding a PLANNED parallel switch must NOT mask live unifi-sw-1 from the cut set
    planned_sw = FleetNode(
        id="unifi-sw-planned",
        label="Planned Redundant Switch",
        lifecycle="planned",
        config=UniFiSwitchConfig(
            management_ip="192.168.2.11",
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

    # Deleting gateway's only uplink strands live gateway-1 -> blocked with CONTROL_PLANE_STRANDED
    no_gw_link = TopologyGraph(
        racks=base.racks,
        nodes=base.nodes,
        edges=[edge for edge in base.edges if edge.id != "eth-sw-gw"],
    )
    strand_plan = build_plan(
        base, Draft(draft_id="strand-gw", title="Drop GW", base_revision=1, created_at=1.0, graph=no_gw_link)
    )
    assert strand_plan.blocked is True
    assert any(diag.code == "CONTROL_PLANE_STRANDED" and diag.severity == "error" for diag in strand_plan.diagnostics)

    # Demoting brain-1 to workload + decommissioned in a draft CANNOT downgrade control_plane_critical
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


def test_planner_preflight_risk_guards_and_real_dependency_toposort() -> None:
    base = default_topology()

    # Non-controllable bitwarden-app stop or URL rewrite is NEVER low risk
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

    # Controllable app launch_url mutation is NOT low risk (only pure enabled toggle is low)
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

    # Preflight catches IP_OUTSIDE_LAN_CIDR (error!), docker_stack UPSTREAM_PORT_MISMATCH (error!), and conflicts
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
        nodes=[*base.nodes, out_of_cidr_host, clash_app],
        edges=[*base.edges, clash_switch_edge, bad_docker_upstream, bypass_auth],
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

    # Real dependency-graph toposort: new host `vm-new` MUST run BEFORE `wg-new` hosted on it!
    vm_new = FleetNode(
        id="vm-new",
        label="New Worker VM",
        config=LinuxHostConfig(hostname="vm-new", management_ip="192.168.2.77"),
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
            draft_id="add-vm-wg",
            title="Add VM + WG",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(
                racks=base.racks,
                nodes=[*base.nodes, vm_new, wg_new],
                edges=[*base.edges, eth_vm, host_wg],
            ),
        ),
    )
    ordered_ids = [step.node_id for step in topo_plan.all_steps()]
    assert ordered_ids.index("vm-new") < ordered_ids.index("wg-new")
    wg_step = next(step for step in topo_plan.all_steps() if step.node_id == "wg-new")
    assert "create-vm-new" in wg_step.depends_on


def test_usb_bundle_builder_hardening_resolved_values_and_secret_scanner() -> None:
    graph = default_topology()
    profiles = default_profiles()
    mixins = default_mixins()
    req = BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_version="v0.4.0", arcus_sha256=DUMMY_SHA)

    # Ubuntu host bundle emits valid YAML autoinstall + shlex-quoted install script with enrollment redemption
    brain = graph.node_map()["brain-1"]
    resolved_ubuntu = resolve_profile("ubuntu-server-base", profiles, mixins, defaults=node_kind_defaults("linux_host"))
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
    assert "redeem-enrollment" in ubuntu_bundle.files["bootstrap/install.sh"]
    assert "releases/download/v0.4.0/arcus" in ubuntu_bundle.files["bootstrap/install.sh"]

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

    # Injection regressions: multiline SSH key, bad hostname, shell injection in arcus_profile, unpinned version
    with pytest.raises(ValidationError):
        BundleRequest(ssh_authorized_keys=[f"{DUMMY_PUBKEY}\nbootcmd: [sh]"], arcus_sha256=DUMMY_SHA)
    with pytest.raises(ValidationError):
        BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_version="latest", arcus_sha256=DUMMY_SHA)
    with pytest.raises(ValidationError):
        LinuxHostConfig(hostname="vm1\nwrite_files: []", management_ip="192.168.2.70")
    with pytest.raises(ValidationError):
        LinuxHostConfig(hostname="vm1", management_ip="192.168.2.70", arcus_profile="x'$(touch /tmp/pwned)")

    # Secret scanner blocks private keys, passwords, and WireGuard PrivateKey lines
    fake_openssh_marker = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
    with pytest.raises(BundleSecurityError):
        scan_bundle_for_secrets({"leak.txt": f"{fake_openssh_marker}\nabc"})
    with pytest.raises(BundleSecurityError):
        scan_bundle_for_secrets({"wg0.conf": "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="})
    with pytest.raises(BundleSecurityError):
        scan_bundle_for_secrets({"creds.yml": "password: SuperSecret123"})
