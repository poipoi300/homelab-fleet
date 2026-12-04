"""Tests for client_device modeling (phone/roaming clients), blade T3 workers, and arcus 0.14 provisioning."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from homelab_fleet.domain.planner import build_plan, find_cut_vertices
from homelab_fleet.domain.profiles import NodeProfile, resolve_profile
from homelab_fleet.domain.provisioning import BundleRequest, EnrollmentTicket, build_usb_bundle
from homelab_fleet.domain.seed import default_mixins, default_profiles, default_topology
from homelab_fleet.domain.topology import (
    ClientDeviceConfig,
    DependsOnEdgeData,
    Draft,
    FleetNode,
    HostsWorkloadEdgeData,
    LinuxHostConfig,
    T3EnvironmentConfig,
    TopologyEdge,
    node_kind_defaults,
)
from homelab_fleet.drivers.catalog import driver_catalog
from homelab_fleet.services.inventory import InventoryConfig, InventoryService

DUMMY_SHA = "a" * 64
DUMMY_PUBKEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForUnitTestsOnly operator@test"


def test_client_device_validation_and_seed_wiring() -> None:
    cfg = ClientDeviceConfig(
        device_class="phone",
        os_family="android",
        device_name="  Pixel Phone  ",
        management_ip="   ",
        access_routes=["lan_wifi", "wireguard", "lan_wifi", "t3_connect", "cloudflare_public"],
        t3_client=True,
    )
    assert cfg.device_name == "Pixel Phone"
    assert cfg.management_ip is None
    assert cfg.access_routes == ["lan_wifi", "wireguard", "t3_connect", "cloudflare_public"]

    with pytest.raises(ValidationError):
        ClientDeviceConfig(device_name="   ")
    with pytest.raises(ValidationError):
        ClientDeviceConfig(device_name="phone\nbad")
    with pytest.raises(ValidationError):
        ClientDeviceConfig(device_name="password=supersecret")
    with pytest.raises(ValidationError):
        ClientDeviceConfig(device_name="phone", management_ip="not-an-ip")
    with pytest.raises(ValidationError):
        ClientDeviceConfig.model_validate({"device_name": "phone", "management_ip": 12345})

    seed = default_topology()
    nodes = seed.node_map()
    assert "operator-phone" in nodes
    phone = nodes["operator-phone"]
    assert isinstance(phone.config, ClientDeviceConfig)
    assert phone.config.os_family == "android"
    assert phone.config.device_class == "phone"
    assert "wg-peer-phone" in seed.edge_map()

    catalog = {drv.node_kind: drv for drv in driver_catalog()}
    assert "client_device" in catalog
    assert {sock.id for sock in catalog["client_device"].sockets} == {
        "wg-client",
        "dns-target",
        "depends",
        "dep-in",
    }


def test_client_device_roaming_not_stranded_and_static_ip_validated() -> None:
    base = default_topology()
    profiles = default_profiles()
    mixins = default_mixins()

    # Adding a roaming client_device (no Ethernet cable, no static IP) must not strand the underlay.
    tablet = FleetNode(
        id="operator-tablet",
        label="Android Tablet",
        lifecycle="live",
        config=ClientDeviceConfig(
            device_class="tablet",
            os_family="android",
            device_name="Android Tablet",
            management_ip=None,
            access_routes=["lan_wifi", "t3_connect"],
            t3_client=True,
        ),
    )
    draft_roaming = Draft(
        draft_id="add-tablet",
        title="Add roaming tablet",
        base_revision=base.revision,
        created_at=1.0,
        graph=base.model_copy(update={"nodes": [*base.nodes, tablet]}),
    )
    plan_roaming = build_plan(base, draft_roaming, profiles=profiles, mixins=mixins)
    assert not plan_roaming.blocked
    assert not any(d.code == "CONTROL_PLANE_STRANDED" for d in plan_roaming.diagnostics)

    # Non-underlay client_device marked as operator/hub cannot hijack underlay root or mask hub removal.
    demoted_nodes = [
        n.model_copy(update={"control_plane_role": "workload"})
        if n.id == "brain-1"
        else n.model_copy(update={"control_plane_role": "hub"})
        if n.id == "operator-phone"
        else n
        for n in base.nodes
    ]
    draft_fake_hub = Draft(
        draft_id="fake-client-hub",
        title="Client device masquerading as hub",
        base_revision=base.revision,
        created_at=1.5,
        graph=base.model_copy(update={"nodes": demoted_nodes}),
    )
    plan_fake_hub = build_plan(base, draft_fake_hub, profiles=profiles, mixins=mixins)
    assert plan_fake_hub.blocked
    assert any(
        d.code == "CONTROL_PLANE_STRANDED" and "last live control-plane hub" in d.message
        for d in plan_fake_hub.diagnostics
    )

    # A client_device with a conflicting static IP still trips DUPLICATE_IP; outside CIDR trips IP_OUTSIDE_LAN_CIDR.
    dup_phone = tablet.model_copy(
        update={
            "id": "dup-phone",
            "config": tablet.config.model_copy(update={"management_ip": "192.168.2.10"}),
        }
    )
    draft_dup = Draft(
        draft_id="dup-client-ip",
        title="Duplicate client IP",
        base_revision=base.revision,
        created_at=2.0,
        graph=base.model_copy(update={"nodes": [*base.nodes, dup_phone]}),
    )
    plan_dup = build_plan(base, draft_dup, profiles=profiles, mixins=mixins)
    assert plan_dup.blocked
    assert any(d.code == "DUPLICATE_IP" and "dup-phone" in d.node_ids for d in plan_dup.diagnostics)

    off_cidr_phone = tablet.model_copy(
        update={
            "id": "off-cidr-phone",
            "config": tablet.config.model_copy(update={"management_ip": "10.99.0.5"}),
        }
    )
    draft_off_cidr = Draft(
        draft_id="off-cidr-client",
        title="Off-CIDR client IP",
        base_revision=base.revision,
        created_at=2.5,
        graph=base.model_copy(update={"nodes": [*base.nodes, off_cidr_phone]}),
    )
    plan_off_cidr = build_plan(base, draft_off_cidr, profiles=profiles, mixins=mixins)
    assert plan_off_cidr.blocked
    assert any(d.code == "IP_OUTSIDE_LAN_CIDR" and "off-cidr-phone" in d.node_ids for d in plan_off_cidr.diagnostics)

    # Inventory polling interval uses the dedicated client_device tier.
    inv = InventoryService.__new__(InventoryService)
    inv.config = InventoryConfig(poll_interval_s=30)
    assert inv._interval_for_kind("client_device") == 120.0


def test_truenas_worker_vm_and_t3_environment_plan_and_arcus_bootstrap() -> None:
    base = default_topology()
    profiles = default_profiles()
    mixins = default_mixins()

    worker = FleetNode(
        id="worker-r1-c1",
        label="T3 Worker VM (R1-C1)",
        lifecycle="live",
        profile_id="ubuntu-t3-worker",
        config=LinuxHostConfig(
            hostname="worker-r1-c1",
            host_node_id="truenas-r1-c1",
            os_family="ubuntu",
            management_ip="192.168.2.14",
            ssh_user="operator",
            arcus_profile="server-worker",
        ),
    )
    t3_worker = FleetNode(
        id="t3-r1-c1",
        label="T3 Code (worker-r1-c1)",
        lifecycle="live",
        config=T3EnvironmentConfig(
            host_node_id="worker-r1-c1",
            environment_label="worker-r1-c1",
            transport="connect",
            port=3773,
            balance_weight="prefer",
        ),
    )
    new_edges = [
        TopologyEdge(
            id="host-r1c1-worker",
            source_node="truenas-r1-c1",
            source_socket="workloads",
            target_node="worker-r1-c1",
            target_socket="hosted-on",
            data=HostsWorkloadEdgeData(isolation="vm"),
        ),
        TopologyEdge(
            id="host-worker-r1c1-t3",
            source_node="worker-r1-c1",
            source_socket="workloads",
            target_node="t3-r1-c1",
            target_socket="hosted-on",
            data=HostsWorkloadEdgeData(isolation="native"),
        ),
        TopologyEdge(
            id="dep-phone-t3-r1c1",
            source_node="operator-phone",
            source_socket="depends",
            target_node="t3-r1-c1",
            target_socket="dep-in",
            data=DependsOnEdgeData(hard=False),
        ),
    ]
    with_worker = base.model_copy(
        update={
            "nodes": [*base.nodes, worker, t3_worker],
            "edges": [*base.edges, *new_edges],
        }
    )
    draft = Draft(
        draft_id="add-r1c1-worker",
        title="Add R1-C1 T3 worker VM",
        base_revision=base.revision,
        created_at=3.0,
        graph=with_worker,
    )
    plan = build_plan(base, draft, profiles=profiles, mixins=mixins)
    assert not plan.blocked
    assert "truenas-r1-c1" in find_cut_vertices(with_worker)

    # Verify ubuntu-t3-worker USB bundle uses arcus 0.14 safe symlink replacement + failing `arcus on -y`
    resolved = resolve_profile(
        "ubuntu-t3-worker",
        profiles,
        mixins,
        defaults=node_kind_defaults("linux_host"),
        expected_kind="linux_host",
    )
    req = BundleRequest(ssh_authorized_keys=[DUMMY_PUBKEY], arcus_sha256=DUMMY_SHA)
    assert req.arcus_version == "v0.21.0"
    ticket = EnrollmentTicket(
        token_id="enr-worker-r1c1",
        node_id="worker-r1-c1",
        hub_url="https://192.168.2.2:8443",
        hub_cert_sha256=DUMMY_SHA,
        expires_at=9999999999.0,
        one_time_token="enr_tok_worker_r1_c1_bootstrap_token",
    )
    bundle = build_usb_bundle(worker, resolved, req, ticket)
    install_sh = bundle.files["bootstrap/install.sh"]
    assert "ln -sfn ~/.dotfiles ~/.config/arcus" in install_sh
    assert 'arcus on -y -- "$1" < /dev/null' in install_sh
    assert "|| true" not in install_sh.split("arcus on -y", 1)[1].splitlines()[0]
    assert "arcus profile select" not in install_sh

    # USB bundles reject client_device targets.
    client_profile = NodeProfile(id="phone-base", title="Phone", node_kind="client_device")
    phone = base.node_map()["operator-phone"]
    resolved_phone = resolve_profile(
        "phone-base",
        {"phone-base": client_profile},
        mixins,
        defaults=node_kind_defaults("client_device"),
        expected_kind="client_device",
    )
    phone_ticket = ticket.model_copy(update={"node_id": "operator-phone"})
    with pytest.raises(ValueError, match="does not support USB provisioning bundles"):
        build_usb_bundle(phone, resolved_phone, req, phone_ticket)
