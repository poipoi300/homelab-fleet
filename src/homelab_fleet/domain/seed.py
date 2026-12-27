"""Default homelab topology, profiles, and mixins modeling the target home network."""

from __future__ import annotations

from homelab_fleet.domain.profiles import HardwareMixin, NodeProfile
from homelab_fleet.domain.topology import (
    HOST_NODE_KINDS,
    AppServiceConfig,
    AutheliaAuthConfig,
    AuthPolicyEdgeData,
    BladeBayPlacement,
    CaddyProxyConfig,
    CanvasPosition,
    ClientDeviceConfig,
    DependsOnEdgeData,
    DnsRecordEdgeData,
    DockerStackConfig,
    EthernetEdgeData,
    FleetNode,
    GatewayConfig,
    HostsWorkloadEdgeData,
    HttpUpstreamEdgeData,
    IpmiBmcConfig,
    LinuxHostConfig,
    ManagesBmcEdgeData,
    PiholeDnsConfig,
    RackDefinition,
    SecretRef,
    T3EnvironmentConfig,
    TopologyEdge,
    TopologyGraph,
    TrueNasBladeConfig,
    UniFiSwitchConfig,
    UUnitPlacement,
    WireGuardPeerEdgeData,
    WireGuardVpnConfig,
    bounded_slug,
)


def default_profiles() -> dict[str, NodeProfile]:
    """Built-in base profiles ready to clone across identical rack blades and hosts."""
    return {
        "blade-truenas-scale": NodeProfile(
            id="blade-truenas-scale",
            title="TrueNAS SCALE Compute/Storage Blade",
            node_kind="truenas_blade",
            description="Standard blade profile cloned from truenas-r1-c1 across all 4 rack bays.",
            values={
                "hostname": "truenas-r{row}-c{col}",
                "management_ip": "{mgmt_ip}",
                "api_url": "https://{mgmt_ip}",
                "zfs_pools": ["tank"],
                "hardware": {"nics": [{"id": "mgmt", "speed_mbps": 1000}], "fan_policy": "quiet"},
            },
        ),
        "ubuntu-server-base": NodeProfile(
            id="ubuntu-server-base",
            title="Ubuntu Server Base (arcus apt)",
            node_kind="linux_host",
            description="Base Ubuntu profile managed via arcus apt backend and unattended ~/.agents sync.",
            values={
                "os_family": "ubuntu",
                "ssh_user": "operator",
                "ssh_port": 22,
                "arcus_profile": "server-base",
                "packages": ["ca-certificates", "curl", "git", "htop", "openssl", "tmux", "wireguard-tools"],
                "vault_sync": {
                    "server_url": "https://vault.homelab.example",
                    "bindings": [
                        {
                            "id": "gh-cli",
                            "item": "homelab/github/fleet-pat",
                            "attribute": "password",
                            "target": "gh",
                            "optional": True,
                        },
                    ],
                },
            },
        ),
        "ubuntu-t3-worker": NodeProfile(
            id="ubuntu-t3-worker",
            title="Ubuntu T3 Compute Worker VM",
            node_kind="linux_host",
            extends="ubuntu-server-base",
            description="Headless build/agent VM hosted on TrueNAS blades running t3 up --lan.",
            values={
                "arcus_profile": "server-worker",
                "packages": {"$append": ["build-essential", "sccache", "podman"]},
                "vault_sync": {
                    "bindings": [
                        {
                            "id": "openrouter-env",
                            "item": "homelab/ai/openrouter",
                            "attribute": "password",
                            "target": "env",
                            "env_var": "OPENROUTER_API_KEY",
                            "optional": True,
                        },
                    ],
                },
            },
        ),
    }


def default_mixins() -> dict[str, HardwareMixin]:
    """Reusable hardware and role mixins layered cleanly without fragile text patches."""
    return {
        "mixin-10gbe-nic": HardwareMixin(
            id="mixin-10gbe-nic",
            title="10GbE SFP+ Uplinks",
            applies_to=["truenas_blade", "linux_host"],
            description="Upgrades or appends a 10GbE SFP+ NIC on upgraded blades.",
            values={"hardware": {"nics": [{"id": "sfp0", "speed_mbps": 10000}]}},
        ),
        "mixin-nvme-cache": HardwareMixin(
            id="mixin-nvme-cache",
            title="NVMe L2ARC / SLOG Cache",
            applies_to=["truenas_blade"],
            description="Adds NVMe cache pool metadata for blades with upgraded flash storage.",
            values={"zfs_pools": {"$append": ["nvme-fast"]}},
        ),
        "mixin-quiet-fans": HardwareMixin(
            id="mixin-quiet-fans",
            title="Quiet Fan Curve",
            applies_to=["truenas_blade", "ipmi_bmc"],
            description="Lower acoustic floor for home rack placement.",
            values={"hardware": {"fan_policy": "quiet"}},
        ),
    }


def default_topology() -> TopologyGraph:
    """Seed topology mirroring 192.168.2.1..5, UniFi switch, 4 blade bays, and workstation-1."""
    rack = RackDefinition(
        id="rack-main",
        name="Home Rack 1",
        total_u=12,
        chassis_id="chassis-blades-1",
        blade_rows=2,
        blade_cols=2,
    )

    nodes: list[FleetNode] = [
        FleetNode(
            id="gateway-1",
            label="Gateway",
            control_plane_role="critical_path",
            config=GatewayConfig(
                management_ip="192.168.2.1",
                lan_cidr="192.168.2.0/24",
                dhcp_range_start="192.168.2.20",
                dhcp_range_end="192.168.2.254",
            ),
            rack_placement=UUnitPlacement(rack_id="rack-main", u_start=12, u_height=1),
            canvas_pos=CanvasPosition(x=640, y=40),
            tags=["network", "spine"],
        ),
        FleetNode(
            id="unifi-sw-1",
            label="UniFi Switch",
            control_plane_role="critical_path",
            config=UniFiSwitchConfig(
                management_ip="192.168.2.19",
                controller_flavor="none",
                controller_url="https://192.168.2.2:8443",
                port_count=24,
                vlans=[1, 10, 20],
                api_secret=SecretRef(provider="bitwarden", ref="bw://homelab/unifi/api-token"),
            ),
            rack_placement=UUnitPlacement(rack_id="rack-main", u_start=11, u_height=1),
            canvas_pos=CanvasPosition(x=40, y=260),
            tags=["network", "spine", "unifi"],
        ),
        FleetNode(
            id="brain-1",
            label="Brain & Interconnect",
            control_plane_role="hub",
            profile_id="ubuntu-server-base",
            overrides={"arcus_profile": "server-brain", "keep_lightweight": True},
            config=LinuxHostConfig(
                hostname="brain-1",
                os_family="ubuntu",
                management_ip="192.168.2.2",
                ssh_user="operator",
                arcus_profile="server-brain",
                keep_lightweight=True,
            ),
            rack_placement=UUnitPlacement(rack_id="rack-main", u_start=10, u_height=1),
            canvas_pos=CanvasPosition(x=640, y=260),
            tags=["brain", "interconnect", "ubuntu"],
        ),
        FleetNode(
            id="pihole-host",
            label="Pi-hole Host",
            control_plane_role="critical_path",
            config=LinuxHostConfig(
                hostname="pihole-1",
                os_family="raspbian",
                management_ip="192.168.2.3",
                ssh_user="pi",
                arcus_profile="raspbian-dns",
            ),
            rack_placement=UUnitPlacement(rack_id="rack-main", u_start=9, u_height=1),
            canvas_pos=CanvasPosition(x=640, y=480),
            tags=["dns", "raspberry-pi"],
        ),
        FleetNode(
            id="pihole-1",
            label="Pi-hole DNS",
            control_plane_role="critical_path",
            config=PiholeDnsConfig(
                host_node_id="pihole-host",
                management_ip="192.168.2.3",
                local_domain="box",
                web_port=8080,
                api_secret=SecretRef(provider="bitwarden", ref="bw://homelab/pihole/api-token"),
            ),
            canvas_pos=CanvasPosition(x=940, y=480),
            tags=["dns", "core"],
        ),
        FleetNode(
            id="caddy-1",
            label="Caddy Reverse Proxy",
            control_plane_role="critical_path",
            config=CaddyProxyConfig(host_node_id="brain-1", deployment="docker_compose"),
            canvas_pos=CanvasPosition(x=1240, y=260),
            tags=["ingress", "docker"],
        ),
        FleetNode(
            id="authelia-1",
            label="Authelia SSO",
            control_plane_role="critical_path",
            config=AutheliaAuthConfig(
                host_node_id="brain-1",
                deployment="docker_compose",
                public_url="https://auth.homelab.example",
            ),
            canvas_pos=CanvasPosition(x=940, y=40),
            tags=["auth", "docker"],
        ),
        FleetNode(
            id="wireguard-1",
            label="WireGuard VPN (Bare Metal)",
            control_plane_role="critical_path",
            config=WireGuardVpnConfig(host_node_id="brain-1", deployment="bare_metal", listen_port=51820),
            canvas_pos=CanvasPosition(x=940, y=700),
            tags=["vpn", "streaming"],
        ),
        FleetNode(
            id="brain-docker",
            label="Brain Core Compose Stack",
            config=DockerStackConfig(
                host_node_id="brain-1",
                compose_project="homelab-core",
                compose_path="/srv/homelab/docker-compose.yml",
                published_ports=[8080],
            ),
            canvas_pos=CanvasPosition(x=940, y=260),
            tags=["docker"],
        ),
        FleetNode(
            id="bitwarden-app",
            label="Vaultwarden",
            config=AppServiceConfig(
                host_node_id="brain-1",
                category="Network & Core",
                runtime="docker",
                port=8222,
                launch_url="https://vault.home.arpa",
                public_url="https://vault.homelab.example",
                health_path="/alive",
                controllable=False,
            ),
            canvas_pos=CanvasPosition(x=1540, y=40),
            tags=["secrets", "core"],
        ),
        FleetNode(
            id="truenas-r1-c1",
            label="Blade R1-C1 (TrueNAS)",
            lifecycle="live",
            profile_id="blade-truenas-scale",
            mixins=["mixin-quiet-fans"],
            params={"row": 1, "col": 1, "mgmt_ip": "192.168.2.4"},
            config=TrueNasBladeConfig(
                hostname="truenas-r1-c1",
                management_ip="192.168.2.4",
                api_url="https://192.168.2.4",
                bmc_node_id="truenas-r1-c1-ipmi",
                zfs_pools=["tank"],
                api_secret=SecretRef(provider="bitwarden", ref="bw://homelab/truenas-r1-c1/api-key"),
            ),
            rack_placement=BladeBayPlacement(rack_id="rack-main", chassis_id="chassis-blades-1", row=1, col=1),
            canvas_pos=CanvasPosition(x=640, y=700),
            tags=["blade", "truenas", "storage"],
        ),
        FleetNode(
            id="truenas-r1-c1-ipmi",
            label="Blade R1-C1 IPMI",
            lifecycle="live",
            config=IpmiBmcConfig(
                management_ip="192.168.2.5",
                lan_mode="shared_ncsi",
                target_node_id="truenas-r1-c1",
                fan_policy="quiet",
                bmc_secret=SecretRef(provider="bitwarden", ref="bw://homelab/truenas-r1-c1/ipmi"),
            ),
            canvas_pos=CanvasPosition(x=340, y=700),
            tags=["ipmi", "blade"],
        ),
        FleetNode(
            id="truenas-r1-c2",
            label="Blade R1-C2 (Planned)",
            lifecycle="planned",
            profile_id="blade-truenas-scale",
            mixins=["mixin-quiet-fans"],
            params={"row": 1, "col": 2, "mgmt_ip": "192.168.2.6"},
            config=TrueNasBladeConfig(
                hostname="truenas-r1-c2",
                management_ip="192.168.2.6",
                api_url="https://192.168.2.6",
                bmc_node_id="truenas-r1-c2-ipmi",
                zfs_pools=["tank"],
            ),
            rack_placement=BladeBayPlacement(rack_id="rack-main", chassis_id="chassis-blades-1", row=1, col=2),
            canvas_pos=CanvasPosition(x=640, y=920),
            tags=["blade", "truenas", "planned"],
        ),
        FleetNode(
            id="truenas-r1-c2-ipmi",
            label="Blade R1-C2 IPMI",
            lifecycle="planned",
            config=IpmiBmcConfig(
                management_ip="192.168.2.7",
                target_node_id="truenas-r1-c2",
                fan_policy="quiet",
            ),
            canvas_pos=CanvasPosition(x=340, y=920),
            tags=["ipmi", "blade", "planned"],
        ),
        FleetNode(
            id="truenas-r2-c1",
            label="Blade R2-C1 (Planned)",
            lifecycle="planned",
            profile_id="blade-truenas-scale",
            mixins=["mixin-quiet-fans"],
            params={"row": 2, "col": 1, "mgmt_ip": "192.168.2.8"},
            config=TrueNasBladeConfig(
                hostname="truenas-r2-c1",
                management_ip="192.168.2.8",
                api_url="https://192.168.2.8",
                bmc_node_id="truenas-r2-c1-ipmi",
                zfs_pools=["tank"],
            ),
            rack_placement=BladeBayPlacement(rack_id="rack-main", chassis_id="chassis-blades-1", row=2, col=1),
            canvas_pos=CanvasPosition(x=640, y=1140),
            tags=["blade", "truenas", "planned"],
        ),
        FleetNode(
            id="truenas-r2-c1-ipmi",
            label="Blade R2-C1 IPMI",
            lifecycle="planned",
            config=IpmiBmcConfig(
                management_ip="192.168.2.9",
                target_node_id="truenas-r2-c1",
                fan_policy="quiet",
            ),
            canvas_pos=CanvasPosition(x=340, y=1140),
            tags=["ipmi", "blade", "planned"],
        ),
        FleetNode(
            id="truenas-r2-c2",
            label="Blade R2-C2 (Planned)",
            lifecycle="planned",
            profile_id="blade-truenas-scale",
            mixins=["mixin-quiet-fans"],
            params={"row": 2, "col": 2, "mgmt_ip": "192.168.2.12"},
            config=TrueNasBladeConfig(
                hostname="truenas-r2-c2",
                management_ip="192.168.2.12",
                api_url="https://192.168.2.12",
                bmc_node_id="truenas-r2-c2-ipmi",
                zfs_pools=["tank"],
            ),
            rack_placement=BladeBayPlacement(rack_id="rack-main", chassis_id="chassis-blades-1", row=2, col=2),
            canvas_pos=CanvasPosition(x=640, y=1360),
            tags=["blade", "truenas", "planned"],
        ),
        FleetNode(
            id="truenas-r2-c2-ipmi",
            label="Blade R2-C2 IPMI",
            lifecycle="planned",
            config=IpmiBmcConfig(
                management_ip="192.168.2.13",
                target_node_id="truenas-r2-c2",
                fan_policy="quiet",
            ),
            canvas_pos=CanvasPosition(x=340, y=1360),
            tags=["ipmi", "blade", "planned"],
        ),
        FleetNode(
            id="workstation-1",
            label="workstation-1.home.arpa",
            control_plane_role="operator",
            config=LinuxHostConfig(
                hostname="workstation-1.home.arpa",
                os_family="arch",
                management_ip="192.168.2.10",
                ssh_user="operator",
                arcus_profile="desktop",
            ),
            canvas_pos=CanvasPosition(x=1240, y=700),
            tags=["workstation", "arch", "gpu"],
        ),
        FleetNode(
            id="sillytavern-app",
            label="SillyTavern",
            config=AppServiceConfig(
                host_node_id="brain-1",
                category="AI & Creative",
                runtime="docker",
                bind_host="0.0.0.0",
                port=8000,
                launch_url="http://sillytavern.internal",
                health_path="/",
                controllable=True,
                lifecycle_policy="desired_state",
                compose_service="sillytavern",
            ),
            canvas_pos=CanvasPosition(x=1540, y=260),
            tags=["ai", "docker"],
        ),
        FleetNode(
            id="comfyui-app",
            label="ComfyUI",
            lifecycle="planned",
            config=AppServiceConfig(
                host_node_id="workstation-1",
                category="AI & Creative",
                runtime="external",
                bind_host="127.0.0.1",
                port=8188,
                launch_url="http://127.0.0.1:8188",
                health_path="/",
                controllable=False,
                enabled=False,
            ),
            canvas_pos=CanvasPosition(x=1540, y=480),
            tags=["ai", "gpu", "workstation", "planned"],
        ),
        FleetNode(
            id="forge-dashboard-app",
            label="Forge Dashboard",
            config=AppServiceConfig(
                host_node_id="workstation-1",
                category="Dev & Forge",
                runtime="forge_project",
                bind_host="127.0.0.1",
                port=8760,
                launch_url="http://127.0.0.1:8760",
                health_path="/api/health",
                controllable=True,
                forge_project_id="forge-dashboard",
            ),
            canvas_pos=CanvasPosition(x=1540, y=700),
            tags=["forge", "dev"],
        ),
        FleetNode(
            id="t3-desktop",
            label="T3 Code (workstation-1)",
            config=T3EnvironmentConfig(
                host_node_id="workstation-1",
                environment_label="workstation-1.home.arpa",
                transport="lan",
                port=3773,
                balance_weight="manual_only",
            ),
            canvas_pos=CanvasPosition(x=1540, y=920),
            tags=["t3", "agents"],
        ),
        FleetNode(
            id="operator-phone",
            label="Android Phone",
            config=ClientDeviceConfig(
                device_class="phone",
                os_family="android",
                device_name="Android Phone",
                access_routes=["lan_wifi", "wireguard", "t3_connect", "cloudflare_public"],
                t3_client=True,
            ),
            canvas_pos=CanvasPosition(x=1240, y=920),
            tags=["client", "mobile", "android", "t3"],
        ),
    ]

    edges: list[TopologyEdge] = [
        TopologyEdge(
            id="eth-sw-gw",
            source_node="unifi-sw-1",
            source_socket="ports",
            target_node="gateway-1",
            target_socket="lan-uplink",
            data=EthernetEdgeData(switch_port=1, vlan_id=1, trunk_vlans=[10, 20], speed_mbps=2500),
        ),
        TopologyEdge(
            id="eth-sw-brain",
            source_node="unifi-sw-1",
            source_socket="ports",
            target_node="brain-1",
            target_socket="nic",
            data=EthernetEdgeData(switch_port=2, vlan_id=1, speed_mbps=2500),
        ),
        TopologyEdge(
            id="eth-sw-pihole",
            source_node="unifi-sw-1",
            source_socket="ports",
            target_node="pihole-host",
            target_socket="nic",
            data=EthernetEdgeData(switch_port=3, vlan_id=1, poe=True, speed_mbps=1000),
        ),
        TopologyEdge(
            id="eth-sw-blade-r1c1",
            source_node="unifi-sw-1",
            source_socket="ports",
            target_node="truenas-r1-c1",
            target_socket="nic",
            data=EthernetEdgeData(switch_port=4, vlan_id=1, speed_mbps=10000),
        ),
        TopologyEdge(
            id="eth-sw-workstation",
            source_node="unifi-sw-1",
            source_socket="ports",
            target_node="workstation-1",
            target_socket="nic",
            data=EthernetEdgeData(switch_port=8, vlan_id=1, speed_mbps=2500),
        ),
        TopologyEdge(
            id="bmc-r1c1",
            source_node="truenas-r1-c1-ipmi",
            source_socket="manages",
            target_node="truenas-r1-c1",
            target_socket="bmc",
            data=ManagesBmcEdgeData(channel="lanplus"),
        ),
        TopologyEdge(
            id="bmc-r1c2",
            source_node="truenas-r1-c2-ipmi",
            source_socket="manages",
            target_node="truenas-r1-c2",
            target_socket="bmc",
            data=ManagesBmcEdgeData(channel="lanplus"),
        ),
        TopologyEdge(
            id="bmc-r2c1",
            source_node="truenas-r2-c1-ipmi",
            source_socket="manages",
            target_node="truenas-r2-c1",
            target_socket="bmc",
            data=ManagesBmcEdgeData(channel="lanplus"),
        ),
        TopologyEdge(
            id="bmc-r2c2",
            source_node="truenas-r2-c2-ipmi",
            source_socket="manages",
            target_node="truenas-r2-c2",
            target_socket="bmc",
            data=ManagesBmcEdgeData(channel="lanplus"),
        ),
        TopologyEdge(
            id="host-brain-caddy",
            source_node="brain-1",
            source_socket="workloads",
            target_node="caddy-1",
            target_socket="hosted-on",
            data=HostsWorkloadEdgeData(isolation="docker"),
        ),
        TopologyEdge(
            id="host-brain-authelia",
            source_node="brain-1",
            source_socket="workloads",
            target_node="authelia-1",
            target_socket="hosted-on",
            data=HostsWorkloadEdgeData(isolation="docker"),
        ),
        TopologyEdge(
            id="host-brain-wg",
            source_node="brain-1",
            source_socket="workloads",
            target_node="wireguard-1",
            target_socket="hosted-on",
            data=HostsWorkloadEdgeData(isolation="native"),
        ),
        TopologyEdge(
            id="host-brain-docker",
            source_node="brain-1",
            source_socket="workloads",
            target_node="brain-docker",
            target_socket="hosted-on",
            data=HostsWorkloadEdgeData(isolation="docker"),
        ),
        TopologyEdge(
            id="host-brain-bitwarden",
            source_node="brain-1",
            source_socket="workloads",
            target_node="bitwarden-app",
            target_socket="hosted-on",
            data=HostsWorkloadEdgeData(isolation="docker"),
        ),
        TopologyEdge(
            id="host-pi-pihole",
            source_node="pihole-host",
            source_socket="workloads",
            target_node="pihole-1",
            target_socket="hosted-on",
            data=HostsWorkloadEdgeData(isolation="native"),
        ),
        TopologyEdge(
            id="host-brain-sillytavern",
            source_node="brain-1",
            source_socket="workloads",
            target_node="sillytavern-app",
            target_socket="hosted-on",
            data=HostsWorkloadEdgeData(isolation="docker"),
        ),
        TopologyEdge(
            id="host-pc-comfyui",
            source_node="workstation-1",
            source_socket="workloads",
            target_node="comfyui-app",
            target_socket="hosted-on",
            data=HostsWorkloadEdgeData(isolation="native"),
        ),
        TopologyEdge(
            id="host-pc-forge",
            source_node="workstation-1",
            source_socket="workloads",
            target_node="forge-dashboard-app",
            target_socket="hosted-on",
            data=HostsWorkloadEdgeData(isolation="native"),
        ),
        TopologyEdge(
            id="host-pc-t3",
            source_node="workstation-1",
            source_socket="workloads",
            target_node="t3-desktop",
            target_socket="hosted-on",
            data=HostsWorkloadEdgeData(isolation="native"),
        ),
        TopologyEdge(
            id="wg-peer-pc",
            source_node="wireguard-1",
            source_socket="peers",
            target_node="workstation-1",
            target_socket="wg-client",
            data=WireGuardPeerEdgeData(allowed_ips=["10.8.0.2/32"]),
        ),
        TopologyEdge(
            id="wg-peer-phone",
            source_node="wireguard-1",
            source_socket="peers",
            target_node="operator-phone",
            target_socket="wg-client",
            data=WireGuardPeerEdgeData(allowed_ips=["10.8.0.3/32"]),
        ),
        TopologyEdge(
            id="dep-phone-t3-desktop",
            source_node="operator-phone",
            source_socket="depends",
            target_node="t3-desktop",
            target_socket="dep-in",
            data=DependsOnEdgeData(hard=False),
        ),
        TopologyEdge(
            id="dep-phone-bitwarden",
            source_node="operator-phone",
            source_socket="depends",
            target_node="bitwarden-app",
            target_socket="dep-in",
            data=DependsOnEdgeData(hard=False),
        ),
        TopologyEdge(
            id="auth-home-arpa",
            source_node="authelia-1",
            source_socket="policies",
            target_node="caddy-1",
            target_socket="auth",
            data=AuthPolicyEdgeData(domain_pattern="*.home.arpa", policy="two_factor"),
        ),
        TopologyEdge(
            id="auth-vault-bypass",
            source_node="authelia-1",
            source_socket="policies",
            target_node="caddy-1",
            target_socket="auth",
            data=AuthPolicyEdgeData(
                domain_pattern="vault.home.arpa",
                policy="bypass",
                justification=(
                    "Vaultwarden handles native mobile and desktop client auth and 2FA directly; "
                    "forward-auth breaks native clients."
                ),
            ),
        ),
        TopologyEdge(
            id="http-vault",
            source_node="caddy-1",
            source_socket="upstreams",
            target_node="bitwarden-app",
            target_socket="http-in",
            data=HttpUpstreamEdgeData(hostname="vault.home.arpa", upstream_port=8222, auth_required=False),
        ),
        TopologyEdge(
            id="http-sillytavern",
            source_node="caddy-1",
            source_socket="upstreams",
            target_node="sillytavern-app",
            target_socket="http-in",
            data=HttpUpstreamEdgeData(
                hostname="sillytavern.internal",
                entrypoint="lan_http",
                upstream_port=8000,
                auth_required=False,
            ),
        ),
        TopologyEdge(
            id="dns-vault",
            source_node="pihole-1",
            source_socket="records",
            target_node="caddy-1",
            target_socket="dns-target",
            data=DnsRecordEdgeData(fqdn="vault.home.arpa", record_type="A", target_ip="192.168.2.2"),
        ),
        TopologyEdge(
            id="dns-sillytavern",
            source_node="pihole-1",
            source_socket="records",
            target_node="caddy-1",
            target_socket="dns-target",
            data=DnsRecordEdgeData(fqdn="sillytavern.internal", record_type="CNAME", target_host="brain-1.home.arpa"),
        ),
        TopologyEdge(
            id="dns-tavern",
            source_node="pihole-1",
            source_socket="records",
            target_node="caddy-1",
            target_socket="dns-target",
            data=DnsRecordEdgeData(fqdn="tavern.internal", record_type="CNAME", target_host="brain-1.home.arpa"),
        ),
        TopologyEdge(
            id="dns-fleet",
            source_node="pihole-1",
            source_socket="records",
            target_node="caddy-1",
            target_socket="dns-target",
            data=DnsRecordEdgeData(fqdn="fleet.internal", record_type="CNAME", target_host="brain-1.home.arpa"),
        ),
    ]

    return TopologyGraph(schema_version=1, revision=1, racks=[rack], nodes=nodes, edges=edges)


_LEGACY_SEED_LABELS: dict[str, str] = {
    "gateway-1": "Gateway (.1)",
    "brain-1": "Brain & Interconnect (.2)",
    "pihole-host": "Pi-hole Host (.3)",
    "bitwarden-app": "Bitwarden / Vaultwarden",
    "truenas-r1-c1-ipmi": "Blade R1-C1 IPMI (.5)",
    "truenas-r1-c2-ipmi": "Blade R1-C2 IPMI (.7)",
    "truenas-r2-c1-ipmi": "Blade R2-C1 IPMI (.9)",
    "truenas-r2-c2-ipmi": "Blade R2-C2 IPMI (.11)",
    "workstation-1": "workstation-1.home.arpa (Workstation)",
    "forge-dashboard-app": "forge dashboard",
}


_SILLYTAVERN_MANUAL_OVERRIDE_KEYS: frozenset[str] = frozenset(
    {"systemd_unit", "compose_file", "compose_service", "supervisor"}
)


def _is_legacy_workstation_sillytavern(node: FleetNode) -> bool:
    """Return True when `sillytavern-app` still matches a legacy workstation seed shape without operator pins."""
    if not isinstance(node.config, AppServiceConfig) or node.lifecycle == "decommissioned":
        return False
    cfg = node.config
    if cfg.host_node_id != "workstation-1" or cfg.descriptor_sha256 is not None:
        return False
    if any(key in node.overrides for key in _SILLYTAVERN_MANUAL_OVERRIDE_KEYS):
        return False
    is_pre_m24 = (
        cfg.runtime == "external"
        and cfg.bind_host == "0.0.0.0"
        and cfg.launch_url == "http://192.168.2.50:8000"
        and cfg.service_contract_id is None
    )
    is_mid_m24 = (
        cfg.runtime == "external"
        and cfg.bind_host == "127.0.0.1"
        and cfg.launch_url == "http://127.0.0.1:8000"
        and cfg.service_contract_id is None
    )
    is_m24_contract = (
        cfg.runtime == "systemd"
        and cfg.bind_host == "127.0.0.1"
        and cfg.launch_url == "http://127.0.0.1:8000"
        and cfg.lifecycle_policy == "on_demand"
        and cfg.service_contract_id == "sillytavern"
    )
    return is_pre_m24 or is_mid_m24 or is_m24_contract


def _allocate_edge_id(preferred: str, used_ids: set[str]) -> str:
    candidate = preferred
    suffix = 2
    while candidate in used_ids:
        candidate = bounded_slug("", preferred, f"-{suffix}")
        suffix += 1
    used_ids.add(candidate)
    return candidate


def build_seed_corrections_graph(committed: TopologyGraph) -> tuple[TopologyGraph, list[str]]:
    """Compute a non-destructive graph applying updated seed defaults only where legacy defaults remain."""
    seed = default_topology()
    seed_nodes = seed.node_map()
    committed_nodes = committed.node_map()
    brain_node = committed_nodes.get("brain-1")
    brain_can_host_live = (
        brain_node is not None and brain_node.kind in HOST_NODE_KINDS and brain_node.lifecycle == "live"
    )
    brain_can_host_non_live = (
        brain_node is not None and brain_node.kind in HOST_NODE_KINDS and brain_node.lifecycle != "decommissioned"
    )
    changes: list[str] = []
    legacy_r1c1_ipmi_edge_data = EthernetEdgeData(switch_port=5, vlan_id=1, speed_mbps=1000)
    has_legacy_r1c1_ipmi_edge = any(
        e.id == "eth-sw-ipmi-r1c1"
        and e.source_node == "unifi-sw-1"
        and e.target_node == "truenas-r1-c1-ipmi"
        and isinstance(e.data, EthernetEdgeData)
        and e.data == legacy_r1c1_ipmi_edge_data
        for e in committed.edges
    )
    has_r1c1_host_eth = any(
        e.id == "eth-sw-blade-r1c1" and e.target_node == "truenas-r1-c1" and isinstance(e.data, EthernetEdgeData)
        for e in committed.edges
    )
    migrate_r1c1_ncsi = has_legacy_r1c1_ipmi_edge and has_r1c1_host_eth
    silly_migrated_to_brain = False

    next_nodes: list[FleetNode] = []

    for node in committed.nodes:
        target = seed_nodes.get(node.id)
        if target is None:
            next_nodes.append(node.model_copy(deep=True))
            continue
        updated = node.model_copy(deep=True)
        legacy_label = _LEGACY_SEED_LABELS.get(node.id)
        if legacy_label is not None and updated.label == legacy_label and updated.label != target.label:
            updated = updated.model_copy(update={"label": target.label})
            changes.append(f"{node.id}.label -> {target.label!r}")

        if (
            node.id == "gateway-1"
            and isinstance(updated.config, GatewayConfig)
            and isinstance(target.config, GatewayConfig)
        ):
            if updated.config.dhcp_range_start == "192.168.2.100" and updated.config.dhcp_range_end == "192.168.2.220":
                updated = updated.model_copy(
                    update={
                        "config": updated.config.model_copy(
                            update={
                                "dhcp_range_start": target.config.dhcp_range_start,
                                "dhcp_range_end": target.config.dhcp_range_end,
                            }
                        )
                    }
                )
                changes.append("gateway-1.dhcp_range -> 192.168.2.20..254")
        elif (
            node.id == "unifi-sw-1"
            and isinstance(updated.config, UniFiSwitchConfig)
            and isinstance(target.config, UniFiSwitchConfig)
        ):
            if updated.config.management_ip == "192.168.2.20":
                updated = updated.model_copy(
                    update={"config": updated.config.model_copy(update={"management_ip": target.config.management_ip})}
                )
                changes.append(f"unifi-sw-1.management_ip -> {target.config.management_ip}")
        elif (
            node.id == "pihole-1"
            and isinstance(updated.config, PiholeDnsConfig)
            and isinstance(target.config, PiholeDnsConfig)
        ):
            ph_updates: dict[str, object] = {}
            if updated.config.web_port == 80 and target.config.web_port != 80:
                ph_updates["web_port"] = target.config.web_port
                changes.append(f"pihole-1.web_port -> {target.config.web_port}")
            if updated.config.local_domain == "home.arpa" and target.config.local_domain != "home.arpa":
                ph_updates["local_domain"] = target.config.local_domain
                changes.append(f"pihole-1.local_domain -> {target.config.local_domain}")
            if ph_updates:
                updated = updated.model_copy(update={"config": updated.config.model_copy(update=ph_updates)})
        elif (
            node.id == "brain-docker"
            and isinstance(updated.config, DockerStackConfig)
            and isinstance(target.config, DockerStackConfig)
        ):
            if (
                updated.config.compose_path == "/opt/homelab/docker-compose.yml"
                and target.config.compose_path != "/opt/homelab/docker-compose.yml"
            ):
                updated = updated.model_copy(
                    update={"config": updated.config.model_copy(update={"compose_path": target.config.compose_path})}
                )
                changes.append(f"brain-docker.compose_path -> {target.config.compose_path}")
        elif (
            node.id == "truenas-r2-c2"
            and isinstance(updated.config, TrueNasBladeConfig)
            and isinstance(target.config, TrueNasBladeConfig)
        ):
            if updated.lifecycle == "planned" and updated.config.management_ip == "192.168.2.10":
                new_params = dict(updated.params)
                new_params["mgmt_ip"] = target.config.management_ip
                updated = updated.model_copy(
                    update={
                        "params": new_params,
                        "config": updated.config.model_copy(
                            update={
                                "management_ip": target.config.management_ip,
                                "api_url": target.config.api_url,
                            }
                        ),
                    }
                )
                changes.append(f"truenas-r2-c2.management_ip -> {target.config.management_ip}")
        elif (
            node.id == "bitwarden-app"
            and isinstance(updated.config, AppServiceConfig)
            and isinstance(target.config, AppServiceConfig)
        ):
            if updated.config.public_url is None and target.config.public_url is not None:
                updated = updated.model_copy(
                    update={"config": updated.config.model_copy(update={"public_url": target.config.public_url})}
                )
                changes.append(f"bitwarden-app.public_url -> {target.config.public_url}")
        elif (
            node.id == "authelia-1"
            and isinstance(updated.config, AutheliaAuthConfig)
            and isinstance(target.config, AutheliaAuthConfig)
        ):
            if updated.config.public_url is None and target.config.public_url is not None:
                updated = updated.model_copy(
                    update={"config": updated.config.model_copy(update={"public_url": target.config.public_url})}
                )
                changes.append(f"authelia-1.public_url -> {target.config.public_url}")
        elif (
            node.id == "truenas-r1-c1-ipmi"
            and isinstance(updated.config, IpmiBmcConfig)
            and isinstance(target.config, IpmiBmcConfig)
        ):
            if updated.config.lan_mode == "dedicated" and migrate_r1c1_ncsi:
                updated = updated.model_copy(
                    update={"config": updated.config.model_copy(update={"lan_mode": target.config.lan_mode})}
                )
                changes.append("truenas-r1-c1-ipmi.lan_mode -> shared_ncsi")
        elif (
            node.id == "truenas-r2-c2-ipmi"
            and isinstance(updated.config, IpmiBmcConfig)
            and isinstance(target.config, IpmiBmcConfig)
        ):
            if updated.lifecycle == "planned" and updated.config.management_ip == "192.168.2.11":
                updated = updated.model_copy(
                    update={"config": updated.config.model_copy(update={"management_ip": target.config.management_ip})}
                )
                changes.append(f"truenas-r2-c2-ipmi.management_ip -> {target.config.management_ip}")
        elif (
            node.id == "workstation-1"
            and isinstance(updated.config, LinuxHostConfig)
            and isinstance(target.config, LinuxHostConfig)
        ):
            if updated.config.management_ip == "192.168.2.50":
                updated = updated.model_copy(
                    update={"config": updated.config.model_copy(update={"management_ip": target.config.management_ip})}
                )
                changes.append(f"workstation-1.management_ip -> {target.config.management_ip}")
        elif (
            node.id == "sillytavern-app"
            and isinstance(updated.config, AppServiceConfig)
            and isinstance(target.config, AppServiceConfig)
        ):
            can_migrate_brain = brain_can_host_live if updated.lifecycle == "live" else brain_can_host_non_live
            if can_migrate_brain and _is_legacy_workstation_sillytavern(updated):
                next_tags: list[str] = []
                for tag in updated.tags:
                    mapped = "docker" if tag == "workstation" else tag
                    if mapped not in next_tags:
                        next_tags.append(mapped)
                if "docker" not in next_tags:
                    next_tags.append("docker")
                updated = updated.model_copy(
                    update={
                        "tags": next_tags,
                        "config": updated.config.model_copy(
                            update={
                                "host_node_id": target.config.host_node_id,
                                "runtime": target.config.runtime,
                                "bind_host": target.config.bind_host,
                                "launch_url": target.config.launch_url,
                                "lifecycle_policy": target.config.lifecycle_policy,
                                "service_contract_id": target.config.service_contract_id,
                                "compose_service": target.config.compose_service,
                            }
                        ),
                    }
                )
                silly_migrated_to_brain = True
                changes.append("sillytavern-app -> docker on brain-1 (http://sillytavern.internal)")
        elif (
            node.id == "comfyui-app"
            and isinstance(updated.config, AppServiceConfig)
            and isinstance(target.config, AppServiceConfig)
        ):
            if updated.lifecycle == "live" and updated.config.launch_url == "http://192.168.2.50:8188":
                preserved_tags = [tag for tag in updated.tags if tag != "live"]
                if "planned" not in preserved_tags:
                    preserved_tags.append("planned")
                updated = updated.model_copy(
                    update={
                        "lifecycle": "planned",
                        "tags": preserved_tags,
                        "config": updated.config.model_copy(
                            update={
                                "bind_host": target.config.bind_host,
                                "launch_url": target.config.launch_url,
                                "controllable": False,
                                "enabled": False,
                            }
                        ),
                    }
                )
                changes.append("comfyui-app -> planned (awaiting Windows migration)")
        elif (
            node.id == "forge-dashboard-app"
            and isinstance(updated.config, AppServiceConfig)
            and isinstance(target.config, AppServiceConfig)
            and updated.config.launch_url == "http://192.168.2.50:8760"
        ):
            updated = updated.model_copy(
                update={
                    "config": updated.config.model_copy(
                        update={"bind_host": target.config.bind_host, "launch_url": target.config.launch_url}
                    )
                }
            )
            changes.append("forge-dashboard-app -> loopback 127.0.0.1:8760")

        next_nodes.append(updated)

    next_node_map = {n.id: n for n in next_nodes}
    caddy_node = next_node_map.get("caddy-1")
    caddy_active = (
        caddy_node is not None
        and isinstance(caddy_node.config, CaddyProxyConfig)
        and caddy_node.lifecycle != "decommissioned"
    )
    pihole_node = next_node_map.get("pihole-1")
    pihole_box_active = (
        pihole_node is not None
        and isinstance(pihole_node.config, PiholeDnsConfig)
        and pihole_node.lifecycle != "decommissioned"
        and pihole_node.config.local_domain == "box"
    )
    silly_node = next_node_map.get("sillytavern-app")
    silly_cfg = (
        silly_node.config if silly_node is not None and isinstance(silly_node.config, AppServiceConfig) else None
    )
    silly_is_remote_loopback = (
        silly_cfg is not None
        and silly_cfg.bind_host in {"127.0.0.1", "localhost", "::1"}
        and (
            not caddy_active
            or (
                caddy_node is not None
                and isinstance(caddy_node.config, CaddyProxyConfig)
                and caddy_node.config.host_node_id != silly_cfg.host_node_id
            )
        )
    )
    silly_on_brain_box = (
        silly_node is not None
        and silly_cfg is not None
        and silly_node.lifecycle != "decommissioned"
        and silly_cfg.host_node_id == "brain-1"
        and silly_cfg.runtime == "docker"
        and silly_cfg.launch_url == "http://sillytavern.internal"
        and not silly_is_remote_loopback
    )
    r1c1_ipmi = next_node_map.get("truenas-r1-c1-ipmi")
    r1c1_is_shared_ncsi = (
        r1c1_ipmi is not None
        and isinstance(r1c1_ipmi.config, IpmiBmcConfig)
        and r1c1_ipmi.config.lan_mode == "shared_ncsi"
    )

    other_caddy_hostnames = {
        edge.data.hostname.lower()
        for edge in committed.edges
        if edge.id != "http-sillytavern"
        and edge.source_node == "caddy-1"
        and isinstance(edge.data, HttpUpstreamEdgeData)
    }
    other_pihole_fqdns = {
        edge.data.fqdn.lower()
        for edge in committed.edges
        if edge.id != "dns-tavern" and edge.source_node == "pihole-1" and isinstance(edge.data, DnsRecordEdgeData)
    }

    next_edges: list[TopologyEdge] = []
    has_brain_silly_host_edge = False
    for edge in committed.edges:
        if migrate_r1c1_ncsi and r1c1_is_shared_ncsi and edge.id == "eth-sw-ipmi-r1c1":
            changes.append("removed duplicate switch port edge 'eth-sw-ipmi-r1c1' (shared NC-SI on port 4)")
            continue
        if (
            silly_migrated_to_brain
            and isinstance(edge.data, HostsWorkloadEdgeData)
            and edge.target_node == "sillytavern-app"
        ):
            if edge.source_node == "brain-1":
                has_brain_silly_host_edge = True
                next_edges.append(edge.model_copy(deep=True))
            else:
                changes.append(f"removed legacy workstation hosting edge {edge.id!r}")
            continue
        if (
            silly_is_remote_loopback
            and edge.id == "http-sillytavern"
            and isinstance(edge.data, HttpUpstreamEdgeData)
            and edge.target_node == "sillytavern-app"
        ):
            changes.append(f"removed loopback-crossing seed edge {edge.id!r}")
            continue
        if (
            silly_is_remote_loopback
            and edge.id == "dns-tavern"
            and edge.source_node == "pihole-1"
            and isinstance(edge.data, DnsRecordEdgeData)
            and edge.data.fqdn == "tavern.home.arpa"
            and edge.data.record_type == "A"
            and edge.data.target_ip == "192.168.2.2"
        ):
            changes.append(f"removed loopback-crossing seed edge {edge.id!r}")
            continue
        if (
            caddy_active
            and silly_on_brain_box
            and silly_cfg is not None
            and edge.id == "http-sillytavern"
            and edge.source_node == "caddy-1"
            and edge.target_node == "sillytavern-app"
            and isinstance(edge.data, HttpUpstreamEdgeData)
            and edge.data.hostname == "tavern.home.arpa"
            and "sillytavern.internal" not in other_caddy_hostnames
        ):
            next_edges.append(
                edge.model_copy(
                    update={
                        "data": HttpUpstreamEdgeData(
                            hostname="sillytavern.internal",
                            entrypoint="lan_http",
                            upstream_port=silly_cfg.port,
                            auth_required=False,
                        )
                    }
                )
            )
            changes.append("http-sillytavern -> lan_http sillytavern.internal")
            continue
        if (
            caddy_active
            and pihole_box_active
            and silly_on_brain_box
            and edge.id == "dns-tavern"
            and edge.source_node == "pihole-1"
            and edge.target_node == "caddy-1"
            and isinstance(edge.data, DnsRecordEdgeData)
            and edge.data.fqdn == "tavern.home.arpa"
            and edge.data.record_type == "A"
            and edge.data.target_ip == "192.168.2.2"
            and "tavern.internal" not in other_pihole_fqdns
        ):
            next_edges.append(
                edge.model_copy(
                    update={
                        "data": DnsRecordEdgeData(
                            fqdn="tavern.internal",
                            record_type="CNAME",
                            target_ip=None,
                            target_host="brain-1.home.arpa",
                        )
                    }
                )
            )
            changes.append("dns-tavern -> CNAME tavern.internal -> brain-1.home.arpa")
            continue
        if (
            edge.id == "auth-vault-bypass"
            and isinstance(edge.data, AuthPolicyEdgeData)
            and edge.data.justification
            and "Bitwarden/Vaultwarden" in edge.data.justification
        ):
            next_edges.append(
                edge.model_copy(
                    update={
                        "data": edge.data.model_copy(
                            update={
                                "justification": edge.data.justification.replace("Bitwarden/Vaultwarden", "Vaultwarden")
                            }
                        )
                    }
                )
            )
            changes.append("auth-vault-bypass.justification -> Vaultwarden")
            continue
        next_edges.append(edge.model_copy(deep=True))

    used_edge_ids = {edge.id for edge in next_edges}
    if silly_migrated_to_brain and not has_brain_silly_host_edge:
        host_edge_id = _allocate_edge_id("host-brain-sillytavern", used_edge_ids)
        next_edges.append(
            TopologyEdge(
                id=host_edge_id,
                source_node="brain-1",
                source_socket="workloads",
                target_node="sillytavern-app",
                target_socket="hosted-on",
                data=HostsWorkloadEdgeData(isolation="docker"),
            )
        )
        changes.append(f"added Docker hosting edge {host_edge_id!r} (brain-1 -> sillytavern-app)")

    if caddy_active and silly_on_brain_box and silly_cfg is not None:
        has_silly_http = "http-sillytavern" in used_edge_ids or any(
            edge.source_node == "caddy-1"
            and isinstance(edge.data, HttpUpstreamEdgeData)
            and edge.data.hostname.lower() == "sillytavern.internal"
            for edge in next_edges
        )
        if not has_silly_http:
            used_edge_ids.add("http-sillytavern")
            next_edges.append(
                TopologyEdge(
                    id="http-sillytavern",
                    source_node="caddy-1",
                    source_socket="upstreams",
                    target_node="sillytavern-app",
                    target_socket="http-in",
                    data=HttpUpstreamEdgeData(
                        hostname="sillytavern.internal",
                        entrypoint="lan_http",
                        upstream_port=silly_cfg.port,
                        auth_required=False,
                    ),
                )
            )
            changes.append("added Caddy LAN-HTTP route 'http-sillytavern' (sillytavern.internal)")

    if caddy_active and pihole_box_active:
        existing_pihole_fqdns = {
            edge.data.fqdn.lower()
            for edge in next_edges
            if edge.source_node == "pihole-1" and isinstance(edge.data, DnsRecordEdgeData)
        }
        desired_box_cnames: list[tuple[str, str]] = [("dns-fleet", "fleet.internal")]
        if silly_on_brain_box:
            desired_box_cnames = [
                ("dns-sillytavern", "sillytavern.internal"),
                ("dns-tavern", "tavern.internal"),
                *desired_box_cnames,
            ]
        for edge_id, fqdn in desired_box_cnames:
            if edge_id in used_edge_ids or fqdn in existing_pihole_fqdns:
                continue
            used_edge_ids.add(edge_id)
            existing_pihole_fqdns.add(fqdn)
            next_edges.append(
                TopologyEdge(
                    id=edge_id,
                    source_node="pihole-1",
                    source_socket="records",
                    target_node="caddy-1",
                    target_socket="dns-target",
                    data=DnsRecordEdgeData(fqdn=fqdn, record_type="CNAME", target_host="brain-1.home.arpa"),
                )
            )
            changes.append(f"added Pi-hole CNAME {edge_id!r} ({fqdn} -> brain-1.home.arpa)")

    next_graph = TopologyGraph(
        schema_version=committed.schema_version,
        revision=committed.revision,
        racks=[rack.model_copy(deep=True) for rack in committed.racks],
        nodes=next_nodes,
        edges=next_edges,
    )
    return next_graph, changes
