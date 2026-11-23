"""Typed homelab topology graph: nodes, sockets, edges, drafts, and secret references."""

from __future__ import annotations

import ipaddress
import re
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator, model_validator

from homelab_fleet.domain.ui import ui

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
BLADE_HOSTNAME_RE = re.compile(r"^truenas-r([1-9][0-9]*)-c([1-9][0-9]*)$")
_INLINE_SECRET_MARKERS = ("-----BEGIN ", "sk-", "ghp_", "xai-", "op_service_account_")

NodeKind = Literal[
    "gateway",
    "unifi_switch",
    "linux_host",
    "truenas_blade",
    "ipmi_bmc",
    "pihole_dns",
    "caddy_proxy",
    "authelia_auth",
    "wireguard_vpn",
    "docker_stack",
    "app_service",
    "t3_environment",
]

NodeLifecycle = Literal["live", "planned", "decommissioned"]
ControlPlaneRole = Literal["hub", "operator", "critical_path", "workload"]
SocketDirection = Literal["in", "out"]

SocketKind = Literal[
    "ethernet",
    "manages_bmc",
    "dns_record",
    "http_upstream",
    "auth_policy",
    "wireguard_peer",
    "hosts_workload",
    "depends_on",
]

CanvasLayer = Literal["physical", "network", "apps"]


def validate_slug(value: str, label: str = "id") -> str:
    """Validate stable lowercase slug identifiers."""
    if not SLUG_RE.fullmatch(value):
        raise ValueError(f"{label} {value!r} must match ^[a-z0-9][a-z0-9-]{{0,62}}$")
    return value


def validate_ip(value: str) -> str:
    """Validate an IPv4 or IPv6 literal and return its canonical form."""
    return str(ipaddress.ip_address(value))


def validate_cidr(value: str) -> str:
    """Validate an IPv4 or IPv6 network CIDR."""
    return str(ipaddress.ip_network(value, strict=False))


class SecretRef(BaseModel):
    """Opaque pointer to a secret stored outside the fleet graph."""

    model_config = ConfigDict(extra="forbid")

    provider: Literal["bitwarden", "onepassword", "keyring", "env"] = Field(
        json_schema_extra=ui(
            widget="select",
            enum_labels={
                "bitwarden": "Bitwarden",
                "onepassword": "1Password",
                "keyring": "OS Keyring",
                "env": "Environment Variable",
            },
        )
    )
    ref: str = Field(min_length=1, max_length=256, json_schema_extra=ui(format="code"))

    @field_validator("ref")
    @classmethod
    def _reject_inline_secret(cls, value: str) -> str:
        trimmed = value.strip()
        if not trimmed:
            raise ValueError("secret reference must not be blank")
        if any(marker in trimmed for marker in _INLINE_SECRET_MARKERS):
            raise ValueError("SecretRef must hold a lookup reference, never raw secret material")
        return trimmed


class SocketSpec(BaseModel):
    """Declared connection point on a node kind."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    label: str
    kind: SocketKind
    direction: SocketDirection
    layer: CanvasLayer
    multi: bool = True


# --- Kind-specific typed configurations ---


class GatewayConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["gateway"] = "gateway"
    management_ip: str = Field(json_schema_extra=ui(format="code", group="Network"))
    lan_cidr: str = Field(default="192.168.2.0/24", json_schema_extra=ui(format="code", group="Network"))
    dhcp_range_start: str | None = Field(default=None, json_schema_extra=ui(format="code", group="Network"))
    dhcp_range_end: str | None = Field(default=None, json_schema_extra=ui(format="code", group="Network"))

    @field_validator("management_ip")
    @classmethod
    def _check_ip(cls, value: str) -> str:
        return validate_ip(value)

    @field_validator("lan_cidr")
    @classmethod
    def _check_cidr(cls, value: str) -> str:
        return validate_cidr(value)


class UniFiSwitchConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["unifi_switch"] = "unifi_switch"
    management_ip: str = Field(json_schema_extra=ui(format="code", group="Switch"))
    controller_url: str = Field(json_schema_extra=ui(format="url", group="Switch"))
    site: str = Field(default="default", min_length=1, json_schema_extra=ui(group="Switch"))
    port_count: int = Field(default=24, ge=4, le=96, json_schema_extra=ui(group="Hardware"))
    vlans: list[int] = Field(default_factory=lambda: [1], json_schema_extra=ui(group="Network"))
    api_secret: SecretRef | None = Field(default=None, json_schema_extra=ui(group="Credentials", advanced=True))

    @field_validator("management_ip")
    @classmethod
    def _check_ip(cls, value: str) -> str:
        return validate_ip(value)

    @field_validator("vlans")
    @classmethod
    def _check_vlans(cls, values: list[int]) -> list[int]:
        if not values:
            raise ValueError("switch must declare at least one VLAN")
        for vlan in values:
            if not 1 <= vlan <= 4094:
                raise ValueError(f"VLAN {vlan} out of valid range 1..4094")
        return sorted(set(values))


class LinuxHostConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["linux_host"] = "linux_host"
    hostname: str = Field(min_length=1, json_schema_extra=ui(format="code", group="Identity"))
    os_family: Literal["arch", "ubuntu", "debian", "raspbian"] = Field(
        default="ubuntu", json_schema_extra=ui(widget="select", group="Identity")
    )
    management_ip: str = Field(json_schema_extra=ui(format="code", group="Network"))
    ssh_user: str = Field(default="admin", min_length=1, json_schema_extra=ui(group="Access"))
    ssh_port: int = Field(default=22, ge=1, le=65535, json_schema_extra=ui(group="Access", advanced=True))
    arcus_profile: str | None = Field(default=None, json_schema_extra=ui(group="Config Sync"))
    keep_lightweight: bool = Field(
        default=False,
        json_schema_extra=ui(
            widget="toggle",
            group="Policy",
            help="Reserve this host for brain/interconnect duties rather than heavy compute workloads.",
        ),
    )

    @field_validator("management_ip")
    @classmethod
    def _check_ip(cls, value: str) -> str:
        return validate_ip(value)


class TrueNasBladeConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["truenas_blade"] = "truenas_blade"
    hostname: str = Field(min_length=1, json_schema_extra=ui(format="code", group="Blade"))
    management_ip: str = Field(json_schema_extra=ui(format="code", group="Network"))
    api_url: str = Field(json_schema_extra=ui(format="url", group="API"))
    bmc_node_id: str | None = Field(default=None, json_schema_extra=ui(format="code", group="Hardware"))
    zfs_pools: list[str] = Field(default_factory=list, json_schema_extra=ui(widget="tags", group="Storage"))
    api_secret: SecretRef | None = Field(default=None, json_schema_extra=ui(group="Credentials", advanced=True))

    @field_validator("management_ip")
    @classmethod
    def _check_ip(cls, value: str) -> str:
        return validate_ip(value)


class IpmiBmcConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["ipmi_bmc"] = "ipmi_bmc"
    management_ip: str = Field(json_schema_extra=ui(format="code", group="Network"))
    protocol: Literal["ipmi", "redfish"] = Field(default="ipmi", json_schema_extra=ui(widget="select", group="BMC"))
    target_node_id: str = Field(min_length=1, json_schema_extra=ui(format="code", group="BMC"))
    fan_policy: Literal["quiet", "balanced", "performance"] = Field(
        default="quiet", json_schema_extra=ui(widget="select", group="Thermals")
    )
    max_temp_c: int = Field(default=78, ge=40, le=105, json_schema_extra=ui(unit="C", group="Thermals"))
    bmc_secret: SecretRef | None = Field(default=None, json_schema_extra=ui(group="Credentials", advanced=True))

    @field_validator("management_ip")
    @classmethod
    def _check_ip(cls, value: str) -> str:
        return validate_ip(value)


class PiholeDnsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["pihole_dns"] = "pihole_dns"
    host_node_id: str = Field(min_length=1, json_schema_extra=ui(format="code", group="Placement"))
    management_ip: str = Field(json_schema_extra=ui(format="code", group="Network"))
    local_domain: str = Field(default="home.arpa", min_length=1, json_schema_extra=ui(group="DNS"))
    web_port: int = Field(default=80, ge=1, le=65535, json_schema_extra=ui(group="DNS"))
    api_secret: SecretRef | None = Field(default=None, json_schema_extra=ui(group="Credentials", advanced=True))

    @field_validator("management_ip")
    @classmethod
    def _check_ip(cls, value: str) -> str:
        return validate_ip(value)


class CaddyProxyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["caddy_proxy"] = "caddy_proxy"
    host_node_id: str = Field(min_length=1, json_schema_extra=ui(format="code", group="Placement"))
    deployment: Literal["docker_compose", "systemd"] = Field(
        default="docker_compose", json_schema_extra=ui(widget="select", group="Runtime")
    )
    http_port: int = Field(default=80, ge=1, le=65535, json_schema_extra=ui(group="Network"))
    https_port: int = Field(default=443, ge=1, le=65535, json_schema_extra=ui(group="Network"))
    tls_mode: Literal["internal", "acme"] = Field(
        default="internal", json_schema_extra=ui(widget="select", group="TLS")
    )


class AutheliaAuthConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["authelia_auth"] = "authelia_auth"
    host_node_id: str = Field(min_length=1, json_schema_extra=ui(format="code", group="Placement"))
    deployment: Literal["docker_compose", "systemd"] = Field(
        default="docker_compose", json_schema_extra=ui(widget="select", group="Runtime")
    )
    port: int = Field(default=9091, ge=1, le=65535, json_schema_extra=ui(group="Network"))
    default_policy: Literal["deny", "one_factor", "two_factor"] = Field(
        default="two_factor", json_schema_extra=ui(widget="select", group="Policy")
    )


class WireGuardVpnConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["wireguard_vpn"] = "wireguard_vpn"
    host_node_id: str = Field(min_length=1, json_schema_extra=ui(format="code", group="Placement"))
    deployment: Literal["bare_metal", "container"] = Field(
        default="bare_metal",
        json_schema_extra=ui(
            widget="select",
            group="Runtime",
            help="Bare-metal kernel WireGuard avoids container networking overhead for game streaming.",
        ),
    )
    interface: str = Field(default="wg0", min_length=1, json_schema_extra=ui(format="code", group="Network"))
    listen_port: int = Field(default=51820, ge=1, le=65535, json_schema_extra=ui(group="Network"))
    tunnel_cidr: str = Field(default="10.8.0.0/24", json_schema_extra=ui(format="code", group="Network"))

    @field_validator("tunnel_cidr")
    @classmethod
    def _check_cidr(cls, value: str) -> str:
        return validate_cidr(value)


class DockerStackConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["docker_stack"] = "docker_stack"
    host_node_id: str = Field(min_length=1, json_schema_extra=ui(format="code", group="Placement"))
    compose_project: str = Field(min_length=1, json_schema_extra=ui(format="code", group="Compose"))
    compose_path: str = Field(min_length=1, json_schema_extra=ui(format="path", group="Compose"))
    published_ports: list[int] = Field(default_factory=list, json_schema_extra=ui(group="Network"))

    @field_validator("published_ports")
    @classmethod
    def _check_ports(cls, ports: list[int]) -> list[int]:
        for port in ports:
            if not 1 <= port <= 65535:
                raise ValueError(f"port {port} out of range 1..65535")
        return sorted(set(ports))


class AppServiceConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["app_service"] = "app_service"
    host_node_id: str = Field(min_length=1, json_schema_extra=ui(format="code", group="Placement"))
    category: str = Field(default="Apps", min_length=1, json_schema_extra=ui(group="Dashboard"))
    runtime: Literal["forge_project", "systemd", "docker", "truenas_app", "external"] = Field(
        default="external", json_schema_extra=ui(widget="select", group="Runtime")
    )
    bind_host: str = Field(default="0.0.0.0", min_length=1, json_schema_extra=ui(format="code", group="Network"))
    port: int = Field(ge=1, le=65535, json_schema_extra=ui(group="Network"))
    protocol: Literal["tcp", "udp"] = Field(default="tcp", json_schema_extra=ui(widget="select", group="Network"))
    launch_url: str = Field(min_length=1, json_schema_extra=ui(format="url", group="Dashboard"))
    health_path: str | None = Field(default=None, json_schema_extra=ui(format="code", group="Health"))
    controllable: bool = Field(default=True, json_schema_extra=ui(widget="toggle", group="Runtime"))
    enabled: bool = Field(default=True, json_schema_extra=ui(widget="toggle", group="Runtime"))
    forge_project_id: str | None = Field(default=None, json_schema_extra=ui(format="code", group="Forge"))


class T3EnvironmentConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["t3_environment"] = "t3_environment"
    host_node_id: str = Field(min_length=1, json_schema_extra=ui(format="code", group="Placement"))
    environment_label: str = Field(min_length=1, json_schema_extra=ui(group="T3 Code"))
    transport: Literal["lan", "tailscale", "connect"] = Field(
        default="lan", json_schema_extra=ui(widget="select", group="Network")
    )
    port: int = Field(default=3773, ge=1, le=65535, json_schema_extra=ui(group="Network"))
    balance_weight: Literal["prefer", "normal", "less_often", "manual_only"] = Field(
        default="normal", json_schema_extra=ui(widget="select", group="Load Balancing")
    )


NodeConfig = Annotated[
    GatewayConfig
    | UniFiSwitchConfig
    | LinuxHostConfig
    | TrueNasBladeConfig
    | IpmiBmcConfig
    | PiholeDnsConfig
    | CaddyProxyConfig
    | AutheliaAuthConfig
    | WireGuardVpnConfig
    | DockerStackConfig
    | AppServiceConfig
    | T3EnvironmentConfig,
    Field(discriminator="kind"),
]


class CanvasPosition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    x: float = 0.0
    y: float = 0.0


class UUnitPlacement(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["u_unit"] = "u_unit"
    rack_id: str = Field(min_length=1)
    u_start: int = Field(ge=1, le=60)
    u_height: int = Field(default=1, ge=1, le=20)


class BladeBayPlacement(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["blade_bay"] = "blade_bay"
    rack_id: str = Field(min_length=1)
    chassis_id: str = Field(min_length=1)
    row: int = Field(ge=1, le=16)
    col: int = Field(ge=1, le=16)


RackPlacement = Annotated[UUnitPlacement | BladeBayPlacement, Field(discriminator="kind")]


class FleetNode(BaseModel):
    """One modeled node in the homelab fleet graph."""

    model_config = ConfigDict(extra="forbid")

    id: str
    label: str = Field(min_length=1, max_length=120)
    lifecycle: NodeLifecycle = Field(
        default="live",
        json_schema_extra=ui(
            format="badge",
            tones={"live": "good", "planned": "info", "decommissioned": "neutral"},
        ),
    )
    control_plane_role: ControlPlaneRole = Field(default="workload")
    config: NodeConfig
    profile_id: str | None = None
    mixins: list[str] = Field(default_factory=list)
    overrides: dict[str, JsonValue] = Field(default_factory=dict)
    params: dict[str, str | int | bool] = Field(default_factory=dict)
    rack_placement: RackPlacement | None = None
    canvas_pos: CanvasPosition = Field(default_factory=CanvasPosition)
    tags: list[str] = Field(default_factory=list)

    @property
    def kind(self) -> NodeKind:
        return self.config.kind

    @field_validator("id")
    @classmethod
    def _check_id(cls, value: str) -> str:
        return validate_slug(value, "node.id")


# --- Typed edge metadata ---


class EthernetEdgeData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["ethernet"] = "ethernet"
    switch_port: int = Field(ge=1, le=96)
    vlan_id: int = Field(default=1, ge=1, le=4094)
    trunk_vlans: list[int] = Field(default_factory=list)
    poe: bool = False
    speed_mbps: int | None = Field(default=None, ge=10, le=100000)


class ManagesBmcEdgeData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["manages_bmc"] = "manages_bmc"
    channel: str = Field(default="lanplus", min_length=1)


class DnsRecordEdgeData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["dns_record"] = "dns_record"
    fqdn: str = Field(min_length=1)
    record_type: Literal["A", "AAAA", "CNAME"] = "A"
    target_ip: str | None = None

    @field_validator("target_ip")
    @classmethod
    def _check_target_ip(cls, value: str | None) -> str | None:
        return None if value is None else validate_ip(value)


class HttpUpstreamEdgeData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["http_upstream"] = "http_upstream"
    hostname: str = Field(min_length=1)
    upstream_port: int = Field(ge=1, le=65535)
    tls_upstream: bool = False
    websocket: bool = False
    auth_required: bool = True


class AuthPolicyEdgeData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["auth_policy"] = "auth_policy"
    domain_pattern: str = Field(min_length=1)
    policy: Literal["bypass", "one_factor", "two_factor", "deny"] = "two_factor"
    justification: str | None = None


class WireGuardPeerEdgeData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["wireguard_peer"] = "wireguard_peer"
    allowed_ips: list[str] = Field(min_length=1)
    keepalive_s: int | None = Field(default=25, ge=0, le=300)

    @field_validator("allowed_ips")
    @classmethod
    def _check_cidrs(cls, values: list[str]) -> list[str]:
        return [validate_cidr(value) for value in values]


class HostsWorkloadEdgeData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["hosts_workload"] = "hosts_workload"
    isolation: Literal["native", "docker", "vm", "lxc"] = "native"


class DependsOnEdgeData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["depends_on"] = "depends_on"
    hard: bool = True


EdgeData = Annotated[
    EthernetEdgeData
    | ManagesBmcEdgeData
    | DnsRecordEdgeData
    | HttpUpstreamEdgeData
    | AuthPolicyEdgeData
    | WireGuardPeerEdgeData
    | HostsWorkloadEdgeData
    | DependsOnEdgeData,
    Field(discriminator="kind"),
]


class TopologyEdge(BaseModel):
    """Typed directed connection between two node sockets."""

    model_config = ConfigDict(extra="forbid")

    id: str
    source_node: str
    source_socket: str = Field(min_length=1)
    target_node: str
    target_socket: str = Field(min_length=1)
    data: EdgeData

    @field_validator("id")
    @classmethod
    def _check_id(cls, value: str) -> str:
        return validate_slug(value, "edge.id")

    @model_validator(mode="after")
    def _no_self_loop(self) -> TopologyEdge:
        if self.source_node == self.target_node:
            raise ValueError(f"edge {self.id!r} cannot connect node {self.source_node!r} to itself")
        return self


# --- Socket catalog per node kind ---

NODE_SOCKETS: dict[NodeKind, tuple[SocketSpec, ...]] = {
    "gateway": (
        SocketSpec(id="lan-uplink", label="LAN uplink", kind="ethernet", direction="in", layer="physical"),
        SocketSpec(id="dep-in", label="Required by", kind="depends_on", direction="in", layer="network"),
    ),
    "unifi_switch": (
        SocketSpec(id="ports", label="Switch ports", kind="ethernet", direction="out", layer="physical"),
        SocketSpec(id="uplink", label="Uplink", kind="ethernet", direction="in", layer="physical"),
    ),
    "linux_host": (
        SocketSpec(id="nic", label="Ethernet NIC", kind="ethernet", direction="in", layer="physical"),
        SocketSpec(id="bmc", label="BMC", kind="manages_bmc", direction="in", layer="physical"),
        SocketSpec(id="workloads", label="Hosted workloads", kind="hosts_workload", direction="out", layer="apps"),
        SocketSpec(id="wg-client", label="WireGuard peer", kind="wireguard_peer", direction="in", layer="network"),
        SocketSpec(id="dns-target", label="DNS target", kind="dns_record", direction="in", layer="network"),
    ),
    "truenas_blade": (
        SocketSpec(id="nic", label="Ethernet NIC", kind="ethernet", direction="in", layer="physical"),
        SocketSpec(id="bmc", label="BMC", kind="manages_bmc", direction="in", layer="physical"),
        SocketSpec(id="workloads", label="VMs & Apps", kind="hosts_workload", direction="out", layer="apps"),
        SocketSpec(id="http-in", label="WebUI / API", kind="http_upstream", direction="in", layer="apps"),
        SocketSpec(id="dns-target", label="DNS target", kind="dns_record", direction="in", layer="network"),
    ),
    "ipmi_bmc": (
        SocketSpec(id="nic", label="IPMI port", kind="ethernet", direction="in", layer="physical"),
        SocketSpec(id="manages", label="Manages host", kind="manages_bmc", direction="out", layer="physical"),
        SocketSpec(id="dns-target", label="DNS target", kind="dns_record", direction="in", layer="network"),
    ),
    "pihole_dns": (
        SocketSpec(id="hosted-on", label="Hosted on", kind="hosts_workload", direction="in", layer="apps"),
        SocketSpec(id="records", label="DNS records", kind="dns_record", direction="out", layer="network"),
        SocketSpec(id="http-in", label="Admin UI", kind="http_upstream", direction="in", layer="apps"),
        SocketSpec(id="dep-in", label="Required by", kind="depends_on", direction="in", layer="network"),
    ),
    "caddy_proxy": (
        SocketSpec(id="hosted-on", label="Hosted on", kind="hosts_workload", direction="in", layer="apps"),
        SocketSpec(id="upstreams", label="HTTP upstreams", kind="http_upstream", direction="out", layer="apps"),
        SocketSpec(id="auth", label="Auth guard", kind="auth_policy", direction="in", layer="apps"),
        SocketSpec(id="dns-target", label="DNS target", kind="dns_record", direction="in", layer="network"),
    ),
    "authelia_auth": (
        SocketSpec(id="hosted-on", label="Hosted on", kind="hosts_workload", direction="in", layer="apps"),
        SocketSpec(id="policies", label="Auth policies", kind="auth_policy", direction="out", layer="apps"),
        SocketSpec(id="http-in", label="Portal", kind="http_upstream", direction="in", layer="apps"),
    ),
    "wireguard_vpn": (
        SocketSpec(id="hosted-on", label="Hosted on", kind="hosts_workload", direction="in", layer="apps"),
        SocketSpec(id="peers", label="VPN peers", kind="wireguard_peer", direction="out", layer="network"),
        SocketSpec(id="dep-in", label="Required by", kind="depends_on", direction="in", layer="network"),
    ),
    "docker_stack": (
        SocketSpec(id="hosted-on", label="Hosted on", kind="hosts_workload", direction="in", layer="apps"),
        SocketSpec(id="http-in", label="HTTP upstream", kind="http_upstream", direction="in", layer="apps"),
        SocketSpec(id="depends", label="Depends on", kind="depends_on", direction="out", layer="apps"),
        SocketSpec(id="dep-in", label="Required by", kind="depends_on", direction="in", layer="apps"),
    ),
    "app_service": (
        SocketSpec(id="hosted-on", label="Hosted on", kind="hosts_workload", direction="in", layer="apps"),
        SocketSpec(id="http-in", label="HTTP upstream", kind="http_upstream", direction="in", layer="apps"),
        SocketSpec(id="dns-target", label="DNS target", kind="dns_record", direction="in", layer="network"),
        SocketSpec(id="depends", label="Depends on", kind="depends_on", direction="out", layer="apps"),
        SocketSpec(id="dep-in", label="Required by", kind="depends_on", direction="in", layer="apps"),
    ),
    "t3_environment": (
        SocketSpec(id="hosted-on", label="Hosted on", kind="hosts_workload", direction="in", layer="apps"),
        SocketSpec(id="http-in", label="HTTP upstream", kind="http_upstream", direction="in", layer="apps"),
        SocketSpec(id="depends", label="Depends on", kind="depends_on", direction="out", layer="apps"),
        SocketSpec(id="dep-in", label="Required by", kind="depends_on", direction="in", layer="apps"),
    ),
}


def socket_lookup(kind: NodeKind, socket_id: str) -> SocketSpec | None:
    """Return the socket specification on `kind`, or None if undeclared."""
    for spec in NODE_SOCKETS[kind]:
        if spec.id == socket_id:
            return spec
    return None


class RackDefinition(BaseModel):
    """Physical rack container with optional blade chassis grid."""

    model_config = ConfigDict(extra="forbid")

    id: str
    name: str = Field(min_length=1, max_length=120)
    total_u: int = Field(default=12, ge=1, le=60)
    chassis_id: str | None = Field(default=None)
    blade_rows: int = Field(default=0, ge=0, le=16)
    blade_cols: int = Field(default=0, ge=0, le=16)

    @field_validator("id")
    @classmethod
    def _check_id(cls, value: str) -> str:
        return validate_slug(value, "rack.id")

    @model_validator(mode="after")
    def _check_blade_grid(self) -> RackDefinition:
        if (self.blade_rows > 0) != (self.blade_cols > 0):
            raise ValueError("blade_rows and blade_cols must both be > 0 or both be 0")
        if self.blade_rows > 0 and not self.chassis_id:
            raise ValueError("chassis_id is required when a rack has blade bays")
        return self


class TopologyGraph(BaseModel):
    """Complete desired-state homelab model: racks, typed nodes, and typed edges."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    revision: int = Field(default=1, ge=1)
    racks: list[RackDefinition] = Field(default_factory=list)
    nodes: list[FleetNode] = Field(default_factory=list)
    edges: list[TopologyEdge] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_graph_invariants(self) -> TopologyGraph:
        racks_by_id: dict[str, RackDefinition] = {}
        for rack in self.racks:
            if rack.id in racks_by_id:
                raise ValueError(f"duplicate rack id {rack.id!r}")
            racks_by_id[rack.id] = rack

        nodes_by_id: dict[str, FleetNode] = {}
        occupied_u: dict[tuple[str, int], str] = {}
        occupied_bays: dict[tuple[str, str, int, int], str] = {}
        for node in self.nodes:
            if node.id in nodes_by_id:
                raise ValueError(f"duplicate node id {node.id!r}")
            nodes_by_id[node.id] = node
            placement = node.rack_placement
            if placement is None:
                continue
            placed_rack = racks_by_id.get(placement.rack_id)
            if placed_rack is None:
                raise ValueError(f"node {node.id!r} references unknown rack {placement.rack_id!r}")
            if isinstance(placement, UUnitPlacement):
                end_u = placement.u_start + placement.u_height - 1
                if end_u > placed_rack.total_u:
                    raise ValueError(
                        f"node {node.id!r} occupies U{placement.u_start}..U{end_u} past rack {placed_rack.id!r}"
                    )
                for unit in range(placement.u_start, end_u + 1):
                    key = (placed_rack.id, unit)
                    if key in occupied_u:
                        raise ValueError(
                            f"rack {placed_rack.id!r} U{unit} collision between {occupied_u[key]!r} and {node.id!r}"
                        )
                    occupied_u[key] = node.id
            else:
                if placed_rack.chassis_id != placement.chassis_id:
                    raise ValueError(
                        f"node {node.id!r} references chassis {placement.chassis_id!r} not in rack {placed_rack.id!r}"
                    )
                if placement.row > placed_rack.blade_rows or placement.col > placed_rack.blade_cols:
                    raise ValueError(
                        f"node {node.id!r} bay (r{placement.row}, c{placement.col}) out of bounds "
                        f"for rack {placed_rack.id!r}"
                    )
                bay_key = (placed_rack.id, placement.chassis_id, placement.row, placement.col)
                if bay_key in occupied_bays:
                    raise ValueError(
                        f"rack {placed_rack.id!r} bay r{placement.row}-c{placement.col} collision between "
                        f"{occupied_bays[bay_key]!r} and {node.id!r}"
                    )
                occupied_bays[bay_key] = node.id
                if isinstance(node.config, TrueNasBladeConfig):
                    expected = f"truenas-r{placement.row}-c{placement.col}"
                    if node.config.hostname != expected:
                        raise ValueError(
                            f"blade {node.id!r} at bay r{placement.row}-c{placement.col} must use hostname {expected!r}"
                        )

        edge_ids: set[str] = set()
        for edge in self.edges:
            if edge.id in edge_ids:
                raise ValueError(f"duplicate edge id {edge.id!r}")
            edge_ids.add(edge.id)
            source = nodes_by_id.get(edge.source_node)
            target = nodes_by_id.get(edge.target_node)
            if source is None:
                raise ValueError(f"edge {edge.id!r} references missing source node {edge.source_node!r}")
            if target is None:
                raise ValueError(f"edge {edge.id!r} references missing target node {edge.target_node!r}")
            src_sock = socket_lookup(source.kind, edge.source_socket)
            dst_sock = socket_lookup(target.kind, edge.target_socket)
            if src_sock is None or src_sock.direction != "out":
                raise ValueError(f"edge {edge.id!r}: {source.kind}.{edge.source_socket} is not a valid output socket")
            if dst_sock is None or dst_sock.direction != "in":
                raise ValueError(f"edge {edge.id!r}: {target.kind}.{edge.target_socket} is not a valid input socket")
            if src_sock.kind != dst_sock.kind or src_sock.kind != edge.data.kind:
                raise ValueError(
                    f"edge {edge.id!r}: socket kind mismatch "
                    f"({src_sock.kind} -> {dst_sock.kind}, data={edge.data.kind})"
                )
        return self

    def node_map(self) -> dict[str, FleetNode]:
        return {node.id: node for node in self.nodes}

    def edge_map(self) -> dict[str, TopologyEdge]:
        return {edge.id: edge for edge in self.edges}


class Draft(BaseModel):
    """Staged desired-state mutation pinned to a committed base revision."""

    model_config = ConfigDict(extra="forbid")

    draft_id: str
    title: str = Field(min_length=1, max_length=140)
    base_revision: int = Field(ge=1)
    source: Literal["ui", "cli", "mcp", "inventory_import"] = "ui"
    created_at: float
    graph: TopologyGraph

    @field_validator("draft_id")
    @classmethod
    def _check_id(cls, value: str) -> str:
        return validate_slug(value, "draft_id")
