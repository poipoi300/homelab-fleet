"""Typed homelab topology graph: nodes, sockets, edges, drafts, and secret references."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Iterable, Mapping
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator, model_validator

from homelab_fleet.domain.secrets import assert_no_inline_secrets, find_secret_violation
from homelab_fleet.domain.ui import ui

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
COMPOSE_SERVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
HOSTNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")
LINUX_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$")
BLADE_HOSTNAME_RE = re.compile(r"^truenas-r([1-9][0-9]*)-c([1-9][0-9]*)$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")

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
    "cloudflare_edge",
    "client_device",
    "prometheus_server",
]

HOST_NODE_KINDS: frozenset[NodeKind] = frozenset({"linux_host", "truenas_blade"})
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
    "cloudflare_route",
]

CanvasLayer = Literal["physical", "network", "apps"]


def validate_slug(value: str, label: str = "id") -> str:
    """Validate stable lowercase slug identifiers."""
    if not SLUG_RE.fullmatch(value):
        raise ValueError(f"{label} must match ^[a-z0-9][a-z0-9-]{{0,62}}$")
    return value


def validate_compose_service(value: str, label: str = "compose_service") -> str:
    """Validate a Docker Compose service name without leading '-' flags, control chars, or inline secrets."""
    cleaned = validate_no_control_chars(value, label).strip()
    if not COMPOSE_SERVICE_RE.fullmatch(cleaned):
        raise ValueError(f"{label} must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,127}}$")
    assert_no_inline_secrets(cleaned, label)
    return cleaned


def bounded_slug(prefix: str, core: str, suffix: str = "", *, max_len: int = 63) -> str:
    """Build a valid slug capped at `max_len`, preserving uniqueness via a short hash when truncated."""
    raw = f"{prefix}{core}{suffix}"
    if len(raw) <= max_len and SLUG_RE.fullmatch(raw):
        return raw
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]
    tail = f"-{digest}{suffix}"
    budget = max(1, max_len - len(prefix) - len(tail))
    trimmed_core = core[:budget].rstrip("-") or "id"
    candidate = f"{prefix}{trimmed_core}{tail}"
    return validate_slug(candidate[:max_len].rstrip("-"), "id")


def validate_no_control_chars(value: str, label: str = "value") -> str:
    """Reject ASCII control characters (including CR, LF, and NUL) in config strings."""
    if _CONTROL_CHARS_RE.search(value):
        raise ValueError(f"{label} must not contain control characters or newlines")
    return value


_HTTP_URL_RE = re.compile(
    r"^([A-Za-z][A-Za-z0-9+.-]*)://"
    r"(?:([^/?#@]*)@)?"
    r"(\[[0-9A-Fa-f:.]+\]|[^/?#:@]+)"
    r"(?::([^/?#]*))?"
    r"(/[^?#]*)?"
    r"(?:\?([^#]*))?"
    r"(?:#(.*))?$"
)


def parse_http_url(
    value: str,
    label: str = "url",
    *,
    allowed_schemes: frozenset[str] = frozenset({"http", "https"}),
) -> tuple[str, str, int | None, str, str, str]:
    """Pure URL parser returning `(scheme, host, port, path, query, fragment)` with strict host/port validation."""
    cleaned = validate_no_control_chars(value, label).strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise ValueError(f"{label} must be a valid URL without whitespace")
    match = _HTTP_URL_RE.fullmatch(cleaned)
    if match is None:
        raise ValueError(f"{label} must be a valid URL")
    scheme = match.group(1).lower()
    if scheme not in allowed_schemes:
        raise ValueError(f"{label} must use one of {sorted(allowed_schemes)}")
    if match.group(2) is not None:
        raise ValueError(f"{label} must not embed credentials")
    raw_host = match.group(3)
    host = raw_host[1:-1] if raw_host.startswith("[") and raw_host.endswith("]") else raw_host
    try:
        host = ipaddress.ip_address(host).compressed
    except ValueError:
        if raw_host.startswith("["):
            raise ValueError(f"{label} has an invalid IPv6 literal") from None
        host = validate_hostname(host, label)
    port_raw = match.group(4)
    port: int | None = None
    if port_raw is not None:
        if not port_raw.isdigit():
            raise ValueError(f"{label} has an invalid port")
        port = int(port_raw)
        if not 1 <= port <= 65535:
            raise ValueError(f"{label} port {port} out of range 1..65535")
    path = match.group(5) or ""
    query = match.group(6) or ""
    fragment = match.group(7) or ""
    return scheme, host, port, path, query, fragment


def validate_http_url(value: str, label: str = "url") -> str:
    """Validate a safe http:// or https:// URL without XSS schemes, embedded credentials, or invalid hosts/ports."""
    cleaned = validate_no_control_chars(value, label).strip()
    assert_no_inline_secrets(cleaned, label)
    parse_http_url(cleaned, label)
    return cleaned


def validate_optional_http_url(value: object, label: str = "public_url") -> str | None:
    """Normalize blank strings to None and validate non-empty optional http(s) URLs."""
    if value is None:
        return None
    if isinstance(value, str):
        return None if not value.strip() else validate_http_url(value, label)
    raise ValueError(f"{label} must be an http:// or https:// URL")


def validate_hostname(value: str, label: str = "hostname") -> str:
    """Validate an RFC 1123 hostname (single-line, lowercase, no injection characters)."""
    validate_no_control_chars(value, label)
    normalized = value.lower()
    if len(normalized) > 253 or not HOSTNAME_RE.fullmatch(normalized):
        raise ValueError(f"{label} must be a valid RFC 1123 hostname")
    return normalized


def validate_linux_user(value: str) -> str:
    """Validate a safe POSIX username."""
    validate_no_control_chars(value, "ssh_user")
    if not LINUX_USER_RE.fullmatch(value):
        raise ValueError("ssh_user must match ^[A-Za-z_][A-Za-z0-9_.-]{0,31}$")
    return value


def validate_ip(value: str) -> str:
    """Validate an IPv4 or IPv6 literal and return its canonical form."""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as error:
        raise ValueError("invalid IPv4 or IPv6 address") from error


def validate_cidr(value: str) -> str:
    """Validate an IPv4 or IPv6 network CIDR."""
    try:
        return str(ipaddress.ip_network(value, strict=False))
    except ValueError as error:
        raise ValueError("invalid IPv4 or IPv6 CIDR") from error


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
        validate_no_control_chars(value, "SecretRef.ref")
        trimmed = value.strip()
        if not trimmed:
            raise ValueError("secret reference must not be blank")
        if find_secret_violation(trimmed) is not None:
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

    @field_validator("dhcp_range_start", "dhcp_range_end")
    @classmethod
    def _check_optional_ip(cls, value: str | None) -> str | None:
        return None if value is None else validate_ip(value)

    @field_validator("lan_cidr")
    @classmethod
    def _check_cidr(cls, value: str) -> str:
        canonical = validate_cidr(value)
        net = ipaddress.ip_network(canonical, strict=False)
        if net.prefixlen == 0:
            raise ValueError("lan_cidr cannot be a default route (/0)")
        return canonical


class UniFiSwitchConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["unifi_switch"] = "unifi_switch"
    management_ip: str = Field(json_schema_extra=ui(format="code", group="Switch"))
    controller_flavor: Literal["unifi_os", "standalone", "none"] = Field(
        default="none",
        json_schema_extra=ui(
            widget="select",
            group="Switch",
            enum_labels={
                "unifi_os": "UniFi OS (UDM / Cloud Key Gen2)",
                "standalone": "Standalone UniFi Network Application",
                "none": "None (Observe-Only / Unmanaged)",
            },
            help="Controller API flavor. Keep 'none' until a UniFi Network controller is configured.",
        ),
    )
    standalone_auth_mode: Literal["api_key", "cookie_login"] = Field(
        default="api_key",
        json_schema_extra=ui(
            widget="select",
            group="Switch",
            visible_if={"field": "controller_flavor", "equals": "standalone"},
            enum_labels={
                "api_key": "API Key (X-API-KEY header)",
                "cookie_login": "Username:Password Session Login (/api/login)",
            },
            help="Authentication method for standalone UniFi controllers.",
        ),
    )
    controller_url: str = Field(json_schema_extra=ui(format="url", group="Switch"))
    site: str = Field(default="default", min_length=1, json_schema_extra=ui(group="Switch"))
    port_count: int = Field(default=24, ge=4, le=96, json_schema_extra=ui(group="Hardware"))
    vlans: list[int] = Field(default_factory=lambda: [1], json_schema_extra=ui(group="Network"))
    api_secret: SecretRef | None = Field(default=None, json_schema_extra=ui(group="Credentials", advanced=True))

    @model_validator(mode="before")
    @classmethod
    def _default_legacy_flavor(cls, value: object) -> object:
        # Preserve persisted pre-M2.4 configs that set api_secret without an explicit controller_flavor.
        if isinstance(value, Mapping) and "controller_flavor" not in value and value.get("api_secret") is not None:
            return {**value, "controller_flavor": "unifi_os"}
        return value

    @field_validator("management_ip")
    @classmethod
    def _check_ip(cls, value: str) -> str:
        return validate_ip(value)

    @field_validator("controller_url")
    @classmethod
    def _check_controller_url(cls, value: str) -> str:
        return validate_http_url(value, "controller_url")

    @field_validator("site")
    @classmethod
    def _check_site(cls, value: str) -> str:
        cleaned = validate_no_control_chars(value, "site")
        assert_no_inline_secrets(cleaned, "unifi_switch.site")
        return cleaned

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
    host_node_id: str | None = Field(
        default=None,
        json_schema_extra=ui(
            format="code",
            group="Placement",
            advanced=True,
            help="Optional parent blade/hypervisor node ID when this Linux host runs as a compute VM.",
        ),
    )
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
    node_exporter: bool = Field(
        default=False,
        json_schema_extra=ui(
            widget="toggle",
            group="Monitoring",
            help="Install prometheus-node-exporter via arcus and scrape it from fleet-managed Prometheus servers.",
        ),
    )
    node_exporter_port: int = Field(
        default=9100,
        ge=1,
        le=65535,
        json_schema_extra=ui(
            group="Monitoring",
            advanced=True,
            visible_if={"field": "node_exporter", "equals": True},
        ),
    )

    @field_validator("hostname")
    @classmethod
    def _check_hostname(cls, value: str) -> str:
        return validate_hostname(value)

    @field_validator("ssh_user")
    @classmethod
    def _check_user(cls, value: str) -> str:
        return validate_linux_user(value)

    @field_validator("arcus_profile")
    @classmethod
    def _check_arcus_profile(cls, value: str | None) -> str | None:
        return None if value is None else validate_slug(value, "arcus_profile")

    @field_validator("management_ip")
    @classmethod
    def _check_ip(cls, value: str) -> str:
        return validate_ip(value)


class TrueNasBladeConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["truenas_blade"] = "truenas_blade"
    hostname: str = Field(min_length=1, json_schema_extra=ui(format="code", group="Blade"))
    custom_hostname: bool = Field(
        default=False,
        json_schema_extra=ui(
            widget="toggle",
            group="Blade",
            advanced=True,
            help="Allow a hostname outside the default truenas-r{row}-c{col} bay convention.",
        ),
    )
    management_ip: str = Field(json_schema_extra=ui(format="code", group="Network"))
    api_url: str = Field(json_schema_extra=ui(format="url", group="API"))
    public_url: str | None = Field(default=None, json_schema_extra=ui(format="url", group="Dashboard"))
    bmc_node_id: str | None = Field(default=None, json_schema_extra=ui(format="code", group="Hardware"))
    zfs_pools: list[str] = Field(default_factory=list, json_schema_extra=ui(widget="tags", group="Storage"))
    api_secret: SecretRef | None = Field(default=None, json_schema_extra=ui(group="Credentials", advanced=True))

    @field_validator("hostname")
    @classmethod
    def _check_hostname(cls, value: str) -> str:
        return validate_hostname(value)

    @field_validator("api_url")
    @classmethod
    def _check_api_url(cls, value: str) -> str:
        return validate_http_url(value, "api_url")

    @field_validator("public_url", mode="before")
    @classmethod
    def _check_public_url(cls, value: object) -> str | None:
        return validate_optional_http_url(value, "public_url")

    @field_validator("management_ip")
    @classmethod
    def _check_ip(cls, value: str) -> str:
        return validate_ip(value)


class IpmiBmcConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["ipmi_bmc"] = "ipmi_bmc"
    management_ip: str = Field(json_schema_extra=ui(format="code", group="Network"))
    lan_mode: Literal["dedicated", "shared_ncsi", "failover"] = Field(
        default="dedicated",
        json_schema_extra=ui(
            widget="select",
            group="Network",
            enum_labels={
                "dedicated": "Dedicated IPMI Port",
                "shared_ncsi": "Shared Host NIC (NC-SI / LOM)",
                "failover": "Failover (Dedicated + Shared NC-SI)",
            },
            help="Physical BMC NIC mode. Shared NC-SI shares the host blade's switch port.",
        ),
    )
    vlan_id: int | None = Field(
        default=None,
        ge=1,
        le=4094,
        json_schema_extra=ui(
            group="Network",
            advanced=True,
            help="Optional BMC VLAN tag on a shared NC-SI port (must match the host's switch port VLAN/trunk).",
        ),
    )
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

    @field_validator("local_domain")
    @classmethod
    def _check_domain(cls, value: str) -> str:
        return validate_hostname(value, "local_domain")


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
    management: Literal["admin_api", "caddyfile_snippet"] = Field(
        default="admin_api",
        json_schema_extra=ui(
            widget="select",
            group="Management",
            help=(
                "admin_api: homelab-fleet keeps its own servers in Caddy's JSON config through the Admin API, and "
                "refuses to write while Caddy serves sites it does not manage. caddyfile_snippet: for a "
                "Caddyfile-managed Caddy on the control plane's own host; homelab-fleet writes its sites to a "
                "snippet the Caddyfile imports, has Caddy adapt the whole Caddyfile, and loads the result through "
                "the Admin API, which the control plane must reach in both modes."
            ),
        ),
    )
    caddyfile_snippet_path: str | None = Field(
        default=None,
        json_schema_extra=ui(
            format="code",
            group="Management",
            help=(
                "caddyfile_snippet only: absolute path, as the control plane sees it, of the `.caddy` file "
                "homelab-fleet owns, for example /srv/homelab/Caddy/fleet.d/homelab-fleet.caddy. Its directory must "
                "exist, and the Caddyfile must import the file."
            ),
        ),
    )
    caddyfile_path: str = Field(
        default="/etc/caddy/Caddyfile",
        json_schema_extra=ui(
            format="code",
            group="Management",
            help=(
                "caddyfile_snippet only: the Caddyfile as the Caddy process sees it (inside its container under "
                "docker_compose), which Caddy adapts through its Admin API."
            ),
        ),
    )

    @field_validator("caddyfile_snippet_path")
    @classmethod
    def _check_snippet_path(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not value.endswith(".caddy") or not _is_clean_abs_path(value):
            raise ValueError("caddyfile_snippet_path must be an absolute '.caddy' file path without '.' or '..'")
        return value

    @field_validator("caddyfile_path")
    @classmethod
    def _check_caddyfile_path(cls, value: str) -> str:
        if not _is_clean_abs_path(value):
            raise ValueError("caddyfile_path must be an absolute file path without '.' or '..'")
        return value

    @model_validator(mode="after")
    def _check_snippet_mode(self) -> CaddyProxyConfig:
        if self.management == "caddyfile_snippet" and self.caddyfile_snippet_path is None:
            raise ValueError("management 'caddyfile_snippet' needs caddyfile_snippet_path")
        return self


def _is_clean_abs_path(value: str) -> bool:
    """True for an absolute POSIX file path with no empty, '.' or '..' segments."""
    return bool(_ABS_PATH_RE.fullmatch(value)) and not {"", ".", ".."} & set(value[1:].split("/"))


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
    public_url: str | None = Field(default=None, json_schema_extra=ui(format="url", group="Dashboard"))

    @field_validator("public_url", mode="before")
    @classmethod
    def _check_public_url(cls, value: object) -> str | None:
        return validate_optional_http_url(value, "public_url")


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

    @field_validator("interface")
    @classmethod
    def _check_iface(cls, value: str) -> str:
        return validate_slug(value, "interface")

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

    @field_validator("compose_project", "compose_path")
    @classmethod
    def _check_text(cls, value: str) -> str:
        cleaned = validate_no_control_chars(value, "docker_stack")
        assert_no_inline_secrets(cleaned, "docker_stack")
        return cleaned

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
    public_url: str | None = Field(default=None, json_schema_extra=ui(format="url", group="Dashboard"))
    health_path: str | None = Field(default=None, json_schema_extra=ui(format="code", group="Health"))
    controllable: bool = Field(default=True, json_schema_extra=ui(widget="toggle", group="Runtime"))
    enabled: bool = Field(default=True, json_schema_extra=ui(widget="toggle", group="Runtime"))
    lifecycle_policy: Literal["desired_state", "on_demand"] = Field(
        default="desired_state",
        json_schema_extra=ui(
            widget="select",
            group="Runtime",
            enum_labels={
                "desired_state": "Desired state (committed revision)",
                "on_demand": "On-demand (imperative Start/Stop without bumping revision)",
            },
        ),
    )
    forge_project_id: str | None = Field(
        default=None,
        json_schema_extra=ui(
            format="code",
            group="Forge",
            visible_if={"field": "runtime", "equals": "forge_project"},
        ),
    )
    compose_service: str | None = Field(
        default=None,
        json_schema_extra=ui(
            format="code",
            group="Docker",
            visible_if={"field": "runtime", "equals": "docker"},
            help="Docker Compose service name used to match deployed-revision metadata and local compose controls.",
        ),
    )
    service_contract_id: str | None = Field(
        default=None,
        json_schema_extra=ui(
            format="code",
            group="Contract",
            advanced=True,
            help="Offline `fleet.service.json` capability contract ID resolved inside forge_scan_roots.",
        ),
    )
    descriptor_sha256: str | None = Field(
        default=None,
        pattern=r"^[0-9a-f]{64}$",
        json_schema_extra=ui(
            format="code",
            group="Contract",
            advanced=True,
            help="Pinned SHA-256 hash of the reviewed `fleet.service.json` (covered by topology_hash).",
        ),
    )

    @field_validator("launch_url")
    @classmethod
    def _check_launch_url(cls, value: str) -> str:
        return validate_http_url(value, "launch_url")

    @field_validator("public_url", mode="before")
    @classmethod
    def _check_public_url(cls, value: object) -> str | None:
        return validate_optional_http_url(value, "public_url")

    @field_validator("category", "bind_host")
    @classmethod
    def _check_text(cls, value: str) -> str:
        cleaned = validate_no_control_chars(value, "app_service")
        assert_no_inline_secrets(cleaned, "app_service")
        return cleaned

    @field_validator("health_path", "forge_project_id")
    @classmethod
    def _check_optional_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = validate_no_control_chars(value, "app_service")
        assert_no_inline_secrets(cleaned, "app_service")
        return cleaned

    @field_validator("compose_service", mode="before")
    @classmethod
    def _check_compose_service(cls, value: object) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("compose_service must be a string")
        return None if not value.strip() else validate_compose_service(value, "compose_service")

    @field_validator("service_contract_id")
    @classmethod
    def _check_contract_id(cls, value: str | None) -> str | None:
        return None if value is None else validate_slug(value, "service_contract_id")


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

    @field_validator("environment_label")
    @classmethod
    def _check_label(cls, value: str) -> str:
        cleaned = validate_no_control_chars(value, "environment_label")
        assert_no_inline_secrets(cleaned, "t3_environment.environment_label")
        return cleaned


class CloudflareEdgeConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["cloudflare_edge"] = "cloudflare_edge"
    zone_name: str = Field(min_length=1, json_schema_extra=ui(format="code", group="Cloudflare"))
    zone_id: str | None = Field(
        default=None,
        pattern=r"^[0-9a-fA-F]{32}$",
        json_schema_extra=ui(format="code", group="Cloudflare", advanced=True),
    )
    observer_api_secret: SecretRef | None = Field(
        default=None,
        json_schema_extra=ui(
            group="Credentials",
            advanced=True,
            help="Read-only Cloudflare API token scoped strictly to Zone:Read + DNS:Read.",
        ),
    )

    @field_validator("zone_name")
    @classmethod
    def _check_zone_name(cls, value: str) -> str:
        cleaned = validate_no_control_chars(value, "zone_name").strip().rstrip(".")
        assert_no_inline_secrets(cleaned, "cloudflare_edge.zone_name")
        return validate_hostname(cleaned, "zone_name")


_IMAGE_REF_RE = re.compile(
    r"^[a-z0-9]+(?:[._/-][a-z0-9]+)*(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(?:@sha256:[0-9a-f]{64})?$"
)
_ABS_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]{0,255}$")
# Every prometheus_server config_dir lives in its own directory below this host root; drivers re-check it at apply.
PROMETHEUS_CONFIG_ROOT = "/srv/homelab-fleet"
_RUN_AS_RE = re.compile(r"^[0-9]{1,10}:[0-9]{1,10}$")


class PrometheusServerConfig(BaseModel):
    """Fleet-managed Prometheus server (Docker Compose) scraping the control plane and node_exporter hosts."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["prometheus_server"] = "prometheus_server"
    host_node_id: str = Field(min_length=1, json_schema_extra=ui(format="code", group="Placement"))
    image: str = Field(
        default="prom/prometheus:v3.5.0",
        json_schema_extra=ui(format="code", group="Runtime", help="Pinned Prometheus container image reference."),
    )
    bind_host: str = Field(
        default="127.0.0.1",
        json_schema_extra=ui(
            format="code",
            group="Network",
            help="Listen address. Keep loopback and publish through Caddy/Authelia; Prometheus has no built-in auth.",
        ),
    )
    port: int = Field(default=9090, ge=1, le=65535, json_schema_extra=ui(group="Network"))
    retention_days: int = Field(default=15, ge=1, le=3650, json_schema_extra=ui(unit="days", group="Storage"))
    scrape_interval_s: int = Field(default=30, ge=5, le=3600, json_schema_extra=ui(unit="s", group="Scraping"))
    config_dir: str = Field(
        default="/srv/homelab-fleet/prometheus",
        json_schema_extra=ui(
            format="path",
            group="Runtime",
            advanced=True,
            help=(
                "Host directory below /srv/homelab-fleet holding the rendered prometheus.yml, compose.yaml, "
                "and 0600 credentials file."
            ),
        ),
    )
    compose_project: str = Field(
        default="fleet-prometheus", json_schema_extra=ui(format="code", group="Runtime", advanced=True)
    )
    run_as_user: str = Field(
        default="65534:65534",
        json_schema_extra=ui(
            format="code",
            group="Runtime",
            advanced=True,
            help="Container UID:GID; must be able to read the 0600 credentials file written by the control plane.",
        ),
    )
    control_plane_url: str | None = Field(
        default=None,
        json_schema_extra=ui(
            format="url",
            group="Scraping",
            help="Base URL of this control plane; Prometheus scrapes <url>/metrics. Omit to skip the job.",
        ),
    )
    control_plane_auth_scheme: Literal["Bearer", "Basic"] = Field(
        default="Bearer",
        json_schema_extra=ui(widget="select", group="Scraping", advanced=True),
    )
    control_plane_credentials: SecretRef | None = Field(
        default=None,
        json_schema_extra=ui(
            group="Credentials",
            advanced=True,
            help="Resolved only at apply time into a 0600 credentials_file; never stored in the graph.",
        ),
    )

    @field_validator("bind_host")
    @classmethod
    def _check_bind_host(cls, value: str) -> str:
        return validate_ip(value.strip())

    @field_validator("image")
    @classmethod
    def _check_image(cls, value: str) -> str:
        cleaned = value.strip()
        if not _IMAGE_REF_RE.fullmatch(cleaned):
            raise ValueError("image must be a container image reference like 'prom/prometheus:v3.5.0'")
        if ":" not in cleaned.rsplit("/", 1)[-1] and "@" not in cleaned:
            raise ValueError("image must pin a tag or digest (never an implicit 'latest')")
        return cleaned

    @field_validator("config_dir")
    @classmethod
    def _check_config_dir(cls, value: str) -> str:
        cleaned = value.rstrip("/") or "/"
        root = PROMETHEUS_CONFIG_ROOT.rstrip("/")
        relative = cleaned.removeprefix(f"{root}/") if cleaned.startswith(f"{root}/") else None
        if not _ABS_PATH_RE.fullmatch(cleaned) or not relative or {"", ".", ".."} & set(relative.split("/")):
            raise ValueError(f"config_dir must be a directory below {PROMETHEUS_CONFIG_ROOT} without '.' or '..'")
        return cleaned

    @field_validator("compose_project")
    @classmethod
    def _check_project(cls, value: str) -> str:
        return validate_slug(value, "compose_project")

    @field_validator("run_as_user")
    @classmethod
    def _check_run_as(cls, value: str) -> str:
        if not _RUN_AS_RE.fullmatch(value):
            raise ValueError("run_as_user must be numeric 'UID:GID'")
        return value

    @field_validator("control_plane_url", mode="before")
    @classmethod
    def _check_control_plane_url(cls, value: object) -> str | None:
        cleaned = validate_optional_http_url(value, "control_plane_url")
        if cleaned is None:
            return None
        _scheme, _host, _port, _path, query, fragment = parse_http_url(cleaned, "control_plane_url")
        if query or fragment:
            raise ValueError("control_plane_url must not carry a query string or fragment")
        return cleaned.rstrip("/")


ClientAccessRoute = Literal["lan_wifi", "wireguard", "t3_connect", "cloudflare_public"]


def _default_client_access_routes() -> list[ClientAccessRoute]:
    return ["lan_wifi", "wireguard", "t3_connect", "cloudflare_public"]


class ClientDeviceConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["client_device"] = "client_device"
    device_class: Literal["phone", "tablet", "laptop", "handheld"] = Field(
        default="phone",
        json_schema_extra=ui(
            widget="select",
            group="Device",
            enum_labels={
                "phone": "Phone",
                "tablet": "Tablet",
                "laptop": "Laptop",
                "handheld": "Handheld",
            },
        ),
    )
    os_family: Literal["android", "ios", "linux", "macos", "windows"] = Field(
        default="android",
        json_schema_extra=ui(
            widget="select",
            group="Device",
            enum_labels={
                "android": "Android",
                "ios": "iOS",
                "linux": "Linux",
                "macos": "macOS",
                "windows": "Windows",
            },
        ),
    )
    device_name: str = Field(
        min_length=1,
        max_length=120,
        json_schema_extra=ui(group="Device"),
    )
    management_ip: str | None = Field(
        default=None,
        json_schema_extra=ui(
            format="code",
            group="Network",
            help="Optional static LAN IP or DHCP reservation; omit for roaming DHCP devices.",
        ),
    )
    access_routes: list[ClientAccessRoute] = Field(
        default_factory=_default_client_access_routes,
        json_schema_extra=ui(
            widget="tags",
            group="Connectivity",
            help="Paths used to reach the homelab (lan_wifi, wireguard, t3_connect, cloudflare_public).",
        ),
    )
    t3_client: bool = Field(
        default=True,
        json_schema_extra=ui(
            widget="toggle",
            group="T3 Code",
            help="Device runs the T3 Code mobile, web, or desktop client.",
        ),
    )

    @field_validator("device_name")
    @classmethod
    def _check_device_name(cls, value: str) -> str:
        cleaned = validate_no_control_chars(value, "device_name").strip()
        if not cleaned:
            raise ValueError("device_name must not be blank")
        assert_no_inline_secrets(cleaned, "client_device.device_name")
        return cleaned

    @field_validator("management_ip", mode="before")
    @classmethod
    def _check_optional_ip(cls, value: object) -> str | None:
        if value is None:
            return None
        if isinstance(value, str):
            stripped = value.strip()
            return None if not stripped else validate_ip(stripped)
        raise ValueError("management_ip must be a valid IPv4 or IPv6 address")

    @field_validator("access_routes")
    @classmethod
    def _dedup_routes(cls, values: list[ClientAccessRoute]) -> list[ClientAccessRoute]:
        return list(dict.fromkeys(values))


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
    | T3EnvironmentConfig
    | CloudflareEdgeConfig
    | ClientDeviceConfig
    | PrometheusServerConfig,
    Field(discriminator="kind"),
]

NODE_CONFIG_MODELS: dict[NodeKind, type[BaseModel]] = {
    "gateway": GatewayConfig,
    "unifi_switch": UniFiSwitchConfig,
    "linux_host": LinuxHostConfig,
    "truenas_blade": TrueNasBladeConfig,
    "ipmi_bmc": IpmiBmcConfig,
    "pihole_dns": PiholeDnsConfig,
    "caddy_proxy": CaddyProxyConfig,
    "authelia_auth": AutheliaAuthConfig,
    "wireguard_vpn": WireGuardVpnConfig,
    "docker_stack": DockerStackConfig,
    "app_service": AppServiceConfig,
    "t3_environment": T3EnvironmentConfig,
    "cloudflare_edge": CloudflareEdgeConfig,
    "client_device": ClientDeviceConfig,
    "prometheus_server": PrometheusServerConfig,
}


def node_kind_defaults(kind: NodeKind) -> dict[str, JsonValue]:
    """Return Layer 0 schema defaults defined by the Pydantic config model for `kind`."""
    model = NODE_CONFIG_MODELS[kind]
    defaults: dict[str, JsonValue] = {}
    for name, field_info in model.model_fields.items():
        if name == "kind":
            continue
        if not field_info.is_required():
            raw = field_info.get_default(call_default_factory=True)
            if raw is not None:
                defaults[name] = raw
    return defaults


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


TRUENAS_ALLOWED_PROFILE_KEYS: frozenset[str] = frozenset(
    {
        "hostname",
        "custom_hostname",
        "management_ip",
        "api_url",
        "public_url",
        "bmc_node_id",
        "zfs_pools",
        "hardware",
        "timezone",
        "slog_device",
    }
)
_TRUENAS_ALLOWED_HARDWARE_KEYS: frozenset[str] = frozenset({"fan_policy", "nics"})
_TRUENAS_ALLOWED_NIC_KEYS: frozenset[str] = frozenset({"id", "speed_mbps", "$remove"})


def find_disallowed_truenas_keys(values: Mapping[str, object] | Iterable[str]) -> list[str]:
    """Return sorted keys (including nested `hardware` keys) outside the canonical TrueNAS SCALE appliance allowlist."""
    if not isinstance(values, Mapping):
        return sorted(key for key in values if key not in TRUENAS_ALLOWED_PROFILE_KEYS)
    disallowed: set[str] = {key for key in values if key not in TRUENAS_ALLOWED_PROFILE_KEYS}
    hardware = values.get("hardware")
    if hardware is not None:
        if not isinstance(hardware, Mapping):
            disallowed.add("hardware")
        else:
            for hw_key, hw_val in hardware.items():
                if hw_key not in _TRUENAS_ALLOWED_HARDWARE_KEYS:
                    disallowed.add(f"hardware.{hw_key}")
                elif hw_key == "nics" and isinstance(hw_val, list):
                    for nic in hw_val:
                        if isinstance(nic, Mapping):
                            for nic_key in nic:
                                if nic_key not in _TRUENAS_ALLOWED_NIC_KEYS:
                                    disallowed.add(f"hardware.nics.{nic_key}")
    return sorted(disallowed)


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

    @field_validator("label")
    @classmethod
    def _check_label(cls, value: str) -> str:
        cleaned = validate_no_control_chars(value, "node.label")
        assert_no_inline_secrets(cleaned, "node.label")
        return cleaned

    @field_validator("overrides")
    @classmethod
    def _check_overrides(cls, value: dict[str, JsonValue]) -> dict[str, JsonValue]:
        assert_no_inline_secrets(value, "node.overrides")
        return value

    @field_validator("params")
    @classmethod
    def _check_params(cls, value: dict[str, str | int | bool]) -> dict[str, str | int | bool]:
        assert_no_inline_secrets(value, "node.params")
        for key, item in value.items():
            if isinstance(item, str):
                validate_no_control_chars(item, f"node.params.{key}")
        return value

    @field_validator("tags")
    @classmethod
    def _check_tags(cls, value: list[str]) -> list[str]:
        assert_no_inline_secrets(value, "node.tags")
        return [validate_no_control_chars(tag, "node.tags") for tag in value]

    @model_validator(mode="after")
    def _check_node_no_secrets(self) -> FleetNode:
        assert_no_inline_secrets(self.model_dump(mode="python"), "node")
        if self.kind == "truenas_blade":
            disallowed = find_disallowed_truenas_keys(self.overrides)
            if disallowed:
                raise ValueError(
                    "TrueNAS SCALE is an immutable appliance and forbids non-appliance override keys: "
                    f"{', '.join(disallowed)}"
                )
        if self.kind == "prometheus_server" and self.control_plane_role != "workload":
            raise ValueError("prometheus_server monitoring nodes must keep control_plane_role='workload'")
        return self


def effective_compose_service(node: FleetNode) -> str | None:
    """Return the validated Docker Compose service name from `config.compose_service` or legacy `overrides`."""
    if not isinstance(node.config, AppServiceConfig):
        return None
    if node.config.compose_service is not None:
        return node.config.compose_service
    raw = node.overrides.get("compose_service")
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        return validate_compose_service(raw, "compose_service")
    except ValueError:
        return None


# --- Typed edge data (discriminated union) ---


class EthernetEdgeData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["ethernet"] = "ethernet"
    switch_port: int = Field(ge=1, le=96)
    vlan_id: int = Field(default=1, ge=1, le=4094)
    trunk_vlans: list[int] = Field(default_factory=list)
    poe: bool = False
    speed_mbps: int | None = Field(default=1000, ge=10, le=100000)


class ManagesBmcEdgeData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["manages_bmc"] = "manages_bmc"
    channel: str = Field(default="lanplus", min_length=1)

    @field_validator("channel")
    @classmethod
    def _check_channel(cls, value: str) -> str:
        cleaned = validate_no_control_chars(value, "manages_bmc.channel")
        assert_no_inline_secrets(cleaned, "manages_bmc.channel")
        return cleaned


class DnsRecordEdgeData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["dns_record"] = "dns_record"
    fqdn: str = Field(min_length=1)
    record_type: Literal["A", "AAAA", "CNAME"] = "A"
    target_ip: str | None = Field(
        default=None,
        json_schema_extra=ui(help="A/AAAA only: IP literal; empty uses the target node's management IP."),
    )
    target_host: str | None = Field(
        default=None,
        json_schema_extra=ui(
            visible_if={"field": "record_type", "equals": "CNAME"},
            placeholder="brain-1.home.arpa",
            help="CNAME only: RFC 1123 hostname the alias points at; empty uses the target node's hostname.",
        ),
    )

    @field_validator("fqdn")
    @classmethod
    def _check_fqdn(cls, value: str) -> str:
        cleaned = validate_no_control_chars(value, "dns_record.fqdn").strip().rstrip(".")
        assert_no_inline_secrets(cleaned, "dns_record.fqdn")
        return validate_hostname(cleaned)

    @field_validator("target_ip")
    @classmethod
    def _check_target_ip(cls, value: str | None) -> str | None:
        return None if value is None else validate_ip(value)

    @field_validator("target_host")
    @classmethod
    def _check_target_host(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = validate_no_control_chars(value, "dns_record.target_host").strip().rstrip(".")
        assert_no_inline_secrets(cleaned, "dns_record.target_host")
        hostname = validate_hostname(cleaned, "dns_record.target_host")
        if hostname.rsplit(".", 1)[-1].isdigit():
            # An all-numeric top label is an IPv4 literal or a numeric TLD, neither a valid CNAME target.
            raise ValueError("dns_record.target_host must be a hostname, not an IP address; use target_ip on A/AAAA")
        return hostname

    @model_validator(mode="after")
    def _check_target_matches_record_type(self) -> DnsRecordEdgeData:
        if self.record_type == "CNAME":
            if self.target_ip is not None:
                raise ValueError("CNAME records point at a hostname: set target_host, not target_ip")
            if self.target_host == self.fqdn:
                raise ValueError("CNAME record cannot point at itself")
        elif self.target_host is not None:
            raise ValueError(f"{self.record_type} records point at an IP address: set target_ip, not target_host")
        return self


def drop_cname_target_ips(graph: JsonValue) -> tuple[JsonValue, list[str]]:
    """Clear `target_ip` on stored CNAME `dns_record` edges, returning the graph and the changed edge ids.

    Before `target_host` existed, CNAME edges could only carry an IP literal in `target_ip`, which Pi-hole
    cannot use as a CNAME target. Dropping it lets those graphs load; the alias falls back to the target
    node's hostname.
    """
    if not isinstance(graph, dict):
        return graph, []
    edges = graph.get("edges")
    if not isinstance(edges, list):
        return graph, []
    changed: list[str] = []
    migrated: list[JsonValue] = []
    for edge in edges:
        data = edge.get("data") if isinstance(edge, dict) else None
        if (
            isinstance(edge, dict)
            and isinstance(data, dict)
            and data.get("kind") == "dns_record"
            and data.get("record_type") == "CNAME"
            and data.get("target_ip") is not None
        ):
            migrated.append({**edge, "data": {**data, "target_ip": None}})
            changed.append(str(edge.get("id")))
        else:
            migrated.append(edge)
    return ({**graph, "edges": migrated}, changed) if changed else (graph, [])


class HttpUpstreamEdgeData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["http_upstream"] = "http_upstream"
    hostname: str = Field(min_length=1)
    entrypoint: Literal["https", "lan_http"] = Field(
        default="https",
        json_schema_extra=ui(
            widget="select",
            help=(
                "https: TLS site on the proxy's HTTPS port. lan_http: plain-HTTP site on the proxy's HTTP port, "
                "served only to clients from private address ranges such as the LAN or WireGuard (for example "
                "`.internal` names); keep that port closed to the WAN, since NAT can make outside clients look private."
            ),
        ),
    )
    upstream_port: int = Field(ge=1, le=65535)
    tls_upstream: bool = False
    websocket: bool = False
    auth_required: bool = True

    @field_validator("hostname")
    @classmethod
    def _check_hostname(cls, value: str) -> str:
        cleaned = validate_no_control_chars(value, "http_upstream.hostname").strip().rstrip(".")
        assert_no_inline_secrets(cleaned, "http_upstream.hostname")
        return validate_hostname(cleaned)


class AuthPolicyEdgeData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["auth_policy"] = "auth_policy"
    domain_pattern: str = Field(min_length=1)
    policy: Literal["bypass", "one_factor", "two_factor", "deny"] = "two_factor"
    justification: str | None = Field(
        default=None,
        json_schema_extra=ui(
            visible_if={"field": "policy", "equals": "bypass"},
            help="Required rationale when bypassing Authelia SSO.",
        ),
    )

    @field_validator("domain_pattern")
    @classmethod
    def _check_domain_pattern(cls, value: str) -> str:
        cleaned = validate_no_control_chars(value, "auth_policy.domain_pattern").strip().rstrip(".")
        assert_no_inline_secrets(cleaned, "auth_policy.domain_pattern")
        return cleaned

    @field_validator("justification")
    @classmethod
    def _check_justification(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = validate_no_control_chars(value, "auth_policy.justification")
        assert_no_inline_secrets(cleaned, "auth_policy.justification")
        return cleaned


class WireGuardPeerEdgeData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["wireguard_peer"] = "wireguard_peer"
    allowed_ips: list[str] = Field(min_length=1)
    keepalive_s: int | None = Field(default=25, ge=0, le=300)

    @field_validator("allowed_ips")
    @classmethod
    def _check_cidrs(cls, values: list[str]) -> list[str]:
        return [validate_cidr(item) for item in values]


class HostsWorkloadEdgeData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["hosts_workload"] = "hosts_workload"
    isolation: Literal["native", "docker", "vm", "lxc"] = "native"


class DependsOnEdgeData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["depends_on"] = "depends_on"
    hard: bool = True


class CloudflareRouteEdgeData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["cloudflare_route"] = "cloudflare_route"
    hostname: str = Field(min_length=1)
    record_type: Literal["A", "AAAA", "CNAME"] = "A"
    target: str = Field(min_length=1)
    proxied: bool | None = Field(
        default=None,
        json_schema_extra=ui(
            widget="toggle",
            help="Expected Cloudflare orange-cloud proxy state (unset preserves observed state).",
        ),
    )

    @field_validator("hostname")
    @classmethod
    def _check_hostname(cls, value: str) -> str:
        cleaned = validate_no_control_chars(value, "cloudflare_route.hostname").strip().rstrip(".")
        assert_no_inline_secrets(cleaned, "cloudflare_route.hostname")
        return validate_hostname(cleaned, "cloudflare_route.hostname")

    @field_validator("target")
    @classmethod
    def _check_target_text(cls, value: str) -> str:
        cleaned = validate_no_control_chars(value, "cloudflare_route.target").strip().rstrip(".")
        assert_no_inline_secrets(cleaned, "cloudflare_route.target")
        return cleaned

    @model_validator(mode="after")
    def _check_target_matches_type(self) -> CloudflareRouteEdgeData:
        if self.record_type == "A":
            addr = ipaddress.ip_address(validate_ip(self.target))
            if addr.version != 4:
                raise ValueError("cloudflare_route A record target must be an IPv4 address")
            self.target = str(addr)
        elif self.record_type == "AAAA":
            addr = ipaddress.ip_address(validate_ip(self.target))
            if addr.version != 6:
                raise ValueError("cloudflare_route AAAA record target must be an IPv6 address")
            self.target = str(addr)
        else:
            self.target = validate_hostname(self.target, "cloudflare_route.target")
        return self


EdgeData = Annotated[
    EthernetEdgeData
    | ManagesBmcEdgeData
    | DnsRecordEdgeData
    | HttpUpstreamEdgeData
    | AuthPolicyEdgeData
    | WireGuardPeerEdgeData
    | HostsWorkloadEdgeData
    | DependsOnEdgeData
    | CloudflareRouteEdgeData,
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
        assert_no_inline_secrets(self.model_dump(mode="python"), f"edge.{self.id}")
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
        SocketSpec(
            id="hosted-on", label="Hosted on blade/hypervisor", kind="hosts_workload", direction="in", layer="apps"
        ),
        SocketSpec(id="workloads", label="Hosted workloads", kind="hosts_workload", direction="out", layer="apps"),
        SocketSpec(id="wg-client", label="WireGuard peer", kind="wireguard_peer", direction="in", layer="network"),
        SocketSpec(id="dns-target", label="DNS target", kind="dns_record", direction="in", layer="network"),
        SocketSpec(id="dep-in", label="Required by", kind="depends_on", direction="in", layer="apps"),
    ),
    "truenas_blade": (
        SocketSpec(id="nic", label="Ethernet NIC", kind="ethernet", direction="in", layer="physical"),
        SocketSpec(id="bmc", label="BMC", kind="manages_bmc", direction="in", layer="physical"),
        SocketSpec(id="workloads", label="VMs & Apps", kind="hosts_workload", direction="out", layer="apps"),
        SocketSpec(id="http-in", label="WebUI / API", kind="http_upstream", direction="in", layer="apps"),
        SocketSpec(id="dns-target", label="DNS target", kind="dns_record", direction="in", layer="network"),
        SocketSpec(
            id="cloudflare-in", label="Cloudflare route", kind="cloudflare_route", direction="in", layer="network"
        ),
        SocketSpec(id="dep-in", label="Required by", kind="depends_on", direction="in", layer="apps"),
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
        SocketSpec(
            id="cloudflare-in", label="Cloudflare route", kind="cloudflare_route", direction="in", layer="network"
        ),
        SocketSpec(id="dep-in", label="Required by", kind="depends_on", direction="in", layer="apps"),
    ),
    "authelia_auth": (
        SocketSpec(id="hosted-on", label="Hosted on", kind="hosts_workload", direction="in", layer="apps"),
        SocketSpec(id="policies", label="Auth policies", kind="auth_policy", direction="out", layer="apps"),
        SocketSpec(id="http-in", label="Portal", kind="http_upstream", direction="in", layer="apps"),
        SocketSpec(
            id="cloudflare-in", label="Cloudflare route", kind="cloudflare_route", direction="in", layer="network"
        ),
        SocketSpec(id="dep-in", label="Required by", kind="depends_on", direction="in", layer="apps"),
    ),
    "wireguard_vpn": (
        SocketSpec(id="hosted-on", label="Hosted on", kind="hosts_workload", direction="in", layer="apps"),
        SocketSpec(id="peers", label="VPN peers", kind="wireguard_peer", direction="out", layer="network"),
        SocketSpec(
            id="cloudflare-in", label="Cloudflare route", kind="cloudflare_route", direction="in", layer="network"
        ),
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
        SocketSpec(
            id="cloudflare-in", label="Cloudflare route", kind="cloudflare_route", direction="in", layer="network"
        ),
        SocketSpec(id="depends", label="Depends on", kind="depends_on", direction="out", layer="apps"),
        SocketSpec(id="dep-in", label="Required by", kind="depends_on", direction="in", layer="apps"),
    ),
    "t3_environment": (
        SocketSpec(id="hosted-on", label="Hosted on", kind="hosts_workload", direction="in", layer="apps"),
        SocketSpec(id="http-in", label="HTTP upstream", kind="http_upstream", direction="in", layer="apps"),
        SocketSpec(id="depends", label="Depends on", kind="depends_on", direction="out", layer="apps"),
        SocketSpec(id="dep-in", label="Required by", kind="depends_on", direction="in", layer="apps"),
    ),
    "cloudflare_edge": (
        SocketSpec(id="routes", label="Public DNS routes", kind="cloudflare_route", direction="out", layer="network"),
        SocketSpec(id="dep-in", label="Required by", kind="depends_on", direction="in", layer="network"),
    ),
    "client_device": (
        SocketSpec(id="wg-client", label="WireGuard peer", kind="wireguard_peer", direction="in", layer="network"),
        SocketSpec(id="dns-target", label="DNS target", kind="dns_record", direction="in", layer="network"),
        SocketSpec(id="depends", label="Connects to", kind="depends_on", direction="out", layer="apps"),
        SocketSpec(id="dep-in", label="Required by", kind="depends_on", direction="in", layer="apps"),
    ),
    "prometheus_server": (
        SocketSpec(id="hosted-on", label="Hosted on", kind="hosts_workload", direction="in", layer="apps"),
        SocketSpec(id="http-in", label="Web UI", kind="http_upstream", direction="in", layer="apps"),
        SocketSpec(id="dns-target", label="DNS target", kind="dns_record", direction="in", layer="network"),
        SocketSpec(id="depends", label="Depends on", kind="depends_on", direction="out", layer="apps"),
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

    @field_validator("name")
    @classmethod
    def _check_name(cls, value: str) -> str:
        cleaned = validate_no_control_chars(value, "rack.name")
        assert_no_inline_secrets(cleaned, "rack.name")
        return cleaned

    @field_validator("chassis_id")
    @classmethod
    def _check_chassis_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = validate_no_control_chars(value, "rack.chassis_id")
        assert_no_inline_secrets(cleaned, "rack.chassis_id")
        return cleaned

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

    @field_validator("schema_version", mode="before")
    @classmethod
    def _reject_bool_schema_version(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("schema_version must be integer 1, not a boolean")
        return value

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
                if (
                    isinstance(node.config, TrueNasBladeConfig)
                    and not node.config.custom_hostname
                    and not BLADE_HOSTNAME_RE.fullmatch(node.config.hostname)
                ):
                    raise ValueError(
                        f"blade {node.id!r} must use hostname 'truenas-r{{row}}-c{{col}}' (or set custom_hostname=true)"
                    )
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
                if isinstance(node.config, TrueNasBladeConfig) and not node.config.custom_hostname:
                    expected = f"truenas-r{placement.row}-c{placement.col}"
                    if node.config.hostname != expected:
                        raise ValueError(
                            f"blade {node.id!r} at bay r{placement.row}-c{placement.col} "
                            f"must use hostname {expected!r} (or set custom_hostname=true)"
                        )

        bmc_by_target: dict[str, str] = {}
        # Cross-node reference validation (`host_node_id`, `bmc_node_id`, `target_node_id`, and cycle check)
        for node in self.nodes:
            host_ref = getattr(node.config, "host_node_id", None)
            if isinstance(host_ref, str):
                if host_ref == node.id:
                    raise ValueError(f"node {node.id!r} cannot set host_node_id to itself")
                host_node = nodes_by_id.get(host_ref)
                if host_node is None:
                    raise ValueError(f"node {node.id!r} references missing host_node_id {host_ref!r}")
                if host_node.kind not in HOST_NODE_KINDS:
                    raise ValueError(
                        f"node {node.id!r} host_node_id {host_ref!r} must be a host kind, got {host_node.kind!r}"
                    )
                # Reject host_node_id hosting cycles (e.g., VM A -> VM B -> VM A)
                visited_hosts = {node.id}
                cursor_host: FleetNode | None = host_node
                while cursor_host is not None:
                    if cursor_host.id in visited_hosts:
                        raise ValueError(f"hosting cycle detected involving {node.id!r} and {cursor_host.id!r}")
                    visited_hosts.add(cursor_host.id)
                    parent_ref = getattr(cursor_host.config, "host_node_id", None)
                    cursor_host = nodes_by_id.get(parent_ref) if isinstance(parent_ref, str) else None
            if isinstance(node.config, TrueNasBladeConfig) and node.config.bmc_node_id is not None:
                bmc_node = nodes_by_id.get(node.config.bmc_node_id)
                if bmc_node is None or not isinstance(bmc_node.config, IpmiBmcConfig):
                    raise ValueError(
                        f"blade {node.id!r} references invalid or missing bmc_node_id {node.config.bmc_node_id!r}"
                    )
                if bmc_node.config.target_node_id != node.id:
                    raise ValueError(
                        f"blade {node.id!r} references BMC {bmc_node.id!r}, "
                        f"but {bmc_node.id!r} targets {bmc_node.config.target_node_id!r}"
                    )
            if isinstance(node.config, IpmiBmcConfig):
                target_node = nodes_by_id.get(node.config.target_node_id)
                if target_node is None or target_node.kind not in HOST_NODE_KINDS:
                    raise ValueError(
                        f"BMC {node.id!r} references invalid or missing target_node_id {node.config.target_node_id!r}"
                    )
                prior_bmc = bmc_by_target.get(target_node.id)
                if prior_bmc is not None:
                    raise ValueError(
                        f"target {target_node.id!r} is claimed by multiple BMCs: {prior_bmc!r} and {node.id!r}"
                    )
                bmc_by_target[target_node.id] = node.id
                if isinstance(target_node.config, TrueNasBladeConfig) and target_node.config.bmc_node_id != node.id:
                    raise ValueError(
                        f"BMC {node.id!r} targets blade {target_node.id!r}, "
                        f"which points at different BMC {target_node.config.bmc_node_id!r}"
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
            if isinstance(edge.data, HostsWorkloadEdgeData):
                declared_host = getattr(target.config, "host_node_id", None)
                if not isinstance(declared_host, str) or declared_host != edge.source_node:
                    raise ValueError(
                        f"edge {edge.id!r}: hosts_workload source {edge.source_node!r} conflicts with "
                        f"{target.id!r}.host_node_id {declared_host!r}"
                    )
            if isinstance(edge.data, ManagesBmcEdgeData) and (
                not isinstance(source.config, IpmiBmcConfig) or source.config.target_node_id != edge.target_node
            ):
                raise ValueError(
                    f"edge {edge.id!r}: manages_bmc target {edge.target_node!r} conflicts with "
                    f"{source.id!r}.target_node_id"
                )
        return self

    def node_map(self) -> dict[str, FleetNode]:
        return {node.id: node for node in self.nodes}

    def edge_map(self) -> dict[str, TopologyEdge]:
        return {edge.id: edge for edge in self.edges}


def canonical_topology_hash(graph: TopologyGraph) -> str:
    """Compute a deterministic SHA-256 digest of a topology graph's canonical JSON serialization."""
    canonical = json.dumps(graph.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class Draft(BaseModel):
    """Staged desired-state mutation pinned to a committed base revision."""

    model_config = ConfigDict(extra="forbid")

    draft_id: str
    title: str = Field(min_length=1, max_length=140)
    base_revision: int = Field(ge=1)
    source: Literal["ui", "cli", "mcp", "inventory_import"] = "ui"
    created_at: float
    graph: TopologyGraph
    topology_hash: str = ""

    @field_validator("draft_id")
    @classmethod
    def _check_id(cls, value: str) -> str:
        return validate_slug(value, "draft_id")

    @field_validator("title")
    @classmethod
    def _check_title(cls, value: str) -> str:
        cleaned = validate_no_control_chars(value, "draft.title")
        assert_no_inline_secrets(cleaned, "draft.title")
        return cleaned

    @model_validator(mode="after")
    def _sync_topology_hash(self) -> Draft:
        self.topology_hash = canonical_topology_hash(self.graph)
        return self
