"""Standardized offline service capability schema (`fleet.service.json` v1) and pure exposure transforms."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator, model_validator

from homelab_fleet.domain.secrets import assert_no_inline_secrets, find_secret_violation
from homelab_fleet.domain.topology import (
    AppServiceConfig,
    CaddyProxyConfig,
    DnsRecordEdgeData,
    FleetNode,
    HttpUpstreamEdgeData,
    PiholeDnsConfig,
    TopologyEdge,
    TopologyGraph,
    bounded_slug,
    validate_hostname,
    validate_no_control_chars,
    validate_slug,
)
from homelab_fleet.domain.ui import ui

SYSTEMD_UNIT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._-]{0,127}\.service$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

ExposureMode = Literal["loopback", "lan", "reverse_proxy"]
LifecyclePolicy = Literal["desired_state", "on_demand"]
ServiceActionKind = Literal["systemctl_restart", "systemctl_reload"]


def validate_systemd_unit(value: str, label: str = "unit") -> str:
    """Validate a strict systemd unit name (e.g. `sillytavern.service`) without paths or shell metacharacters."""
    cleaned = validate_no_control_chars(value, label).strip()
    if not SYSTEMD_UNIT_RE.fullmatch(cleaned) or ".." in cleaned or "@.service" in cleaned:
        raise ValueError(
            f"{label} must be a valid non-template systemd unit "
            r"matching ^[A-Za-z0-9][A-Za-z0-9@._-]{0,127}\.service$"
        )
    assert_no_inline_secrets(cleaned, label)
    return cleaned


def validate_sha256_hex(value: str, label: str = "descriptor_sha256") -> str:
    """Validate a lowercase 64-character SHA-256 hex digest."""
    cleaned = validate_no_control_chars(value, label).strip().lower()
    if not SHA256_HEX_RE.fullmatch(cleaned):
        raise ValueError(f"{label} must be a 64-character lowercase SHA-256 hex digest")
    return cleaned


def _validate_url_path(value: str, label: str) -> str:
    cleaned = validate_no_control_chars(value, label).strip()
    if not cleaned.startswith("/") or "://" in cleaned or any(ch.isspace() for ch in cleaned):
        raise ValueError(f"{label} must be a URL path starting with '/'")
    assert_no_inline_secrets(cleaned, label)
    return cleaned


class ServiceSupervisor(BaseModel):
    """Single-owner process supervisor declaration (converges CLI scripts, forge, and homelab-fleet)."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["systemd-user"] = "systemd-user"
    unit: str = Field(
        min_length=9,
        max_length=128,
        json_schema_extra=ui(format="code", help="User systemd unit name (e.g. sillytavern.service)."),
    )

    @field_validator("unit")
    @classmethod
    def _check_unit(cls, value: str) -> str:
        return validate_systemd_unit(value, "supervisor.unit")


class LifecycleCapability(BaseModel):
    """Opt-in start/stop lifecycle capability declared statically by a service."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    policy: LifecyclePolicy = "on_demand"
    supervisor: ServiceSupervisor
    startup_timeout_s: int = Field(default=180, ge=5, le=600)


def _default_supported_modes() -> list[ExposureMode]:
    return ["loopback"]


class ExposureCapability(BaseModel):
    """Opt-in network exposure capability allowing operator UI changes through Plan & Apply."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    supported_modes: list[ExposureMode] = Field(default_factory=_default_supported_modes)
    default_mode: ExposureMode = "loopback"
    lan_bind_host: str = Field(default="0.0.0.0", min_length=1)
    reverse_proxy_hostname: str | None = None
    auth_required: bool = True

    @field_validator("lan_bind_host")
    @classmethod
    def _check_bind(cls, value: str) -> str:
        cleaned = validate_no_control_chars(value, "lan_bind_host").strip()
        assert_no_inline_secrets(cleaned, "exposure.lan_bind_host")
        if cleaned in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError("lan_bind_host must be a non-loopback bind address (e.g. 0.0.0.0)")
        return cleaned

    @field_validator("reverse_proxy_hostname")
    @classmethod
    def _check_proxy_host(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_hostname(value.strip().rstrip("."), "reverse_proxy_hostname")

    @model_validator(mode="after")
    def _check_modes(self) -> ExposureCapability:
        deduped = list(dict.fromkeys(self.supported_modes))
        if not deduped:
            raise ValueError("exposure.supported_modes must include at least one mode")
        self.supported_modes = deduped
        if self.default_mode not in deduped:
            raise ValueError(f"exposure.default_mode {self.default_mode!r} must be listed in supported_modes")
        if self.auth_required and "lan" in deduped:
            raise ValueError(
                "exposure.supported_modes cannot include direct unauthenticated 'lan' while auth_required=true"
            )
        return self


class ServiceActionSpec(BaseModel):
    """Allowlisted operational action declared in `fleet.service.json` (never arbitrary shell commands)."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=63)
    title: str = Field(min_length=1, max_length=80)
    description: str = Field(default="", max_length=240)
    kind: ServiceActionKind
    confirm: bool = True

    @field_validator("id")
    @classmethod
    def _check_id(cls, value: str) -> str:
        return validate_slug(value, "action.id")

    @field_validator("title", "description")
    @classmethod
    def _check_text(cls, value: str) -> str:
        cleaned = validate_no_control_chars(value, "action")
        assert_no_inline_secrets(cleaned, "action")
        return cleaned


class ServiceCapabilities(BaseModel):
    """Structured opt-in capabilities exposed by a service's static `fleet.service.json`."""

    model_config = ConfigDict(extra="forbid")

    lifecycle: LifecycleCapability | None = None
    exposure: ExposureCapability | None = None
    actions: list[ServiceActionSpec] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_unique_actions(self) -> ServiceCapabilities:
        seen: set[str] = set()
        for act in self.actions:
            if act.id in seen:
                raise ValueError(f"duplicate capability action id {act.id!r}")
            seen.add(act.id)
        return self


class ServiceDescriptorDocument(BaseModel):
    """Offline standardized service capability contract (`fleet.service.json`, schema version 1)."""

    model_config = ConfigDict(
        extra="forbid",
        title="fleet.service.json",
        json_schema_extra={
            "description": "Offline standardized service capability schema consumed by homelab-fleet.",
        },
    )

    schema_version: Literal[1] = 1
    id: str = Field(min_length=1, max_length=63)
    name: str = Field(min_length=1, max_length=120)
    summary: str = Field(default="", max_length=240)
    category: str = Field(default="Apps", min_length=1, max_length=64)
    port: int = Field(ge=1, le=65535)
    protocol: Literal["tcp", "udp"] = "tcp"
    bind_host: str = Field(default="127.0.0.1", min_length=1)
    open_path: str = "/"
    health_path: str | None = "/"
    capabilities: ServiceCapabilities = Field(default_factory=ServiceCapabilities)

    @field_validator("id")
    @classmethod
    def _check_id(cls, value: str) -> str:
        if find_secret_violation(value) is not None:
            raise ValueError("service contract id must not resemble secret material")
        return validate_slug(value, "id")

    @field_validator("name", "summary", "category", "bind_host")
    @classmethod
    def _check_strings(cls, value: str) -> str:
        cleaned = validate_no_control_chars(value, "service_descriptor").strip()
        assert_no_inline_secrets(cleaned, "service_descriptor")
        return cleaned

    @field_validator("open_path")
    @classmethod
    def _check_open_path(cls, value: str) -> str:
        return _validate_url_path(value, "open_path")

    @field_validator("health_path")
    @classmethod
    def _check_health_path(cls, value: str | None) -> str | None:
        return None if value is None else _validate_url_path(value, "health_path")

    @model_validator(mode="after")
    def _check_no_secrets(self) -> ServiceDescriptorDocument:
        assert_no_inline_secrets(self.model_dump(mode="python"), "service_descriptor")
        return self


def canonical_descriptor_hash(doc_or_payload: ServiceDescriptorDocument | Mapping[str, Any]) -> str:
    """Compute the deterministic SHA-256 digest pinned in `AppServiceConfig.descriptor_sha256`.

    When given a validated raw JSON mapping (as loaded from disk), hashes only the file's own
    canonicalized JSON fields so future defaulted schema additions never break existing pins.
    """
    payload = doc_or_payload.model_dump(mode="json") if isinstance(doc_or_payload, BaseModel) else doc_or_payload
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def service_contract_json_schema() -> dict[str, JsonValue]:
    """Export the canonical JSON Schema for `fleet.service.json` v1."""
    schema: dict[str, Any] = ServiceDescriptorDocument.model_json_schema(mode="validation")
    return schema


def build_exposure_form_schema(cap: ExposureCapability) -> dict[str, JsonValue]:
    """Generate a `<SchemaForm>` JSON Schema restricted strictly to the service's opted-in exposure modes."""
    mode_labels = {
        "loopback": "Loopback only (127.0.0.1)",
        "lan": "LAN accessible (host IP)",
        "reverse_proxy": "Reverse proxy via Caddy + Pi-hole DNS",
    }
    props: dict[str, JsonValue] = {
        "mode": {
            "type": "string",
            "title": "Exposure Mode",
            "enum": list(cap.supported_modes),
            "default": cap.default_mode,
            "x-ui": {
                "widget": "select",
                "enum_labels": {m: mode_labels[m] for m in cap.supported_modes},
                "help": "Opt-in exposure modes declared by this service's fleet.service.json.",
            },
        }
    }
    if "reverse_proxy" in cap.supported_modes:
        props["hostname"] = {
            "type": "string",
            "title": "Reverse Proxy Hostname",
            "default": cap.reverse_proxy_hostname or "",
            "x-ui": {
                "format": "code",
                "placeholder": cap.reverse_proxy_hostname or "app.home.arpa",
                "visible_if": {"field": "mode", "equals": "reverse_proxy"},
                "help": "FQDN routed through Caddy and registered in Pi-hole local DNS.",
            },
        }
        if not cap.auth_required:
            props["auth_required"] = {
                "type": "boolean",
                "title": "Require Authelia SSO",
                "default": False,
                "x-ui": {
                    "widget": "toggle",
                    "visible_if": {"field": "mode", "equals": "reverse_proxy"},
                    "help": "Protect the reverse-proxied route with Authelia forward-auth.",
                },
            }
    return {
        "type": "object",
        "properties": props,
        "required": ["mode"],
    }


def infer_exposure_mode(node: FleetNode, graph: TopologyGraph) -> ExposureMode:
    """Derive an `app_service` node's effective exposure mode from its bind address and ingress edges."""
    if not isinstance(node.config, AppServiceConfig):
        return "loopback"
    has_proxy = any(isinstance(edge.data, HttpUpstreamEdgeData) and edge.target_node == node.id for edge in graph.edges)
    if has_proxy:
        return "reverse_proxy"
    if node.config.bind_host.strip().lower() in {"127.0.0.1", "localhost", "::1"}:
        return "loopback"
    return "lan"


def _format_host_for_url(host: str) -> str:
    return f"[{host}]" if ":" in host and not (host.startswith("[") and host.endswith("]")) else host


def build_exposure_draft_graph(
    graph: TopologyGraph,
    *,
    node_id: str,
    descriptor: ServiceDescriptorDocument,
    mode: ExposureMode,
    hostname: str | None = None,
    auth_required: bool | None = None,
) -> TopologyGraph:
    """Pure topology transform updating an app's exposure mode and Caddy/Pi-hole edges for preflight review."""
    exposure = descriptor.capabilities.exposure
    if exposure is None or not exposure.enabled:
        raise ValueError(f"service {descriptor.id!r} has not opted into exposure management")
    if mode not in exposure.supported_modes:
        raise ValueError(f"mode {mode!r} is not in {descriptor.id!r} supported_modes {exposure.supported_modes!r}")
    if exposure.auth_required and auth_required is False:
        raise ValueError(f"service contract {descriptor.id!r} mandates auth_required=true and cannot disable auth")
    if mode == "lan" and exposure.auth_required:
        raise ValueError(f"service contract {descriptor.id!r} mandates auth_required=true and cannot expose direct LAN")

    node_map = graph.node_map()
    target = node_map.get(node_id)
    if target is None or not isinstance(target.config, AppServiceConfig):
        raise ValueError(f"unknown app_service node {node_id!r}")

    host_node = node_map.get(target.config.host_node_id)
    host_ip = getattr(host_node.config, "management_ip", None) if host_node is not None else None
    open_suffix = "" if descriptor.open_path == "/" else descriptor.open_path

    # Remove only reverse-proxy and DNS edges owned by this service contract (preserving unrelated custom edges)
    http_prefix = bounded_slug("http-", descriptor.id)
    dns_prefix = bounded_slug("dns-", descriptor.id)
    owned_hostnames: set[str] = set()
    if exposure.reverse_proxy_hostname:
        owned_hostnames.add(exposure.reverse_proxy_hostname.lower())
    if hostname and hostname.strip():
        owned_hostnames.add(hostname.strip().rstrip(".").lower())

    def _is_owned_edge_id(edge_id: str, prefix: str) -> bool:
        return edge_id == prefix or edge_id.startswith(f"{prefix}-")

    removed_hostnames: set[str] = set()
    kept_edges: list[TopologyEdge] = []
    for edge in graph.edges:
        if (
            isinstance(edge.data, HttpUpstreamEdgeData)
            and edge.target_node == node_id
            and (_is_owned_edge_id(edge.id, http_prefix) or edge.data.hostname.lower() in owned_hostnames)
        ):
            removed_hostnames.add(edge.data.hostname.lower())
            continue
        kept_edges.append(edge.model_copy(deep=True))

    if removed_hostnames:
        kept_edges = [
            edge
            for edge in kept_edges
            if not (
                isinstance(edge.data, DnsRecordEdgeData)
                and _is_owned_edge_id(edge.id, dns_prefix)
                and edge.data.fqdn.lower() in removed_hostnames
            )
        ]

    preferred_lan_bind = (
        host_ip
        if isinstance(host_ip, str) and host_ip and exposure.lan_bind_host in {"0.0.0.0", "::"}
        else exposure.lan_bind_host
    )
    if mode == "loopback":
        next_bind = "127.0.0.1"
        next_launch = f"http://127.0.0.1:{target.config.port}{open_suffix}"
    elif mode == "lan":
        next_bind = preferred_lan_bind
        lan_host = _format_host_for_url(host_ip) if isinstance(host_ip, str) and host_ip else "127.0.0.1"
        next_launch = f"http://{lan_host}:{target.config.port}{open_suffix}"
    else:
        raw_fqdn = (hostname or exposure.reverse_proxy_hostname or "").strip().rstrip(".")
        if not raw_fqdn:
            raise ValueError("reverse_proxy mode requires a hostname")
        fqdn = validate_hostname(raw_fqdn, "hostname")
        caddy = next(
            (n for n in graph.nodes if isinstance(n.config, CaddyProxyConfig) and n.lifecycle == "live"),
            None,
        )
        if caddy is None or not isinstance(caddy.config, CaddyProxyConfig):
            raise ValueError("no live caddy_proxy node found in topology for reverse_proxy exposure")
        pihole = next(
            (n for n in graph.nodes if isinstance(n.config, PiholeDnsConfig) and n.lifecycle == "live"),
            None,
        )
        caddy_host = node_map.get(caddy.config.host_node_id)
        caddy_ip = getattr(caddy_host.config, "management_ip", None) if caddy_host is not None else None
        # Same-host Caddy can reach loopback directly; cross-host Caddy binds specifically to host_ip over 0.0.0.0.
        next_bind = "127.0.0.1" if caddy.config.host_node_id == target.config.host_node_id else preferred_lan_bind
        https_port = caddy.config.https_port
        next_launch = (
            f"https://{fqdn}{open_suffix}" if https_port == 443 else f"https://{fqdn}:{https_port}{open_suffix}"
        )
        existing_edge_ids = {e.id for e in kept_edges}
        http_edge_id = http_prefix
        idx = 2
        while http_edge_id in existing_edge_ids:
            http_edge_id = bounded_slug("http-", descriptor.id, f"-{idx}")
            idx += 1
        existing_edge_ids.add(http_edge_id)
        use_auth = exposure.auth_required or bool(auth_required)
        kept_edges.append(
            TopologyEdge(
                id=http_edge_id,
                source_node=caddy.id,
                source_socket="upstreams",
                target_node=node_id,
                target_socket="http-in",
                data=HttpUpstreamEdgeData(
                    hostname=fqdn,
                    upstream_port=target.config.port,
                    auth_required=use_auth,
                ),
            )
        )
        if pihole is not None and isinstance(caddy_ip, str) and caddy_ip:
            dns_edge_id = dns_prefix
            dns_idx = 2
            while dns_edge_id in existing_edge_ids:
                dns_edge_id = bounded_slug("dns-", descriptor.id, f"-{dns_idx}")
                dns_idx += 1
            kept_edges.append(
                TopologyEdge(
                    id=dns_edge_id,
                    source_node=pihole.id,
                    source_socket="records",
                    target_node=caddy.id,
                    target_socket="dns-target",
                    data=DnsRecordEdgeData(fqdn=fqdn, record_type="A", target_ip=caddy_ip),
                )
            )

    updated_target = target.model_copy(
        update={
            "config": target.config.model_copy(
                update={
                    "bind_host": next_bind,
                    "launch_url": next_launch,
                }
            )
        }
    )
    next_nodes = [updated_target if n.id == node_id else n.model_copy(deep=True) for n in graph.nodes]
    return TopologyGraph(
        schema_version=graph.schema_version,
        revision=graph.revision,
        racks=[r.model_copy(deep=True) for r in graph.racks],
        nodes=next_nodes,
        edges=kept_edges,
    )
