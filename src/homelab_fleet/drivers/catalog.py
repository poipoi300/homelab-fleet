"""Driver catalog derived from domain schemas plus local host and forge.project.toml observers."""

from __future__ import annotations

import contextlib
import hashlib
import os
import platform
import re
import socket
import threading
import time
import tomllib
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Literal

import psutil
from pydantic import BaseModel, JsonValue

from homelab_fleet.domain.secrets import find_secret_violation, redact_sensitive, scrub_secrets_in_text
from homelab_fleet.domain.topology import (
    NODE_SOCKETS,
    AppServiceConfig,
    AutheliaAuthConfig,
    AuthPolicyEdgeData,
    CaddyProxyConfig,
    CloudflareEdgeConfig,
    CloudflareRouteEdgeData,
    DependsOnEdgeData,
    DnsRecordEdgeData,
    DockerStackConfig,
    EthernetEdgeData,
    GatewayConfig,
    HostsWorkloadEdgeData,
    HttpUpstreamEdgeData,
    IpmiBmcConfig,
    LinuxHostConfig,
    ManagesBmcEdgeData,
    NodeKind,
    PiholeDnsConfig,
    SocketKind,
    T3EnvironmentConfig,
    TrueNasBladeConfig,
    UniFiSwitchConfig,
    WireGuardPeerEdgeData,
    WireGuardVpnConfig,
)
from homelab_fleet.drivers.base import DiscoveredService, DriverDescriptor, NodeObservation

_SLUG_CLEAN_RE = re.compile(r"[^a-z0-9-]+")

_DRIVER_SPECS: tuple[
    tuple[
        NodeKind,
        str,
        str,
        Literal["network", "compute", "storage", "ingress", "apps"],
        type[BaseModel],
        str,
        bool,
    ],
    ...,
] = (
    (
        "gateway",
        "Gateway / Router",
        "LAN gateway, DHCP leases, and upstream routing boundary.",
        "network",
        GatewayConfig,
        "Gateway API / SNMP",
        False,
    ),
    (
        "unifi_switch",
        "UniFi Managed Switch",
        "L2/L3 switch ports, VLANs, trunks, and PoE managed strictly through UniFi Network Controller API.",
        "network",
        UniFiSwitchConfig,
        "UniFi Controller HTTPS API",
        True,
    ),
    (
        "linux_host",
        "Linux Host (Arch / Ubuntu / Debian)",
        "General-purpose Linux node managed via arcus (pacman/apt) and unattended ~/.agents sync.",
        "compute",
        LinuxHostConfig,
        "SSH / Local psutil / arcus",
        False,
    ),
    (
        "truenas_blade",
        "TrueNAS SCALE Blade",
        "Immutable appliance blade managed via TrueNAS WebSocket JSON-RPC API (never host apt).",
        "storage",
        TrueNasBladeConfig,
        "TrueNAS SCALE WebSocket JSON-RPC",
        True,
    ),
    (
        "ipmi_bmc",
        "IPMI / Redfish BMC",
        "Out-of-band chassis power, fan curve, thermal ceiling, wattage, and UID LED controller.",
        "storage",
        IpmiBmcConfig,
        "IPMI lanplus / Redfish HTTPS",
        True,
    ),
    (
        "pihole_dns",
        "Pi-hole Local DNS",
        "Local DNS resolver and static A/AAAA/CNAME records for homelab domains.",
        "network",
        PiholeDnsConfig,
        "Pi-hole REST API",
        True,
    ),
    (
        "caddy_proxy",
        "Caddy Reverse Proxy",
        "HTTPS ingress reverse proxy routing domain names to services across fleet nodes.",
        "ingress",
        CaddyProxyConfig,
        "Caddy Admin API / Compose",
        True,
    ),
    (
        "authelia_auth",
        "Authelia SSO & 2FA",
        "Forward-auth identity gate protecting Caddy-exposed homelab services.",
        "ingress",
        AutheliaAuthConfig,
        "Authelia YAML / Compose",
        True,
    ),
    (
        "wireguard_vpn",
        "WireGuard VPN",
        "Low-overhead bare-metal WireGuard tunnel for remote access and out-of-home game streaming.",
        "network",
        WireGuardVpnConfig,
        "Native wg / systemd",
        True,
    ),
    (
        "docker_stack",
        "Docker Compose Stack",
        "Containerized service stack on a Linux host.",
        "apps",
        DockerStackConfig,
        "Docker Engine / Compose",
        False,
    ),
    (
        "app_service",
        "App / Project Service",
        "User-facing application or forge project service hosted on any fleet node.",
        "apps",
        AppServiceConfig,
        "HTTP health / forge-dashboard bridge",
        True,
    ),
    (
        "t3_environment",
        "T3 Code Environment",
        "Headless or desktop T3 Code compute environment participating in load-balanced agent execution.",
        "compute",
        T3EnvironmentConfig,
        "T3 CLI status / OTLP metrics",
        False,
    ),
    (
        "cloudflare_edge",
        "Cloudflare Public DNS Edge",
        "Read-only Cloudflare zone observer detecting public DNS and proxy-state drift.",
        "ingress",
        CloudflareEdgeConfig,
        "Cloudflare v4 HTTPS API (Read-Only)",
        False,
    ),
)


_EDGE_MODELS: dict[SocketKind, type[BaseModel]] = {
    "ethernet": EthernetEdgeData,
    "manages_bmc": ManagesBmcEdgeData,
    "dns_record": DnsRecordEdgeData,
    "http_upstream": HttpUpstreamEdgeData,
    "auth_policy": AuthPolicyEdgeData,
    "wireguard_peer": WireGuardPeerEdgeData,
    "hosts_workload": HostsWorkloadEdgeData,
    "depends_on": DependsOnEdgeData,
    "cloudflare_route": CloudflareRouteEdgeData,
}


def edge_schema_catalog() -> dict[SocketKind, dict[str, JsonValue]]:
    """Export JSON Schemas for all 8 typed topology edge kinds so UI edge editors stay schema-driven."""
    schemas: dict[SocketKind, dict[str, JsonValue]] = {}
    for edge_kind, model in _EDGE_MODELS.items():
        schema: dict[str, Any] = model.model_json_schema(mode="validation")
        schemas[edge_kind] = schema
    return schemas


def driver_catalog() -> list[DriverDescriptor]:
    """Build self-describing driver descriptors directly from domain Pydantic models."""
    catalog: list[DriverDescriptor] = []
    for kind, title, description, category, model, transport, supports_apply in _DRIVER_SPECS:
        schema: dict[str, Any] = model.model_json_schema(mode="validation")
        catalog.append(
            DriverDescriptor(
                node_kind=kind,
                title=title,
                description=description,
                category=category,
                supports_observe=True,
                supports_apply=supports_apply,
                transport=transport,
                config_schema=schema,
                sockets=list(NODE_SOCKETS[kind]),
            )
        )
    return catalog


_CPU_LOCK = threading.Lock()
_LAST_CPU_TIMES: Any = None
_LAST_CPU_MONOTONIC: float = 0.0
_LAST_CPU_PCT: float = 0.0
_CPU_MIN_DELTA_S = 0.05
_CPU_MAX_AGE_S = 120.0


def _cpu_total(times: Any) -> float:
    total = sum(float(v) for v in times)
    # On Linux psutil, user/nice already include guest/guest_nice; subtract to avoid double-counting KVM guests.
    total -= float(getattr(times, "guest", 0.0))
    total -= float(getattr(times, "guest_nice", 0.0))
    return total


def _compute_cpu_percent(t0: Any, t1: Any) -> float | None:
    total = _cpu_total(t1) - _cpu_total(t0)
    if total <= 0.0:
        return None
    idle0 = float(getattr(t0, "idle", 0.0)) + float(getattr(t0, "iowait", 0.0))
    idle1 = float(getattr(t1, "idle", 0.0)) + float(getattr(t1, "iowait", 0.0))
    busy = max(0.0, total - max(0.0, idle1 - idle0))
    return round(min(100.0, max(0.0, (busy / total) * 100.0)), 1)


def _sample_cpu_percent() -> float:
    """Thread-safe host CPU utilization computed from a shared `psutil.cpu_times()` baseline."""
    global _LAST_CPU_TIMES, _LAST_CPU_MONOTONIC, _LAST_CPU_PCT
    with _CPU_LOCK:
        now = time.monotonic()
        t_now = psutil.cpu_times()
        if _LAST_CPU_TIMES is None or (now - _LAST_CPU_MONOTONIC) > _CPU_MAX_AGE_S:
            time.sleep(_CPU_MIN_DELTA_S)
            t_after = psutil.cpu_times()
            pct = _compute_cpu_percent(t_now, t_after)
            _LAST_CPU_TIMES = t_after
            _LAST_CPU_MONOTONIC = time.monotonic()
            if pct is not None:
                _LAST_CPU_PCT = pct
            return _LAST_CPU_PCT
        if (now - _LAST_CPU_MONOTONIC) < _CPU_MIN_DELTA_S:
            return _LAST_CPU_PCT
        pct = _compute_cpu_percent(_LAST_CPU_TIMES, t_now)
        _LAST_CPU_TIMES = t_now
        _LAST_CPU_MONOTONIC = now
        if pct is not None:
            _LAST_CPU_PCT = pct
        return _LAST_CPU_PCT


def observe_local_host(node_id: str) -> NodeObservation:
    """Sample live local CPU, memory, disk, load, and OS metadata via psutil (cross-platform, read-only)."""
    mem = psutil.virtual_memory()
    cpu_pct = _sample_cpu_percent()
    metrics: dict[str, JsonValue] = {
        "hostname": socket.gethostname(),
        "os": platform.system(),
        "cpu_count": psutil.cpu_count(logical=True) or 1,
        "cpu_percent": round(cpu_pct, 1),
        "ram_used_bytes": int(mem.used),
        "ram_total_bytes": int(mem.total),
        "ram_percent": round(mem.percent, 1),
    }
    with contextlib.suppress(OSError):
        metrics["disk_percent"] = round(psutil.disk_usage("/").percent, 1)
    getloadavg = getattr(os, "getloadavg", None)
    if callable(getloadavg):
        with contextlib.suppress(OSError):
            metrics["load_1m"] = round(float(getloadavg()[0]), 2)
    listening: set[int] = set()
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.status == psutil.CONN_LISTEN and conn.laddr:
                listening.add(int(conn.laddr.port))
    except (psutil.AccessDenied, OSError):
        pass
    return NodeObservation(
        node_id=node_id,
        status="online",
        observed_at=time.time(),
        detail=f"{metrics['hostname']} ({metrics['ram_percent']}% RAM)",
        listening_ports=sorted(listening),
        metrics=metrics,
    )


def _safe_id_part(raw: str) -> str:
    """Replace secret-shaped manifest identifiers with a deterministic opaque hash before slugifying."""
    if find_secret_violation(raw) is not None:
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]
        return f"redacted-{digest}"
    return raw


def _sanitize_source_path(path: Path) -> str:
    """Redact any single or cross-component filesystem path segment that matches secret-shaped material."""
    parts = [part if find_secret_violation(part) is None else "[REDACTED]" for part in path.parts]
    joined = str(Path(*parts)) if parts else str(path)
    if find_secret_violation(joined) is None:
        return joined
    scrubbed = scrub_secrets_in_text(joined)
    if find_secret_violation(scrubbed) is None:
        return scrubbed
    return f"[REDACTED]/{path.name}" if path.name and find_secret_violation(path.name) is None else "[REDACTED]"


def _slugify(raw: str) -> str:
    from homelab_fleet.domain.topology import bounded_slug

    cleaned = _SLUG_CLEAN_RE.sub("-", raw.lower()).strip("-") or "app"
    return bounded_slug("", cleaned)


def _format_url_host(raw_host: str) -> str:
    host = raw_host.strip() or "127.0.0.1"
    if ":" in host and not (host.startswith("[") and host.endswith("]")):
        return f"[{host}]"
    return host


def _scandir_subdirs(current: Path, *, skip_dirs: frozenset[str], warnings: list[str] | None) -> list[Path]:
    """Return sorted non-symlink subdirectories of `current`, warning instead of raising on OSError."""
    try:
        with os.scandir(current) as it:
            entries = sorted(it, key=lambda e: e.name)
    except OSError as error:
        if warnings is not None:
            warnings.append(f"skipped unreadable directory {_sanitize_source_path(current)}: {type(error).__name__}")
        return []
    return [
        Path(entry.path)
        for entry in entries
        if entry.name not in skip_dirs and not entry.is_symlink() and entry.is_dir(follow_symlinks=False)
    ]


def _walk_forge_manifests(
    root: Path,
    *,
    skip_dirs: frozenset[str],
    max_depth: int = 3,
    warnings: list[str] | None = None,
) -> list[Path]:
    """Walk `root` up to `max_depth` without following directory symlinks or entering skipped directories."""
    resolved_root = root.resolve()
    found: list[Path] = []
    seen_real: set[Path] = set()
    queue: list[tuple[Path, int]] = [(root, 0)]

    while queue:
        current, depth = queue.pop(0)
        manifest = current / "forge.project.toml"
        try:
            is_symlink = manifest.is_symlink()
            is_manifest = (not is_symlink) and manifest.is_file()
            real_manifest = manifest.resolve() if is_manifest else None
        except OSError as error:
            if warnings is not None:
                warnings.append(
                    f"skipped unreadable directory {_sanitize_source_path(current)}: {type(error).__name__}"
                )
            continue
        if is_symlink and warnings is not None:
            warnings.append(f"skipped symlinked manifest: {_sanitize_source_path(manifest)}")
        if real_manifest is not None:
            rel_parts = (
                real_manifest.relative_to(resolved_root).parts[:-1]
                if real_manifest.is_relative_to(resolved_root)
                else real_manifest.parts[:-1]
            )
            if not any(part in skip_dirs for part in rel_parts) and real_manifest not in seen_real:
                seen_real.add(real_manifest)
                found.append(manifest)

        if depth >= max_depth:
            if warnings is not None:
                for child_dir in _scandir_subdirs(current, skip_dirs=skip_dirs, warnings=warnings):
                    deeper_manifest = child_dir / "forge.project.toml"
                    try:
                        has_deeper = deeper_manifest.is_file() and not deeper_manifest.is_symlink()
                    except OSError as error:
                        warnings.append(
                            f"skipped unreadable directory {_sanitize_source_path(child_dir)}: {type(error).__name__}"
                        )
                        continue
                    if has_deeper:
                        warnings.append(
                            f"skipped manifest beyond max depth {max_depth}: {_sanitize_source_path(deeper_manifest)}"
                        )
            continue
        queue.extend(
            (child_dir, depth + 1) for child_dir in _scandir_subdirs(current, skip_dirs=skip_dirs, warnings=warnings)
        )
    return found


def discover_forge_projects(
    roots: Iterable[Path],
    *,
    host_node_id: str = "workstation-1",
    warnings: list[str] | None = None,
) -> list[DiscoveredService]:
    """Scan directories (up to depth 3) for `forge.project.toml` manifests and extract services."""
    discovered: list[DiscoveredService] = []
    seen_ids: set[str] = set()
    seen_manifests: set[Path] = set()
    skip_dirs = frozenset({".git", ".venv", "venv", "node_modules", "dist", "build", "target", "__pycache__"})

    for root in roots:
        try:
            is_dir = root.is_dir()
        except OSError as error:
            if warnings is not None:
                warnings.append(f"skipped unreadable root {_sanitize_source_path(root)}: {type(error).__name__}")
            continue
        if not is_dir:
            continue
        for manifest_path in _walk_forge_manifests(root, skip_dirs=skip_dirs, max_depth=3, warnings=warnings):
            real_manifest = manifest_path.resolve()
            if real_manifest in seen_manifests:
                continue
            seen_manifests.add(real_manifest)
            try:
                data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
                if warnings is not None:
                    warnings.append(
                        f"skipped unreadable or invalid manifest {_sanitize_source_path(manifest_path)}: "
                        f"{type(error).__name__}"
                    )
                continue
            raw_schema = data.get("schema")
            if raw_schema is None:
                if warnings is not None:
                    warnings.append(
                        f"skipped manifest missing integer schema = 1: {_sanitize_source_path(manifest_path)}"
                    )
                continue
            if type(raw_schema) is not int or raw_schema != 1:
                if warnings is not None:
                    warnings.append(
                        f"skipped manifest with unsupported schema version {raw_schema!r}: "
                        f"{_sanitize_source_path(manifest_path)}"
                    )
                continue
            project = data.get("project")
            if not isinstance(project, dict) or not isinstance(project.get("id"), str):
                if warnings is not None:
                    warnings.append(
                        f"skipped manifest missing string project.id: {_sanitize_source_path(manifest_path)}"
                    )
                continue
            project_id = project["id"]
            safe_proj_part = _safe_id_part(project_id)
            project_name = str(project.get("name") or safe_proj_part)
            services = data.get("services")
            if services is None:
                if warnings is not None:
                    warnings.append(
                        f"skipped manifest missing services section: {_sanitize_source_path(manifest_path)}"
                    )
                continue
            if not isinstance(services, list):
                if warnings is not None:
                    warnings.append(
                        f"skipped manifest with non-list services section: {_sanitize_source_path(manifest_path)}"
                    )
                continue
            for svc in services:
                if not isinstance(svc, dict) or not isinstance(svc.get("id"), str):
                    if warnings is not None:
                        warnings.append(
                            "skipped malformed service entry missing string id in "
                            f"{_sanitize_source_path(manifest_path)}"
                        )
                    continue
                port_cfg = svc.get("port")
                port = _extract_port(port_cfg)
                if port is None:
                    if warnings is not None:
                        safe_svc_warn = _safe_id_part(svc["id"])
                        warnings.append(
                            f"skipped service {safe_proj_part}/{safe_svc_warn} with unsupported or missing port "
                            f"configuration in {_sanitize_source_path(manifest_path)}"
                        )
                    continue
                svc_id = svc["id"]
                safe_svc_part = _safe_id_part(svc_id)
                base_slug = _slugify(f"{safe_proj_part}-{safe_svc_part}")
                if find_secret_violation(base_slug) is not None:
                    digest = hashlib.sha256(f"{project_id}:{svc_id}".encode()).hexdigest()[:8]
                    base_slug = f"svc-{digest}"
                suggested = base_slug
                suffix_idx = 2
                while suggested in seen_ids:
                    from homelab_fleet.domain.topology import bounded_slug

                    suggested = bounded_slug("", base_slug, f"-{suffix_idx}")
                    suffix_idx += 1
                seen_ids.add(suggested)
                host = _format_url_host(str(svc.get("host") or "127.0.0.1"))
                open_path = str(svc.get("open") or "/")
                if not open_path.startswith("/"):
                    open_path = f"/{open_path}"
                if find_secret_violation(open_path) is not None:
                    open_path = "/"
                ready = svc.get("ready")
                health_path = (
                    str(ready["path"])
                    if isinstance(ready, dict) and ready.get("kind") == "http" and isinstance(ready.get("path"), str)
                    else None
                )
                if health_path is not None and find_secret_violation(health_path) is not None:
                    health_path = None
                raw_label = f"{project_name}: {svc.get('label') or safe_svc_part}"
                safe_label_val = redact_sensitive(raw_label)
                safe_label = safe_label_val if isinstance(safe_label_val, str) else suggested
                raw_url = f"http://{host}:{port}{open_path}"
                safe_url = f"http://127.0.0.1:{port}/" if find_secret_violation(raw_url) is not None else raw_url
                safe_proj_val = redact_sensitive(project_id)
                safe_proj_id = safe_proj_val if isinstance(safe_proj_val, str) else safe_proj_part
                try:
                    discovered.append(
                        DiscoveredService(
                            suggested_id=suggested,
                            label=safe_label,
                            host_node_id=host_node_id,
                            category="Dev & Forge",
                            runtime="forge_project",
                            port=port,
                            launch_url=safe_url,
                            health_path=health_path,
                            forge_project_id=safe_proj_id,
                            source_path=_sanitize_source_path(manifest_path),
                        )
                    )
                except ValueError as error:
                    if warnings is not None:
                        warnings.append(
                            f"skipped invalid service entry in {_sanitize_source_path(manifest_path)}: "
                            f"{type(error).__name__}"
                        )
    return discovered


def _extract_port(port_cfg: object) -> int | None:
    if not isinstance(port_cfg, dict):
        return None
    policy = port_cfg.get("policy")
    raw_port: object = None
    if policy == "pinned":
        raw_port = port_cfg.get("port")
    elif policy == "dynamic":
        raw_port = port_cfg.get("preferred")
    if isinstance(raw_port, int) and not isinstance(raw_port, bool) and 1 <= raw_port <= 65535:
        return raw_port
    return None
