"""Deterministic Prometheus scrape-target derivation and config rendering from the committed topology."""

from __future__ import annotations

import ipaddress
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict

from homelab_fleet.domain.rack import management_ip_of
from homelab_fleet.domain.topology import (
    DnsRecordEdgeData,
    FleetNode,
    LinuxHostConfig,
    PrometheusServerConfig,
    TopologyGraph,
    parse_http_url,
)

PROMETHEUS_CONTAINER_CONFIG_DIR = "/etc/prometheus"
PROMETHEUS_CONFIG_FILENAME = "prometheus.yml"
PROMETHEUS_COMPOSE_FILENAME = "compose.yaml"
CONTROL_PLANE_CREDENTIALS_RELPATH = "secrets/control-plane.credentials"
CONTROL_PLANE_JOB = "homelab-fleet"
NODE_EXPORTER_JOB = "node"

_HEADER = "# Managed by homelab-fleet from the committed topology ({node_id}). Manual edits are overwritten.\n"


class ScrapeTarget(BaseModel):
    """One Prometheus scrape target derived from topology.

    `node_id` is the topology node that owns `address`, or None when the address resolves to nothing modeled.
    `loopback` marks addresses on the Prometheus host's own loopback interface.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    job: str
    address: str
    scheme: Literal["http", "https"] = "http"
    metrics_path: str = "/metrics"
    node_id: str | None = None
    loopback: bool = False


def _format_address(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _owner_of_ip(ip_text: str, graph: TopologyGraph) -> str | None:
    owners = sorted(
        node.id for node in graph.nodes if node.lifecycle != "decommissioned" and management_ip_of(node) == ip_text
    )
    return owners[0] if owners else None


def _resolve_host_owner(host: str, graph: TopologyGraph) -> str | None:
    """Map a URL host (IP literal or FQDN with a Pi-hole `dns_record`) to the topology node that owns it."""
    try:
        return _owner_of_ip(ipaddress.ip_address(host).compressed, graph)
    except ValueError:
        pass
    fqdn = host.lower().rstrip(".")
    nodes = graph.node_map()
    for edge in sorted(graph.edges, key=lambda item: item.id):
        if not isinstance(edge.data, DnsRecordEdgeData) or edge.data.fqdn.lower() != fqdn:
            continue
        if edge.data.target_ip is not None:
            return _owner_of_ip(edge.data.target_ip, graph)
        target = nodes.get(edge.target_node)
        if target is None:
            continue
        if management_ip_of(target) is not None:
            return target.id
        return getattr(target.config, "host_node_id", None)
    return None


def control_plane_target(node: FleetNode, graph: TopologyGraph) -> ScrapeTarget | None:
    """Return the control plane `/metrics` target for a Prometheus node, or None when unset."""
    assert isinstance(node.config, PrometheusServerConfig)
    url = node.config.control_plane_url
    if url is None:
        return None
    scheme, host, port, path, _query, _fragment = parse_http_url(url, "control_plane_url")
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    loopback = _is_loopback(host)
    return ScrapeTarget(
        job=CONTROL_PLANE_JOB,
        address=_format_address(host, effective_port),
        scheme="https" if scheme == "https" else "http",
        metrics_path=f"{path.rstrip('/')}/metrics",
        node_id=node.config.host_node_id if loopback else _resolve_host_owner(host, graph),
        loopback=loopback,
    )


def node_exporter_targets(graph: TopologyGraph) -> list[ScrapeTarget]:
    """Return node_exporter targets for every live `linux_host` with `node_exporter` enabled, sorted by node ID."""
    targets: list[ScrapeTarget] = []
    for host in sorted(graph.nodes, key=lambda item: item.id):
        if host.lifecycle != "live" or not isinstance(host.config, LinuxHostConfig) or not host.config.node_exporter:
            continue
        targets.append(
            ScrapeTarget(
                job=NODE_EXPORTER_JOB,
                address=_format_address(host.config.management_ip, host.config.node_exporter_port),
                node_id=host.id,
            )
        )
    return targets


def prometheus_scrape_targets(node: FleetNode, graph: TopologyGraph) -> list[ScrapeTarget]:
    """Return every scrape target rendered into `node`'s prometheus.yml, in config order."""
    control = control_plane_target(node, graph)
    return [*([control] if control is not None else []), *node_exporter_targets(graph)]


def control_plane_credentials_path(config_root: str = PROMETHEUS_CONTAINER_CONFIG_DIR) -> str:
    """Return the credentials file path as referenced from inside prometheus.yml."""
    return f"{config_root.rstrip('/')}/{CONTROL_PLANE_CREDENTIALS_RELPATH}"


def render_prometheus_config(
    node: FleetNode,
    graph: TopologyGraph,
    *,
    config_root: str = PROMETHEUS_CONTAINER_CONFIG_DIR,
) -> str:
    """Render a byte-stable prometheus.yml for `node` from `graph`.

    Credentials never appear in the output: the control plane job references a `credentials_file` under
    `config_root` that the live driver writes (0600) at apply time.
    """
    cfg = node.config
    assert isinstance(cfg, PrometheusServerConfig)
    scrape_configs: list[dict[str, object]] = []
    control = control_plane_target(node, graph)
    if control is not None:
        job: dict[str, object] = {
            "job_name": control.job,
            "scheme": control.scheme,
            "metrics_path": control.metrics_path,
        }
        if cfg.control_plane_credentials is not None:
            job["authorization"] = {
                "type": cfg.control_plane_auth_scheme,
                "credentials_file": control_plane_credentials_path(config_root),
            }
        job["static_configs"] = [{"targets": [control.address], "labels": {"fleet_node_id": control.node_id or ""}}]
        scrape_configs.append(job)
    exporters = node_exporter_targets(graph)
    if exporters:
        scrape_configs.append(
            {
                "job_name": NODE_EXPORTER_JOB,
                "static_configs": [
                    {"targets": [target.address], "labels": {"fleet_node_id": target.node_id or ""}}
                    for target in exporters
                ],
            }
        )
    document = {
        "global": {
            "scrape_interval": f"{cfg.scrape_interval_s}s",
            "scrape_timeout": f"{min(cfg.scrape_interval_s, 10)}s",
            "external_labels": {"fleet_prometheus": node.id},
        },
        "scrape_configs": scrape_configs,
    }
    body = yaml.safe_dump(document, sort_keys=False, default_flow_style=False, allow_unicode=False)
    return _HEADER.format(node_id=node.id) + body


def render_prometheus_compose(node: FleetNode) -> str:
    """Render the Docker Compose file running `node`'s Prometheus container with its retention and listen config."""
    cfg = node.config
    assert isinstance(cfg, PrometheusServerConfig)
    listen = _format_address(cfg.bind_host, cfg.port)
    document = {
        "name": cfg.compose_project,
        "services": {
            "prometheus": {
                "image": cfg.image,
                "restart": "unless-stopped",
                # Host networking keeps the loopback bind on the host and reaches LAN scrape targets directly.
                "network_mode": "host",
                "user": cfg.run_as_user,
                "command": [
                    f"--config.file={PROMETHEUS_CONTAINER_CONFIG_DIR}/{PROMETHEUS_CONFIG_FILENAME}",
                    "--storage.tsdb.path=/prometheus",
                    f"--storage.tsdb.retention.time={cfg.retention_days}d",
                    f"--web.listen-address={listen}",
                ],
                "volumes": [
                    f"{cfg.config_dir}:{PROMETHEUS_CONTAINER_CONFIG_DIR}:ro",
                    "prometheus-data:/prometheus",
                ],
            }
        },
        "volumes": {"prometheus-data": {}},
    }
    body = yaml.safe_dump(document, sort_keys=False, default_flow_style=False, allow_unicode=False)
    return _HEADER.format(node_id=node.id) + body
