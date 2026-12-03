"""MonitoringService: read-only Prometheus servers, their topology-derived scrape targets, and last-scrape health."""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Literal, override

from pydantic import BaseModel, ConfigDict, Field

from homelab_fleet.core.service import NoInput, Service, action
from homelab_fleet.domain.monitoring import prometheus_scrape_targets
from homelab_fleet.domain.topology import NodeLifecycle, PrometheusServerConfig, TopologyGraph
from homelab_fleet.domain.ui import ui
from homelab_fleet.drivers.base import HealthStatus, NodeObservation
from homelab_fleet.drivers.prometheus import scrape_target_records
from homelab_fleet.services.inventory import InventoryService
from homelab_fleet.services.topology import TopologyService

if TYPE_CHECKING:
    from homelab_fleet.core.runtime import Runtime

ScrapeHealth = Literal["up", "down", "unknown"]


class ScrapeTargetStatus(BaseModel):
    """One scrape target: modeled from topology, with health from the last Prometheus observation."""

    model_config = ConfigDict(extra="forbid")

    job: str = Field(json_schema_extra=ui(format="code"))
    address: str = Field(json_schema_extra=ui(format="code"))
    node_id: str | None = Field(default=None, json_schema_extra=ui(format="code"))
    modeled: bool = True
    health: ScrapeHealth = Field(
        default="unknown",
        json_schema_extra=ui(format="badge", tones={"up": "good", "down": "bad", "unknown": "neutral"}),
    )
    last_scrape: str = ""
    last_scrape_duration_s: float | None = None
    last_error: str = ""


class PrometheusServerStatus(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: str = Field(json_schema_extra=ui(format="code"))
    label: str
    host_node_id: str = Field(json_schema_extra=ui(format="code"))
    lifecycle: NodeLifecycle
    listen: str = Field(json_schema_extra=ui(format="code"))
    ready: HealthStatus = Field(
        default="unknown",
        json_schema_extra=ui(
            format="badge",
            tones={"online": "good", "degraded": "warn", "offline": "bad", "planned": "info", "unknown": "neutral"},
        ),
    )
    detail: str = ""
    observed_at: float | None = Field(default=None, json_schema_extra=ui(format="relative-time"))
    targets: list[ScrapeTargetStatus] = Field(
        default_factory=list,
        json_schema_extra=ui(columns=["job", "address", "node_id", "health", "last_scrape", "last_error"]),
    )


class MonitoringConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")


class MonitoringState(BaseModel):
    servers: list[PrometheusServerStatus] = Field(default_factory=list)


def build_monitoring_state(
    graph: TopologyGraph,
    observations: dict[str, NodeObservation],
) -> MonitoringState:
    """Join topology-derived scrape targets with each Prometheus server's last observed target health."""
    servers: list[PrometheusServerStatus] = []
    for node in sorted(graph.nodes, key=lambda item: item.id):
        cfg = node.config
        if not isinstance(cfg, PrometheusServerConfig) or node.lifecycle == "decommissioned":
            continue
        obs = observations.get(node.id)
        observed = {(str(rec.get("job")), str(rec.get("instance"))): rec for rec in scrape_target_records(obs)}
        targets: list[ScrapeTargetStatus] = []
        for target in prometheus_scrape_targets(node, graph):
            rec = observed.pop((target.job, target.address), None)
            targets.append(_target_status(target.job, target.address, target.node_id, rec, modeled=True))
        for (job, instance), rec in sorted(observed.items()):
            node_ref = rec.get("fleet_node_id")
            owner = node_ref if isinstance(node_ref, str) and node_ref else None
            targets.append(_target_status(job, instance, owner, rec, modeled=False))
        listen = f"[{cfg.bind_host}]:{cfg.port}" if ":" in cfg.bind_host else f"{cfg.bind_host}:{cfg.port}"
        servers.append(
            PrometheusServerStatus(
                node_id=node.id,
                label=node.label,
                host_node_id=cfg.host_node_id,
                lifecycle=node.lifecycle,
                listen=listen,
                ready="planned" if node.lifecycle == "planned" else (obs.status if obs is not None else "unknown"),
                detail=obs.detail if obs is not None else "",
                observed_at=obs.observed_at if obs is not None else None,
                targets=targets,
            )
        )
    return MonitoringState(servers=servers)


def _target_status(
    job: str,
    address: str,
    node_id: str | None,
    record: Mapping[str, object] | None,
    *,
    modeled: bool,
) -> ScrapeTargetStatus:
    if record is None:
        return ScrapeTargetStatus(job=job, address=address, node_id=node_id, modeled=modeled)
    raw_health = record.get("health")
    health: ScrapeHealth = "up" if raw_health == "up" else "down" if raw_health == "down" else "unknown"
    duration = record.get("last_scrape_duration_s")
    return ScrapeTargetStatus(
        job=job,
        address=address,
        node_id=node_id,
        modeled=modeled,
        health=health,
        last_scrape=str(record.get("last_scrape") or ""),
        last_scrape_duration_s=float(duration) if isinstance(duration, int | float) else None,
        last_error=str(record.get("last_error") or ""),
    )


class MonitoringService(Service[MonitoringConfig, MonitoringState]):
    id = "monitoring"
    title = "Monitoring"
    description = "Read-only fleet Prometheus servers, their topology-derived scrape targets, and last-scrape health."
    Config = MonitoringConfig
    State = MonitoringState

    def __init__(self, runtime: Runtime, topology: TopologyService, inventory: InventoryService | None = None) -> None:
        super().__init__(runtime)
        self._topology = topology
        self._inventory = inventory
        topology.listen(self._rebuild)
        if inventory is not None:
            inventory.listen(lambda _obs: self._rebuild(self._topology.committed))

    def _rebuild(self, graph: TopologyGraph) -> None:
        observations = dict(self._inventory.state.node_observations) if self._inventory is not None else {}
        self.set_state(build_monitoring_state(graph, observations))

    @override
    async def start(self) -> None:
        self._rebuild(self._topology.committed)

    @action(title="Refresh monitoring status", query=True, min_tier="read_only")
    async def refresh(self, _request: NoInput) -> MonitoringState:
        """Recompute scrape targets from committed topology and the latest Prometheus observations."""
        await self._topology.reload_from_db()
        self._rebuild(self._topology.committed)
        return self.state
