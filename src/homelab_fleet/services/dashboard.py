"""DashboardService: default Service Card Grid projection and safe app toggles."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, ClassVar, Literal, override

from pydantic import BaseModel, ConfigDict, Field

from homelab_fleet.core.events import Event, Severity
from homelab_fleet.core.service import ActionError, NoInput, Service, action
from homelab_fleet.domain.topology import (
    AppServiceConfig,
    AutheliaAuthConfig,
    Draft,
    PiholeDnsConfig,
    TopologyGraph,
    TrueNasBladeConfig,
    UniFiSwitchConfig,
)
from homelab_fleet.domain.ui import ui
from homelab_fleet.services.topology import TopologyService

if TYPE_CHECKING:
    from homelab_fleet.core.runtime import Runtime

CardStatus = Literal["online", "stopped", "planned", "degraded", "unknown"]


class ServiceCard(BaseModel):
    """One clickable service card shown on the default Dashboard landing page."""

    model_config = ConfigDict(extra="forbid")

    node_id: str = Field(json_schema_extra=ui(format="code"))
    title: str
    category: str
    host_label: str
    launch_url: str = Field(json_schema_extra=ui(format="url"))
    port: int | None = None
    status: CardStatus = Field(
        json_schema_extra=ui(
            format="badge",
            tones={"online": "good", "stopped": "neutral", "planned": "info", "degraded": "warn", "unknown": "neutral"},
        )
    )
    controllable: bool = False
    enabled: bool = True
    runtime: str = "service"
    tags: list[str] = Field(default_factory=list)


class DashboardConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    show_planned_cards: bool = Field(
        default=True,
        json_schema_extra=ui(widget="toggle", help="Include planned/offline services on the main card grid."),
    )


class DashboardState(BaseModel):
    cards: list[ServiceCard] = Field(default_factory=list)
    categories: list[str] = Field(default_factory=list)
    online_count: int = 0
    total_count: int = 0


class ToggleServiceInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: str = Field(json_schema_extra=ui(bind="node"))
    enabled: bool = Field(json_schema_extra=ui(widget="toggle"))


class ServiceToggled(Event):
    type: ClassVar[str] = "dashboard.service_toggled"
    enabled: bool

    def title(self) -> str:
        verb = "Enabled" if self.enabled else "Stopped"
        return f"{verb} service {self.node_id}"

    def severity(self) -> Severity:
        return "info"


class DashboardService(Service[DashboardConfig, DashboardState]):
    id = "dashboard"
    title = "Dashboard"
    description = "Service card launchpad with live status, direct links, and safe app toggles."
    Config = DashboardConfig
    State = DashboardState
    events = (ServiceToggled,)

    def __init__(self, runtime: Runtime, topology: TopologyService) -> None:
        super().__init__(runtime)
        self._topology = topology
        topology.listen(self._rebuild)

    def _rebuild(self, graph: TopologyGraph) -> None:
        nodes = graph.node_map()
        cards: list[ServiceCard] = []
        for node in graph.nodes:
            if node.lifecycle == "decommissioned":
                continue
            if node.lifecycle == "planned" and not self.config.show_planned_cards:
                continue
            cfg = node.config
            if isinstance(cfg, AppServiceConfig):
                host = nodes.get(cfg.host_node_id)
                status: CardStatus = (
                    "planned" if node.lifecycle == "planned" else ("online" if cfg.enabled else "stopped")
                )
                cards.append(
                    ServiceCard(
                        node_id=node.id,
                        title=node.label,
                        category=cfg.category,
                        host_label=host.label if host else cfg.host_node_id,
                        launch_url=cfg.launch_url,
                        port=cfg.port,
                        status=status,
                        controllable=cfg.controllable,
                        enabled=cfg.enabled,
                        runtime=cfg.runtime,
                        tags=list(node.tags),
                    )
                )
            elif isinstance(cfg, PiholeDnsConfig):
                cards.append(
                    ServiceCard(
                        node_id=node.id,
                        title=node.label,
                        category="Network & Core",
                        host_label=cfg.management_ip,
                        launch_url=f"http://{cfg.management_ip}:{cfg.web_port}/admin",
                        port=cfg.web_port,
                        status="online",
                        controllable=False,
                        enabled=True,
                        runtime="pihole",
                        tags=list(node.tags),
                    )
                )
            elif isinstance(cfg, TrueNasBladeConfig):
                cards.append(
                    ServiceCard(
                        node_id=node.id,
                        title=node.label,
                        category="Storage & Blades",
                        host_label=cfg.hostname,
                        launch_url=cfg.api_url,
                        port=443,
                        status="planned" if node.lifecycle == "planned" else "online",
                        controllable=False,
                        enabled=node.lifecycle == "live",
                        runtime="truenas_scale",
                        tags=list(node.tags),
                    )
                )
            elif isinstance(cfg, UniFiSwitchConfig):
                cards.append(
                    ServiceCard(
                        node_id=node.id,
                        title=node.label,
                        category="Network & Core",
                        host_label=cfg.management_ip,
                        launch_url=cfg.controller_url,
                        port=8443,
                        status="online",
                        controllable=False,
                        enabled=True,
                        runtime="unifi",
                        tags=list(node.tags),
                    )
                )
            elif isinstance(cfg, AutheliaAuthConfig):
                host = nodes.get(cfg.host_node_id)
                cards.append(
                    ServiceCard(
                        node_id=node.id,
                        title=node.label,
                        category="Network & Core",
                        host_label=host.label if host else cfg.host_node_id,
                        launch_url="https://auth.home.arpa",
                        port=cfg.port,
                        status="online",
                        controllable=False,
                        enabled=True,
                        runtime="authelia",
                        tags=list(node.tags),
                    )
                )
        cards.sort(key=lambda card: (card.category, card.title.lower()))
        categories = sorted({card.category for card in cards})
        self.set_state(
            DashboardState(
                cards=cards,
                categories=categories,
                online_count=sum(1 for card in cards if card.status == "online"),
                total_count=len(cards),
            )
        )

    @override
    async def start(self) -> None:
        self._rebuild(self._topology.committed)

    @override
    async def on_config_changed(self, previous: DashboardConfig) -> None:
        self._rebuild(self._topology.committed)

    @action(title="Refresh service cards", query=True, min_tier="read_only")
    async def refresh(self, _request: NoInput) -> DashboardState:
        """Recompute dashboard service cards from current topology."""
        self._rebuild(self._topology.committed)
        return self.state

    @action(title="Toggle app service", confirm=True, min_tier="apply_safe")
    async def toggle_service(self, request: ToggleServiceInput) -> ServiceCard:
        """Start or stop a controllable non-critical app service via a validated topology update."""
        graph = self._topology.committed
        node = graph.node_map().get(request.node_id)
        if node is None:
            raise ActionError(f"unknown service node {request.node_id!r}", status=404)
        if not isinstance(node.config, AppServiceConfig):
            raise ActionError(f"node {request.node_id!r} is not a toggleable app_service", status=400)
        if not node.config.controllable:
            raise ActionError(f"service {request.node_id!r} is marked non-controllable", status=403)

        updated_node = node.model_copy(update={"config": node.config.model_copy(update={"enabled": request.enabled})})
        next_nodes = [updated_node if item.id == node.id else item for item in graph.nodes]
        next_graph = TopologyGraph(
            schema_version=graph.schema_version,
            revision=graph.revision,
            racks=graph.racks,
            nodes=next_nodes,
            edges=graph.edges,
        )
        draft_id = f"toggle-{node.id}-{int(time.time())}"
        draft = Draft(
            draft_id=draft_id,
            title=f"{'Enable' if request.enabled else 'Disable'} {node.label}",
            base_revision=graph.revision,
            source="ui",
            created_at=time.time(),
            graph=next_graph,
        )
        await self._topology.save_draft(draft)
        await self._topology.commit_draft(draft_id)
        self.publish(ServiceToggled(node_id=node.id, enabled=request.enabled))
        for card in self.state.cards:
            if card.node_id == node.id:
                return card
        raise ActionError(f"card for {node.id!r} unavailable after toggle", status=500)
