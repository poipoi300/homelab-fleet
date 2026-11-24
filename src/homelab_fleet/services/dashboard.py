"""DashboardService: default Service Card Grid projection and preflight-gated app toggles."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, ClassVar, Literal, override

from pydantic import BaseModel, ConfigDict, Field, field_validator

from homelab_fleet.core.events import Event, Severity
from homelab_fleet.core.service import ActionError, NoInput, Service, action
from homelab_fleet.domain.planner import build_plan
from homelab_fleet.domain.secrets import scrub_identifier
from homelab_fleet.domain.topology import (
    AppServiceConfig,
    AutheliaAuthConfig,
    CaddyProxyConfig,
    Draft,
    PiholeDnsConfig,
    TopologyGraph,
    TrueNasBladeConfig,
    UniFiSwitchConfig,
    bounded_slug,
    parse_http_url,
    validate_slug,
)
from homelab_fleet.domain.ui import ui
from homelab_fleet.drivers.base import NodeObservation
from homelab_fleet.services.inventory import InventoryService
from homelab_fleet.services.profiles import ProfilesService
from homelab_fleet.services.topology import TopologyService

if TYPE_CHECKING:
    from homelab_fleet.core.runtime import Runtime

CardStatus = Literal["online", "offline", "degraded", "stopped", "planned", "unknown"]
StatusSource = Literal["observed", "modeled"]


def _url_port(url: str, *, default: int | None = None) -> int:
    try:
        scheme, _host, port, _path, _query, _fragment = parse_http_url(url, "url")
    except ValueError:
        return default if default is not None else 443
    if port is not None:
        return port
    if default is not None:
        return default
    return 443 if scheme == "https" else 80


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
            tones={
                "online": "good",
                "offline": "bad",
                "degraded": "warn",
                "stopped": "neutral",
                "planned": "info",
                "unknown": "neutral",
            },
        )
    )
    status_source: StatusSource = "modeled"
    drift: bool = False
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

    node_id: str = Field(max_length=63, json_schema_extra=ui(bind="node"))
    enabled: bool = Field(json_schema_extra=ui(widget="toggle"))

    @field_validator("node_id")
    @classmethod
    def _check_node_id(cls, value: str) -> str:
        return validate_slug(value, "node_id")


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
    description = "Service card launchpad with observed/modeled status, direct links, and safe app toggles."
    Config = DashboardConfig
    State = DashboardState
    events = (ServiceToggled,)

    def __init__(
        self,
        runtime: Runtime,
        topology: TopologyService,
        inventory: InventoryService | None = None,
        profiles: ProfilesService | None = None,
    ) -> None:
        super().__init__(runtime)
        self._topology = topology
        self._inventory = inventory
        self._profiles = profiles
        self._observations: dict[str, NodeObservation] = {}
        topology.listen(self._rebuild)
        if inventory is not None:
            inventory.listen(self._on_observation)

    def _local_host_id(self) -> str | None:
        return self._inventory.config.local_host_node_id if self._inventory is not None else None

    def _on_observation(self, obs: NodeObservation) -> None:
        self._observations[obs.node_id] = obs
        self._rebuild(self._topology.committed)

    def _app_status(
        self, node_id: str, host_node_id: str, port: int, lifecycle: str, enabled: bool
    ) -> tuple[CardStatus, StatusSource, bool]:
        if lifecycle == "planned":
            return "planned", "modeled", False
        local_host_id = self._local_host_id()
        host_obs = self._observations.get(host_node_id)
        direct_obs = self._observations.get(node_id)

        # For workloads on the local host, prefer local psutil listening-port observations over URL probes.
        if local_host_id is not None and host_node_id == local_host_id and host_obs is not None:
            if host_obs.status in {"offline", "degraded"}:
                return "degraded", "observed", False
            if host_obs.listening_ports:
                if port in host_obs.listening_ports:
                    return "online", "observed", not enabled
                return ("stopped", "observed", False) if not enabled else ("offline", "observed", False)
            if direct_obs is None:
                return ("stopped", "modeled", False) if not enabled else ("unknown", "observed", False)

        if direct_obs is not None:
            if direct_obs.status == "online":
                return "online", "observed", not enabled
            if direct_obs.status == "degraded":
                return "degraded", "observed", False
            if direct_obs.status == "offline":
                return ("stopped", "observed", False) if not enabled else ("offline", "observed", False)

        if host_obs is not None:
            if host_obs.status in {"offline", "degraded"}:
                return "degraded", "observed", False
            if host_obs.listening_ports:
                if port in host_obs.listening_ports:
                    return "online", "observed", not enabled
                return ("stopped", "observed", False) if not enabled else ("offline", "observed", False)
            return ("stopped", "modeled", False) if not enabled else ("unknown", "observed", False)

        if not enabled:
            return "stopped", "modeled", False
        return "unknown", "modeled", False

    def _infra_status(
        self, node_id: str, lifecycle: str, *, fallback_node_id: str | None = None
    ) -> tuple[CardStatus, StatusSource]:
        if lifecycle == "planned":
            return "planned", "modeled"
        obs = self._observations.get(node_id)
        if obs is None and fallback_node_id is not None:
            obs = self._observations.get(fallback_node_id)
        if obs is not None:
            if obs.status == "online":
                return "online", "observed"
            if obs.status == "offline":
                return "offline", "observed"
            if obs.status == "degraded":
                return "degraded", "observed"
            return "unknown", "observed"
        return "unknown", "modeled"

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
                status, source, drift = self._app_status(
                    node.id, cfg.host_node_id, cfg.port, node.lifecycle, cfg.enabled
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
                        status_source=source,
                        drift=drift,
                        controllable=cfg.controllable,
                        enabled=cfg.enabled,
                        runtime=cfg.runtime,
                        tags=list(node.tags),
                    )
                )
            elif isinstance(cfg, PiholeDnsConfig):
                status, source = self._infra_status(node.id, node.lifecycle, fallback_node_id=cfg.host_node_id)
                host_fmt = f"[{cfg.management_ip}]" if ":" in cfg.management_ip else cfg.management_ip
                cards.append(
                    ServiceCard(
                        node_id=node.id,
                        title=node.label,
                        category="Network & Core",
                        host_label=cfg.management_ip,
                        launch_url=f"http://{host_fmt}:{cfg.web_port}/admin",
                        port=cfg.web_port,
                        status=status,
                        status_source=source,
                        controllable=False,
                        enabled=True,
                        runtime="pihole",
                        tags=list(node.tags),
                    )
                )
            elif isinstance(cfg, TrueNasBladeConfig):
                status, source = self._infra_status(node.id, node.lifecycle)
                cards.append(
                    ServiceCard(
                        node_id=node.id,
                        title=node.label,
                        category="Storage & Blades",
                        host_label=cfg.hostname,
                        launch_url=cfg.api_url,
                        port=_url_port(cfg.api_url, default=443),
                        status=status,
                        status_source=source,
                        controllable=False,
                        enabled=node.lifecycle == "live",
                        runtime="truenas_scale",
                        tags=list(node.tags),
                    )
                )
            elif isinstance(cfg, UniFiSwitchConfig):
                status, source = self._infra_status(node.id, node.lifecycle)
                cards.append(
                    ServiceCard(
                        node_id=node.id,
                        title=node.label,
                        category="Network & Core",
                        host_label=cfg.management_ip,
                        launch_url=cfg.controller_url,
                        port=_url_port(cfg.controller_url, default=8443),
                        status=status,
                        status_source=source,
                        controllable=False,
                        enabled=True,
                        runtime="unifi",
                        tags=list(node.tags),
                    )
                )
            elif isinstance(cfg, AutheliaAuthConfig):
                host = nodes.get(cfg.host_node_id)
                status, source, drift = self._app_status(node.id, cfg.host_node_id, cfg.port, node.lifecycle, True)
                auth_edge_pair = next(
                    (
                        (edge.data.hostname, src)
                        for edge in graph.edges
                        if edge.target_node == node.id
                        and edge.data.kind == "http_upstream"
                        and (src := nodes.get(edge.source_node)) is not None
                        and src.lifecycle != "decommissioned"
                    ),
                    None,
                )
                active_piholes = [
                    other
                    for other in graph.nodes
                    if isinstance(other.config, PiholeDnsConfig) and other.lifecycle != "decommissioned"
                ]
                active_piholes.sort(key=lambda item: 0 if item.lifecycle == "live" else 1)
                local_domain = (
                    active_piholes[0].config.local_domain
                    if active_piholes and isinstance(active_piholes[0].config, PiholeDnsConfig)
                    else "home.arpa"
                )
                if auth_edge_pair is not None:
                    auth_host, src_proxy = auth_edge_pair
                    proxy_port = src_proxy.config.https_port if isinstance(src_proxy.config, CaddyProxyConfig) else 443
                    auth_url = f"https://{auth_host}" if proxy_port == 443 else f"https://{auth_host}:{proxy_port}"
                else:
                    auth_url = f"https://auth.{local_domain}"
                auth_port = _url_port(auth_url, default=443)
                cards.append(
                    ServiceCard(
                        node_id=node.id,
                        title=node.label,
                        category="Network & Core",
                        host_label=host.label if host else cfg.host_node_id,
                        launch_url=auth_url,
                        port=auth_port,
                        status=status,
                        status_source=source,
                        drift=drift,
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
        """Recompute dashboard service cards from current topology and live observations."""
        await self._topology.reload_from_db()
        self._rebuild(self._topology.committed)
        return self.state

    @action(title="Toggle app service", confirm=True, min_tier="apply_safe")
    async def toggle_service(self, request: ToggleServiceInput) -> ServiceCard:
        """Start or stop a controllable non-critical app service via full `build_plan` preflight."""
        (
            committed_raw,
            drafts_raw,
            profiles_raw,
            mixins_raw,
            snap_prof_ver,
        ) = await self.runtime.db.read_planning_snapshot()
        graph = TopologyGraph.model_validate(committed_raw) if committed_raw is not None else self._topology.committed
        self._topology.apply_snapshot(graph, {k: Draft.model_validate(v) for k, v in drafts_raw.items()})
        profiles_map = None
        mixins_map = None
        expected_prof_ver: int | None = None
        if self._profiles is not None:
            profiles_map, mixins_map = self._profiles.apply_snapshot(profiles_raw, mixins_raw)
            expected_prof_ver = snap_prof_ver
        node = graph.node_map().get(request.node_id)
        if node is None:
            raise ActionError(f"unknown service node {scrub_identifier(request.node_id)}", status=404)
        if not isinstance(node.config, AppServiceConfig):
            raise ActionError(f"node {request.node_id!r} is not a toggleable app_service", status=400)
        if not node.config.controllable:
            raise ActionError(f"service {request.node_id!r} is marked non-controllable", status=403)
        if node.lifecycle != "live":
            raise ActionError(
                f"cannot quick-toggle {node.lifecycle} service {request.node_id!r}; only live services can be toggled",
                status=409,
            )
        if node.config.enabled == request.enabled:
            self._rebuild(graph)
            for card in self.state.cards:
                if card.node_id == node.id:
                    return card
            raise ActionError(f"card for {node.id!r} unavailable", status=404)

        updated_node = node.model_copy(update={"config": node.config.model_copy(update={"enabled": request.enabled})})
        next_nodes = [updated_node if item.id == node.id else item for item in graph.nodes]
        next_graph = TopologyGraph(
            schema_version=graph.schema_version,
            revision=graph.revision,
            racks=graph.racks,
            nodes=next_nodes,
            edges=graph.edges,
        )
        toggle_label = bounded_slug("toggle-", node.id, f"-{int(time.time() * 1000)}")
        draft = Draft(
            draft_id=toggle_label,
            title=f"{'Enable' if request.enabled else 'Disable'} {node.label}",
            base_revision=graph.revision,
            source="ui",
            created_at=time.time(),
            graph=next_graph,
        )
        plan = build_plan(
            graph,
            draft,
            profiles=profiles_map,
            mixins=mixins_map,
        )
        if plan.blocked:
            errors = [diag.code for diag in plan.diagnostics if diag.severity == "error"]
            raise ActionError(f"cannot toggle {node.id!r}: blocked by {', '.join(errors)}", status=409)
        if plan.highest_risk != "low":
            raise ActionError(
                f"cannot quick-toggle {node.id!r}: plan risk is {plan.highest_risk!r} (use Plan & Apply)",
                status=403,
            )

        await self._topology.commit_direct(
            expected_revision=graph.revision,
            expected_profile_version=expected_prof_ver,
            next_graph=next_graph,
            label=toggle_label,
        )
        self.publish(ServiceToggled(node_id=node.id, enabled=request.enabled))
        for card in self.state.cards:
            if card.node_id == node.id:
                return card
        raise ActionError(f"card for {node.id!r} unavailable after toggle", status=500)
