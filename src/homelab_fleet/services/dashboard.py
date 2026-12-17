"""DashboardService: default Service Card Grid projection and preflight-gated app toggles."""

from __future__ import annotations

import ipaddress
import time
from typing import TYPE_CHECKING, ClassVar, Literal, override

from pydantic import BaseModel, ConfigDict, Field, field_validator

from homelab_fleet.core.events import Event, Severity
from homelab_fleet.core.service import ActionError, NoInput, Service, action
from homelab_fleet.domain.rack import management_ip_of
from homelab_fleet.domain.revisions import DeployedRevisionSummary
from homelab_fleet.domain.topology import (
    AppServiceConfig,
    AutheliaAuthConfig,
    CaddyProxyConfig,
    CloudflareEdgeConfig,
    CloudflareRouteEdgeData,
    FleetNode,
    HttpUpstreamEdgeData,
    PiholeDnsConfig,
    PrometheusServerConfig,
    TopologyGraph,
    TrueNasBladeConfig,
    UniFiSwitchConfig,
    parse_http_url,
    validate_slug,
)
from homelab_fleet.domain.ui import ui
from homelab_fleet.drivers.base import NodeObservation
from homelab_fleet.drivers.protocol import host_identity_matches
from homelab_fleet.drivers.service_contract import systemd_user_bus_available
from homelab_fleet.services.inventory import ForgeInventory, InventoryService
from homelab_fleet.services.planner import PlannerService
from homelab_fleet.services.profiles import ProfilesService
from homelab_fleet.services.topology import TopologyService

if TYPE_CHECKING:
    from homelab_fleet.core.runtime import Runtime

CardStatus = Literal["online", "offline", "degraded", "stopped", "starting", "stopping", "planned", "unknown"]
StatusSource = Literal["observed", "modeled"]


def _is_loopback(host: str) -> bool:
    """Whether `host` names the machine resolving it: `localhost`, `127.0.0.0/8`, `::1`, or IPv4-mapped loopback."""
    cleaned = host.strip().rstrip(".").lower()
    if cleaned == "localhost":
        return True
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped.is_loopback
    return addr.is_loopback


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
    launch_url: str | None = Field(json_schema_extra=ui(format="url"))
    launch_note: str | None = Field(
        default=None, description="Why the card has no launch link, shown in its place when `launch_url` is null."
    )
    public_url: str | None = Field(default=None, json_schema_extra=ui(format="url"))
    port: int | None = None
    status: CardStatus = Field(
        json_schema_extra=ui(
            format="badge",
            tones={
                "online": "good",
                "offline": "bad",
                "degraded": "warn",
                "stopped": "neutral",
                "starting": "info",
                "stopping": "warn",
                "planned": "info",
                "unknown": "neutral",
            },
        )
    )
    status_source: StatusSource = "modeled"
    drift: bool = False
    controllable: bool = False
    enabled: bool = True
    lifecycle_policy: Literal["desired_state", "on_demand"] = "desired_state"
    has_capabilities: bool = False
    runtime: str = "service"
    tags: list[str] = Field(default_factory=list)
    deployed_revision: DeployedRevisionSummary | None = Field(
        default=None,
        description=(
            "Deployed git commit SHA and build metadata for git-backed Compose workloads, reported separately from "
            "HTTP health probe status."
        ),
    )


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
    forge: ForgeInventory = Field(default_factory=ForgeInventory)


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
        planner: PlannerService | None = None,
    ) -> None:
        super().__init__(runtime)
        self._topology = topology
        self._inventory = inventory
        self._profiles = profiles
        self._planner = planner
        self._observations: dict[str, NodeObservation] = {}
        self._pending_transitions: dict[str, tuple[Literal["starting", "stopping"], float]] = {}
        topology.listen(self._rebuild)
        if inventory is not None:
            inventory.listen(self._on_observation)
            inventory.listen_revisions(self._on_revisions_changed)
            inventory.listen_forge(self._on_forge_changed)

    def _on_forge_changed(self, forge: ForgeInventory) -> None:
        self.set_state(self.state.model_copy(update={"forge": forge}))

    def _local_host_id(self) -> str | None:
        return self._inventory.config.local_host_node_id if self._inventory is not None else None

    def _runs_on_control_plane_host(self, host_node_id: str, host: FleetNode | None) -> bool:
        """Whether `host_node_id` is this control plane's own machine; live apply also needs the hostname to match."""
        local_host_id = self._local_host_id()
        if local_host_id is None or host_node_id != local_host_id:
            return False
        if self._planner is not None and self._planner.config.execution_mode == "live_driver_apply":
            return host_identity_matches(host, self._observed_hostname())
        return True

    def _observed_hostname(self) -> str | None:
        if self._inventory is not None and self._inventory.state.local_observation is not None:
            raw = self._inventory.state.local_observation.metrics.get("hostname")
            if isinstance(raw, str) and raw.strip():
                return raw.strip()
        return None

    def _user_bus_ok(self) -> bool:
        if self._planner is not None:
            return self._planner.user_bus_available()
        return systemd_user_bus_available()

    def _prune_pending_transitions(self, active_node_ids: set[str]) -> None:
        now = time.monotonic()
        stale = [
            nid
            for nid, (_pending, deadline) in self._pending_transitions.items()
            if nid not in active_node_ids or now >= deadline
        ]
        for nid in stale:
            self._pending_transitions.pop(nid, None)

    def _resolve_transition(
        self, node_id: str, observed_status: CardStatus, observed_source: StatusSource
    ) -> Literal["starting", "stopping"] | None:
        entry = self._pending_transitions.get(node_id)
        if entry is None:
            return None
        pending, deadline = entry
        if time.monotonic() >= deadline:
            self._pending_transitions.pop(node_id, None)
            return None
        if observed_source == "observed":
            if pending == "starting" and observed_status == "online":
                self._pending_transitions.pop(node_id, None)
                return None
            if pending == "stopping" and observed_status in {"offline", "stopped"}:
                self._pending_transitions.pop(node_id, None)
                return None
        return pending

    def _on_observation(self, obs: NodeObservation) -> None:
        self._observations[obs.node_id] = obs
        self._rebuild(self._topology.committed)

    def _on_revisions_changed(self) -> None:
        self._rebuild(self._topology.committed)

    def _app_status(
        self,
        node_id: str,
        host_node_id: str,
        port: int,
        lifecycle: str,
        enabled: bool,
        *,
        lifecycle_policy: Literal["desired_state", "on_demand"] = "desired_state",
        runtime: str = "external",
    ) -> tuple[CardStatus, StatusSource, bool]:
        if lifecycle == "planned":
            return "planned", "modeled", False
        on_demand = lifecycle_policy == "on_demand"
        down_status: CardStatus = "stopped" if (on_demand or not enabled) else "offline"
        online_drift = False if on_demand else (not enabled)
        local_host_id = self._local_host_id()
        host_obs = self._observations.get(host_node_id)
        direct_obs = self._observations.get(node_id)

        # For host-native workloads on the local host, prefer local psutil listening-port observations over URL probes.
        # Containerized (`docker`) services run in isolated network namespaces (often without host-published ports),
        # so direct HTTP probes take precedence over local host socket listings.
        if runtime != "docker" and local_host_id is not None and host_node_id == local_host_id and host_obs is not None:
            if host_obs.status in {"offline", "degraded"}:
                return "degraded", "observed", False
            if host_obs.listening_ports:
                if port in host_obs.listening_ports:
                    return "online", "observed", online_drift
                return down_status, "observed", False
            if direct_obs is None:
                return (
                    ("stopped", "modeled", False) if (not on_demand and not enabled) else ("unknown", "observed", False)
                )

        if direct_obs is not None:
            if direct_obs.status == "online":
                return "online", "observed", online_drift
            if direct_obs.status == "degraded":
                return "degraded", "observed", False
            if direct_obs.status == "offline":
                return down_status, "observed", False

        if host_obs is not None:
            if host_obs.status in {"offline", "degraded"}:
                return "degraded", "observed", False
            if host_obs.listening_ports:
                if port in host_obs.listening_ports:
                    return "online", "observed", online_drift
                return down_status, "observed", False
            return ("stopped", "modeled", False) if (not on_demand and not enabled) else ("unknown", "observed", False)

        if not on_demand and not enabled:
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

    @staticmethod
    def _resolve_public_url(node: FleetNode, graph: TopologyGraph) -> str | None:
        """Return explicit `public_url` or a proxied `cloudflare_route -> node` HTTPS URL (never guessed)."""
        explicit = getattr(node.config, "public_url", None)
        if isinstance(explicit, str) and explicit.strip():
            return explicit.strip()
        if node.lifecycle not in {"live", "planned"} or node.kind == "wireguard_vpn":
            return None
        if isinstance(node.config, AppServiceConfig) and node.config.protocol != "tcp":
            return None
        nodes = graph.node_map()
        type_rank = {"A": 0, "AAAA": 1, "CNAME": 2}
        candidates: list[tuple[int, int, str, str]] = []
        for edge in graph.edges:
            if edge.target_node != node.id or not isinstance(edge.data, CloudflareRouteEdgeData):
                continue
            if edge.data.proxied is not True:
                continue
            src = nodes.get(edge.source_node)
            if (
                src is None
                or src.lifecycle not in {"live", "planned"}
                or not isinstance(src.config, CloudflareEdgeConfig)
            ):
                continue
            host = edge.data.hostname
            candidates.append((type_rank.get(edge.data.record_type, 9), len(host), host.lower(), edge.id))
        if not candidates:
            return None
        candidates.sort()
        return f"https://{candidates[0][2]}"

    def _prometheus_launch(self, node: FleetNode, graph: TopologyGraph) -> tuple[str | None, str | None]:
        """Return `(launch_url, launch_note)`: the Caddy route, else a listen address the viewer can reach.

        A loopback listen address only works from Prometheus's own machine, so it is linked only when that machine
        runs this control plane; otherwise the card carries no link and a note saying how to publish one.
        """
        cfg = node.config
        assert isinstance(cfg, PrometheusServerConfig)
        routed = sorted(
            edge.data.hostname
            for edge in graph.edges
            if edge.target_node == node.id and isinstance(edge.data, HttpUpstreamEdgeData)
        )
        if routed:
            return f"https://{routed[0]}", None
        host = graph.node_map().get(cfg.host_node_id)
        host_name = host.label if host is not None else cfg.host_node_id
        on_control_plane = self._runs_on_control_plane_host(cfg.host_node_id, host)
        publish_hint = "Add an http_upstream route from Caddy to open it from here."
        host_ip = cfg.bind_host
        if host_ip in {"0.0.0.0", "::"}:
            modeled_ip = management_ip_of(host) if host is not None else None
            if modeled_ip is None and not on_control_plane:
                return (
                    None,
                    f"Listens on all addresses on {host_name}, which has no modeled management IP. {publish_hint}",
                )
            host_ip = modeled_ip or "127.0.0.1"
        if _is_loopback(host_ip) and not on_control_plane:
            if cfg.host_node_id == self._local_host_id():
                reason = "the observed hostname does not confirm this control plane runs there"
            else:
                reason = "which is not this control plane's host"
            return None, f"Listens on loopback {host_ip} on {host_name}, {reason}. {publish_hint}"
        host_fmt = f"[{host_ip}]" if ":" in host_ip else host_ip
        return f"http://{host_fmt}:{cfg.port}/", None

    def _rebuild(self, graph: TopologyGraph) -> None:
        nodes = graph.node_map()
        revisions_by_node = (
            {item.node_id: item for item in self._inventory.state.deployed_revisions if item.node_id is not None}
            if self._inventory is not None
            else {}
        )
        self._prune_pending_transitions(set(nodes))
        cards: list[ServiceCard] = []
        for node in graph.nodes:
            if node.lifecycle == "decommissioned":
                continue
            if node.lifecycle == "planned" and not self.config.show_planned_cards:
                continue
            cfg = node.config
            if isinstance(cfg, AppServiceConfig):
                host = nodes.get(cfg.host_node_id)
                is_local_host = self._runs_on_control_plane_host(cfg.host_node_id, host)
                if (
                    is_local_host
                    and self._planner is not None
                    and self._planner.config.execution_mode == "live_driver_apply"
                    and (cfg.runtime == "systemd" or cfg.service_contract_id is not None)
                ):
                    is_local_host = self._user_bus_ok()
                status, source, drift = self._app_status(
                    node.id,
                    cfg.host_node_id,
                    cfg.port,
                    node.lifecycle,
                    cfg.enabled,
                    lifecycle_policy=cfg.lifecycle_policy,
                    runtime=cfg.runtime,
                )
                pending = self._resolve_transition(node.id, status, source)
                if pending is not None:
                    status = pending
                    source = "observed"
                    drift = False
                cards.append(
                    ServiceCard(
                        node_id=node.id,
                        title=node.label,
                        category=cfg.category,
                        host_label=host.label if host else cfg.host_node_id,
                        launch_url=cfg.launch_url,
                        public_url=self._resolve_public_url(node, graph),
                        port=cfg.port,
                        status=status,
                        status_source=source,
                        drift=drift,
                        controllable=bool(cfg.controllable and node.lifecycle == "live" and is_local_host),
                        enabled=cfg.enabled,
                        lifecycle_policy=cfg.lifecycle_policy,
                        has_capabilities=cfg.service_contract_id is not None,
                        runtime=cfg.runtime,
                        tags=list(node.tags),
                        deployed_revision=revisions_by_node.get(node.id),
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
                        public_url=self._resolve_public_url(node, graph),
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
                status, source, drift = self._app_status(
                    node.id,
                    cfg.host_node_id,
                    cfg.port,
                    node.lifecycle,
                    True,
                    runtime="docker" if cfg.deployment == "docker_compose" else "external",
                )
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
                        public_url=self._resolve_public_url(node, graph),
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
            elif isinstance(cfg, PrometheusServerConfig):
                host = nodes.get(cfg.host_node_id)
                # Containerized: the driver's direct `/-/ready` probe wins over host socket listings.
                status, source, _drift = self._app_status(
                    node.id, cfg.host_node_id, cfg.port, node.lifecycle, True, runtime="docker"
                )
                launch_url, launch_note = self._prometheus_launch(node, graph)
                cards.append(
                    ServiceCard(
                        node_id=node.id,
                        title=node.label,
                        category="Monitoring",
                        host_label=host.label if host else cfg.host_node_id,
                        launch_url=launch_url,
                        launch_note=launch_note,
                        public_url=self._resolve_public_url(node, graph),
                        port=cfg.port,
                        status=status,
                        status_source=source,
                        controllable=False,
                        enabled=True,
                        runtime="prometheus",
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
                forge=self.state.forge,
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
        """Start or stop a controllable local app service through PlannerService's single execution lock."""
        if self._planner is None:
            raise ActionError("planner service unavailable for app toggle execution", status=503)
        committed, changed, transition, timeout_s = await self._planner.execute_app_toggle(
            node_id=request.node_id, enabled=request.enabled
        )
        if transition is not None:
            self._pending_transitions[request.node_id] = (transition, time.monotonic() + float(timeout_s))
        self._rebuild(committed)
        if changed:
            self.publish(ServiceToggled(node_id=request.node_id, enabled=request.enabled))
        for card in self.state.cards:
            if card.node_id == request.node_id:
                return card
        raise ActionError(f"card for {request.node_id!r} unavailable after toggle", status=500)
