"""InventoryService: read-only local host observation, forge project discovery, and draft import."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import TYPE_CHECKING, override

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from homelab_fleet.core.metrics_db import (
    MetricsQueryInput,
    MetricsQueryResult,
    extract_numeric_metrics,
)
from homelab_fleet.core.service import ActionError, NoInput, Service, action
from homelab_fleet.domain.secrets import assert_no_inline_secrets, format_validation_error
from homelab_fleet.domain.topology import (
    AppServiceConfig,
    CanvasPosition,
    Draft,
    FleetNode,
    HostsWorkloadEdgeData,
    TopologyEdge,
    TopologyGraph,
    bounded_slug,
    validate_no_control_chars,
    validate_slug,
)
from homelab_fleet.domain.ui import ui
from homelab_fleet.drivers.base import DiscoveredService, NodeObservation
from homelab_fleet.drivers.catalog import discover_forge_projects, observe_local_host
from homelab_fleet.drivers.protocol import DriverContext, LiveDriverRegistry
from homelab_fleet.services.topology import TopologyService

if TYPE_CHECKING:
    from homelab_fleet.core.runtime import Runtime

ObservationListener = Callable[[NodeObservation], None]


class InventoryConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    local_host_node_id: str = Field(
        default="workstation-1",
        json_schema_extra=ui(format="code", help="Topology node ID representing this local machine."),
    )
    forge_scan_roots: list[str] = Field(
        default_factory=list,
        json_schema_extra=ui(
            widget="tags",
            help="Directories scanned read-only for forge.project.toml services.",
        ),
    )
    enable_remote_probes: bool = Field(
        default=False,
        json_schema_extra=ui(
            widget="toggle",
            help="Probe live remote nodes (TrueNAS, Pi-hole, UniFi, IPMI, Caddy, WireGuard, apps) during scans.",
        ),
    )
    enable_background_polling: bool = Field(
        default=True,
        json_schema_extra=ui(
            widget="toggle",
            help="Periodically sample live host and driver telemetry into metrics.sqlite while serving.",
        ),
    )
    poll_interval_s: int = Field(
        default=30,
        ge=10,
        le=3600,
        json_schema_extra=ui(
            unit="s",
            help=(
                "Base sampling interval for local host, apps, and Pi-hole (TrueNAS/IPMI poll at 2x, Cloudflare at 10x)."
            ),
        ),
    )

    @field_validator("local_host_node_id")
    @classmethod
    def _check_local_host_node_id(cls, value: str) -> str:
        return validate_slug(value, "local_host_node_id")

    @field_validator("forge_scan_roots")
    @classmethod
    def _check_forge_scan_roots(cls, values: list[str]) -> list[str]:
        cleaned: list[str] = []
        for idx, raw in enumerate(values):
            item = validate_no_control_chars(raw, f"forge_scan_roots[{idx}]")
            assert_no_inline_secrets(item, f"inventory.forge_scan_roots[{idx}]")
            cleaned.append(item)
        return cleaned

    @model_validator(mode="after")
    def _check_no_secrets(self) -> InventoryConfig:
        assert_no_inline_secrets(self.model_dump(mode="python"), "inventory.config")
        return self


class InventoryState(BaseModel):
    local_observation: NodeObservation | None = None
    node_observations: dict[str, NodeObservation] = Field(default_factory=dict)
    discovered_services: list[DiscoveredService] = Field(default_factory=list)
    scan_warnings: list[str] = Field(default_factory=list)
    last_scanned_at: float | None = Field(default=None, json_schema_extra=ui(format="relative-time"))


class ImportDiscoveredInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    draft_id: str = Field(default="inventory-import", json_schema_extra=ui(placeholder="inventory-import"))
    service_ids: list[str] = Field(
        default_factory=list,
        json_schema_extra=ui(help="Subset of discovered suggested_id values to import; empty imports all new."),
    )

    @field_validator("draft_id")
    @classmethod
    def _check_draft_id(cls, value: str) -> str:
        return validate_slug(value, "draft_id")


class InventoryService(Service[InventoryConfig, InventoryState]):
    id = "inventory"
    title = "Inventory & Discovery"
    description = "Read-only host telemetry and forge.project.toml discovery imported safely into drafts."
    Config = InventoryConfig
    State = InventoryState

    def __init__(
        self,
        runtime: Runtime,
        topology: TopologyService,
        *,
        driver_registry: LiveDriverRegistry | None = None,
        driver_context: DriverContext | None = None,
        enable_background_sampler: bool = False,
    ) -> None:
        super().__init__(runtime)
        self._topology = topology
        self._drivers = driver_registry
        self._driver_ctx = driver_context or DriverContext()
        self._enable_background_sampler = enable_background_sampler
        self._listeners: list[ObservationListener] = []
        self._sampler_task: asyncio.Task[None] | None = None
        self._last_node_poll: dict[str, float] = {}
        self._last_prune_at: float = 0.0

    def listen(self, callback: ObservationListener) -> None:
        self._listeners.append(callback)

    def _notify(self, obs: NodeObservation) -> None:
        for callback in self._listeners:
            callback(obs)

    def _interval_for_kind(self, node_kind: str) -> float:
        base = float(self.config.poll_interval_s)
        if node_kind == "cloudflare_edge":
            return max(300.0, base * 10.0)
        if node_kind in {"truenas_blade", "ipmi_bmc", "unifi_switch"}:
            return max(60.0, base * 2.0)
        return base

    async def _record_observations(self, observations: Iterable[NodeObservation]) -> None:
        rows: list[tuple[str, str, float, float]] = []
        for obs in observations:
            for metric_name, value in extract_numeric_metrics(obs.metrics, status=obs.status):
                rows.append((obs.node_id, metric_name, obs.observed_at, value))
        if rows:
            try:
                await self.runtime.metrics_db.record_batch(rows)
            except Exception:
                self.runtime.log.exception("failed to persist telemetry samples to metrics.sqlite")

    async def _probe_live_nodes(
        self,
        *,
        due_only: bool = False,
        mono_now: float | None = None,
    ) -> tuple[dict[str, NodeObservation], list[str], set[str]]:
        if self._drivers is None:
            return {}, [], set()
        await self._topology.reload_from_db()
        graph = self._topology.committed
        valid_ids = {node.id for node in graph.nodes}
        current_mono = time.monotonic() if mono_now is None else mono_now
        targets: list[tuple[str, asyncio.Task[NodeObservation]]] = []
        for node in graph.nodes:
            if node.lifecycle != "live" or node.id == self.config.local_host_node_id:
                continue
            driver = self._drivers.get(node.kind)
            if driver is None:
                continue
            if due_only:
                last_polled = self._last_node_poll.get(node.id)
                if last_polled is not None and (current_mono - last_polled) < self._interval_for_kind(node.kind):
                    continue
            self._last_node_poll[node.id] = current_mono
            targets.append((node.id, asyncio.create_task(driver.observe(node, graph, self._driver_ctx))))
        if not targets:
            return {}, [], valid_ids
        results = await asyncio.gather(*(task for _, task in targets), return_exceptions=True)
        observed: dict[str, NodeObservation] = {}
        warnings: list[str] = []
        for (node_id, _task), item in zip(targets, results, strict=True):
            if isinstance(item, NodeObservation):
                observed[item.node_id] = item
                self._notify(item)
            elif isinstance(item, BaseException):
                warnings.append(f"probe failed for {node_id}: {type(item).__name__}")
        return observed, warnings, valid_ids

    async def _sample_once(self) -> None:
        """One background sampling tick calling internal observers directly (no audit spam)."""
        now = time.time()
        mono_now = time.monotonic()
        obs = await asyncio.to_thread(observe_local_host, self.config.local_host_node_id)
        batch: list[NodeObservation] = [obs]
        remote_obs: dict[str, NodeObservation] = {}
        valid_ids: set[str] = set()
        if self.config.enable_remote_probes:
            remote_obs, _warnings, valid_ids = await self._probe_live_nodes(due_only=True, mono_now=mono_now)
            batch.extend(remote_obs.values())
        await self._record_observations(batch)
        # Snapshot state AFTER awaits so concurrent scan()/probe_fleet() observations are preserved.
        merged: dict[str, NodeObservation] = dict(self.state.node_observations)
        if valid_ids:
            merged = {k: v for k, v in merged.items() if k in valid_ids or k == obs.node_id}
        merged[obs.node_id] = obs
        merged.update(remote_obs)
        self.set_state(
            self.state.model_copy(
                update={
                    "local_observation": obs,
                    "node_observations": merged,
                    "last_scanned_at": now,
                }
            )
        )
        self._notify(obs)
        if mono_now - self._last_prune_at >= 600.0:
            try:
                await self.runtime.metrics_db.prune(now)
                self._last_prune_at = mono_now
            except Exception:
                self.runtime.log.exception("failed to prune metrics.sqlite")

    async def _sampler_loop(self) -> None:
        try:
            while True:
                await asyncio.sleep(float(self.config.poll_interval_s))
                try:
                    await self._sample_once()
                except asyncio.CancelledError:
                    raise
                except Exception:
                    self.runtime.log.exception("background telemetry sampling tick failed")
        except asyncio.CancelledError:
            return

    def _start_sampler_if_enabled(self) -> None:
        if self._enable_background_sampler and self.config.enable_background_polling and self._sampler_task is None:
            self._sampler_task = asyncio.create_task(self._sampler_loop())

    async def _stop_sampler(self) -> None:
        task = self._sampler_task
        self._sampler_task = None
        if task is not None:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                current = asyncio.current_task()
                if current is not None and current.cancelling() > 0:
                    raise

    @override
    async def start(self) -> None:
        obs = await asyncio.to_thread(observe_local_host, self.config.local_host_node_id)
        if self._enable_background_sampler:
            await self._record_observations([obs])
        self._last_prune_at = time.monotonic()
        self.set_state(
            InventoryState(
                local_observation=obs,
                node_observations={obs.node_id: obs},
                discovered_services=[],
                last_scanned_at=obs.observed_at,
            )
        )
        self._notify(obs)
        self._start_sampler_if_enabled()

    @override
    async def stop(self) -> None:
        await self._stop_sampler()

    @override
    async def on_config_changed(self, previous: InventoryConfig) -> None:
        if previous.local_host_node_id != self.config.local_host_node_id:
            obs = await asyncio.to_thread(observe_local_host, self.config.local_host_node_id)
            if self._enable_background_sampler:
                await self._record_observations([obs])
            merged = {k: v for k, v in self.state.node_observations.items() if k != previous.local_host_node_id}
            merged[obs.node_id] = obs
            self.set_state(
                self.state.model_copy(
                    update={"local_observation": obs, "node_observations": merged, "last_scanned_at": obs.observed_at}
                )
            )
            self._notify(obs)
        if (
            previous.enable_background_polling != self.config.enable_background_polling
            or previous.poll_interval_s != self.config.poll_interval_s
        ):
            await self._stop_sampler()
            self._start_sampler_if_enabled()

    @action(title="Scan local host & forge projects", min_tier="plan_only")
    async def scan(self, _request: NoInput) -> InventoryState:
        """Observe local host telemetry, optionally probe live drivers, and scan forge.project.toml roots."""
        roots = [Path(raw).expanduser() for raw in self.config.forge_scan_roots]
        scan_warnings: list[str] = []
        obs, found = await asyncio.gather(
            asyncio.to_thread(observe_local_host, self.config.local_host_node_id),
            asyncio.to_thread(
                discover_forge_projects,
                roots,
                host_node_id=self.config.local_host_node_id,
                warnings=scan_warnings,
            ),
        )
        observations: dict[str, NodeObservation] = dict(self.state.node_observations)
        observations[obs.node_id] = obs
        recorded: list[NodeObservation] = [obs]
        if self.config.enable_remote_probes:
            remote_obs, probe_warnings, valid_ids = await self._probe_live_nodes()
            observations = {k: v for k, v in observations.items() if k in valid_ids or k == obs.node_id}
            observations.update(remote_obs)
            recorded.extend(remote_obs.values())
            scan_warnings.extend(probe_warnings)
        await self._record_observations(recorded)
        state = InventoryState(
            local_observation=obs,
            node_observations=observations,
            discovered_services=found,
            scan_warnings=scan_warnings,
            last_scanned_at=time.time(),
        )
        self.set_state(state)
        self._notify(obs)
        return state

    @action(title="Probe live fleet drivers", min_tier="plan_only")
    async def probe_fleet(self, _request: NoInput) -> InventoryState:
        """Actively run read-only live driver probes across all live nodes (TrueNAS, Pi-hole, UniFi, IPMI, apps)."""
        remote, probe_warnings, valid_ids = await self._probe_live_nodes()
        await self._record_observations(remote.values())
        merged = {
            k: v
            for k, v in self.state.node_observations.items()
            if not valid_ids or k in valid_ids or k == self.config.local_host_node_id
        }
        merged.update(remote)
        state = self.state.model_copy(
            update={
                "node_observations": merged,
                "scan_warnings": probe_warnings,
                "last_scanned_at": time.time(),
            }
        )
        self.set_state(state)
        return state

    @action(
        title="Query time-series metrics",
        query=True,
        min_tier="read_only",
    )
    async def query_metrics(self, request: MetricsQueryInput) -> MetricsQueryResult:
        """Return SQL-downsampled numeric telemetry series from metrics.sqlite without bloating Service.State."""
        return await self.runtime.metrics_db.query_series(request)

    @action(title="Import discovered services into draft", min_tier="plan_only")
    async def import_to_draft(self, request: ImportDiscoveredInput) -> Draft:
        """Create a reviewable draft adding newly discovered services without altering live state."""
        try:
            draft_id = validate_slug(request.draft_id, "draft_id")
        except ValueError as error:
            raise ActionError(str(error), status=422) from error

        await self._topology.reload_from_db()
        committed = self._topology.committed
        existing = committed.node_map()
        selected = set(request.service_ids)

        def _is_already_represented(item: DiscoveredService) -> bool:
            for existing_node in existing.values():
                if not isinstance(existing_node.config, AppServiceConfig):
                    continue
                if (
                    existing_node.config.host_node_id == item.host_node_id
                    and existing_node.config.port == item.port
                    and (
                        existing_node.id == item.suggested_id
                        or existing_node.config.forge_project_id == item.forge_project_id
                    )
                ):
                    return True
            return False

        candidates = [
            item
            for item in self.state.discovered_services
            if (not selected or item.suggested_id in selected) and not _is_already_represented(item)
        ]
        if not candidates:
            raise ActionError("no new discovered services available to import", status=400)

        nodes = list(committed.nodes)
        edges = list(committed.edges)
        allocated_node_ids = set(existing)
        existing_edge_ids = {edge.id for edge in edges}
        # Place imported apps in column 6 (x=1540) below existing apps with 220px stride so cards never overlap.
        app_col_x = 1540.0
        col_ys = [
            node.canvas_pos.y
            for node in nodes
            if node.canvas_pos is not None and abs(node.canvas_pos.x - app_col_x) < 240.0
        ]
        next_y = (max(col_ys) + 220.0) if col_ys else 40.0
        try:
            for idx, item in enumerate(candidates):
                target_id = item.suggested_id
                if target_id in allocated_node_ids:
                    head, sep, tail = item.suggested_id.rpartition("-")
                    base_slug = head if sep and tail.isdigit() else item.suggested_id
                    suffix_num = int(tail) + 1 if sep and tail.isdigit() else 2
                    while target_id in allocated_node_ids:
                        target_id = bounded_slug("", base_slug, f"-{suffix_num}")
                        suffix_num += 1
                allocated_node_ids.add(target_id)
                nodes.append(
                    FleetNode(
                        id=target_id,
                        label=item.label,
                        lifecycle="live",
                        config=AppServiceConfig(
                            host_node_id=item.host_node_id,
                            category=item.category,
                            runtime=item.runtime,
                            port=item.port,
                            launch_url=item.launch_url,
                            health_path=item.health_path,
                            controllable=True,
                            forge_project_id=item.forge_project_id,
                        ),
                        canvas_pos=CanvasPosition(x=app_col_x, y=next_y + idx * 220.0),
                        tags=["discovered", item.runtime],
                    )
                )
                has_host_edge = any(
                    edge.source_node == item.host_node_id
                    and edge.target_node == target_id
                    and edge.data.kind == "hosts_workload"
                    for edge in edges
                )
                if item.host_node_id in existing and not has_host_edge:
                    edge_id = bounded_slug("host-", target_id)
                    suffix_idx = 2
                    while edge_id in existing_edge_ids:
                        edge_id = bounded_slug("host-", target_id, f"-{suffix_idx}")
                        suffix_idx += 1
                    edges.append(
                        TopologyEdge(
                            id=edge_id,
                            source_node=item.host_node_id,
                            source_socket="workloads",
                            target_node=target_id,
                            target_socket="hosted-on",
                            data=HostsWorkloadEdgeData(isolation="native"),
                        )
                    )
                    existing_edge_ids.add(edge_id)

            draft = Draft(
                draft_id=draft_id,
                title=f"Import {len(candidates)} discovered service(s)",
                base_revision=committed.revision,
                source="inventory_import",
                created_at=time.time(),
                graph=TopologyGraph(
                    schema_version=committed.schema_version,
                    revision=committed.revision,
                    racks=committed.racks,
                    nodes=nodes,
                    edges=edges,
                ),
            )
        except ValidationError as error:
            raise ActionError(
                f"cannot import discovered services into draft: {format_validation_error(error)}",
                status=422,
            ) from error
        return await self._topology.save_draft(draft, create_only=True)
