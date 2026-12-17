"""InventoryService: read-only local host observation, forge project discovery, and draft import."""

from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import json
import time
from collections.abc import Callable, Iterable, Mapping
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, override

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from homelab_fleet.core.metrics_db import (
    DEFAULT_RETENTION_S,
    LatestSample,
    LiveSpecSnapshot,
    MetricsQueryInput,
    MetricsQueryResult,
    SpecSnapshotInput,
    compute_spec_hash,
    extract_live_spec_summary,
    extract_node_specs_bundle,
    extract_numeric_metrics,
    extract_static_prometheus_samples,
)
from homelab_fleet.core.service import ActionError, NoInput, Service, action
from homelab_fleet.domain.revisions import (
    DeployedRevisionsDocument,
    DeployedRevisionSummary,
    match_deployed_revisions,
)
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
from homelab_fleet.drivers.forge_snapshot import (
    ForgeProject,
    ForgeSnapshot,
    ForgeSnapshotError,
    ForgeWorkerConfig,
    read_forge_snapshot,
)
from homelab_fleet.drivers.protocol import (
    DriverContext,
    LiveDriverRegistry,
    host_identity_matches,
    resolve_local_host_node_id,
    resolve_observed_hostname,
)
from homelab_fleet.drivers.revisions import load_deployed_revisions
from homelab_fleet.services.topology import TopologyService

if TYPE_CHECKING:
    from homelab_fleet.core.runtime import Runtime

ObservationListener = Callable[[NodeObservation], None]
RevisionListener = Callable[[], None]


def _node_probe_fingerprint(node: FleetNode) -> str:
    """Deterministic fingerprint of a probe target's lifecycle, kind, and typed configuration."""
    return hashlib.sha256(
        json.dumps(
            {
                "lifecycle": node.lifecycle,
                "kind": node.kind,
                "config": node.config.model_dump(mode="json"),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()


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
    forge_workers: dict[str, ForgeWorkerConfig] = Field(
        default_factory=dict,
        max_length=16,
        json_schema_extra=ui(hidden=True, help="Optional Forge snapshot enrollments keyed by stable worker ID."),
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
    deployed_revisions_path: str | None = Field(
        default=None,
        json_schema_extra=ui(
            format="path",
            placeholder="/data/deployed-revisions.json",
            help=(
                "Optional read-only JSON metadata file written by homelab-autoupdate.sh with deployed commit SHAs "
                "and build timestamps for git-backed Compose services."
            ),
        ),
    )

    @field_validator("local_host_node_id")
    @classmethod
    def _check_local_host_node_id(cls, value: str) -> str:
        return validate_slug(value, "local_host_node_id")

    @field_validator("deployed_revisions_path", mode="before")
    @classmethod
    def _check_deployed_revisions_path(cls, value: object) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("deployed_revisions_path must be a file path string")
        cleaned = validate_no_control_chars(value, "deployed_revisions_path").strip()
        if not cleaned:
            return None
        assert_no_inline_secrets(cleaned, "inventory.deployed_revisions_path")
        return cleaned

    @field_validator("forge_scan_roots")
    @classmethod
    def _check_forge_scan_roots(cls, values: list[str]) -> list[str]:
        cleaned: list[str] = []
        for idx, raw in enumerate(values):
            item = validate_no_control_chars(raw, f"forge_scan_roots[{idx}]")
            assert_no_inline_secrets(item, f"inventory.forge_scan_roots[{idx}]")
            cleaned.append(item)
        return cleaned

    @field_validator("forge_workers")
    @classmethod
    def _check_forge_worker_ids(cls, workers: dict[str, ForgeWorkerConfig]) -> dict[str, ForgeWorkerConfig]:
        for worker_id in workers:
            validate_slug(worker_id, "Forge worker ID")
        return workers

    @model_validator(mode="after")
    def _check_no_secrets(self) -> InventoryConfig:
        assert_no_inline_secrets(self.model_dump(mode="python"), "inventory.config")
        return self


class ForgeWorkerObservation(BaseModel):
    worker_id: str
    machine: str | None = None
    generated_at: float | None = None
    observed_at: float | None = None
    stale_at: float | None = None
    error: ForgeSnapshotError | None = None


class ForgeCheckout(BaseModel):
    worker_id: str
    project: ForgeProject


class ForgeProjectGroup(BaseModel):
    canonical_origin: str | None
    checkouts: list[ForgeCheckout]


class ForgeInventory(BaseModel):
    workers: list[ForgeWorkerObservation] = Field(default_factory=list)
    projects: list[ForgeProjectGroup] = Field(default_factory=list)


@dataclasses.dataclass
class _WorkerObservation:
    config: ForgeWorkerConfig
    snapshot: ForgeSnapshot | None = None
    observed_at: float | None = None
    error: ForgeSnapshotError | None = None


class InventoryState(BaseModel):
    local_observation: NodeObservation | None = None
    node_observations: dict[str, NodeObservation] = Field(default_factory=dict)
    deployed_revisions: list[DeployedRevisionSummary] = Field(default_factory=list)
    discovered_services: list[DiscoveredService] = Field(default_factory=list)
    forge: ForgeInventory = Field(default_factory=ForgeInventory)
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
        self._revision_listeners: list[RevisionListener] = []
        self._forge_listeners: list[Callable[[ForgeInventory], None]] = []
        self._forge_observations: dict[str, _WorkerObservation] = {}
        self._forge_poll_lock = asyncio.Lock()
        self._sampler_task: asyncio.Task[None] | None = None
        self._last_node_poll: dict[str, float] = {}
        self._last_static_samples: dict[tuple[str, str], LatestSample] = {}
        self._obs_fingerprints: dict[str, str] = {}
        self._obs_commit_lock = asyncio.Lock()
        self._last_prune_at: float = 0.0
        self._revisions_doc: DeployedRevisionsDocument | None = None
        self._revisions_generation: int = 0
        self._probe_warnings: list[str] = []
        self._revision_warnings: list[str] = []
        topology.listen(self._on_topology_changed)

    def listen(self, callback: ObservationListener) -> None:
        self._listeners.append(callback)

    def listen_revisions(self, callback: RevisionListener) -> None:
        self._revision_listeners.append(callback)

    def listen_forge(self, callback: Callable[[ForgeInventory], None]) -> None:
        self._forge_listeners.append(callback)

    def _reconcile_forge_workers(self) -> None:
        self._forge_observations = {
            worker_id: cached
            if (cached := self._forge_observations.get(worker_id)) and cached.config == worker
            else _WorkerObservation(config=worker)
            for worker_id, worker in self.config.forge_workers.items()
        }

    def _publish_forge_observations(self) -> None:
        workers: list[ForgeWorkerObservation] = []
        by_origin: dict[str, list[ForgeCheckout]] = {}
        originless: list[ForgeProjectGroup] = []
        for worker_id, cached in sorted(self._forge_observations.items()):
            snapshot = cached.snapshot
            observed_at = cached.observed_at
            workers.append(
                ForgeWorkerObservation(
                    worker_id=worker_id,
                    machine=snapshot.machine if snapshot else None,
                    generated_at=snapshot.generated_at if snapshot else None,
                    observed_at=observed_at,
                    stale_at=observed_at + 2 * self.config.poll_interval_s if observed_at is not None else None,
                    error=cached.error,
                )
            )
            if snapshot is None:
                continue
            for project in sorted(snapshot.projects, key=lambda project: project.id):
                checkout = ForgeCheckout(worker_id=worker_id, project=project)
                origin = project.git.canonical_origin if project.git else None
                if origin is None:
                    originless.append(ForgeProjectGroup(canonical_origin=None, checkouts=[checkout]))
                else:
                    by_origin.setdefault(origin, []).append(checkout)

        projects = [
            ForgeProjectGroup(canonical_origin=origin, checkouts=checkouts)
            for origin, checkouts in sorted(by_origin.items())
        ]
        forge = ForgeInventory(workers=workers, projects=[*projects, *originless])
        if forge != self.state.forge:
            self.set_state(self.state.model_copy(update={"forge": forge}))
            for callback in self._forge_listeners:
                callback(forge)

    def _forge_worker_is_current(self, worker_id: str, observation: _WorkerObservation) -> bool:
        return (
            self._forge_observations.get(worker_id) is observation
            and self.config.forge_workers.get(worker_id) == observation.config
        )

    async def _poll_forge_workers(self) -> None:
        if not self.config.forge_workers:
            return
        async with self._forge_poll_lock:
            self._reconcile_forge_workers()
            workers = list(self._forge_observations.items())
            results = await asyncio.gather(
                *(
                    read_forge_snapshot(
                        cached.config,
                        self._driver_ctx,
                        is_current=partial(self._forge_worker_is_current, worker_id, cached),
                    )
                    for worker_id, cached in workers
                )
            )
            observed_at = time.time()
            for (worker_id, cached), result in zip(workers, results, strict=True):
                if result is None or not self._forge_worker_is_current(worker_id, cached):
                    continue
                if not isinstance(result, ForgeSnapshot):
                    cached.error = result
                elif cached.snapshot is not None and result.generated_at < cached.snapshot.generated_at:
                    cached.error = "older"
                else:
                    cached.snapshot, cached.observed_at, cached.error = result, observed_at, None
            self._reconcile_forge_workers()
            self._publish_forge_observations()

    def _notify(self, obs: NodeObservation) -> None:
        for callback in self._listeners:
            callback(obs)

    def _notify_revisions(self) -> None:
        for callback in self._revision_listeners:
            callback()

    def _combined_warnings(self) -> list[str]:
        return [*self._probe_warnings, *self._revision_warnings]

    def _match_cached_revisions(self, graph: TopologyGraph) -> list[DeployedRevisionSummary]:
        if self._revisions_doc is None:
            return []
        return match_deployed_revisions(self._revisions_doc, graph)

    def _on_topology_changed(self, graph: TopologyGraph) -> None:
        """Pure in-memory re-match of cached deployed revisions whenever the committed topology changes."""
        if self._revisions_doc is None and not self.state.deployed_revisions:
            return
        matched = self._match_cached_revisions(graph)
        if matched != self.state.deployed_revisions:
            self.set_state(self.state.model_copy(update={"deployed_revisions": matched}))
            self._notify_revisions()

    async def _load_revisions_doc(
        self,
    ) -> tuple[str | None, int, DeployedRevisionsDocument | None, list[str]]:
        raw_path = self.config.deployed_revisions_path
        generation = self._revisions_generation
        if raw_path is None:
            return None, generation, None, []
        warnings: list[str] = []
        doc = await asyncio.to_thread(load_deployed_revisions, Path(raw_path).expanduser(), warnings=warnings)
        return raw_path, generation, doc, warnings

    def _interval_for_kind(self, node_kind: str) -> float:
        base = float(self.config.poll_interval_s)
        if node_kind == "cloudflare_edge":
            return max(300.0, base * 10.0)
        if node_kind == "client_device":
            return max(120.0, base * 4.0)
        if node_kind in {"truenas_blade", "ipmi_bmc", "unifi_switch"}:
            return max(60.0, base * 2.0)
        return base

    @staticmethod
    def _merge_observation_map(
        base: dict[str, NodeObservation],
        incoming: Iterable[NodeObservation],
    ) -> dict[str, NodeObservation]:
        merged = dict(base)
        for obs in incoming:
            existing = merged.get(obs.node_id)
            if existing is None or obs.observed_at >= existing.observed_at:
                merged[obs.node_id] = obs
        return merged

    def _cache_static_samples(
        self,
        observations: Iterable[NodeObservation],
        *,
        valid_ids: set[str] | None = None,
        target_fingerprints: Mapping[str, str] | None = None,
    ) -> None:
        now = time.time()
        if target_fingerprints:
            changed_nodes = {
                nid
                for nid, fp in target_fingerprints.items()
                if nid in self._obs_fingerprints and self._obs_fingerprints[nid] != fp
            }
            for nid in changed_nodes:
                self._last_static_samples = {k: v for k, v in self._last_static_samples.items() if k[0] != nid}
            for nid, fp in target_fingerprints.items():
                self._obs_fingerprints[nid] = fp
        fresh = extract_static_prometheus_samples(
            ((obs.node_id, obs.observed_at, obs.metrics) for obs in observations),
            max_age_s=DEFAULT_RETENTION_S,
            now=now,
        )
        for sample in fresh:
            key = (sample.node_id, sample.metric)
            prev = self._last_static_samples.get(key)
            if prev is None or sample.ts >= prev.ts:
                self._last_static_samples[key] = sample
        cutoff = now - DEFAULT_RETENTION_S
        stale = [
            key
            for key, sample in self._last_static_samples.items()
            if sample.ts < cutoff
            or (valid_ids is not None and key[0] not in valid_ids and key[0] != self.config.local_host_node_id)
        ]
        for key in stale:
            self._last_static_samples.pop(key, None)
        if valid_ids is not None:
            for nid in list(self._obs_fingerprints):
                if nid not in valid_ids and nid != self.config.local_host_node_id:
                    self._obs_fingerprints.pop(nid, None)

    def fresh_static_prometheus_samples(self, *, max_age_s: float, now: float | None = None) -> list[LatestSample]:
        """Return latest valid static capacity gauges within `max_age_s` across recent observations."""
        ref_now = time.time() if now is None else now
        since = ref_now - max_age_s
        from_state = extract_static_prometheus_samples(
            ((obs.node_id, obs.observed_at, obs.metrics) for obs in self.state.node_observations.values()),
            max_age_s=max_age_s,
            now=ref_now,
        )
        merged: dict[tuple[str, str], LatestSample] = {
            key: sample for key, sample in self._last_static_samples.items() if sample.ts >= since
        }
        for sample in from_state:
            key = (sample.node_id, sample.metric)
            prev = merged.get(key)
            if prev is None or sample.ts >= prev.ts:
                merged[key] = sample
        return list(merged.values())

    async def _record_observations(
        self,
        observations: Iterable[NodeObservation],
        *,
        valid_ids: set[str] | None = None,
        topology_revision: int | None = None,
        target_fingerprints: Mapping[str, str] | None = None,
    ) -> bool:
        obs_list = list(observations)
        rows: list[tuple[str, str, float, float]] = []
        spec_inputs: list[SpecSnapshotInput] = []
        for obs in obs_list:
            for metric_name, value in extract_numeric_metrics(obs.metrics, status=obs.status):
                rows.append((obs.node_id, metric_name, obs.observed_at, value))
            bundle = extract_node_specs_bundle(obs.metrics)
            spec_inputs.append(
                SpecSnapshotInput(
                    node_id=obs.node_id,
                    display=bundle.display,
                    canonical=bundle.canonical,
                    unavailable=bundle.unavailable,
                    preserve_missing=obs.status != "online",
                    recorded_at=obs.observed_at,
                )
            )
        static_samples = extract_static_prometheus_samples(
            ((obs.node_id, obs.observed_at, obs.metrics) for obs in obs_list),
            max_age_s=DEFAULT_RETENTION_S,
        )
        keep_ids = (valid_ids | {self.config.local_host_node_id}) if valid_ids is not None else None
        try:
            accepted = await self.runtime.metrics_db.commit_observation_batch(
                metric_rows=rows,
                static_samples=static_samples,
                spec_snapshots=spec_inputs,
                topology_revision=topology_revision,
                keep_node_ids=keep_ids,
                target_fingerprints=target_fingerprints,
            )
        except Exception:
            self.runtime.log.exception("failed to commit telemetry batch to metrics.sqlite")
            accepted = True
        if not accepted:
            return False
        self._cache_static_samples(obs_list, valid_ids=valid_ids, target_fingerprints=target_fingerprints)
        return True

    def _local_host_node_id(self) -> str | None:
        return resolve_local_host_node_id(self.config.local_host_node_id, self._driver_ctx)

    def _observed_local_hostname(self, local_obs: NodeObservation | None = None) -> str | None:
        obs = local_obs if local_obs is not None else self.state.local_observation
        return resolve_observed_hostname(obs, self._driver_ctx)

    async def _probe_live_nodes(
        self,
        *,
        due_only: bool = False,
        mono_now: float | None = None,
        local_obs: NodeObservation | None = None,
    ) -> tuple[dict[str, NodeObservation], list[str], set[str] | None, dict[str, str]]:
        if self._drivers is None:
            return {}, [], None, {}
        await self._topology.reload_from_db()
        graph = self._topology.committed
        valid_ids = {node.id for node in graph.nodes}
        current_mono = time.monotonic() if mono_now is None else mono_now
        targets: list[tuple[str, asyncio.Task[NodeObservation]]] = []
        probed_fingerprints: dict[str, str] = {}
        # Drivers probing loopback-bound services resolve local host identity with the same precedence as apply.
        local_host_id = self._local_host_node_id()
        probe_ctx = dataclasses.replace(
            self._driver_ctx,
            local_host_node_id=local_host_id,
            observed_hostname=self._observed_local_hostname(local_obs),
        )
        for node in graph.nodes:
            if node.lifecycle != "live" or node.id == local_host_id:
                continue
            driver = self._drivers.get(node.kind)
            if driver is None:
                continue
            if due_only:
                last_polled = self._last_node_poll.get(node.id)
                if last_polled is not None and (current_mono - last_polled) < self._interval_for_kind(node.kind):
                    continue
            self._last_node_poll[node.id] = current_mono
            probed_fingerprints[node.id] = _node_probe_fingerprint(node)
            targets.append((node.id, asyncio.create_task(driver.observe(node, graph, probe_ctx))))
        if not targets:
            return {}, [], valid_ids, probed_fingerprints
        results = await asyncio.gather(*(task for _, task in targets), return_exceptions=True)
        observed: dict[str, NodeObservation] = {}
        warnings: list[str] = []
        for (node_id, _task), item in zip(targets, results, strict=True):
            if isinstance(item, NodeObservation):
                observed[item.node_id] = item
            elif isinstance(item, BaseException):
                warnings.append(f"probe failed for {node_id}: {type(item).__name__}")
        return observed, warnings, valid_ids, probed_fingerprints

    async def _commit_probe_results(
        self,
        *,
        local_obs: NodeObservation | None,
        remote_obs: dict[str, NodeObservation],
        probed_remote: bool,
        probed_fingerprints: Mapping[str, str],
        last_scanned_at: float,
        discovered_services: list[DiscoveredService] | None = None,
        scan_warnings: list[str] | None = None,
        revisions_update: tuple[str | None, int, DeployedRevisionsDocument | None, list[str]] | None = None,
    ) -> InventoryState:
        """Atomically serialize DB writes, target-config checks, pruning, and state publication."""
        revisions_changed = False
        async with self._obs_commit_lock:
            active_local_obs = (
                local_obs if local_obs is not None and local_obs.node_id == self.config.local_host_node_id else None
            )
            valid_ids: set[str] | None = None
            current_fps: dict[str, str] = {}
            committed_rev: int | None = None
            batch: list[NodeObservation] = []
            for _attempt in range(3):
                valid_ids = None
                committed_rev = None
                current_fps = {}
                surviving_remote = remote_obs
                if probed_remote:
                    await self._topology.reload_from_db()
                    committed = self._topology.committed
                    committed_rev = committed.revision
                    committed_map = committed.node_map()
                    valid_ids = set(committed_map)
                    current_fps = {nid: _node_probe_fingerprint(node) for nid, node in committed_map.items()}
                    surviving_remote = {
                        nid: item
                        for nid, item in remote_obs.items()
                        if nid != self.config.local_host_node_id
                        and (node := committed_map.get(nid)) is not None
                        and node.lifecycle == "live"
                        and current_fps[nid] == probed_fingerprints.get(nid)
                    }
                batch = []
                if active_local_obs is not None:
                    batch.append(active_local_obs)
                batch.extend(surviving_remote.values())
                accepted = await self._record_observations(
                    batch,
                    valid_ids=valid_ids,
                    topology_revision=committed_rev,
                    target_fingerprints=current_fps if probed_remote else None,
                )
                if accepted:
                    break
            else:
                # Another runtime kept advancing topology faster than retries; refresh without stale writes.
                if probed_remote:
                    await self._topology.reload_from_db()
                    committed = self._topology.committed
                    committed_rev = committed.revision
                    committed_map = committed.node_map()
                    valid_ids = set(committed_map)
                    current_fps = {nid: _node_probe_fingerprint(node) for nid, node in committed_map.items()}
                batch = [active_local_obs] if active_local_obs is not None else []

            # Re-verify committed topology right before state publication so a post-commit topology swap
            # in another runtime cannot publish a removed or re-targeted node into InventoryState.
            if probed_remote:
                await self._topology.reload_from_db()
                latest_committed = self._topology.committed
                if latest_committed.revision != committed_rev:
                    latest_map = latest_committed.node_map()
                    valid_ids = set(latest_map)
                    latest_fps = {nid: _node_probe_fingerprint(node) for nid, node in latest_map.items()}
                    batch = [
                        item
                        for item in batch
                        if item.node_id == self.config.local_host_node_id
                        or (
                            (node := latest_map.get(item.node_id)) is not None
                            and node.lifecycle == "live"
                            and latest_fps[item.node_id] == probed_fingerprints.get(item.node_id)
                        )
                    ]
                    self._cache_static_samples(batch, valid_ids=valid_ids, target_fingerprints=latest_fps)
                    current_fps = latest_fps

            merged: dict[str, NodeObservation] = dict(self.state.node_observations)
            if valid_ids is not None:
                merged = {
                    k: v
                    for k, v in merged.items()
                    if k == self.config.local_host_node_id
                    or (k in valid_ids and (k not in current_fps or self._obs_fingerprints.get(k) == current_fps[k]))
                }
            merged = self._merge_observation_map(merged, batch)
            prev_local = self.state.local_observation
            next_local = (
                active_local_obs
                if active_local_obs is not None
                and (prev_local is None or active_local_obs.observed_at >= prev_local.observed_at)
                else prev_local
            )
            updates: dict[str, object] = {
                "local_observation": next_local,
                "node_observations": merged,
                "last_scanned_at": last_scanned_at,
            }
            if discovered_services is not None:
                updates["discovered_services"] = discovered_services
            if scan_warnings is not None:
                self._probe_warnings = list(scan_warnings)
            applied_revisions = False
            if revisions_update is not None:
                loaded_path, loaded_gen, rev_doc, rev_warnings = revisions_update
                if loaded_path == self.config.deployed_revisions_path and loaded_gen == self._revisions_generation:
                    self._revisions_doc = rev_doc
                    self._revision_warnings = rev_warnings
                    matched_revisions = self._match_cached_revisions(self._topology.committed)
                    revisions_changed = matched_revisions != self.state.deployed_revisions
                    updates["deployed_revisions"] = matched_revisions
                    applied_revisions = True
            if scan_warnings is not None or applied_revisions:
                updates["scan_warnings"] = self._combined_warnings()
            state = self.state.model_copy(update=updates)
            self.set_state(state)
        for item in batch:
            self._notify(item)
        if revisions_changed:
            self._notify_revisions()
        return state

    async def _sample_once(self) -> None:
        """One background sampling tick calling internal observers directly (no audit spam)."""
        now = time.time()
        mono_now = time.monotonic()
        obs, revisions_update, _ = await asyncio.gather(
            asyncio.to_thread(observe_local_host, self.config.local_host_node_id),
            self._load_revisions_doc(),
            self._poll_forge_workers(),
        )
        remote_obs: dict[str, NodeObservation] = {}
        probed_fps: dict[str, str] = {}
        probed_remote = False
        if self.config.enable_remote_probes and self._drivers is not None:
            remote_obs, _warnings, valid_ids, probed_fps = await self._probe_live_nodes(
                due_only=True, mono_now=mono_now, local_obs=obs
            )
            probed_remote = valid_ids is not None
        await self._commit_probe_results(
            local_obs=obs,
            remote_obs=remote_obs,
            probed_remote=probed_remote,
            probed_fingerprints=probed_fps,
            last_scanned_at=now,
            revisions_update=revisions_update,
        )
        if mono_now - self._last_prune_at >= 600.0:
            try:
                await self.runtime.metrics_db.prune(now)
                self._last_prune_at = mono_now
            except Exception:
                self.runtime.log.exception("failed to prune metrics.sqlite")

    async def _sampler_loop(self) -> None:
        task = asyncio.current_task()
        assert task is not None
        try:
            while True:
                await asyncio.sleep(float(self.config.poll_interval_s))
                try:
                    await self._sample_once()
                except asyncio.CancelledError:
                    raise
                except Exception:
                    self.runtime.log.exception("background telemetry sampling tick failed")
                # A tick can swallow `stop()`'s cancellation or turn it into an error: return so `stop()` finishes.
                if task.cancelling():
                    return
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

    def _remote_driver_node_ids(self) -> set[str]:
        if self._drivers is None:
            return set()
        return {node.id for node in self._topology.committed.nodes if self._drivers.get(node.kind) is not None}

    async def _has_valid_persisted_config(self) -> bool:
        stored = await self.runtime.db.kv_get("config", self.id)
        if stored is None:
            return False
        try:
            loaded = self.Config.model_validate(stored)
            assert_no_inline_secrets(loaded.model_dump(mode="json"), f"{self.id}.config")
        except (ValidationError, ValueError):
            return False
        return loaded.local_host_node_id == self.config.local_host_node_id

    async def _reassign_misattributed_local_host(
        self,
        obs: NodeObservation,
        *,
        local_node_id: str,
        target_node_ids: Iterable[str] | None = None,
    ) -> None:
        bundle = extract_node_specs_bundle(obs.metrics)
        local_hostname = bundle.display.get("hostname")
        local_spec_hash = compute_spec_hash(bundle.display, bundle.canonical)
        excluded: set[str] = set()
        if target_node_ids is None:
            excluded = {
                node.id for node in self._topology.committed.nodes if host_identity_matches(node, local_hostname)
            }
        try:
            await self.runtime.metrics_db.reassign_misattributed_local_host_data(
                local_node_id=local_node_id,
                target_node_ids=target_node_ids,
                excluded_node_ids=excluded,
                local_hostname=local_hostname,
                local_spec_hash=local_spec_hash,
                remote_driver_node_ids=self._remote_driver_node_ids(),
            )
        except Exception:
            self.runtime.log.exception("failed to reassign misattributed local host telemetry in metrics.sqlite")

    @override
    async def start(self) -> None:
        obs, (loaded_path, loaded_gen, rev_doc, rev_warnings) = await asyncio.gather(
            asyncio.to_thread(observe_local_host, self.config.local_host_node_id),
            self._load_revisions_doc(),
        )
        self._cache_static_samples([obs])
        if self._enable_background_sampler:
            had_local_specs = False
            try:
                had_local_specs = await self.runtime.metrics_db.has_node_specs(obs.node_id)
            except Exception:
                self.runtime.log.exception("failed to check existing local specs in metrics.sqlite")
            await self._record_observations([obs])
            local_node = self._topology.committed.node_map().get(obs.node_id)
            local_hostname = extract_node_specs_bundle(obs.metrics).display.get("hostname")
            if host_identity_matches(local_node, local_hostname) or (
                had_local_specs and await self._has_valid_persisted_config()
            ):
                await self._reassign_misattributed_local_host(obs, local_node_id=obs.node_id)
        self._last_prune_at = time.monotonic()
        self._probe_warnings = []
        if loaded_path == self.config.deployed_revisions_path and loaded_gen == self._revisions_generation:
            self._revisions_doc = rev_doc
            self._revision_warnings = rev_warnings
        matched_revisions = self._match_cached_revisions(self._topology.committed)
        self.set_state(
            InventoryState(
                local_observation=obs,
                node_observations={obs.node_id: obs},
                deployed_revisions=matched_revisions,
                discovered_services=[],
                scan_warnings=self._combined_warnings(),
                last_scanned_at=obs.observed_at,
            )
        )
        self._notify(obs)
        if matched_revisions:
            self._notify_revisions()
        self._reconcile_forge_workers()
        self._publish_forge_observations()
        self._start_sampler_if_enabled()

    @override
    async def stop(self) -> None:
        await self._stop_sampler()

    @override
    async def on_config_changed(self, previous: InventoryConfig) -> None:
        if previous.forge_workers != self.config.forge_workers:
            self._reconcile_forge_workers()
        if (
            previous.forge_workers != self.config.forge_workers
            or previous.poll_interval_s != self.config.poll_interval_s
        ):
            self._publish_forge_observations()
        if previous.local_host_node_id != self.config.local_host_node_id:
            target_id = self.config.local_host_node_id
            obs = await asyncio.to_thread(observe_local_host, target_id)
            should_notify = False
            async with self._obs_commit_lock:
                current_id = self.config.local_host_node_id
                if previous.local_host_node_id != current_id:
                    self._last_static_samples = {
                        k: v for k, v in self._last_static_samples.items() if k[0] != previous.local_host_node_id
                    }
                    self._obs_fingerprints.pop(previous.local_host_node_id, None)
                    self._last_node_poll.pop(previous.local_host_node_id, None)
                if current_id == obs.node_id:
                    self._cache_static_samples([obs])
                    if self._enable_background_sampler:
                        await self._record_observations([obs])
                    if previous.local_host_node_id != current_id:
                        await self._reassign_misattributed_local_host(
                            obs,
                            local_node_id=current_id,
                            target_node_ids=(previous.local_host_node_id,),
                        )
                    merged = {k: v for k, v in self.state.node_observations.items() if k != previous.local_host_node_id}
                    merged[obs.node_id] = obs
                    self.set_state(
                        self.state.model_copy(
                            update={
                                "local_observation": obs,
                                "node_observations": merged,
                                "last_scanned_at": obs.observed_at,
                            }
                        )
                    )
                    should_notify = True
                elif previous.local_host_node_id != current_id:
                    await self._reassign_misattributed_local_host(
                        obs,
                        local_node_id=current_id,
                        target_node_ids=(previous.local_host_node_id,),
                    )
            if should_notify:
                self._notify(obs)
        if previous.deployed_revisions_path != self.config.deployed_revisions_path:
            self._revisions_generation += 1
            loaded_path, loaded_gen, rev_doc, rev_warnings = await self._load_revisions_doc()
            revisions_changed = False
            async with self._obs_commit_lock:
                if loaded_path == self.config.deployed_revisions_path and loaded_gen == self._revisions_generation:
                    self._revisions_doc = rev_doc
                    self._revision_warnings = rev_warnings
                    matched_revisions = self._match_cached_revisions(self._topology.committed)
                    revisions_changed = matched_revisions != self.state.deployed_revisions
                    self.set_state(
                        self.state.model_copy(
                            update={
                                "deployed_revisions": matched_revisions,
                                "scan_warnings": self._combined_warnings(),
                            }
                        )
                    )
            if revisions_changed:
                self._notify_revisions()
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
        obs, found, revisions_update, _ = await asyncio.gather(
            asyncio.to_thread(observe_local_host, self.config.local_host_node_id),
            asyncio.to_thread(
                discover_forge_projects,
                roots,
                host_node_id=self.config.local_host_node_id,
                warnings=scan_warnings,
            ),
            self._load_revisions_doc(),
            self._poll_forge_workers(),
        )
        probed_remote = False
        remote_obs: dict[str, NodeObservation] = {}
        probed_fps: dict[str, str] = {}
        if self.config.enable_remote_probes:
            remote_obs, probe_warnings, valid_ids, probed_fps = await self._probe_live_nodes(local_obs=obs)
            probed_remote = valid_ids is not None
            scan_warnings.extend(probe_warnings)
        return await self._commit_probe_results(
            local_obs=obs,
            remote_obs=remote_obs,
            probed_remote=probed_remote,
            probed_fingerprints=probed_fps,
            last_scanned_at=time.time(),
            discovered_services=found,
            scan_warnings=scan_warnings,
            revisions_update=revisions_update,
        )

    @action(title="Probe live fleet drivers", min_tier="plan_only")
    async def probe_fleet(self, _request: NoInput) -> InventoryState:
        """Actively run read-only live driver probes across all live nodes (TrueNAS, Pi-hole, UniFi, IPMI, apps)."""
        (remote, probe_warnings, valid_ids, probed_fps), revisions_update = await asyncio.gather(
            self._probe_live_nodes(),
            self._load_revisions_doc(),
        )
        return await self._commit_probe_results(
            local_obs=None,
            remote_obs=remote,
            probed_remote=valid_ids is not None,
            probed_fingerprints=probed_fps,
            last_scanned_at=time.time(),
            scan_warnings=probe_warnings,
            revisions_update=revisions_update,
        )

    @action(
        title="Query time-series metrics",
        query=True,
        min_tier="read_only",
    )
    async def query_metrics(self, request: MetricsQueryInput) -> MetricsQueryResult:
        """Return SQL-downsampled dynamic telemetry series and versioned node specs from metrics.sqlite."""
        live_by_node: dict[str, LiveSpecSnapshot] = {}
        for nid, obs in self.state.node_observations.items():
            live = extract_live_spec_summary(obs.metrics)
            if live:
                bundle = extract_node_specs_bundle(obs.metrics)
                live_by_node[nid] = LiveSpecSnapshot(
                    observed_at=obs.observed_at,
                    canonical=bundle.canonical,
                    values=live,
                    unavailable=bundle.unavailable,
                )
        return await self.runtime.metrics_db.query_series(request, live_by_node=live_by_node)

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
