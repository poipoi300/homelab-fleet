"""PlannerService: `fleet plan` simulator, human approval tokens, live driver executor, and dead-man rollback."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
import secrets
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar, Literal, override

import anyio
from pydantic import BaseModel, ConfigDict, Field, field_validator

from homelab_fleet.core.cancellation import run_shielded
from homelab_fleet.core.db import ApprovalConsumedError
from homelab_fleet.core.events import Event, Severity
from homelab_fleet.core.runtime import current_invocation
from homelab_fleet.core.service import ActionError, Service, action
from homelab_fleet.domain.planner import (
    MONITORING_KINDS,
    ExecutionPlan,
    PlanStep,
    PreflightDiagnostic,
    VerificationSpec,
    build_plan,
    revert_nodes,
)
from homelab_fleet.domain.secrets import redact_sensitive, scrub_identifier, scrub_secrets_in_text
from homelab_fleet.domain.topology import (
    AppServiceConfig,
    Draft,
    FleetNode,
    PrometheusServerConfig,
    TopologyGraph,
    bounded_slug,
    effective_compose_service,
    validate_slug,
)
from homelab_fleet.domain.ui import ui
from homelab_fleet.drivers.brain import AppServiceDriver
from homelab_fleet.drivers.prometheus import promtool_preflight
from homelab_fleet.drivers.protocol import (
    ApplySnapshot,
    DriverContext,
    DriverError,
    DriverRecoveryError,
    InFlightRollbackDriver,
    LiveDriverRegistry,
    LiveNodeDriver,
    RollbackReleasingDriver,
    StepOutcome,
    host_identity_matches,
    resolve_local_host_node_id,
    resolve_observed_hostname,
)
from homelab_fleet.services.inventory import InventoryService
from homelab_fleet.services.profiles import ProfilesService
from homelab_fleet.services.topology import TopologyService

if TYPE_CHECKING:
    from homelab_fleet.core.runtime import Runtime

ExecutionMode = Literal["desired_state_commit_only", "live_driver_apply"]
RunStatus = Literal[
    "running", "awaiting_dead_man_confirm", "completed", "monitoring_rolled_back", "rolled_back", "failed"
]
# A committed live run is `failed` when a monitoring failure could not be rolled back.
CommittedRunStatus = Literal["completed", "monitoring_rolled_back", "failed"]
# Rollback outcomes that leave their node as it was before the run.
_RESTORED_STATUSES = frozenset({"rolled_back", "skipped"})
_LOG = logging.getLogger(__name__)


class PlannerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approval_ttl_s: int = Field(
        default=900,
        ge=60,
        le=3600,
        json_schema_extra=ui(widget="duration", help="Lifetime of human approval tokens for critical plans."),
    )
    execution_mode: ExecutionMode = Field(
        default="desired_state_commit_only",
        json_schema_extra=ui(
            widget="select",
            help="desired_state_commit_only updates desired state; live_driver_apply executes steps against drivers.",
        ),
    )
    dead_man_grace_s: int = Field(
        default=120,
        ge=1,
        le=600,
        json_schema_extra=ui(
            widget="duration",
            help=(
                "Seconds to confirm operator reachability after control_plane_critical live changes "
                "before auto-rollback."
            ),
        ),
    )


class ExecutionRun(BaseModel):
    """Telemetry record for one live driver apply execution (including dead-man rollback state)."""

    model_config = ConfigDict(extra="forbid")

    run_id: str = Field(json_schema_extra=ui(format="code"))
    plan_id: str = Field(json_schema_extra=ui(format="code"))
    draft_id: str
    execution_mode: ExecutionMode
    status: RunStatus = Field(
        json_schema_extra=ui(
            format="badge",
            tones={
                "running": "info",
                "awaiting_dead_man_confirm": "warn",
                "completed": "good",
                "monitoring_rolled_back": "warn",
                "rolled_back": "warn",
                "failed": "bad",
            },
        )
    )
    started_at: float = Field(json_schema_extra=ui(format="relative-time"))
    finished_at: float | None = Field(default=None, json_schema_extra=ui(format="relative-time"))
    dead_man_deadline: float | None = Field(default=None, json_schema_extra=ui(format="relative-time"))
    dead_man_confirmed_at: float | None = Field(default=None, json_schema_extra=ui(format="relative-time"))
    step_results: list[StepOutcome] = Field(default_factory=list)
    rollback_reason: str | None = None


class PlannerState(BaseModel):
    last_plan: ExecutionPlan | None = None
    applied_count: int = 0
    active_run: ExecutionRun | None = None
    recent_runs: list[ExecutionRun] = Field(default_factory=list)


class PlanApplied(Event):
    type: ClassVar[str] = "planner.applied"
    plan_id: str
    revision: int
    steps: int

    def title(self) -> str:
        return f"Applied {self.plan_id} ({self.steps} steps -> rev {self.revision})"

    def severity(self) -> Severity:
        return "success"


class PlanRolledBack(Event):
    type: ClassVar[str] = "planner.rolled_back"
    run_id: str
    plan_id: str
    reason: str

    def title(self) -> str:
        return f"Rolled back run {self.run_id} ({self.plan_id}): {self.reason}"

    def severity(self) -> Severity:
        return "warning"


class SimulateInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    draft_id: str = Field(max_length=63, json_schema_extra=ui(bind="draft"))

    @field_validator("draft_id")
    @classmethod
    def _check_draft_id(cls, value: str) -> str:
        return validate_slug(value, "draft_id")


class MintApprovalInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    draft_id: str = Field(max_length=63, json_schema_extra=ui(bind="draft"))
    expected_topology_hash: str = Field(
        pattern=r"^[0-9a-f]{64}$",
        json_schema_extra=ui(format="code", help="Reviewed topology_hash from `planner.simulate`."),
    )
    expected_plan_id: str | None = Field(
        default=None,
        max_length=128,
        json_schema_extra=ui(format="code", help="Optional reviewed plan_id from `planner.simulate`."),
    )

    @field_validator("draft_id")
    @classmethod
    def _check_draft_id(cls, value: str) -> str:
        return validate_slug(value, "draft_id")


class ApprovalReceipt(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approval_token: str
    plan_id: str
    topology_hash: str
    issued_by: str
    expires_at: float


class ApplyPlanInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    draft_id: str = Field(max_length=63, json_schema_extra=ui(bind="draft"))
    expected_topology_hash: str = Field(
        pattern=r"^[0-9a-f]{64}$",
        json_schema_extra=ui(format="code", help="Reviewed topology_hash from `planner.simulate`."),
    )
    expected_plan_id: str | None = Field(
        default=None,
        max_length=128,
        json_schema_extra=ui(format="code", help="Optional reviewed plan_id from `planner.simulate`."),
    )
    approval_token: str | None = Field(
        default=None,
        max_length=256,
        json_schema_extra=ui(
            widget="secret",
            help="Required for high or control_plane_critical plans.",
        ),
    )

    @field_validator("draft_id")
    @classmethod
    def _check_draft_id(cls, value: str) -> str:
        return validate_slug(value, "draft_id")


class RunRef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str = Field(min_length=6, max_length=63)

    @field_validator("run_id")
    @classmethod
    def _check_run_id(cls, value: str) -> str:
        return validate_slug(value, "run_id")


class ApplyResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    plan_id: str
    new_revision: int
    executed_steps: int
    highest_risk: str
    execution_mode: str = "desired_state_commit_only"
    run_id: str | None = None
    status: Literal["completed", "monitoring_rolled_back", "failed", "awaiting_dead_man_confirm"] = "completed"
    dead_man_deadline: float | None = None


@dataclass
class _PendingDeadManRun:
    run: ExecutionRun
    draft: Draft
    plan: ExecutionPlan
    before_graph: TopologyGraph
    commit_graph: TopologyGraph
    profile_version: int | None
    token_hash: str | None
    forbid_actor_norm: str | None
    executed_pairs: list[tuple[PlanStep, ApplySnapshot]]
    driver_ctx: DriverContext
    done_status: CommittedRunStatus = "completed"
    # Nodes whose failing step could not be undone; no rollback of `executed_pairs` restores them.
    unrecovered_nodes: tuple[str, ...] = ()
    # Nodes whose in-flight rollback already failed before dead-man arming (reported as `rollback FAILED`).
    extra_failed_nodes: tuple[str, ...] = ()
    timer_task: asyncio.Task[None] | None = None


@dataclass
class _LiveRunCtx:
    """Invariant metadata for one live-driver `PlannerService.apply` execution."""

    run_id: str
    plan: ExecutionPlan
    draft: Draft
    started_at: float
    before_graph: TopologyGraph
    driver_ctx: DriverContext
    step_results: list[StepOutcome]


@dataclass(frozen=True)
class _MonitoringRollbackResult:
    reason: str
    commit_graph: TopologyGraph
    status: CommittedRunStatus
    still_deployed_pairs: list[tuple[PlanStep, ApplySnapshot]]
    in_flight_failed_node: str | None


@dataclass(frozen=True)
class _InFlightDecision:
    rollback_in_flight: bool = False
    unrecovered_node: str | None = None
    unknown_cancelled_node: str | None = None


def _classify_in_flight(
    in_flight: tuple[PlanStep, ApplySnapshot, LiveNodeDriver] | None,
    error: BaseException,
) -> _InFlightDecision:
    """Decide how to handle a step whose `apply_step` raised or was cancelled."""
    if in_flight is None:
        return _InFlightDecision()
    step, _snap, driver = in_flight
    if isinstance(driver, InFlightRollbackDriver):
        try:
            holds = bool(driver.holds_rollback(step))
        except Exception:
            _LOG.exception("driver %s holds_rollback(%s) raised; failing closed", type(driver).__name__, step.step_id)
            if not isinstance(error, Exception):
                return _InFlightDecision(unknown_cancelled_node=step.node_id)
            return _InFlightDecision(unrecovered_node=step.node_id)
        if holds:
            return _InFlightDecision(rollback_in_flight=True)
        if isinstance(error, DriverRecoveryError):
            return _InFlightDecision(unrecovered_node=step.node_id)
        return _InFlightDecision()
    if isinstance(error, DriverRecoveryError):
        return _InFlightDecision(unrecovered_node=step.node_id)
    if not isinstance(error, Exception):
        return _InFlightDecision(unknown_cancelled_node=step.node_id)
    return _InFlightDecision()


class PlannerService(Service[PlannerConfig, PlannerState]):
    id = "planner"
    title = "Plan & Apply"
    description = "Preflight simulator, cut-vertex reachability checks, topological DAG, live execution, and rollback."
    Config = PlannerConfig
    State = PlannerState
    events = (PlanApplied, PlanRolledBack)

    def __init__(
        self,
        runtime: Runtime,
        topology: TopologyService,
        profiles: ProfilesService | None = None,
        *,
        inventory: InventoryService | None = None,
        driver_registry: LiveDriverRegistry | None = None,
        driver_context: DriverContext | None = None,
    ) -> None:
        super().__init__(runtime)
        self._topology = topology
        self._profiles = profiles
        self._inventory = inventory
        self._drivers = driver_registry
        self._base_driver_ctx = driver_context or DriverContext()
        self._applied_count = 0
        self._active_run: ExecutionRun | None = None
        self._recent_runs: list[ExecutionRun] = []
        self._pending_dead_man: _PendingDeadManRun | None = None
        self._apply_lock = asyncio.Lock()

    def _local_host_node_id(self) -> str | None:
        return resolve_local_host_node_id(
            self._inventory.config.local_host_node_id if self._inventory is not None else None,
            self._base_driver_ctx,
        )

    def _observed_local_hostname(self) -> str | None:
        return resolve_observed_hostname(
            self._inventory.state.local_observation if self._inventory is not None else None,
            self._base_driver_ctx,
        )

    def _publish_state(self, *, last_plan: ExecutionPlan | None) -> None:
        self.set_state(
            PlannerState(
                last_plan=last_plan,
                applied_count=self._applied_count,
                active_run=self._active_run,
                recent_runs=list(self._recent_runs[-20:]),
            )
        )

    def _on_topology_changed(self, committed: object) -> None:
        del committed
        last = self.state.last_plan
        if last is None:
            return
        current_draft = self._topology.drafts_map().get(last.draft_id)
        if (
            current_draft is None
            or current_draft.topology_hash != last.topology_hash
            or current_draft.base_revision != last.base_revision
            or self._topology.committed.revision != last.committed_revision
        ):
            self._publish_state(last_plan=None)

    def _on_profiles_changed(self) -> None:
        if self.state.last_plan is not None:
            self._publish_state(last_plan=None)

    @override
    async def start(self) -> None:
        self._topology.listen(self._on_topology_changed)
        if self._profiles is not None:
            self._profiles.listen(self._on_profiles_changed)
        self._publish_state(last_plan=None)

    @override
    async def stop(self) -> None:
        async def _rollback_on_stop() -> None:
            async with self._apply_lock:
                pending = self._pending_dead_man
                if pending is not None:
                    await self._finalize_rollback_locked(
                        pending,
                        reason="planner service stopped before dead-man confirmation",
                        actor="dead-man-daemon",
                    )

        await run_shielded(_rollback_on_stop())

    async def _build_plan_fresh(self, draft_id: str) -> tuple[TopologyGraph, Draft, ExecutionPlan, int | None]:
        committed_raw, drafts_raw, profiles_raw, mixins_raw, snap_ver = await self.runtime.db.read_planning_snapshot()
        committed = (
            TopologyGraph.model_validate(committed_raw) if committed_raw is not None else self._topology.committed
        )
        drafts = {key: Draft.model_validate(value) for key, value in drafts_raw.items()}
        self._topology.apply_snapshot(committed, drafts)
        profile_version: int | None = None
        profiles_map = None
        mixins_map = None
        if self._profiles is not None:
            profiles_map, mixins_map = self._profiles.apply_snapshot(profiles_raw, mixins_raw)
            profile_version = snap_ver
        draft = drafts.get(draft_id)
        if draft is None:
            raise ActionError(f"unknown draft {scrub_identifier(draft_id)}", status=404)
        deployed, unreadable = await self._deployed_prometheus_configs(committed)
        plan = build_plan(
            committed,
            draft,
            profiles=profiles_map,
            mixins=mixins_map,
            deployed_prometheus_configs=deployed,
        )
        plan = await self._with_monitoring_diagnostics(plan, committed, draft, unreadable)
        return committed, draft, plan, profile_version

    async def _deployed_prometheus_configs(
        self, committed: TopologyGraph
    ) -> tuple[dict[str, str | None], list[PreflightDiagnostic]]:
        """Return the deployed prometheus.yml digest of each live local Prometheus, as its driver snapshot reports it.

        Plans diff against these, so a re-render that failed and was rolled back is planned again until it lands.
        A node whose snapshot fails is left out (it plans against the committed render) and gets a warning, so an
        unreadable monitoring file never blocks a plan.
        """
        local_host = self._local_host_node_id()
        driver = self._drivers.get("prometheus_server") if self._drivers is not None else None
        if self.config.execution_mode != "live_driver_apply" or driver is None or local_host is None:
            return {}, []
        deployed: dict[str, str | None] = {}
        unreadable: list[PreflightDiagnostic] = []
        for node in committed.nodes:
            cfg = node.config
            if (
                not isinstance(cfg, PrometheusServerConfig)
                or node.lifecycle != "live"
                or cfg.host_node_id != local_host
            ):
                continue
            try:
                payload = (await driver.snapshot(node, committed, self._base_driver_ctx)).payload
            except (DriverError, OSError) as error:
                unreadable.append(
                    PreflightDiagnostic(
                        code="PROMETHEUS_DEPLOYED_CONFIG_UNREADABLE",
                        severity="warning",
                        message=(
                            f"could not read {node.id!r}'s deployed prometheus.yml ({type(error).__name__}); "
                            "planning against the committed render instead"
                        ),
                        node_ids=[node.id],
                    )
                )
                continue
            if "config_sha256" in payload:
                digest = payload["config_sha256"]
                deployed[node.id] = digest if isinstance(digest, str) else None
        return deployed, unreadable

    async def _with_monitoring_diagnostics(
        self,
        plan: ExecutionPlan,
        committed: TopologyGraph,
        draft: Draft,
        extra: Iterable[PreflightDiagnostic],
    ) -> ExecutionPlan:
        """Append `extra` and the `promtool check config` result of every Prometheus whose rendered config changes.

        A rejection blocks only drafts that edit the Prometheus node itself; a derived re-render warns instead, so
        a bad monitoring config never blocks an unrelated (e.g. spine) apply.
        """
        nodes = draft.graph.node_map()
        committed_nodes = committed.node_map()
        extra = list(extra)
        for step in plan.all_steps():
            node = nodes.get(step.node_id)
            if node is None or not isinstance(node.config, PrometheusServerConfig):
                continue
            if not any(change.field == "rendered:prometheus.yml" for change in step.changes):
                continue
            diag = await promtool_preflight(node, draft.graph, self._base_driver_ctx.cmd)
            if diag is not None and diag.severity == "error" and committed_nodes.get(node.id) == node:
                diag = diag.model_copy(update={"severity": "warning"})
            if diag is not None:
                extra.append(diag)
        if not extra:
            return plan
        return plan.model_copy(
            update={
                "diagnostics": [*plan.diagnostics, *extra],
                "blocked": plan.blocked or any(diag.severity == "error" for diag in extra),
            }
        )

    def _contract_scan_roots(self) -> tuple[Path, ...]:
        if self._base_driver_ctx.contract_scan_roots:
            return tuple(self._base_driver_ctx.contract_scan_roots)
        if self._inventory is not None:
            return tuple(Path(raw).expanduser() for raw in self._inventory.config.forge_scan_roots)
        return ()

    def user_bus_available(self) -> bool:
        """Return True when the local systemd user session bus is available (respecting explicit test override)."""
        if self._base_driver_ctx.user_bus_available is not None:
            return self._base_driver_ctx.user_bus_available
        from homelab_fleet.drivers.service_contract import systemd_user_bus_available

        return systemd_user_bus_available()

    @staticmethod
    def _has_runtime_binding(node: FleetNode) -> bool:
        if not isinstance(node.config, AppServiceConfig):
            return False
        if node.config.service_contract_id is not None:
            return True
        if node.config.runtime == "systemd" and isinstance(node.overrides.get("systemd_unit"), str):
            return bool(str(node.overrides.get("systemd_unit")).strip())
        if node.config.runtime == "docker":
            cf = node.overrides.get("compose_file")
            cs = effective_compose_service(node)
            return isinstance(cf, str) and bool(cf.strip()) and cs is not None
        return False

    @staticmethod
    def _executed_runtime_command(outcomes: Sequence[StepOutcome]) -> bool:
        return any(
            change and not change.startswith("desired_state:") for outcome in outcomes for change in outcome.changes
        )

    def _contract_startup_timeout(self, node: FleetNode) -> int:
        if not isinstance(node.config, AppServiceConfig):
            return 180
        cid = node.config.service_contract_id
        sha = node.config.descriptor_sha256
        if cid is None or sha is None:
            return 180
        from homelab_fleet.drivers.service_contract import resolve_verified_contract

        try:
            doc = resolve_verified_contract(self._contract_scan_roots(), contract_id=cid, expected_sha256=sha)
            if doc.capabilities.lifecycle is not None:
                return doc.capabilities.lifecycle.startup_timeout_s
        except DriverError:
            return 180
        return 180

    async def _build_driver_context(self) -> DriverContext:
        enrolled_rows = await self.runtime.db.kv_all("enrolled_nodes")
        pubkeys: dict[str, str] = {}
        for node_id, raw in enrolled_rows.items():
            if isinstance(raw, dict):
                pk = raw.get("wireguard_public_key")
                if isinstance(pk, str) and pk:
                    pubkeys[node_id] = pk
        return DriverContext(
            secrets=self._base_driver_ctx.secrets,
            cmd=self._base_driver_ctx.cmd,
            http_client_factory=self._base_driver_ctx.http_client_factory,
            dns_probe=self._base_driver_ctx.dns_probe,
            timeout_s=self._base_driver_ctx.timeout_s,
            verify_tls=self._base_driver_ctx.verify_tls,
            enrolled_wg_pubkeys=pubkeys,
            local_host_node_id=self._local_host_node_id(),
            observed_hostname=self._observed_local_hostname(),
            contract_scan_roots=self._contract_scan_roots(),
            user_bus_available=self._base_driver_ctx.user_bus_available,
        )

    @staticmethod
    def _unrestored_steps(
        executed_pairs: Iterable[tuple[PlanStep, ApplySnapshot]], rollback_outcomes: Iterable[StepOutcome]
    ) -> list[PlanStep]:
        """Executed steps that a rollback did not undo: only a `rolled_back` or `skipped` outcome undoes a step."""
        restored = {outcome.step_id for outcome in rollback_outcomes if outcome.status in _RESTORED_STATUSES}
        return [step for step, _snap in executed_pairs if step.step_id not in restored]

    @classmethod
    def _unrestored_note(
        cls,
        executed_pairs: Sequence[tuple[PlanStep, ApplySnapshot]],
        rollback_outcomes: Sequence[StepOutcome],
        unrecovered: Iterable[str] = (),
        *,
        extra_failed: Iterable[str] = (),
        unknown_cancelled: Iterable[str] = (),
        label: str = "rollback",
    ) -> str | None:
        """Name the nodes a rollback left changed, or return None when it restored every one.

        `unrecovered` names nodes whose failing step could not undo itself; `extra_failed` names nodes whose rollback
        already failed earlier in the same abort sequence; `unknown_cancelled` names nodes interrupted mid-apply on a
        driver that does not implement `InFlightRollbackDriver`.
        """
        failed = sorted(
            {step.node_id for step in cls._unrestored_steps(executed_pairs, rollback_outcomes)} | set(extra_failed)
        )
        stuck = sorted(set(unrecovered) - set(failed))
        unknown = sorted(set(unknown_cancelled) - set(failed) - set(stuck))
        notes = [f"{label} FAILED for {', '.join(failed)}"] if failed else []
        if stuck:
            notes.append(f"failed step could not undo itself: {', '.join(stuck)}")
        if unknown:
            notes.append(f"state unknown after cancellation: {', '.join(unknown)}")
        return "; ".join(notes) or None

    async def _rollback_shielded(
        self,
        executed_pairs: list[tuple[PlanStep, ApplySnapshot]],
        before_graph: TopologyGraph,
        driver_ctx: DriverContext,
    ) -> list[StepOutcome]:
        """Run driver rollbacks to completion even if cancelled (used by `execute_app_toggle` commit recovery).

        Temporary helper until `execute_app_toggle` migrates to `run_shielded` in a follow-up: shields against AnyIO
        busy-spins without changing `execute_app_toggle`'s non-re-raising commit-recovery contract.
        """
        task = asyncio.create_task(self._rollback_executed_steps(executed_pairs, before_graph, driver_ctx))
        with anyio.CancelScope(shield=True):
            while not task.done():
                with contextlib.suppress(asyncio.CancelledError):
                    await asyncio.wait({task})
        return task.result()

    async def _record_audit_best_effort(self, *, outcome: str, summary: str, action: str = "planner.apply") -> None:
        """Write an audit row on a non-`Exception` exit; never mask cancellation on DB failure."""
        inv = current_invocation()
        actor = inv.actor.strip() if inv is not None and inv.actor.strip() else "local"
        channel = inv.channel if inv is not None else "api"
        tier = inv.tier if inv is not None else "full_operator"
        try:
            await self.runtime.record_audit(
                actor=actor,
                channel=channel,
                tier=tier,
                action=action,
                summary=scrub_secrets_in_text(summary),
                outcome=outcome,
            )
        except Exception:
            self.runtime.log.exception("failed to record %s audit entry after cancellation", action)

    async def _abort_live_run_shielded(
        self,
        run_ctx: _LiveRunCtx,
        *,
        rollback_pairs: Sequence[tuple[PlanStep, ApplySnapshot]],
        reason_prefix: str,
        event_reason: str,
        unrecovered: Iterable[str] = (),
        extra_failed: Iterable[str] = (),
        unknown_cancelled: Iterable[str] = (),
        label: str = "rollback",
        audit_on_complete: bool = False,
    ) -> str | None:
        """Roll back `rollback_pairs`, record the aborted run, and write an audit row when exiting via cancellation."""
        recorded_unrestored: str | None = "rollback did not complete"
        recorded_reason = reason_prefix
        audit_written = False

        async def _do_abort() -> str | None:
            nonlocal recorded_unrestored, recorded_reason, audit_written
            rb_outcomes = await self._rollback_executed_steps(
                list(rollback_pairs), run_ctx.before_graph, run_ctx.driver_ctx
            )
            unrestored = self._unrestored_note(
                rollback_pairs,
                rb_outcomes,
                unrecovered,
                extra_failed=extra_failed,
                unknown_cancelled=unknown_cancelled,
                label=label,
            )
            full_reason = scrub_secrets_in_text(f"{reason_prefix}; {unrestored}" if unrestored else reason_prefix)
            recorded_unrestored = unrestored
            recorded_reason = full_reason
            aborted_run = ExecutionRun(
                run_id=run_ctx.run_id,
                plan_id=run_ctx.plan.plan_id,
                draft_id=run_ctx.draft.draft_id,
                execution_mode="live_driver_apply",
                status="failed" if unrestored else "rolled_back",
                started_at=run_ctx.started_at,
                finished_at=time.time(),
                step_results=[*run_ctx.step_results, *rb_outcomes],
                rollback_reason=full_reason,
            )
            self._active_run = None
            self._recent_runs.append(aborted_run)
            self._publish_state(last_plan=self.state.last_plan)
            if not unrestored:
                self.publish(PlanRolledBack(run_id=run_ctx.run_id, plan_id=run_ctx.plan.plan_id, reason=event_reason))
            if audit_on_complete:
                await self._record_audit_best_effort(
                    outcome="error:rollback_failed" if unrestored else "rolled_back",
                    summary=f"Run {run_ctx.run_id} ({run_ctx.plan.plan_id}): {full_reason}",
                )
                audit_written = True
            return unrestored

        try:
            return await run_shielded(_do_abort())
        except asyncio.CancelledError:
            if not audit_written:
                await run_shielded(
                    self._record_audit_best_effort(
                        outcome="error:rollback_failed" if recorded_unrestored else "rolled_back",
                        summary=f"Run {run_ctx.run_id} ({run_ctx.plan.plan_id}): {recorded_reason}",
                    )
                )
            raise

    @staticmethod
    def _format_commit_error(error: BaseException | None) -> str:
        if error is None:
            return "cancelled"
        raw = error.message if isinstance(error, ActionError) else (str(error) or type(error).__name__)
        return scrub_secrets_in_text(raw)

    async def _commit_live_run_shielded(
        self,
        run_ctx: _LiveRunCtx,
        *,
        commit_graph: TopologyGraph,
        profile_version: int | None,
        executed_pairs: Sequence[tuple[PlanStep, ApplySnapshot]],
        done_status: CommittedRunStatus,
        monitoring_failure: str | None,
        unrecovered: Sequence[str],
        extra_failed: Sequence[str],
    ) -> ApplyResult:
        """Commit desired state and release rollbacks shielded, or run compensating rollback on commit failure."""
        committed_graph: TopologyGraph | None = None
        commit_error: Exception | None = None

        async def _commit_and_finalize() -> TopologyGraph | None:
            nonlocal committed_graph, commit_error
            try:
                committed = await self._topology.commit_draft(
                    run_ctx.draft.draft_id,
                    expected_revision=run_ctx.plan.committed_revision,
                    expected_graph=commit_graph,
                    expected_topology_hash=run_ctx.plan.topology_hash,
                    expected_profile_version=profile_version,
                )
            except Exception as error:
                commit_error = error
                return None
            committed_graph = committed
            run_ctx.step_results.extend(await self._release_rollbacks(list(executed_pairs), run_ctx.driver_ctx))
            done_run = ExecutionRun(
                run_id=run_ctx.run_id,
                plan_id=run_ctx.plan.plan_id,
                draft_id=run_ctx.draft.draft_id,
                execution_mode="live_driver_apply",
                status=done_status,
                started_at=run_ctx.started_at,
                finished_at=time.time(),
                step_results=run_ctx.step_results,
                rollback_reason=monitoring_failure,
            )
            self._applied_count += 1
            self._active_run = None
            self._recent_runs.append(done_run)
            self._publish_state(last_plan=None)
            self.publish(
                PlanApplied(plan_id=run_ctx.plan.plan_id, revision=committed.revision, steps=len(run_ctx.step_results))
            )
            return committed

        try:
            committed_live = await run_shielded(_commit_and_finalize())
        except asyncio.CancelledError:
            if committed_graph is not None:
                await run_shielded(
                    self._record_audit_best_effort(
                        outcome="ok",
                        summary=(
                            f"Applied plan {run_ctx.plan.plan_id} "
                            f"(committed at rev {committed_graph.revision} before cancellation)"
                        ),
                    )
                )
                raise
            await self._abort_live_run_shielded(
                run_ctx,
                rollback_pairs=executed_pairs,
                unrecovered=unrecovered,
                extra_failed=extra_failed,
                reason_prefix=f"commit conflict: {self._format_commit_error(commit_error)}",
                event_reason="commit conflict",
                label="compensating rollback",
                audit_on_complete=True,
            )
            raise

        if committed_live is None:
            assert commit_error is not None
            unrestored = await self._abort_live_run_shielded(
                run_ctx,
                rollback_pairs=executed_pairs,
                unrecovered=unrecovered,
                extra_failed=extra_failed,
                reason_prefix=f"commit conflict: {self._format_commit_error(commit_error)}",
                event_reason="commit conflict",
                label="compensating rollback",
                audit_on_complete=False,
            )
            if unrestored and isinstance(commit_error, ActionError):
                raise ActionError(f"{commit_error.message}; {unrestored}", status=commit_error.status) from commit_error
            raise commit_error

        return ApplyResult(
            plan_id=run_ctx.plan.plan_id,
            new_revision=committed_live.revision,
            executed_steps=len(run_ctx.step_results),
            highest_risk=run_ctx.plan.highest_risk,
            execution_mode="live_driver_apply",
            run_id=run_ctx.run_id,
            status=done_status,
        )

    async def execute_app_toggle(
        self,
        *,
        node_id: str,
        enabled: bool,
    ) -> tuple[TopologyGraph, bool, Literal["starting", "stopping"] | None, int]:
        """Execute a preflight-gated local app_service start/stop under `_apply_lock`.

        Returns `(committed_graph, changed, transitional_status, transition_timeout_s)`.
        For `on_demand` services in `live_driver_apply` mode (S4/S6), runs the local supervisor
        non-blocking without bumping `committed.revision` and returns `starting`/`stopping`
        only when a real supervisor command ran.
        """
        async with self._apply_lock:
            if self._pending_dead_man is not None:
                raise ActionError(
                    f"live execution run {self._pending_dead_man.run.run_id!r} is awaiting dead-man confirmation; "
                    "confirm or roll back before toggling services",
                    status=409,
                )
            (
                committed_raw,
                drafts_raw,
                profiles_raw,
                mixins_raw,
                snap_prof_ver,
            ) = await self.runtime.db.read_planning_snapshot()
            graph = (
                TopologyGraph.model_validate(committed_raw) if committed_raw is not None else self._topology.committed
            )
            self._topology.apply_snapshot(graph, {k: Draft.model_validate(v) for k, v in drafts_raw.items()})
            profiles_map = None
            mixins_map = None
            expected_prof_ver: int | None = None
            if self._profiles is not None:
                profiles_map, mixins_map = self._profiles.apply_snapshot(profiles_raw, mixins_raw)
                expected_prof_ver = snap_prof_ver

            node = graph.node_map().get(node_id)
            if node is None:
                raise ActionError(f"unknown service node {scrub_identifier(node_id)}", status=404)
            if not isinstance(node.config, AppServiceConfig):
                raise ActionError(f"node {node_id!r} is not a toggleable app_service", status=400)
            if not node.config.controllable:
                raise ActionError(f"service {node_id!r} is marked non-controllable", status=403)
            if node.lifecycle != "live":
                raise ActionError(
                    f"cannot quick-toggle {node.lifecycle} service {node_id!r}; only live services can be toggled",
                    status=409,
                )
            local_host_id = self._local_host_node_id()
            if local_host_id is None or node.config.host_node_id != local_host_id:
                raise ActionError(
                    f"service {node_id!r} runs on remote host {node.config.host_node_id!r}; "
                    f"only local host {local_host_id!r} services can be toggled",
                    status=403,
                )
            if self.config.execution_mode == "live_driver_apply":
                observed_host = self._observed_local_hostname()
                if not host_identity_matches(graph.node_map().get(local_host_id), observed_host):
                    raise ActionError(
                        f"cannot live-toggle {node_id!r}: observed machine hostname {observed_host!r} "
                        f"does not match configured local host {local_host_id!r}",
                        status=403,
                    )

            # S4/S6: Imperative on-demand live toggle runs without bumping committed.revision!
            if self.config.execution_mode == "live_driver_apply" and node.config.lifecycle_policy == "on_demand":
                if not self._has_runtime_binding(node):
                    raise ActionError(
                        f"on-demand service {node.id!r} has no verified fleet.service.json contract "
                        "or local supervisor binding; refusing no-op toggle",
                        status=409,
                    )
                if self._drivers is None:
                    raise ActionError("live driver registry is not configured", status=503)
                driver = self._drivers.get("app_service")
                if driver is None or not driver.supports_apply:
                    raise ActionError("app_service live driver is not configured", status=503)
                updated_node = node.model_copy(update={"config": node.config.model_copy(update={"enabled": enabled})})
                target_graph = TopologyGraph(
                    schema_version=graph.schema_version,
                    revision=graph.revision,
                    racks=graph.racks,
                    nodes=[updated_node if item.id == node.id else item for item in graph.nodes],
                    edges=graph.edges,
                )
                toggle_label = bounded_slug("ondemand-", node.id, f"-{int(time.time() * 1000)}")
                step = PlanStep(
                    step_id=f"{'start' if enabled else 'stop'}-{node.id}",
                    node_id=node.id,
                    node_kind="app_service",
                    driver="app_service",
                    operation="start" if enabled else "stop",
                    risk="low",
                    summary=f"{'Start' if enabled else 'Stop'} on-demand app_service {node.label} ({node.id})",
                    verification=VerificationSpec(check_kind="port_listen", target=node.id, timeout_s=20),
                )
                run_id = f"run-{secrets.token_hex(6)}"
                now = time.time()
                driver_ctx = await self._build_driver_context()
                self._active_run = ExecutionRun(
                    run_id=run_id,
                    plan_id=f"plan-{toggle_label}",
                    draft_id=toggle_label,
                    execution_mode="live_driver_apply",
                    status="running",
                    started_at=now,
                    step_results=[],
                )
                self._publish_state(last_plan=self.state.last_plan)
                try:
                    outcome = await driver.apply_step(step, graph, target_graph, driver_ctx)
                except BaseException as error:
                    err_msg = scrub_secrets_in_text(str(error) or type(error).__name__)
                    failed_run = ExecutionRun(
                        run_id=run_id,
                        plan_id=f"plan-{toggle_label}",
                        draft_id=toggle_label,
                        execution_mode="live_driver_apply",
                        status="failed",
                        started_at=now,
                        finished_at=time.time(),
                        step_results=[
                            StepOutcome(step_id=step.step_id, node_id=node.id, status="failed", detail=err_msg)
                        ],
                        rollback_reason=f"on-demand toggle failed: {err_msg}",
                    )
                    self._active_run = None
                    self._recent_runs.append(failed_run)
                    self._publish_state(last_plan=self.state.last_plan)
                    if isinstance(error, Exception):
                        raise ActionError(f"live toggle failed for {node.id!r}: {err_msg}", status=502) from error
                    raise
                done_run = ExecutionRun(
                    run_id=run_id,
                    plan_id=f"plan-{toggle_label}",
                    draft_id=toggle_label,
                    execution_mode="live_driver_apply",
                    status="completed",
                    started_at=now,
                    finished_at=time.time(),
                    step_results=[outcome],
                )
                self._active_run = None
                self._recent_runs.append(done_run)
                self._publish_state(last_plan=self.state.last_plan)
                did_run = self._executed_runtime_command([outcome])
                timeout_s = await asyncio.to_thread(self._contract_startup_timeout, node)
                transition: Literal["starting", "stopping"] | None = (
                    ("starting" if enabled else "stopping") if did_run else None
                )
                return graph, True, transition, timeout_s

            if node.config.enabled == enabled:
                return graph, False, None, 180

            updated_node = node.model_copy(update={"config": node.config.model_copy(update={"enabled": enabled})})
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
                title=f"{'Enable' if enabled else 'Disable'} {node.label}",
                base_revision=graph.revision,
                source="ui",
                created_at=time.time(),
                graph=next_graph,
            )
            plan = build_plan(graph, draft, profiles=profiles_map, mixins=mixins_map)
            if plan.blocked:
                errors = [diag.code for diag in plan.diagnostics if diag.severity == "error"]
                raise ActionError(f"cannot toggle {node.id!r}: blocked by {', '.join(errors)}", status=409)
            if plan.highest_risk != "low":
                raise ActionError(
                    f"cannot quick-toggle {node.id!r}: plan risk is {plan.highest_risk!r} (use Plan & Apply)",
                    status=403,
                )

            if self.config.execution_mode == "desired_state_commit_only":
                committed = await self._topology.commit_direct(
                    expected_revision=graph.revision,
                    expected_profile_version=expected_prof_ver,
                    next_graph=next_graph,
                    label=toggle_label,
                )
                return committed, True, None, 180

            if self._drivers is None:
                raise ActionError("live driver registry is not configured", status=503)
            driver = self._drivers.get("app_service")
            if driver is None or not driver.supports_apply:
                raise ActionError("app_service live driver is not configured", status=503)

            all_steps = plan.all_steps()
            if len(all_steps) != 1:
                raise ActionError("quick-toggle requires a single-step app_service plan", status=409)
            step = all_steps[0]
            run_id = f"run-{secrets.token_hex(6)}"
            now = time.time()
            driver_ctx = await self._build_driver_context()
            self._active_run = ExecutionRun(
                run_id=run_id,
                plan_id=plan.plan_id,
                draft_id=toggle_label,
                execution_mode="live_driver_apply",
                status="running",
                started_at=now,
                step_results=[],
            )
            self._publish_state(last_plan=self.state.last_plan)

            step_results: list[StepOutcome] = []
            executed_pairs: list[tuple[PlanStep, ApplySnapshot]] = []
            completed_ok = False
            try:
                try:
                    snap = await driver.snapshot(node, graph, driver_ctx)
                    outcome = await driver.apply_step(step, graph, next_graph, driver_ctx)
                    step_results.append(outcome)
                    if outcome.status == "ok":
                        executed_pairs.append((step, snap))
                except BaseException as error:
                    err_msg = scrub_secrets_in_text(str(error) or type(error).__name__)
                    step_results.append(
                        StepOutcome(step_id=step.step_id, node_id=node.id, status="failed", detail=err_msg)
                    )
                    failed_run = ExecutionRun(
                        run_id=run_id,
                        plan_id=plan.plan_id,
                        draft_id=toggle_label,
                        execution_mode="live_driver_apply",
                        status="failed",
                        started_at=now,
                        finished_at=time.time(),
                        step_results=step_results,
                        rollback_reason=f"toggle step {step.step_id} failed: {err_msg}",
                    )
                    self._active_run = None
                    self._recent_runs.append(failed_run)
                    self._publish_state(last_plan=self.state.last_plan)
                    if isinstance(error, Exception):
                        raise ActionError(f"live toggle failed for {node.id!r}: {err_msg}", status=502) from error
                    raise

                try:
                    committed = await self._topology.commit_direct(
                        expected_revision=graph.revision,
                        expected_profile_version=expected_prof_ver,
                        next_graph=next_graph,
                        label=toggle_label,
                    )
                except BaseException as error:
                    reason_detail = scrub_secrets_in_text(
                        error.message if isinstance(error, ActionError) else (str(error) or type(error).__name__)
                    )
                    rb_outcomes = await self._rollback_shielded(executed_pairs, graph, driver_ctx)
                    unrestored = self._unrestored_note(executed_pairs, rb_outcomes, label="compensating rollback")
                    run_status: RunStatus = "failed" if unrestored else "rolled_back"
                    rb_reason = f"commit failed: {reason_detail}"
                    if unrestored:
                        rb_reason = f"{rb_reason}; {unrestored}"
                    rolled_run = ExecutionRun(
                        run_id=run_id,
                        plan_id=plan.plan_id,
                        draft_id=toggle_label,
                        execution_mode="live_driver_apply",
                        status=run_status,
                        started_at=now,
                        finished_at=time.time(),
                        step_results=[*step_results, *rb_outcomes],
                        rollback_reason=rb_reason,
                    )
                    self._active_run = None
                    self._recent_runs.append(rolled_run)
                    self._publish_state(last_plan=self.state.last_plan)
                    if not unrestored:
                        self.publish(PlanRolledBack(run_id=run_id, plan_id=plan.plan_id, reason="commit failed"))
                    elif isinstance(error, ActionError):
                        raise ActionError(f"{error.message}; {unrestored}", status=error.status) from error
                    raise

                done_run = ExecutionRun(
                    run_id=run_id,
                    plan_id=plan.plan_id,
                    draft_id=toggle_label,
                    execution_mode="live_driver_apply",
                    status="completed",
                    started_at=now,
                    finished_at=time.time(),
                    step_results=step_results,
                )
                completed_ok = True
                self._applied_count += 1
                self._active_run = None
                self._recent_runs.append(done_run)
                self._publish_state(last_plan=None)
                self.publish(PlanApplied(plan_id=plan.plan_id, revision=committed.revision, steps=len(step_results)))
                did_run = self._executed_runtime_command(step_results)
                timeout_s = await asyncio.to_thread(self._contract_startup_timeout, node)
                transition_out: Literal["starting", "stopping"] | None = (
                    ("starting" if enabled else "stopping") if did_run else None
                )
                return committed, True, transition_out, timeout_s
            finally:
                if not completed_ok and self._active_run is not None:
                    self._active_run = None
                    self._publish_state(last_plan=self.state.last_plan)

    async def execute_contract_action(self, *, node_id: str, action_id: str) -> StepOutcome:
        """Execute an allowlisted `fleet.service.json` action under `_apply_lock` without bumping committed.revision."""
        async with self._apply_lock:
            if self._pending_dead_man is not None:
                raise ActionError(
                    f"live execution run {self._pending_dead_man.run.run_id!r} is awaiting dead-man confirmation; "
                    "confirm or roll back before invoking service actions",
                    status=409,
                )
            if self.config.execution_mode != "live_driver_apply":
                raise ActionError(
                    "invoking live service contract actions requires planner execution_mode='live_driver_apply'",
                    status=409,
                )
            await self._topology.reload_from_db()
            graph = self._topology.committed
            node = graph.node_map().get(node_id)
            if node is None:
                raise ActionError(f"unknown service node {scrub_identifier(node_id)}", status=404)
            if not isinstance(node.config, AppServiceConfig):
                raise ActionError(f"node {node_id!r} is not an app_service", status=400)
            if not node.config.controllable or node.lifecycle != "live":
                raise ActionError(f"service {node_id!r} is not live and controllable", status=403)
            local_host_id = self._local_host_node_id()
            if local_host_id is None or node.config.host_node_id != local_host_id:
                raise ActionError(
                    f"service {node_id!r} runs on remote host {node.config.host_node_id!r}; "
                    "contract actions only execute on the local host",
                    status=403,
                )
            observed_host = self._observed_local_hostname()
            if not host_identity_matches(graph.node_map().get(local_host_id), observed_host):
                raise ActionError(
                    f"observed machine hostname {observed_host!r} "
                    f"does not match configured local host {local_host_id!r}",
                    status=403,
                )
            if self._drivers is None:
                raise ActionError("live driver registry is not configured", status=503)
            driver = self._drivers.get("app_service")
            if not isinstance(driver, AppServiceDriver):
                raise ActionError("app_service live driver unavailable", status=503)
            driver_ctx = await self._build_driver_context()
            run_id = f"run-{secrets.token_hex(6)}"
            now = time.time()
            try:
                outcome = await driver.invoke_contract_action(node, graph, action_id, driver_ctx)
            except Exception as error:
                err_msg = scrub_secrets_in_text(str(error) or type(error).__name__)
                self._recent_runs.append(
                    ExecutionRun(
                        run_id=run_id,
                        plan_id=f"action-{node.id}-{action_id}",
                        draft_id=f"action-{action_id}",
                        execution_mode="live_driver_apply",
                        status="failed",
                        started_at=now,
                        finished_at=time.time(),
                        step_results=[
                            StepOutcome(
                                step_id=f"action-{node.id}-{action_id}",
                                node_id=node.id,
                                status="failed",
                                detail=err_msg,
                            )
                        ],
                        rollback_reason=err_msg,
                    )
                )
                self._publish_state(last_plan=self.state.last_plan)
                raise ActionError(f"contract action {action_id!r} failed: {err_msg}", status=502) from error
            self._recent_runs.append(
                ExecutionRun(
                    run_id=run_id,
                    plan_id=f"action-{node.id}-{action_id}",
                    draft_id=f"action-{action_id}",
                    execution_mode="live_driver_apply",
                    status="completed",
                    started_at=now,
                    finished_at=time.time(),
                    step_results=[outcome],
                )
            )
            self._publish_state(last_plan=self.state.last_plan)
            return outcome

    async def _rollback_executed_steps(
        self,
        executed_pairs: list[tuple[PlanStep, ApplySnapshot]],
        before_graph: TopologyGraph,
        driver_ctx: DriverContext,
    ) -> list[StepOutcome]:
        rollback_results: list[StepOutcome] = []
        if self._drivers is None:
            return rollback_results
        for step, snap in reversed(executed_pairs):
            driver = self._drivers.get(snap.driver_kind)
            if driver is None:
                continue
            try:
                outcome = await driver.rollback_step(step, snap, before_graph, driver_ctx)
                rollback_results.append(outcome)
            except asyncio.CancelledError:
                raise
            except Exception as error:
                rollback_results.append(
                    StepOutcome(
                        step_id=step.step_id,
                        node_id=step.node_id,
                        status="failed",
                        detail=f"rollback error: {scrub_secrets_in_text(str(error))}",
                    )
                )
        return rollback_results

    async def _release_rollbacks(
        self, executed_pairs: list[tuple[PlanStep, ApplySnapshot]], driver_ctx: DriverContext
    ) -> list[StepOutcome]:
        """Let drivers drop rollback copies once the run committed; a failure is reported, never raised."""
        outcomes: list[StepOutcome] = []
        for step, snap in executed_pairs:
            driver = self._drivers.get(snap.driver_kind) if self._drivers is not None else None
            if not isinstance(driver, RollbackReleasingDriver):
                continue
            try:
                await driver.release_rollback(step, driver_ctx)
            except Exception as error:
                outcomes.append(
                    StepOutcome(
                        step_id=step.step_id,
                        node_id=step.node_id,
                        status="skipped",
                        detail=f"rollback copies kept: {scrub_secrets_in_text(str(error))}",
                    )
                )
        return outcomes

    async def _roll_back_monitoring_only(
        self,
        remaining: Sequence[PlanStep],
        error: str,
        executed_pairs: list[tuple[PlanStep, ApplySnapshot]],
        step_results: list[StepOutcome],
        draft_graph: TopologyGraph,
        before_graph: TopologyGraph,
        driver_ctx: DriverContext,
        *,
        in_flight_pair: tuple[PlanStep, ApplySnapshot] | None = None,
        failed_monitoring_nodes: list[str] | None = None,
    ) -> _MonitoringRollbackResult:
        """Undo executed monitoring steps (plus an opted-in in-flight step) after `remaining[0]` failed.

        Mutates `executed_pairs` (monitoring pairs removed, leaving only non-monitoring steps) and `step_results`
        (unrun steps and rollbacks added). Prior monitoring steps whose rollback failed stay in `still_deployed_pairs`
        and in the commit; a failed in-flight step whose rollback failed stays reverted in the commit so the next plan
        retries it, and is returned as `in_flight_failed_node`. `failed_monitoring_nodes` is populated pessimistically
        before awaiting driver rollbacks so an inner self-cancellation never misreports monitoring as restored.
        """
        failed = remaining[0]
        monitoring_pairs = [pair for pair in executed_pairs if pair[0].node_kind in MONITORING_KINDS]
        executed_pairs[:] = [pair for pair in executed_pairs if pair[0].node_kind not in MONITORING_KINDS]
        step_results.extend(
            StepOutcome(
                step_id=step.step_id,
                node_id=step.node_id,
                status="skipped",
                detail=f"Not run: monitoring step {failed.step_id} failed",
            )
            for step in remaining[1:]
        )
        rb_targets = [*monitoring_pairs, in_flight_pair] if in_flight_pair is not None else list(monitoring_pairs)
        if failed_monitoring_nodes is not None:
            failed_monitoring_nodes[:] = [step.node_id for step, _snap in rb_targets]
        rb_outcomes = await self._rollback_executed_steps(rb_targets, before_graph, driver_ctx)
        step_results.extend(rb_outcomes)
        unrestored_step_ids = {step.step_id for step in self._unrestored_steps(rb_targets, rb_outcomes)}
        if failed_monitoring_nodes is not None:
            failed_monitoring_nodes[:] = [
                step.node_id for step, _snap in rb_targets if step.step_id in unrestored_step_ids
            ]
        still_deployed_pairs = [pair for pair in monitoring_pairs if pair[0].step_id in unrestored_step_ids]
        still_deployed_ids = sorted(pair[0].step_id for pair in still_deployed_pairs)
        in_flight_failed_step = (
            in_flight_pair[0]
            if in_flight_pair is not None and in_flight_pair[0].step_id in unrestored_step_ids
            else None
        )
        in_flight_failed_node = in_flight_failed_step.node_id if in_flight_failed_step is not None else None
        rb_parts: list[str] = []
        if still_deployed_ids:
            rb_parts.append(f"rollback FAILED for {', '.join(still_deployed_ids)} (kept in the commit as deployed)")
        if in_flight_failed_step is not None:
            rb_parts.append(f"in-flight rollback FAILED for {in_flight_failed_step.step_id} (left out of the commit)")
        rb_note = "; ".join(rb_parts) if rb_parts else "rolled back and left out of the commit"
        reason = (
            f"monitoring step {failed.step_id} failed ({error}); monitoring changes {rb_note}, all other steps applied"
        )
        reverted = {step.node_id for step, _snap in monitoring_pairs if step.step_id not in unrestored_step_ids}
        reverted |= {step.node_id for step in remaining}
        status: CommittedRunStatus = "failed" if unrestored_step_ids else "monitoring_rolled_back"
        return _MonitoringRollbackResult(
            reason=reason,
            commit_graph=revert_nodes(draft_graph, before_graph, reverted),
            status=status,
            still_deployed_pairs=still_deployed_pairs,
            in_flight_failed_node=in_flight_failed_node,
        )

    async def _dead_man_watchdog(self, run_id: str, grace_s: float) -> None:
        try:
            await asyncio.sleep(grace_s)
        except asyncio.CancelledError:
            return
        async with self._apply_lock:
            pending = self._pending_dead_man
            if pending is None or pending.run.run_id != run_id:
                return
            await self._finalize_rollback_locked(
                pending,
                reason=f"dead-man rollback timer expired after {grace_s:.0f}s without operator confirmation",
                actor="dead-man-daemon",
            )

    @staticmethod
    async def _disarm_timer(pending: _PendingDeadManRun) -> None:
        timer_task = pending.timer_task
        if timer_task is None or timer_task is asyncio.current_task():
            return
        timer_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await timer_task

    async def _finalize_rollback_locked(
        self,
        pending: _PendingDeadManRun,
        *,
        reason: str,
        actor: str,
        label: str = "rollback",
        audit_best_effort: bool = False,
    ) -> tuple[ExecutionRun, str | None]:
        """Roll back an armed run and record it; return the run and the note naming nodes left changed, if any."""
        await self._disarm_timer(pending)
        rollback_outcomes = await self._rollback_executed_steps(
            pending.executed_pairs,
            pending.before_graph,
            pending.driver_ctx,
        )
        unrestored = self._unrestored_note(
            pending.executed_pairs,
            rollback_outcomes,
            pending.unrecovered_nodes,
            extra_failed=pending.extra_failed_nodes,
            label=label,
        )
        full_reason = scrub_secrets_in_text(f"{reason}; {unrestored}" if unrestored else reason)
        finished = pending.run.model_copy(
            update={
                "status": "failed" if unrestored else "rolled_back",
                "finished_at": time.time(),
                "rollback_reason": full_reason,
                "step_results": [*pending.run.step_results, *rollback_outcomes],
            }
        )
        self._pending_dead_man = None
        self._active_run = None
        self._recent_runs.append(finished)
        self._publish_state(last_plan=self.state.last_plan)
        if not unrestored:
            self.publish(PlanRolledBack(run_id=finished.run_id, plan_id=finished.plan_id, reason=full_reason))
        try:
            await self.runtime.record_audit(
                actor=actor,
                channel="system" if actor == "dead-man-daemon" else "api",
                tier="full_operator",
                action="planner.rollback-run",
                summary=(
                    f"Run {finished.run_id} ({finished.plan_id}) was not fully rolled back: {full_reason}"
                    if unrestored
                    else f"Rolled back run {finished.run_id} ({finished.plan_id}): {full_reason}"
                ),
                outcome="error:rollback_failed" if unrestored else "rolled_back",
            )
        except Exception as error:
            if not audit_best_effort:
                raise
            self.runtime.log.warning("failed to record planner.rollback-run audit entry: %s", type(error).__name__)
        return finished, unrestored

    @action(title="Run preflight plan", query=True, min_tier="read_only")
    async def simulate(self, request: SimulateInput) -> ExecutionPlan:
        """Simulate `fleet plan` against a staged draft without mutating live infrastructure."""
        _committed, _draft, plan, _profile_version = await self._build_plan_fresh(request.draft_id)
        self._publish_state(last_plan=plan)
        return plan

    @staticmethod
    def _assert_reviewed_plan(
        plan: ExecutionPlan,
        *,
        expected_topology_hash: str,
        expected_plan_id: str | None,
    ) -> None:
        if plan.topology_hash != expected_topology_hash:
            raise ActionError(
                f"draft {plan.draft_id!r} changed after review "
                f"(expected topology_hash {expected_topology_hash[:12]}..., current {plan.topology_hash[:12]}...); "
                "re-run fleet plan before approving or applying",
                status=409,
            )
        if expected_plan_id is not None and plan.plan_id != expected_plan_id:
            raise ActionError(
                f"plan_id mismatch for draft {plan.draft_id!r} "
                f"(expected {expected_plan_id!r}, current {plan.plan_id!r}); re-run fleet plan",
                status=409,
            )

    @action(title="Approve critical plan", confirm=True, min_tier="full_operator", interactive_only=True)
    async def mint_approval(self, request: MintApprovalInput) -> ApprovalReceipt:
        """Mint a single-use human approval token bound to the draft's exact reviewed plan_id and topology_hash."""
        ctx = current_invocation()
        if ctx is not None and ctx.channel == "mcp":
            raise ActionError(
                "human approval tokens must be minted interactively from UI or CLI, never MCP", status=403
            )
        _committed, _draft, plan, _profile_version = await self._build_plan_fresh(request.draft_id)
        self._assert_reviewed_plan(
            plan,
            expected_topology_hash=request.expected_topology_hash,
            expected_plan_id=request.expected_plan_id,
        )
        if plan.blocked:
            raise ActionError("cannot approve a blocked plan with preflight errors", status=409)
        raw_actor = ctx.actor.strip() if ctx is not None and ctx.actor.strip() else "operator"
        safe_actor = redact_sensitive(raw_actor)
        issued_by = safe_actor if isinstance(safe_actor, str) and safe_actor else "operator"
        now = time.time()
        raw_token = f"apr_{secrets.token_urlsafe(24)}"
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        expires_at = now + self.config.approval_ttl_s
        await self.runtime.db.execute(
            "INSERT INTO approval_tokens (token_hash, plan_id, topology_hash, issued_by, created_at, expires_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (token_hash, plan.plan_id, plan.topology_hash, issued_by, now, expires_at),
        )
        return ApprovalReceipt(
            approval_token=raw_token,
            plan_id=plan.plan_id,
            topology_hash=plan.topology_hash,
            issued_by=issued_by,
            expires_at=expires_at,
        )

    async def _verify_approval(self, raw_token: str, plan: ExecutionPlan) -> str:
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        row = await self.runtime.db.fetch_one(
            "SELECT plan_id, topology_hash, issued_by, expires_at, consumed_at "
            "FROM approval_tokens WHERE token_hash = ?",
            (token_hash,),
        )
        if row is None:
            raise ActionError("invalid approval token", status=403)
        if row["consumed_at"] is not None:
            raise ActionError("approval token has already been used", status=403)
        if float(row["expires_at"]) < time.time():
            raise ActionError("approval token has expired", status=403)
        if str(row["plan_id"]) != plan.plan_id or str(row["topology_hash"]) != plan.topology_hash:
            raise ActionError("approval token does not match this plan revision or topology hash", status=409)
        ctx = current_invocation()
        if (
            ctx is not None
            and ctx.channel == "mcp"
            and str(row["issued_by"]).strip().lower() == ctx.actor.strip().lower()
        ):
            raise ActionError("MCP caller cannot approve its own plan", status=403)
        return token_hash

    @action(title="Apply staged draft", confirm=True, min_tier="apply_safe")
    async def apply(self, request: ApplyPlanInput) -> ApplyResult:
        """Validate preflight invariants, verify reviewed hash and approval gates, and apply (or arm dead-man timer)."""
        async with self._apply_lock:
            if self._pending_dead_man is not None:
                raise ActionError(
                    f"live execution run {self._pending_dead_man.run.run_id!r} is awaiting dead-man confirmation; "
                    "confirm or roll back before starting another apply",
                    status=409,
                )
            committed_before, draft, plan, profile_version = await self._build_plan_fresh(request.draft_id)
            before_graph = committed_before.model_copy(deep=True)
            self._assert_reviewed_plan(
                plan,
                expected_topology_hash=request.expected_topology_hash,
                expected_plan_id=request.expected_plan_id,
            )
            all_steps = plan.all_steps()
            ctx = current_invocation()
            if ctx is not None and ctx.tier == "apply_safe":
                is_safe_toggle = (
                    len(all_steps) == 1
                    and all_steps[0].risk == "low"
                    and all_steps[0].operation in {"start", "stop"}
                    and all_steps[0].node_kind == "app_service"
                )
                if not is_safe_toggle:
                    raise ActionError(
                        "apply_safe tier permits only single-step low-risk app_service start/stop plans",
                        status=403,
                    )
            if plan.blocked:
                errors = [diag.code for diag in plan.diagnostics if diag.severity == "error"]
                raise ActionError(f"plan is blocked by preflight error(s): {', '.join(errors)}", status=409)
            if any(step.requires_break_glass for step in all_steps):
                raise ActionError(
                    "plan requires break-glass override because a critical step lacks rollback", status=403
                )

            token_hash: str | None = None
            forbid_actor_norm: str | None = None
            if plan.highest_risk in {"high", "control_plane_critical"}:
                if not request.approval_token:
                    raise ActionError(
                        f"plan {plan.plan_id!r} has risk {plan.highest_risk!r} and requires a human approval token",
                        status=403,
                    )
                token_hash = await self._verify_approval(request.approval_token, plan)
                if ctx is not None and ctx.channel == "mcp":
                    forbid_actor_norm = ctx.actor.strip().lower()

            if self.config.execution_mode == "desired_state_commit_only":
                committed = await self._topology.commit_draft(
                    draft.draft_id,
                    expected_revision=plan.committed_revision,
                    expected_graph=draft.graph,
                    expected_topology_hash=plan.topology_hash,
                    expected_profile_version=profile_version,
                    approval_token_hash=token_hash,
                    approval_plan_id=plan.plan_id,
                    forbid_actor_norm=forbid_actor_norm,
                )
                steps = len(all_steps)
                self._applied_count += 1
                self._publish_state(last_plan=None)
                self.publish(PlanApplied(plan_id=plan.plan_id, revision=committed.revision, steps=steps))
                return ApplyResult(
                    plan_id=plan.plan_id,
                    new_revision=committed.revision,
                    executed_steps=steps,
                    highest_risk=plan.highest_risk,
                    execution_mode="desired_state_commit_only",
                )

            # Phase 2 live driver execution mode with pre-change snapshots and dead-man rollback
            needs_dead_man = any(
                step.rollback is not None and step.rollback.strategy == "deadman_revert" for step in all_steps
            )
            if needs_dead_man and ctx is not None and ctx.channel == "cli":
                raise ActionError(
                    "this live plan requires dead-man confirmation. Apply it from the running WebUI.",
                    status=409,
                )
            if self._drivers is None:
                raise ActionError("live driver registry is not configured", status=503)
            if token_hash is not None:
                try:
                    await self.runtime.db.consume_approval_atomic(
                        approval_token_hash=token_hash,
                        approval_plan_id=plan.plan_id,
                        approval_topology_hash=plan.topology_hash,
                        forbid_actor_norm=forbid_actor_norm,
                        now=time.time(),
                    )
                except ApprovalConsumedError as error:
                    raise ActionError(str(error), status=403) from error
            run_id = f"run-{secrets.token_hex(6)}"
            now = time.time()
            driver_ctx = await self._build_driver_context()
            step_results: list[StepOutcome] = []
            executed_pairs: list[tuple[PlanStep, ApplySnapshot]] = []
            run_ctx = _LiveRunCtx(
                run_id=run_id,
                plan=plan,
                draft=draft,
                started_at=now,
                before_graph=before_graph,
                driver_ctx=driver_ctx,
                step_results=step_results,
            )
            self._active_run = ExecutionRun(
                run_id=run_id,
                plan_id=plan.plan_id,
                draft_id=draft.draft_id,
                execution_mode="live_driver_apply",
                status="running",
                started_at=now,
                step_results=[],
            )
            self._publish_state(last_plan=self.state.last_plan)

            try:
                before_nodes = before_graph.node_map()
                after_nodes = draft.graph.node_map()
                commit_graph = draft.graph
                monitoring_failure: str | None = None
                done_status: CommittedRunStatus = "completed"
                # Nodes whose failing step could not be undone; no rollback of `executed_pairs` restores them.
                unrecovered: list[str] = []
                # Nodes whose in-flight monitoring rollback already failed (reported as `rollback FAILED`).
                extra_failed: list[str] = []

                abort_error: BaseException | None = None
                abort_step: PlanStep | None = None
                abort_in_flight: tuple[PlanStep, ApplySnapshot, LiveNodeDriver] | None = None
                abort_index = 0

                for index, step in enumerate(all_steps):
                    if step.node_kind == "rack":
                        step_results.append(
                            StepOutcome(
                                step_id=step.step_id,
                                node_id=step.node_id,
                                status="skipped",
                                detail="Desired-state only step for rack",
                            )
                        )
                        continue
                    driver = self._drivers.get(step.node_kind)
                    if driver is None or not driver.supports_apply:
                        step_results.append(
                            StepOutcome(
                                step_id=step.step_id,
                                node_id=step.node_id,
                                status="skipped",
                                detail=f"Desired-state only step for {step.node_kind}",
                            )
                        )
                        continue
                    before_node = before_nodes.get(step.node_id)
                    after_node = after_nodes.get(step.node_id)
                    should_snapshot = (
                        before_node is not None
                        and before_node.lifecycle == "live"
                        and (after_node is None or after_node.lifecycle != "planned")
                    )
                    in_flight: tuple[PlanStep, ApplySnapshot, LiveNodeDriver] | None = None
                    try:
                        snap = (
                            await driver.snapshot(before_node, before_graph, driver_ctx)
                            if should_snapshot and before_node is not None
                            else ApplySnapshot(node_id=step.node_id, driver_kind=step.node_kind)
                        )
                        in_flight = (step, snap, driver)
                        outcome = await driver.apply_step(step, before_graph, draft.graph, driver_ctx)
                        if outcome.status == "failed":
                            raise DriverError(outcome.detail or f"step {step.step_id} failed")
                        in_flight = None
                    except BaseException as error:
                        abort_error = error
                        abort_step = step
                        abort_in_flight = in_flight
                        abort_index = index
                        break
                    step_results.append(outcome)
                    if outcome.status == "ok":
                        executed_pairs.append((step, snap))

                if abort_error is not None and abort_step is not None:
                    is_exception = isinstance(abort_error, Exception)
                    is_cancel = isinstance(abort_error, asyncio.CancelledError)
                    remaining = all_steps[abort_index:]
                    decision = _classify_in_flight(abort_in_flight, abort_error)

                    if is_exception and all(item.node_kind in MONITORING_KINDS for item in remaining):
                        # Monitoring runs last, so nothing still pending depends on it: undo only monitoring and
                        # keep the spine changes, committing the draft without its monitoring edits.
                        err_msg = scrub_secrets_in_text(str(abort_error) or type(abort_error).__name__)
                        step_results.append(
                            StepOutcome(
                                step_id=abort_step.step_id, node_id=abort_step.node_id, status="failed", detail=err_msg
                            )
                        )
                        in_flight_pair = (
                            (abort_in_flight[0], abort_in_flight[1])
                            if decision.rollback_in_flight and abort_in_flight is not None
                            else None
                        )
                        failed_monitoring_nodes: list[str] = []
                        try:
                            mon_result = await run_shielded(
                                self._roll_back_monitoring_only(
                                    remaining,
                                    err_msg,
                                    executed_pairs,
                                    step_results,
                                    draft.graph,
                                    before_graph,
                                    driver_ctx,
                                    in_flight_pair=in_flight_pair,
                                    failed_monitoring_nodes=failed_monitoring_nodes,
                                )
                            )
                        except asyncio.CancelledError:
                            if decision.unrecovered_node is not None:
                                unrecovered.append(decision.unrecovered_node)
                            await self._abort_live_run_shielded(
                                run_ctx,
                                rollback_pairs=executed_pairs,
                                unrecovered=unrecovered,
                                extra_failed=failed_monitoring_nodes,
                                reason_prefix=(
                                    f"apply cancelled during monitoring rollback after step {abort_step.step_id} failed"
                                ),
                                event_reason=f"apply cancelled during step {abort_step.step_id}",
                                audit_on_complete=True,
                            )
                            raise
                        monitoring_failure = mon_result.reason
                        commit_graph = mon_result.commit_graph
                        executed_pairs.extend(mon_result.still_deployed_pairs)
                        if decision.unrecovered_node is not None:
                            unrecovered.append(decision.unrecovered_node)
                        if mon_result.in_flight_failed_node is not None:
                            extra_failed.append(mon_result.in_flight_failed_node)
                        done_status = (
                            "failed"
                            if (decision.unrecovered_node or mon_result.in_flight_failed_node)
                            else mon_result.status
                        )
                    else:
                        if is_cancel:
                            cancel_detail = (
                                "cancelled during snapshot" if abort_in_flight is None else "cancelled during apply"
                            )
                            step_results.append(
                                StepOutcome(
                                    step_id=abort_step.step_id,
                                    node_id=abort_step.node_id,
                                    status="failed",
                                    detail=cancel_detail,
                                )
                            )
                            reason_prefix = f"apply cancelled during step {abort_step.step_id}"
                            event_reason = reason_prefix
                            err_msg = cancel_detail
                        else:
                            err_msg = scrub_secrets_in_text(str(abort_error) or type(abort_error).__name__)
                            step_results.append(
                                StepOutcome(
                                    step_id=abort_step.step_id,
                                    node_id=abort_step.node_id,
                                    status="failed",
                                    detail=err_msg,
                                )
                            )
                            reason_prefix = f"step {abort_step.step_id} failed: {err_msg}"
                            event_reason = f"step {abort_step.step_id} failed"

                        rollback_pairs = (
                            [*executed_pairs, (abort_in_flight[0], abort_in_flight[1])]
                            if decision.rollback_in_flight and abort_in_flight is not None
                            else list(executed_pairs)
                        )
                        if decision.unrecovered_node is not None:
                            unrecovered.append(decision.unrecovered_node)
                        unknown_cancelled = (
                            (decision.unknown_cancelled_node,) if decision.unknown_cancelled_node is not None else ()
                        )
                        unrestored = await self._abort_live_run_shielded(
                            run_ctx,
                            rollback_pairs=rollback_pairs,
                            unrecovered=unrecovered,
                            unknown_cancelled=unknown_cancelled,
                            reason_prefix=reason_prefix,
                            event_reason=event_reason,
                            audit_on_complete=not is_exception,
                        )
                        if not is_exception:
                            raise abort_error
                        if unrestored:
                            raise ActionError(
                                f"live apply failed at {abort_step.step_id}: {err_msg}; {unrestored}", status=502
                            ) from abort_error
                        if decision.rollback_in_flight:
                            prior_note = f" and {len(executed_pairs)} prior step(s)" if executed_pairs else ""
                            raise ActionError(
                                f"live apply failed at {abort_step.step_id} and rolled back the in-flight "
                                f"step{prior_note}: {err_msg}",
                                status=502,
                            ) from abort_error
                        raise ActionError(
                            f"live apply failed at {abort_step.step_id} and rolled back {len(executed_pairs)} "
                            f"prior step(s): {err_msg}",
                            status=502,
                        ) from abort_error

                if needs_dead_man:
                    grace_s = float(self.config.dead_man_grace_s)
                    deadline = time.time() + grace_s
                    armed_run = ExecutionRun(
                        run_id=run_id,
                        plan_id=plan.plan_id,
                        draft_id=draft.draft_id,
                        execution_mode="live_driver_apply",
                        status="awaiting_dead_man_confirm",
                        started_at=now,
                        dead_man_deadline=deadline,
                        step_results=step_results,
                        rollback_reason=monitoring_failure,
                    )
                    pending = _PendingDeadManRun(
                        run=armed_run,
                        draft=draft,
                        plan=plan,
                        before_graph=before_graph,
                        commit_graph=commit_graph,
                        done_status=done_status,
                        profile_version=profile_version,
                        token_hash=None,
                        forbid_actor_norm=None,
                        executed_pairs=executed_pairs,
                        driver_ctx=driver_ctx,
                        unrecovered_nodes=tuple(unrecovered),
                        extra_failed_nodes=tuple(extra_failed),
                    )
                    pending.timer_task = asyncio.create_task(self._dead_man_watchdog(run_id, grace_s))
                    self._pending_dead_man = pending
                    self._active_run = armed_run
                    self._publish_state(last_plan=self.state.last_plan)
                    return ApplyResult(
                        plan_id=plan.plan_id,
                        new_revision=plan.committed_revision,
                        executed_steps=len(step_results),
                        highest_risk=plan.highest_risk,
                        execution_mode="live_driver_apply",
                        run_id=run_id,
                        status="awaiting_dead_man_confirm",
                        dead_man_deadline=deadline,
                    )

                return await self._commit_live_run_shielded(
                    run_ctx,
                    commit_graph=commit_graph,
                    profile_version=profile_version,
                    executed_pairs=executed_pairs,
                    done_status=done_status,
                    monitoring_failure=monitoring_failure,
                    unrecovered=unrecovered,
                    extra_failed=extra_failed,
                )
            finally:
                if (
                    self._active_run is not None
                    and self._active_run.run_id == run_id
                    and self._active_run.status == "running"
                ):
                    self._active_run = None
                    self._publish_state(last_plan=self.state.last_plan)

    @action(title="Confirm dead-man run & commit", confirm=True, min_tier="full_operator", interactive_only=True)
    async def confirm_run(self, request: RunRef) -> ApplyResult:
        """Confirm operator reachability after a control_plane_critical live apply, disarming auto-rollback."""
        async with self._apply_lock:
            pending = self._pending_dead_man
            if pending is None or pending.run.run_id != request.run_id:
                raise ActionError(f"no armed dead-man run matching {request.run_id!r}", status=404)
            await anyio.lowlevel.checkpoint_if_cancelled()

            committed_revision: int | None = None

            def mark_committed(graph: TopologyGraph) -> None:
                nonlocal committed_revision
                committed_revision = graph.revision

            async def _commit_and_finalize() -> ApplyResult:
                # Keep the watchdog armed until commit resolves. The caller holds the apply lock throughout.
                released: list[StepOutcome] = []
                try:
                    committed = await self._topology.commit_draft(
                        pending.draft.draft_id,
                        expected_revision=pending.plan.committed_revision,
                        expected_graph=pending.commit_graph,
                        expected_topology_hash=pending.plan.topology_hash,
                        expected_profile_version=pending.profile_version,
                        approval_token_hash=pending.token_hash,
                        approval_plan_id=pending.plan.plan_id,
                        forbid_actor_norm=pending.forbid_actor_norm,
                        on_committed=mark_committed,
                    )
                except BaseException as error:
                    if committed_revision is None:
                        _finished, unrestored = await self._finalize_rollback_locked(
                            pending,
                            reason=f"commit failed during confirmation: {self._format_commit_error(error)}",
                            actor="dead-man-daemon",
                            label="compensating rollback",
                            audit_best_effort=True,
                        )
                        if unrestored and isinstance(error, ActionError):
                            raise ActionError(f"{error.message}; {unrestored}", status=error.status) from error
                    raise
                finally:
                    if committed_revision is not None:
                        self._pending_dead_man = None
                        try:
                            await self._disarm_timer(pending)
                            released = await self._release_rollbacks(pending.executed_pairs, pending.driver_ctx)
                        finally:
                            self._record_confirmation(pending, committed_revision, released)
                return ApplyResult(
                    plan_id=pending.plan.plan_id,
                    new_revision=committed.revision,
                    executed_steps=len(pending.run.step_results) + len(released),
                    highest_risk=pending.plan.highest_risk,
                    execution_mode="live_driver_apply",
                    run_id=pending.run.run_id,
                    status=pending.done_status,
                )

            try:
                return await run_shielded(_commit_and_finalize())
            except asyncio.CancelledError:
                if committed_revision is not None:
                    await run_shielded(
                        self._record_audit_best_effort(
                            action="planner.confirm-run",
                            outcome="ok",
                            summary=(
                                f"Confirmed plan {pending.plan.plan_id} "
                                f"(committed at rev {committed_revision} before cancellation)"
                            ),
                        )
                    )
                raise

    def _record_confirmation(self, pending: _PendingDeadManRun, revision: int, released: list[StepOutcome]) -> None:
        confirmed_at = time.time()
        completed = pending.run.model_copy(
            update={
                "step_results": [*pending.run.step_results, *released],
                "status": pending.done_status,
                "finished_at": confirmed_at,
                "dead_man_confirmed_at": confirmed_at,
            }
        )
        self._active_run = None
        self._applied_count += 1
        self._recent_runs.append(completed)
        self._publish_state(last_plan=None)
        self.publish(PlanApplied(plan_id=pending.plan.plan_id, revision=revision, steps=len(completed.step_results)))

    @action(
        title="Roll back armed dead-man run",
        danger=True,
        confirm=True,
        min_tier="full_operator",
        interactive_only=True,
    )
    async def rollback_run(self, request: RunRef) -> ExecutionRun:
        """Immediately execute reverse-order driver rollbacks for an armed dead-man run."""
        async with self._apply_lock:
            pending = self._pending_dead_man
            if pending is None or pending.run.run_id != request.run_id:
                raise ActionError(f"no armed dead-man run matching {request.run_id!r}", status=404)
            ctx = current_invocation()
            actor = ctx.actor if ctx is not None else "operator"
            finished, unrestored = await self._finalize_rollback_locked(
                pending,
                reason="operator requested manual rollback",
                actor=actor,
            )
            if unrestored:
                raise ActionError(f"run {finished.run_id} was not fully rolled back: {unrestored}", status=502)
            return finished
