"""Live-apply rollback in PlannerService: a run whose undo left a node changed is `failed` and names the node."""

from __future__ import annotations

import asyncio
import contextlib
import sqlite3
from collections.abc import AsyncIterator, Coroutine
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import anyio
import pytest

from homelab_fleet.core.db import AuditEntry
from homelab_fleet.core.events import EventEnvelope
from homelab_fleet.core.paths import DataPaths
from homelab_fleet.core.runtime import Runtime
from homelab_fleet.core.service import ActionError
from homelab_fleet.domain.planner import PlanStep, VerificationSpec
from homelab_fleet.domain.topology import (
    AppServiceConfig,
    EthernetEdgeData,
    FleetNode,
    GatewayConfig,
    HostsWorkloadEdgeData,
    LinuxHostConfig,
    NodeKind,
    PiholeDnsConfig,
    PrometheusServerConfig,
    TopologyEdge,
    TopologyGraph,
    UniFiSwitchConfig,
)
from homelab_fleet.drivers.protocol import (
    ApplySnapshot,
    DriverContext,
    DriverError,
    DriverRecoveryError,
    LiveDriverRegistry,
    LiveNodeDriver,
    StepOutcome,
)
from homelab_fleet.server import build_runtime
from homelab_fleet.services.planner import (
    ApplyPlanInput,
    ApplyResult,
    MintApprovalInput,
    PlannerConfig,
    PlannerService,
    RunRef,
    SimulateInput,
    _classify_in_flight,
    _InFlightDecision,
)
from homelab_fleet.services.topology import CreateDraftInput, TopologyService, UpsertNodeInput

APP = "forge-dashboard-app"
DNS = "pihole-1"


class _StubDriver:
    """In-memory live driver.

    `fail_apply` maps node IDs to the error `apply_step` raises, `fail_rollback` lists node IDs whose `rollback_step`
    raises, `skip_rollback` lists node IDs it reports as `skipped` (nothing to undo), and `snapshot_kind` overrides the
    driver kind its snapshots name.
    """

    supports_apply = True

    def __init__(self, *kinds: NodeKind) -> None:
        self.node_kinds: tuple[NodeKind, ...] = kinds
        self.fail_apply: dict[str, type[DriverError]] = {}
        self.fail_rollback: set[str] = set()
        self.skip_rollback: set[str] = set()
        self.snapshot_kind: NodeKind | None = None
        self.applied: list[str] = []
        self.rolled_back: list[str] = []

    async def observe(self, node: FleetNode, _graph: TopologyGraph, _ctx: DriverContext) -> Any:
        raise DriverError("not observed in these tests")

    async def snapshot(self, node: FleetNode, _graph: TopologyGraph, _ctx: DriverContext) -> ApplySnapshot:
        return ApplySnapshot(node_id=node.id, driver_kind=self.snapshot_kind or node.kind)

    async def apply_step(
        self, step: PlanStep, _before: TopologyGraph, _after: TopologyGraph, _ctx: DriverContext
    ) -> StepOutcome:
        error = self.fail_apply.get(step.node_id)
        if error is not None:
            raise error(f"injected failure on {step.node_id}")
        self.applied.append(step.node_id)
        return StepOutcome(step_id=step.step_id, node_id=step.node_id, status="ok", detail="applied")

    async def rollback_step(
        self, step: PlanStep, snapshot: ApplySnapshot, _before: TopologyGraph, _ctx: DriverContext
    ) -> StepOutcome:
        if snapshot.node_id in self.fail_rollback:
            raise DriverError(f"cannot restore {snapshot.node_id}")
        if snapshot.node_id in self.skip_rollback:
            return StepOutcome(step_id=step.step_id, node_id=snapshot.node_id, status="skipped", detail="unchanged")
        self.rolled_back.append(snapshot.node_id)
        return StepOutcome(step_id=step.step_id, node_id=snapshot.node_id, status="rolled_back", detail="restored")


@dataclass
class _Live:
    rt: Runtime
    topo: TopologyService
    planner: PlannerService
    app: _StubDriver
    dns: _StubDriver
    events: asyncio.Queue[EventEnvelope]

    def drain_rolled_back_events(self) -> int:
        """Count `planner.rolled_back` events published since the last drain, consuming the queue."""
        seen: list[EventEnvelope] = []
        while not self.events.empty():
            seen.append(self.events.get_nowait())
        return sum(event.type == "planner.rolled_back" for event in seen)

    async def rollback_audits(self) -> list[tuple[str, str]]:
        return [
            (entry.outcome, entry.summary)
            for entry in await self.rt.db.list_audit()
            if entry.action == "planner.rollback-run"
        ]


@pytest.fixture
async def live(tmp_path: Path) -> AsyncIterator[_Live]:
    app = _StubDriver("app_service")
    dns = _StubDriver("pihole_dns")
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((app, dns)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        async with rt.bus.subscribe() as events:
            yield _Live(rt, topo, planner, app, dns, events)
    finally:
        await rt.stop()


async def _stage(topo: TopologyService, draft_id: str, *, dns: bool = True) -> None:
    """Stop the forge dashboard app; with `dns`, also move Pi-hole's web port, a dead-man step that runs after it."""
    await topo.create_draft(CreateDraftInput(draft_id=draft_id, title=draft_id))
    nodes = topo.committed.node_map()
    app = nodes[APP]
    assert isinstance(app.config, AppServiceConfig)
    stopped = app.model_copy(update={"config": app.config.model_copy(update={"enabled": False})})
    await topo.upsert_node(UpsertNodeInput(draft_id=draft_id, node=stopped))
    if dns:
        pihole = nodes[DNS]
        assert isinstance(pihole.config, PiholeDnsConfig)
        moved = pihole.model_copy(update={"config": pihole.config.model_copy(update={"web_port": 8088})})
        await topo.upsert_node(UpsertNodeInput(draft_id=draft_id, node=moved))


async def _apply(planner: PlannerService, draft_id: str) -> ApplyResult:
    plan = await planner.simulate(SimulateInput(draft_id=draft_id))
    assert not plan.blocked, plan.diagnostics
    receipt = await planner.mint_approval(
        MintApprovalInput(draft_id=draft_id, expected_topology_hash=plan.topology_hash)
    )
    return await planner.apply(
        ApplyPlanInput(
            draft_id=draft_id, expected_topology_hash=plan.topology_hash, approval_token=receipt.approval_token
        )
    )


async def _arm(live: _Live, draft_id: str) -> str:
    await _stage(live.topo, draft_id)
    armed = await _apply(live.planner, draft_id)
    assert armed.status == "awaiting_dead_man_confirm" and armed.run_id is not None
    assert live.app.applied == [APP] and live.dns.applied == [DNS]
    return armed.run_id


async def _conflict(*_args: object, **_kwargs: object) -> TopologyGraph:
    raise ActionError("simulated revision conflict", status=409)


@pytest.mark.parametrize(
    ("fail_rollback", "status", "events"),
    [((), "rolled_back", 1), ((DNS,), "failed", 0)],
    ids=["clean-undo", "failed-undo"],
)
async def test_dead_man_expiry_records_a_failed_undo_as_failed(
    live: _Live, fail_rollback: tuple[str, ...], status: str, events: int
) -> None:
    live.dns.fail_rollback.update(fail_rollback)
    await live.planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=1))
    run_id = await _arm(live, "expire")
    pending = live.planner._pending_dead_man
    assert pending is not None and pending.timer_task is not None

    # The watchdog's own task rolls back and records the run; it must finish without raising.
    await asyncio.wait_for(pending.timer_task, timeout=10)

    run = live.planner.state.recent_runs[-1]
    assert run.run_id == run_id and run.status == status
    assert live.planner.state.active_run is None and live.planner._pending_dead_man is None
    assert live.app.rolled_back == [APP]
    assert live.drain_rolled_back_events() == events
    [(outcome, summary)] = await live.rollback_audits()
    if fail_rollback:
        assert (run.rollback_reason or "").endswith("without operator confirmation; rollback FAILED for pihole-1")
        assert outcome == "error:rollback_failed" and "rollback FAILED for pihole-1" in summary
    else:
        assert "FAILED" not in (run.rollback_reason or "") and outcome == "rolled_back"


async def test_manual_rollback_that_leaves_nodes_changed_raises_and_names_them(live: _Live) -> None:
    live.app.fail_rollback.add(APP)
    live.dns.fail_rollback.add(DNS)
    run_id = await _arm(live, "manual")

    with pytest.raises(ActionError) as raised:
        await live.planner.rollback_run(RunRef(run_id=run_id))

    assert raised.value.status == 502
    assert raised.value.message == (
        f"run {run_id} was not fully rolled back: rollback FAILED for forge-dashboard-app, pihole-1"
    )
    run = live.planner.state.recent_runs[-1]
    assert run.run_id == run_id and run.status == "failed"
    assert (
        run.rollback_reason == "operator requested manual rollback; rollback FAILED for forge-dashboard-app, pihole-1"
    )
    assert live.planner.state.active_run is None and live.planner._pending_dead_man is None
    assert live.drain_rolled_back_events() == 0
    [(outcome, summary)] = await live.rollback_audits()
    assert outcome == "error:rollback_failed" and "forge-dashboard-app, pihole-1" in summary


@pytest.mark.parametrize("undo_fails", [False, True], ids=["clean-undo", "failed-undo"])
async def test_confirm_whose_commit_fails_reports_what_its_compensating_undo_left(
    live: _Live, monkeypatch: pytest.MonkeyPatch, undo_fails: bool
) -> None:
    if undo_fails:
        live.dns.fail_rollback.add(DNS)
    run_id = await _arm(live, "confirm")

    monkeypatch.setattr(live.topo, "commit_draft", _conflict)
    with pytest.raises(ActionError) as raised:
        await live.planner.confirm_run(RunRef(run_id=run_id))

    assert raised.value.status == 409 and live.app.rolled_back == [APP]
    run = live.planner.state.recent_runs[-1]
    [(outcome, _summary)] = await live.rollback_audits()
    if undo_fails:
        assert raised.value.message == "simulated revision conflict; compensating rollback FAILED for pihole-1"
        assert run.status == "failed"
        assert (run.rollback_reason or "").endswith("; compensating rollback FAILED for pihole-1")
        assert live.drain_rolled_back_events() == 0 and outcome == "error:rollback_failed"
    else:
        assert raised.value.message == "simulated revision conflict"
        assert run.status == "rolled_back" and live.dns.rolled_back == [DNS]
        assert run.rollback_reason == "commit failed during confirmation: simulated revision conflict"
        assert live.drain_rolled_back_events() == 1 and outcome == "rolled_back"


@pytest.mark.parametrize(
    ("error", "fail_rollback", "note"),
    [
        (DriverError, (), None),
        (DriverError, (APP,), "rollback FAILED for forge-dashboard-app"),
        (DriverRecoveryError, (), "failed step could not undo itself: pihole-1"),
        (
            DriverRecoveryError,
            (APP,),
            "rollback FAILED for forge-dashboard-app; failed step could not undo itself: pihole-1",
        ),
    ],
    ids=["clean-undo", "failed-undo", "unrecovered-step", "both"],
)
async def test_later_step_failure_names_every_node_left_changed(
    live: _Live, error: type[DriverError], fail_rollback: tuple[str, ...], note: str | None
) -> None:
    live.dns.fail_apply[DNS] = error
    live.app.fail_rollback.update(fail_rollback)
    await _stage(live.topo, "later-fails")

    with pytest.raises(ActionError) as raised:
        await _apply(live.planner, "later-fails")

    assert raised.value.status == 502 and live.app.applied == [APP]
    run = live.planner.state.recent_runs[-1]
    failure = "step update-pihole-1 failed: injected failure on pihole-1"
    if note is None:
        assert run.status == "rolled_back" and run.rollback_reason == failure
        assert "rolled back 1 prior step(s)" in raised.value.message
        assert live.drain_rolled_back_events() == 1
    else:
        assert run.status == "failed" and run.rollback_reason == f"{failure}; {note}"
        assert raised.value.message == f"live apply failed at update-pihole-1: injected failure on pihole-1; {note}"
        assert live.drain_rolled_back_events() == 0


async def test_first_step_that_cannot_undo_itself_fails_the_run(live: _Live) -> None:
    live.app.fail_apply[APP] = DriverRecoveryError
    await _stage(live.topo, "first-fails", dns=False)

    with pytest.raises(ActionError, match=r"; failed step could not undo itself: forge-dashboard-app$"):
        await _apply(live.planner, "first-fails")

    assert live.planner.state.recent_runs[-1].status == "failed"


async def test_skipped_rollback_counts_as_restored(live: _Live) -> None:
    live.app.skip_rollback.add(APP)
    live.dns.fail_apply[DNS] = DriverError
    await _stage(live.topo, "skipped")

    with pytest.raises(ActionError, match="rolled back 1 prior step"):
        await _apply(live.planner, "skipped")

    assert live.planner.state.recent_runs[-1].status == "rolled_back" and live.app.rolled_back == []
    assert live.drain_rolled_back_events() == 1


async def test_step_without_a_rollback_outcome_counts_as_left_changed(live: _Live) -> None:
    # The snapshot names a driver kind with no registered driver, so nothing can roll the step back.
    live.app.snapshot_kind = "caddy_proxy"
    live.dns.fail_apply[DNS] = DriverError
    await _stage(live.topo, "no-driver")

    with pytest.raises(ActionError, match=r"; rollback FAILED for forge-dashboard-app$"):
        await _apply(live.planner, "no-driver")

    assert live.planner.state.recent_runs[-1].status == "failed" and live.app.rolled_back == []


async def test_commit_conflict_names_the_node_its_compensating_undo_left_changed(
    live: _Live, monkeypatch: pytest.MonkeyPatch
) -> None:
    live.app.fail_rollback.add(APP)
    await _stage(live.topo, "conflict", dns=False)

    monkeypatch.setattr(live.topo, "commit_draft", _conflict)
    with pytest.raises(ActionError) as raised:
        await _apply(live.planner, "conflict")

    assert raised.value.status == 409
    assert raised.value.message == "simulated revision conflict; compensating rollback FAILED for forge-dashboard-app"
    run = live.planner.state.recent_runs[-1]
    assert run.status == "failed"
    assert run.rollback_reason == (
        "commit conflict: simulated revision conflict; compensating rollback FAILED for forge-dashboard-app"
    )
    assert live.drain_rolled_back_events() == 0


# ---------------------------------------------------------------------------
# Issue #25: in-flight step rollback, cancellation shielding, and audit safety
# ---------------------------------------------------------------------------


@dataclass
class _BarrierDriver:
    """Opt-in `InFlightRollbackDriver` + `RollbackReleasingDriver` with deterministic `asyncio.Event` gates."""

    node_kinds: tuple[NodeKind, ...]
    rollback_log: list[str] = field(default_factory=list)
    rollback_attempts: list[str] = field(default_factory=list)
    release_log: list[str] = field(default_factory=list)
    rollback_snapshots: dict[str, ApplySnapshot] = field(default_factory=dict)
    applied: list[str] = field(default_factory=list)
    held_steps: set[str] = field(default_factory=set)
    record_on_apply: set[str] = field(default_factory=set)
    fail_apply: dict[str, type[DriverError]] = field(default_factory=dict)
    return_failed: set[str] = field(default_factory=set)
    fail_rollback: set[str] = field(default_factory=set)
    skip_rollback: set[str] = field(default_factory=set)
    snapshot_entered: dict[str, asyncio.Event] = field(default_factory=dict)
    snapshot_gate: dict[str, asyncio.Event] = field(default_factory=dict)
    apply_entered: dict[str, asyncio.Event] = field(default_factory=dict)
    apply_gate: dict[str, asyncio.Event] = field(default_factory=dict)
    rollback_entered: dict[str, asyncio.Event] = field(default_factory=dict)
    rollback_gate: dict[str, asyncio.Event] = field(default_factory=dict)
    release_entered: dict[str, asyncio.Event] = field(default_factory=dict)
    release_gate: dict[str, asyncio.Event] = field(default_factory=dict)
    timeline: list[str] | None = None
    supports_apply: bool = True

    def holds_rollback(self, step: PlanStep) -> bool:
        return step.step_id in self.held_steps

    async def observe(self, node: FleetNode, _graph: TopologyGraph, _ctx: DriverContext) -> Any:
        raise DriverError("not observed in these tests")

    async def snapshot(self, node: FleetNode, _graph: TopologyGraph, _ctx: DriverContext) -> ApplySnapshot:
        if node.id in self.snapshot_entered:
            self.snapshot_entered[node.id].set()
        if node.id in self.snapshot_gate:
            await self.snapshot_gate[node.id].wait()
        return ApplySnapshot(node_id=node.id, driver_kind=node.kind, payload={"marker": f"snap-{node.id}"})

    async def apply_step(
        self, step: PlanStep, _before: TopologyGraph, _after: TopologyGraph, _ctx: DriverContext
    ) -> StepOutcome:
        # Honor the `InFlightRollbackDriver` contract: clear any stale record before the first await.
        self.held_steps.discard(step.step_id)
        if step.node_id in self.record_on_apply:
            self.held_steps.add(step.step_id)
        if step.node_id in self.apply_entered:
            self.apply_entered[step.node_id].set()
        if step.node_id in self.apply_gate:
            await self.apply_gate[step.node_id].wait()
        if step.node_id in self.return_failed:
            return StepOutcome(
                step_id=step.step_id, node_id=step.node_id, status="failed", detail=f"returned fail on {step.node_id}"
            )
        error = self.fail_apply.get(step.node_id)
        if error is not None:
            raise error(f"injected failure on {step.node_id}")
        self.applied.append(step.node_id)
        return StepOutcome(step_id=step.step_id, node_id=step.node_id, status="ok", detail="applied")

    async def rollback_step(
        self, step: PlanStep, snapshot: ApplySnapshot, _before: TopologyGraph, _ctx: DriverContext
    ) -> StepOutcome:
        if snapshot.node_id in self.rollback_entered:
            self.rollback_entered[snapshot.node_id].set()
        if snapshot.node_id in self.rollback_gate:
            await self.rollback_gate[snapshot.node_id].wait()
        self.rollback_attempts.append(snapshot.node_id)
        self.rollback_snapshots[snapshot.node_id] = snapshot
        if snapshot.node_id in self.fail_rollback:
            raise DriverError(f"cannot restore {snapshot.node_id}")
        self.held_steps.discard(step.step_id)
        if snapshot.node_id in self.skip_rollback:
            return StepOutcome(step_id=step.step_id, node_id=snapshot.node_id, status="skipped", detail="unchanged")
        self.rollback_log.append(snapshot.node_id)
        if self.timeline is not None:
            self.timeline.append(f"rb:{snapshot.node_id}")
        return StepOutcome(step_id=step.step_id, node_id=snapshot.node_id, status="rolled_back", detail="restored")

    async def release_rollback(self, step: PlanStep, _ctx: DriverContext) -> None:
        if step.node_id in self.release_entered:
            self.release_entered[step.node_id].set()
        if step.node_id in self.release_gate:
            await self.release_gate[step.node_id].wait()
        self.held_steps.discard(step.step_id)
        self.release_log.append(step.node_id)


async def _prepare_apply_input(planner: PlannerService, draft_id: str) -> ApplyPlanInput:
    plan = await planner.simulate(SimulateInput(draft_id=draft_id))
    assert not plan.blocked, plan.diagnostics
    token: str | None = None
    if plan.highest_risk in {"high", "control_plane_critical"}:
        receipt = await planner.mint_approval(
            MintApprovalInput(draft_id=draft_id, expected_topology_hash=plan.topology_hash)
        )
        token = receipt.approval_token
    return ApplyPlanInput(draft_id=draft_id, expected_topology_hash=plan.topology_hash, approval_token=token)


async def _apply_audits(rt: Runtime) -> list[tuple[str, str, str, str]]:
    return [
        (entry.actor, entry.channel, entry.outcome, entry.summary)
        for entry in await rt.db.list_audit()
        if entry.action == "planner.apply"
    ]


def _drain_events(queue: asyncio.Queue[EventEnvelope], event_type: str) -> int:
    count = 0
    while not queue.empty():
        if queue.get_nowait().type == event_type:
            count += 1
    return count


@pytest.mark.parametrize(
    ("opt_in", "holds", "error", "expected"),
    [
        (False, False, DriverError("x"), _InFlightDecision()),
        (False, False, DriverRecoveryError("x"), _InFlightDecision(unrecovered_node="n1")),
        (False, False, asyncio.CancelledError(), _InFlightDecision(unknown_cancelled_node="n1")),
        (False, False, KeyboardInterrupt(), _InFlightDecision(unknown_cancelled_node="n1")),
        (True, True, DriverError("x"), _InFlightDecision(rollback_in_flight=True)),
        (True, True, DriverRecoveryError("x"), _InFlightDecision(rollback_in_flight=True)),
        (True, True, asyncio.CancelledError(), _InFlightDecision(rollback_in_flight=True)),
        (True, False, DriverError("x"), _InFlightDecision()),
        (True, False, DriverRecoveryError("x"), _InFlightDecision(unrecovered_node="n1")),
        (True, False, asyncio.CancelledError(), _InFlightDecision()),
    ],
)
def test_classify_in_flight_truth_table(
    opt_in: bool, holds: bool, error: BaseException, expected: _InFlightDecision
) -> None:
    step = PlanStep(
        step_id="update-n1",
        node_id="n1",
        node_kind="pihole_dns",
        driver="pihole_dns",
        operation="update",
        risk="medium",
        summary="update n1",
        verification=VerificationSpec(check_kind="dns_resolve", target="n1"),
    )
    snap = ApplySnapshot(node_id="n1", driver_kind="pihole_dns")
    assert _classify_in_flight(None, error) == _InFlightDecision()
    driver: LiveNodeDriver
    if opt_in:
        barrier = _BarrierDriver(("pihole_dns",))
        if holds:
            barrier.held_steps.add(step.step_id)
        driver = barrier
    else:
        driver = _StubDriver("pihole_dns")
    assert _classify_in_flight((step, snap, driver), error) == expected


async def test_cancelled_apply_rolls_back_in_flight_step_first_then_prior_steps(tmp_path: Path) -> None:
    rb_log: list[str] = []
    app = _BarrierDriver(("app_service",), rollback_log=rb_log)
    dns = _BarrierDriver(
        ("pihole_dns",),
        rollback_log=rb_log,
        record_on_apply={DNS},
        apply_entered={DNS: asyncio.Event()},
        apply_gate={DNS: asyncio.Event()},
    )
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((app, dns)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        await _stage(topo, "cancel-in-flight")
        req = await _prepare_apply_input(planner, "cancel-in-flight")

        async with rt.bus.subscribe() as events:
            task = asyncio.create_task(
                rt.invoke(
                    "planner",
                    "apply",
                    req.model_dump(mode="json"),
                    actor="alice",
                    channel="api",
                    tier="full_operator",
                )
            )
            await dns.apply_entered[DNS].wait()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

            assert rb_log == [DNS, APP]
            assert dns.rollback_snapshots[DNS].payload == {"marker": f"snap-{DNS}"}
            assert planner.state.active_run is None
            run = planner.state.recent_runs[-1]
            assert run.status == "rolled_back"
            assert run.rollback_reason == "apply cancelled during step update-pihole-1"
            assert _drain_events(events, "planner.rolled_back") == 1
            audits = await _apply_audits(rt)
            assert len(audits) == 1
            assert audits[0][:3] == ("alice", "api", "rolled_back")
    finally:
        await rt.stop()


async def test_repeated_cancellations_during_rollback_wait_until_cleanup_and_audit_finish(tmp_path: Path) -> None:
    timeline: list[str] = []
    rb_log: list[str] = []
    app = _BarrierDriver(("app_service",), rollback_log=rb_log, timeline=timeline)
    dns = _BarrierDriver(
        ("pihole_dns",),
        rollback_log=rb_log,
        timeline=timeline,
        record_on_apply={DNS},
        apply_entered={DNS: asyncio.Event()},
        apply_gate={DNS: asyncio.Event()},
        rollback_entered={DNS: asyncio.Event()},
        rollback_gate={DNS: asyncio.Event()},
    )
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((app, dns)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        real_record_audit = rt.record_audit

        async def tracked_audit(*args: Any, **kwargs: Any) -> Any:
            result = await real_record_audit(*args, **kwargs)
            timeline.append("audit")
            return result

        rt.record_audit = tracked_audit  # type: ignore[method-assign]
        await _stage(topo, "multi-cancel")
        req = await _prepare_apply_input(planner, "multi-cancel")

        outer = asyncio.create_task(planner.apply(req))
        outer.add_done_callback(lambda _t: timeline.append("outer_done"))

        await dns.apply_entered[DNS].wait()
        outer.cancel()
        await dns.rollback_entered[DNS].wait()
        for _ in range(2):
            outer.cancel()
            await asyncio.sleep(0)
            assert not outer.done()

        dns.rollback_gate[DNS].set()
        with pytest.raises(asyncio.CancelledError):
            await outer

        assert timeline == [f"rb:{DNS}", f"rb:{APP}", "audit", "outer_done"]
        assert len(planner.state.recent_runs) == 1
        assert planner.state.recent_runs[-1].status == "rolled_back"
        assert planner.state.active_run is None
    finally:
        await rt.stop()


async def test_anyio_cancel_scope_cancellation_completes_without_busy_spin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wait_calls = 0
    real_wait = asyncio.wait

    async def counting_wait(*args: Any, **kwargs: Any) -> Any:
        nonlocal wait_calls
        wait_calls += 1
        return await real_wait(*args, **kwargs)

    monkeypatch.setattr(asyncio, "wait", counting_wait)

    rb_log: list[str] = []
    app = _BarrierDriver(("app_service",), rollback_log=rb_log)
    dns = _BarrierDriver(
        ("pihole_dns",),
        rollback_log=rb_log,
        record_on_apply={DNS},
        apply_entered={DNS: asyncio.Event()},
        apply_gate={DNS: asyncio.Event()},
        rollback_entered={DNS: asyncio.Event()},
        rollback_gate={DNS: asyncio.Event()},
    )
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((app, dns)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        await _stage(topo, "anyio-cancel")
        req = await _prepare_apply_input(planner, "anyio-cancel")

        async def releaser() -> None:
            await dns.rollback_entered[DNS].wait()
            for _ in range(5):
                await asyncio.sleep(0)
            dns.rollback_gate[DNS].set()

        rel = asyncio.create_task(releaser())
        async with anyio.create_task_group() as tg:
            tg.start_soon(
                lambda: rt.invoke(
                    "planner",
                    "apply",
                    req.model_dump(mode="json"),
                    actor="bob",
                    channel="api",
                    tier="full_operator",
                )
            )
            await dns.apply_entered[DNS].wait()
            tg.cancel_scope.cancel()
        await rel

        assert rb_log == [DNS, APP]
        assert wait_calls == 1
        assert planner.state.active_run is None
        assert planner.state.recent_runs[-1].status == "rolled_back"
        audits = await _apply_audits(rt)
        assert len(audits) == 1 and audits[0][:3] == ("bob", "api", "rolled_back")
    finally:
        await rt.stop()


async def test_failed_step_with_held_record_rolls_back_in_flight_before_prior_steps(tmp_path: Path) -> None:
    rb_log: list[str] = []
    app = _BarrierDriver(("app_service",), rollback_log=rb_log)
    dns = _BarrierDriver(("pihole_dns",), rollback_log=rb_log, record_on_apply={DNS}, fail_apply={DNS: DriverError})
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((app, dns)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        await _stage(topo, "in-flight-fail")
        req = await _prepare_apply_input(planner, "in-flight-fail")

        with pytest.raises(ActionError) as raised:
            await rt.invoke("planner", "apply", req.model_dump(mode="json"), actor="op", channel="api")

        assert raised.value.status == 502
        assert "rolled back the in-flight step and 1 prior step(s)" in raised.value.message
        assert rb_log == [DNS, APP]
        assert planner.state.recent_runs[-1].status == "rolled_back"
        # Non-cancelled failure must be audited exactly once (by Runtime.invoke).
        audits = await _apply_audits(rt)
        assert len(audits) == 1 and audits[0][2] == "error:502"
    finally:
        await rt.stop()


async def test_first_step_failure_with_held_record_names_only_in_flight_step(tmp_path: Path) -> None:
    rb_log: list[str] = []
    app = _BarrierDriver(("app_service",), rollback_log=rb_log, record_on_apply={APP}, fail_apply={APP: DriverError})
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((app,)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        await _stage(topo, "first-in-flight", dns=False)

        with pytest.raises(ActionError) as raised:
            await _apply(planner, "first-in-flight")

        assert raised.value.status == 502
        assert "rolled back the in-flight step:" in raised.value.message
        assert "prior step" not in raised.value.message
        assert rb_log == [APP]
        assert planner.state.recent_runs[-1].status == "rolled_back"
    finally:
        await rt.stop()


@pytest.mark.parametrize("trigger", ["error", "cancel"])
async def test_in_flight_rollback_failure_still_rolls_back_prior_steps_and_fails_run(
    tmp_path: Path, trigger: str
) -> None:
    rb_log: list[str] = []
    app = _BarrierDriver(("app_service",), rollback_log=rb_log)
    dns = _BarrierDriver(
        ("pihole_dns",),
        rollback_log=rb_log,
        record_on_apply={DNS},
        fail_rollback={DNS},
        fail_apply={DNS: DriverError} if trigger == "error" else {},
        apply_entered={DNS: asyncio.Event()} if trigger == "cancel" else {},
        apply_gate={DNS: asyncio.Event()} if trigger == "cancel" else {},
    )
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((app, dns)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        await _stage(topo, "in-flight-rb-fail")
        req = await _prepare_apply_input(planner, "in-flight-rb-fail")

        async with rt.bus.subscribe() as events:
            if trigger == "error":
                with pytest.raises(ActionError, match=r"; rollback FAILED for pihole-1$"):
                    await planner.apply(req)
            else:
                task = asyncio.create_task(planner.apply(req))
                await dns.apply_entered[DNS].wait()
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
                audits = await _apply_audits(rt)
                assert len(audits) == 1 and audits[0][2] == "error:rollback_failed"

            assert rb_log == [APP]
            run = planner.state.recent_runs[-1]
            assert run.status == "failed"
            assert (run.rollback_reason or "").endswith("; rollback FAILED for pihole-1")
            assert _drain_events(events, "planner.rolled_back") == 0
    finally:
        await rt.stop()


@pytest.mark.parametrize("trigger", ["error", "cancel"])
async def test_opted_in_driver_without_held_record_skips_in_flight_rollback(tmp_path: Path, trigger: str) -> None:
    rb_log: list[str] = []
    app = _BarrierDriver(("app_service",), rollback_log=rb_log)
    dns = _BarrierDriver(
        ("pihole_dns",),
        rollback_log=rb_log,
        fail_apply={DNS: DriverError} if trigger == "error" else {},
        apply_entered={DNS: asyncio.Event()} if trigger == "cancel" else {},
        apply_gate={DNS: asyncio.Event()} if trigger == "cancel" else {},
    )
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((app, dns)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        await _stage(topo, "no-record")
        req = await _prepare_apply_input(planner, "no-record")

        if trigger == "error":
            with pytest.raises(ActionError, match="rolled back 1 prior step"):
                await planner.apply(req)
        else:
            task = asyncio.create_task(planner.apply(req))
            await dns.apply_entered[DNS].wait()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

        assert rb_log == [APP]
        assert planner.state.recent_runs[-1].status == "rolled_back"
    finally:
        await rt.stop()


@pytest.mark.parametrize(
    ("record", "skip_rb", "expected_status"),
    [(True, False, "rolled_back"), (True, True, "rolled_back"), (False, False, "failed")],
    ids=["rescued", "rescued-skipped", "unrecovered"],
)
async def test_opted_in_driver_recovery_error_and_skipped_in_flight_rollback(
    tmp_path: Path, record: bool, skip_rb: bool, expected_status: str
) -> None:
    rb_log: list[str] = []
    app = _BarrierDriver(("app_service",), rollback_log=rb_log)
    dns = _BarrierDriver(
        ("pihole_dns",),
        rollback_log=rb_log,
        record_on_apply={DNS} if record else set(),
        skip_rollback={DNS} if skip_rb else set(),
        fail_apply={DNS: DriverRecoveryError},
    )
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((app, dns)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        await _stage(topo, "recovery-err")

        with pytest.raises(ActionError) as raised:
            await _apply(planner, "recovery-err")

        run = planner.state.recent_runs[-1]
        assert run.status == expected_status
        if not record:
            assert raised.value.message.endswith("; failed step could not undo itself: pihole-1")
            assert rb_log == [APP]
        elif skip_rb:
            assert rb_log == [APP]
        else:
            assert rb_log == [DNS, APP]
    finally:
        await rt.stop()


async def test_cancelled_during_snapshot_does_not_roll_back_in_flight_even_with_stale_record(tmp_path: Path) -> None:
    rb_log: list[str] = []
    app = _BarrierDriver(("app_service",), rollback_log=rb_log)
    dns = _BarrierDriver(
        ("pihole_dns",),
        rollback_log=rb_log,
        held_steps={"update-pihole-1"},
        snapshot_entered={DNS: asyncio.Event()},
        snapshot_gate={DNS: asyncio.Event()},
    )
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((app, dns)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        await _stage(topo, "cancel-snap")
        req = await _prepare_apply_input(planner, "cancel-snap")

        task = asyncio.create_task(planner.apply(req))
        await dns.snapshot_entered[DNS].wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        assert rb_log == [APP]
        run = planner.state.recent_runs[-1]
        assert run.status == "rolled_back"
        assert any(o.step_id == "update-pihole-1" and o.detail == "cancelled during snapshot" for o in run.step_results)
    finally:
        await rt.stop()


@pytest.mark.parametrize("fail_prior_rb", [False, True], ids=["clean-prior", "failed-prior"])
async def test_cancelled_non_opted_in_driver_reports_state_unknown(tmp_path: Path, fail_prior_rb: bool) -> None:
    entered = asyncio.Event()
    gate = asyncio.Event()

    class _BlockingNonOptIn(_StubDriver):
        async def apply_step(
            self, step: PlanStep, before: TopologyGraph, after: TopologyGraph, ctx: DriverContext
        ) -> StepOutcome:
            if step.node_id == DNS:
                entered.set()
                await gate.wait()
            return await super().apply_step(step, before, after, ctx)

    app = _StubDriver("app_service")
    if fail_prior_rb:
        app.fail_rollback.add(APP)
    dns = _BlockingNonOptIn("pihole_dns")
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((app, dns)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        await _stage(topo, "non-opt-cancel")
        req = await _prepare_apply_input(planner, "non-opt-cancel")

        async with rt.bus.subscribe() as events:
            task = asyncio.create_task(planner.apply(req))
            await entered.wait()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

            assert dns.rolled_back == []
            run = planner.state.recent_runs[-1]
            assert run.status == "failed"
            expected_suffix = (
                "; rollback FAILED for forge-dashboard-app; state unknown after cancellation: pihole-1"
                if fail_prior_rb
                else "; state unknown after cancellation: pihole-1"
            )
            assert (run.rollback_reason or "").endswith(expected_suffix)
            assert _drain_events(events, "planner.rolled_back") == 0
            audits = await _apply_audits(rt)
            assert len(audits) == 1 and audits[0][2] == "error:rollback_failed"
    finally:
        await rt.stop()


@pytest.mark.parametrize("fail_rb", [False, True], ids=["clean-rb", "failed-rb"])
async def test_cancellation_during_step_failure_rollback_runs_rollback_once(tmp_path: Path, fail_rb: bool) -> None:
    rb_log: list[str] = []
    app = _BarrierDriver(
        ("app_service",),
        rollback_log=rb_log,
        fail_rollback={APP} if fail_rb else set(),
        rollback_entered={APP: asyncio.Event()},
        rollback_gate={APP: asyncio.Event()},
    )
    dns = _BarrierDriver(("pihole_dns",), rollback_log=rb_log, record_on_apply={DNS}, fail_apply={DNS: DriverError})
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((app, dns)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        await _stage(topo, "cancel-in-rb")
        req = await _prepare_apply_input(planner, "cancel-in-rb")

        task = asyncio.create_task(planner.apply(req))
        await app.rollback_entered[APP].wait()
        task.cancel()
        await asyncio.sleep(0)
        assert not task.done()
        app.rollback_gate[APP].set()
        with pytest.raises(asyncio.CancelledError):
            await task

        assert rb_log == ([DNS] if fail_rb else [DNS, APP])
        assert len(planner.state.recent_runs) == 1
        assert planner.state.recent_runs[-1].status == ("failed" if fail_rb else "rolled_back")
        assert planner.state.active_run is None
        audits = await _apply_audits(rt)
        assert len(audits) == 1 and audits[0][2] == ("error:rollback_failed" if fail_rb else "rolled_back")
    finally:
        await rt.stop()


async def test_apply_step_returning_failed_status_triggers_in_flight_rollback(tmp_path: Path) -> None:
    rb_log: list[str] = []
    app = _BarrierDriver(("app_service",), rollback_log=rb_log)
    dns = _BarrierDriver(("pihole_dns",), rollback_log=rb_log, record_on_apply={DNS}, return_failed={DNS})
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((app, dns)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        await _stage(topo, "return-failed")

        with pytest.raises(ActionError) as raised:
            await _apply(planner, "return-failed")

        assert raised.value.status == 502 and "returned fail on pihole-1" in raised.value.message
        assert rb_log == [DNS, APP]
        assert planner.state.recent_runs[-1].status == "rolled_back"
    finally:
        await rt.stop()


async def test_audit_failure_during_shutdown_cancellation_still_clears_state_and_propagates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rb_log: list[str] = []
    app = _BarrierDriver(
        ("app_service",),
        rollback_log=rb_log,
        record_on_apply={APP},
        apply_entered={APP: asyncio.Event()},
        apply_gate={APP: asyncio.Event()},
    )
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((app,)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        await _stage(topo, "audit-boom", dns=False)
        req = await _prepare_apply_input(planner, "audit-boom")

        async def broken_audit(*_args: Any, **_kwargs: Any) -> Any:
            raise RuntimeError("database closed")

        monkeypatch.setattr(rt.db, "record_audit", broken_audit)

        task = asyncio.create_task(planner.apply(req))
        await app.apply_entered[APP].wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        assert rb_log == [APP]
        assert planner.state.active_run is None
        assert planner.state.recent_runs[-1].status == "rolled_back"
    finally:
        await rt.stop()


def _monitoring_topology(*, second_prom: bool = False, host_role: str = "hub") -> TopologyGraph:
    gateway = FleetNode(
        id="gateway-1",
        label="Gateway",
        control_plane_role="hub",
        config=GatewayConfig(management_ip="192.0.2.1", lan_cidr="192.0.2.0/24"),
    )
    switch = FleetNode(
        id="switch-1",
        label="Switch",
        config=UniFiSwitchConfig(management_ip="192.0.2.2", controller_url="https://192.0.2.2:8443"),
    )
    host = FleetNode(
        id="host-a",
        label="Host A",
        lifecycle="live",
        control_plane_role="hub" if host_role == "hub" else "workload",
        config=LinuxHostConfig(hostname="host-a", management_ip="192.0.2.10", node_exporter=False),
    )
    prom1 = FleetNode(
        id="prom-1",
        label="Prom 1",
        lifecycle="live",
        control_plane_role="workload",
        config=PrometheusServerConfig(
            host_node_id="host-a",
            port=9090,
            compose_project="prom-1",
            config_dir="/srv/homelab-fleet/prom-1",
        ),
    )
    nodes = [gateway, switch, host, prom1]
    edges = [
        TopologyEdge(
            id="eth-gw",
            source_node="switch-1",
            source_socket="ports",
            target_node="gateway-1",
            target_socket="lan-uplink",
            data=EthernetEdgeData(switch_port=1),
        ),
        TopologyEdge(
            id="eth-a",
            source_node="switch-1",
            source_socket="ports",
            target_node="host-a",
            target_socket="nic",
            data=EthernetEdgeData(switch_port=2),
        ),
        TopologyEdge(
            id="edge-host-prom-1",
            source_node="host-a",
            source_socket="workloads",
            target_node="prom-1",
            target_socket="hosted-on",
            data=HostsWorkloadEdgeData(isolation="docker"),
        ),
    ]
    if second_prom:
        prom2 = FleetNode(
            id="prom-2",
            label="Prom 2",
            lifecycle="live",
            control_plane_role="workload",
            config=PrometheusServerConfig(
                host_node_id="host-a",
                port=9091,
                compose_project="prom-2",
                config_dir="/srv/homelab-fleet/prom-2",
            ),
        )
        nodes.append(prom2)
        edges.append(
            TopologyEdge(
                id="edge-host-prom-2",
                source_node="host-a",
                source_socket="workloads",
                target_node="prom-2",
                target_socket="hosted-on",
                data=HostsWorkloadEdgeData(isolation="docker"),
            )
        )
    return TopologyGraph(revision=1, nodes=nodes, edges=edges)


async def _stage_monitoring_edit(topo: TopologyService, draft_id: str, *, include_prom2: bool = False) -> None:
    await topo.create_draft(CreateDraftInput(draft_id=draft_id, title=draft_id))
    nodes = topo.committed.node_map()
    host = nodes["host-a"]
    assert isinstance(host.config, LinuxHostConfig)
    await topo.upsert_node(
        UpsertNodeInput(
            draft_id=draft_id,
            node=host.model_copy(update={"config": host.config.model_copy(update={"node_exporter": True})}),
        )
    )
    prom1 = nodes["prom-1"]
    assert isinstance(prom1.config, PrometheusServerConfig)
    await topo.upsert_node(
        UpsertNodeInput(
            draft_id=draft_id,
            node=prom1.model_copy(update={"config": prom1.config.model_copy(update={"retention_days": 30})}),
        )
    )
    if include_prom2:
        prom2 = nodes["prom-2"]
        assert isinstance(prom2.config, PrometheusServerConfig)
        await topo.upsert_node(
            UpsertNodeInput(
                draft_id=draft_id,
                node=prom2.model_copy(update={"config": prom2.config.model_copy(update={"retention_days": 45})}),
            )
        )


async def test_cancellation_during_monitoring_step_rolls_back_entire_run_including_spine(tmp_path: Path) -> None:
    rb_log: list[str] = []
    host_drv = _BarrierDriver(("linux_host",), rollback_log=rb_log)
    prom_drv = _BarrierDriver(
        ("prometheus_server",),
        rollback_log=rb_log,
        record_on_apply={"prom-1"},
        apply_entered={"prom-1": asyncio.Event()},
        apply_gate={"prom-1": asyncio.Event()},
    )
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((host_drv, prom_drv)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await topo.commit_direct(
            expected_revision=topo.committed.revision, next_graph=_monitoring_topology(), label="seed-mon"
        )
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        await _stage_monitoring_edit(topo, "cancel-mon")
        req = await _prepare_apply_input(planner, "cancel-mon")

        task = asyncio.create_task(planner.apply(req))
        await prom_drv.apply_entered["prom-1"].wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        assert rb_log == ["prom-1", "host-a"]
        assert planner.state.active_run is None
        assert planner.state.recent_runs[-1].status == "rolled_back"
    finally:
        await rt.stop()


@pytest.mark.parametrize("fail_mon_rb", [False, True], ids=["clean-mon-rb", "failed-mon-rb"])
async def test_cancellation_during_monitoring_rollback_rolls_back_spine_without_repeating_monitoring(
    tmp_path: Path, fail_mon_rb: bool
) -> None:
    rb_log: list[str] = []
    rb_attempts: list[str] = []
    host_drv = _BarrierDriver(("linux_host",), rollback_log=rb_log)

    class _CountingProm(_BarrierDriver):
        async def rollback_step(
            self, step: PlanStep, snapshot: ApplySnapshot, before: TopologyGraph, ctx: DriverContext
        ) -> StepOutcome:
            rb_attempts.append(snapshot.node_id)
            return await super().rollback_step(step, snapshot, before, ctx)

    prom_drv = _CountingProm(
        ("prometheus_server",),
        rollback_log=rb_log,
        fail_apply={"prom-2": DriverError},
        fail_rollback={"prom-1"} if fail_mon_rb else set(),
        rollback_entered={"prom-1": asyncio.Event()},
        rollback_gate={"prom-1": asyncio.Event()},
    )
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((host_drv, prom_drv)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await topo.commit_direct(
            expected_revision=topo.committed.revision,
            next_graph=_monitoring_topology(second_prom=True),
            label="seed-mon2",
        )
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        await _stage_monitoring_edit(topo, "cancel-mon-rb", include_prom2=True)
        req = await _prepare_apply_input(planner, "cancel-mon-rb")

        task = asyncio.create_task(planner.apply(req))
        await prom_drv.rollback_entered["prom-1"].wait()
        task.cancel()
        await asyncio.sleep(0)
        assert not task.done()
        prom_drv.rollback_gate["prom-1"].set()
        with pytest.raises(asyncio.CancelledError):
            await task

        assert rb_attempts == ["prom-1"]
        assert host_drv.rollback_log == ["host-a"] if fail_mon_rb else rb_log == ["prom-1", "host-a"]
        assert len(planner.state.recent_runs) == 1
        run = planner.state.recent_runs[-1]
        assert planner.state.active_run is None
        if fail_mon_rb:
            assert run.status == "failed"
            assert "rollback FAILED for prom-1" in (run.rollback_reason or "")
        else:
            assert run.status == "rolled_back"
        audits = await _apply_audits(rt)
        assert len(audits) == 1 and audits[0][2] == ("error:rollback_failed" if fail_mon_rb else "rolled_back")
    finally:
        await rt.stop()


@pytest.mark.parametrize(
    ("error_cls", "fail_in_flight_rb", "expected_status"),
    [
        (DriverError, False, "monitoring_rolled_back"),
        (DriverRecoveryError, False, "monitoring_rolled_back"),
        (DriverError, True, "failed"),
    ],
    ids=["clean", "rescued-recovery-error", "failed-in-flight-rb"],
)
async def test_opted_in_in_flight_monitoring_step_rollback_and_replan_semantics(
    tmp_path: Path, error_cls: type[DriverError], fail_in_flight_rb: bool, expected_status: str
) -> None:
    rb_log: list[str] = []
    host_drv = _BarrierDriver(("linux_host",), rollback_log=rb_log)
    prom_drv = _BarrierDriver(
        ("prometheus_server",),
        rollback_log=rb_log,
        record_on_apply={"prom-1"},
        fail_apply={"prom-1": error_cls},
        fail_rollback={"prom-1"} if fail_in_flight_rb else set(),
    )
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((host_drv, prom_drv)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await topo.commit_direct(
            expected_revision=topo.committed.revision, next_graph=_monitoring_topology(), label="seed-mon-if"
        )
        before_prom = topo.committed.node_map()["prom-1"]
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        await _stage_monitoring_edit(topo, "mon-in-flight")

        armed = await _apply(planner, "mon-in-flight")
        assert armed.status == "awaiting_dead_man_confirm" and armed.run_id is not None
        done = await planner.confirm_run(RunRef(run_id=armed.run_id))

        assert done.status == expected_status
        run = planner.state.recent_runs[-1]
        assert run.status == expected_status
        # A failed in-flight monitoring step is never committed at draft state so future plans retry it.
        assert topo.committed.node_map()["prom-1"] == before_prom
        assert prom_drv.rollback_attempts == ["prom-1"]
        assert rb_log == ([] if fail_in_flight_rb else ["prom-1"])
        if fail_in_flight_rb:
            assert "in-flight rollback FAILED for update-prom-1 (left out of the commit)" in (run.rollback_reason or "")
    finally:
        await rt.stop()


async def test_dead_man_rollback_after_failed_in_flight_monitoring_rollback_reports_rollback_failed(
    tmp_path: Path,
) -> None:
    rb_log: list[str] = []
    host_drv = _BarrierDriver(("linux_host",), rollback_log=rb_log)
    prom_drv = _BarrierDriver(
        ("prometheus_server",),
        rollback_log=rb_log,
        record_on_apply={"prom-1"},
        fail_apply={"prom-1": DriverError},
        fail_rollback={"prom-1"},
    )
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((host_drv, prom_drv)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await topo.commit_direct(
            expected_revision=topo.committed.revision, next_graph=_monitoring_topology(), label="seed-dm-mon"
        )
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        await _stage_monitoring_edit(topo, "dm-mon-if")

        armed = await _apply(planner, "dm-mon-if")
        assert armed.status == "awaiting_dead_man_confirm" and armed.run_id is not None

        with pytest.raises(ActionError) as raised:
            await planner.rollback_run(RunRef(run_id=armed.run_id))

        assert raised.value.status == 502
        assert "rollback FAILED for prom-1" in raised.value.message
        assert rb_log == ["host-a"]
        assert planner.state.recent_runs[-1].status == "failed"
    finally:
        await rt.stop()


async def test_monitoring_rollback_self_cancellation_does_not_mark_run_rolled_back(tmp_path: Path) -> None:
    rb_log: list[str] = []
    host_drv = _BarrierDriver(("linux_host",), rollback_log=rb_log)

    class _SelfCancellingProm(_BarrierDriver):
        async def rollback_step(
            self, step: PlanStep, snapshot: ApplySnapshot, before: TopologyGraph, ctx: DriverContext
        ) -> StepOutcome:
            if snapshot.node_id == "prom-1":
                raise asyncio.CancelledError
            return await super().rollback_step(step, snapshot, before, ctx)

    prom_drv = _SelfCancellingProm(("prometheus_server",), rollback_log=rb_log, fail_apply={"prom-2": DriverError})
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((host_drv, prom_drv)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await topo.commit_direct(
            expected_revision=topo.committed.revision,
            next_graph=_monitoring_topology(second_prom=True),
            label="seed-mon-self-cancel",
        )
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        await _stage_monitoring_edit(topo, "mon-self-cancel", include_prom2=True)
        req = await _prepare_apply_input(planner, "mon-self-cancel")

        async with rt.bus.subscribe() as events:
            with pytest.raises(asyncio.CancelledError):
                await planner.apply(req)

            assert rb_log == ["host-a"]
            run = planner.state.recent_runs[-1]
            assert run.status == "failed"
            assert "rollback FAILED for prom-1" in (run.rollback_reason or "")
            assert _drain_events(events, "planner.rolled_back") == 0
    finally:
        await rt.stop()


@pytest.mark.parametrize("trigger", ["error", "cancel"])
async def test_holds_rollback_raising_fails_closed_and_still_rolls_back_prior_steps(
    tmp_path: Path, trigger: str
) -> None:
    rb_log: list[str] = []

    class _BrokenHoldsDriver(_BarrierDriver):
        def holds_rollback(self, step: PlanStep) -> bool:
            raise RuntimeError("corrupt record table")

    app = _BarrierDriver(("app_service",), rollback_log=rb_log)
    dns = _BrokenHoldsDriver(
        ("pihole_dns",),
        rollback_log=rb_log,
        fail_apply={DNS: DriverError} if trigger == "error" else {},
        apply_entered={DNS: asyncio.Event()} if trigger == "cancel" else {},
        apply_gate={DNS: asyncio.Event()} if trigger == "cancel" else {},
    )
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((app, dns)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        await _stage(topo, "broken-holds")
        req = await _prepare_apply_input(planner, "broken-holds")

        if trigger == "error":
            with pytest.raises(ActionError, match=r"; failed step could not undo itself: pihole-1$"):
                await planner.apply(req)
        else:
            task = asyncio.create_task(planner.apply(req))
            await dns.apply_entered[DNS].wait()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert (planner.state.recent_runs[-1].rollback_reason or "").endswith(
                "; state unknown after cancellation: pihole-1"
            )

        assert rb_log == [APP]
        assert planner.state.active_run is None
        assert planner.state.recent_runs[-1].status == "failed"
    finally:
        await rt.stop()


async def test_cancellation_during_commit_completes_commit_without_rolling_back_live_drivers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rb_log: list[str] = []
    release_log: list[str] = []
    app = _BarrierDriver(("app_service",), rollback_log=rb_log, release_log=release_log)
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((app,)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        await _stage(topo, "cancel-commit", dns=False)
        req = await _prepare_apply_input(planner, "cancel-commit")
        before_rev = topo.committed.revision

        commit_entered = asyncio.Event()
        commit_gate = asyncio.Event()
        real_commit = topo.commit_draft

        async def gated_commit(*args: Any, **kwargs: Any) -> TopologyGraph:
            commit_entered.set()
            await commit_gate.wait()
            return await real_commit(*args, **kwargs)

        monkeypatch.setattr(topo, "commit_draft", gated_commit)

        async with rt.bus.subscribe() as events:
            task = asyncio.create_task(
                rt.invoke("planner", "apply", req.model_dump(mode="json"), actor="alice", channel="api")
            )
            await commit_entered.wait()
            task.cancel()
            await asyncio.sleep(0)
            assert not task.done()
            commit_gate.set()
            with pytest.raises(asyncio.CancelledError):
                await task

            assert topo.committed.revision == before_rev + 1
            assert rb_log == []
            assert release_log == [APP]
            assert planner.state.applied_count == 1
            assert planner.state.last_plan is None
            assert planner.state.active_run is None
            assert planner.state.recent_runs[-1].status == "completed"
            assert _drain_events(events, "planner.applied") == 1
            audits = await _apply_audits(rt)
            assert len(audits) == 1 and audits[0][:3] == ("alice", "api", "ok")
    finally:
        await rt.stop()


@pytest.mark.parametrize("fail_rb", [False, True], ids=["clean-rb", "failed-rb"])
async def test_cancellation_during_commit_conflict_runs_compensating_rollback_and_audits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail_rb: bool
) -> None:
    rb_log: list[str] = []
    app = _BarrierDriver(
        ("app_service",),
        rollback_log=rb_log,
        fail_rollback={APP} if fail_rb else set(),
        rollback_entered={APP: asyncio.Event()},
        rollback_gate={APP: asyncio.Event()},
    )
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((app,)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        await _stage(topo, "cancel-409", dns=False)
        req = await _prepare_apply_input(planner, "cancel-409")
        monkeypatch.setattr(topo, "commit_draft", _conflict)

        async with rt.bus.subscribe() as events:
            task = asyncio.create_task(planner.apply(req))
            await app.rollback_entered[APP].wait()
            task.cancel()
            await asyncio.sleep(0)
            assert not task.done()
            app.rollback_gate[APP].set()
            with pytest.raises(asyncio.CancelledError):
                await task

            assert rb_log == ([] if fail_rb else [APP])
            assert planner.state.active_run is None
            run = planner.state.recent_runs[-1]
            assert run.status == ("failed" if fail_rb else "rolled_back")
            assert _drain_events(events, "planner.rolled_back") == (0 if fail_rb else 1)
            audits = await _apply_audits(rt)
            assert len(audits) == 1 and audits[0][2] == ("error:rollback_failed" if fail_rb else "rolled_back")
    finally:
        await rt.stop()


async def test_cancellation_during_release_rollbacks_finishes_all_releases_and_records_committed_run(
    tmp_path: Path,
) -> None:
    release_log: list[str] = []
    host_drv = _BarrierDriver(
        ("linux_host",),
        release_log=release_log,
        release_entered={"host-a": asyncio.Event()},
        release_gate={"host-a": asyncio.Event()},
    )
    prom_drv = _BarrierDriver(("prometheus_server",), release_log=release_log)
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((host_drv, prom_drv)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        non_hub = _monitoring_topology(host_role="workload")
        await topo.commit_direct(expected_revision=topo.committed.revision, next_graph=non_hub, label="seed-rel")
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        await _stage_monitoring_edit(topo, "cancel-release")
        req = await _prepare_apply_input(planner, "cancel-release")

        async with rt.bus.subscribe() as events:
            task = asyncio.create_task(
                rt.invoke("planner", "apply", req.model_dump(mode="json"), actor="op", channel="api")
            )
            await host_drv.release_entered["host-a"].wait()
            task.cancel()
            await asyncio.sleep(0)
            assert not task.done()
            host_drv.release_gate["host-a"].set()
            with pytest.raises(asyncio.CancelledError):
                await task

            assert release_log == ["host-a", "prom-1"]
            assert planner.state.applied_count == 1
            assert planner.state.last_plan is None
            assert planner.state.active_run is None
            assert planner.state.recent_runs[-1].status == "completed"
            assert _drain_events(events, "planner.applied") == 1
            audits = await _apply_audits(rt)
            assert len(audits) == 1 and audits[0][:3] == ("op", "api", "ok")
    finally:
        await rt.stop()


async def test_normal_live_apply_through_runtime_invoke_writes_single_ok_audit(tmp_path: Path) -> None:
    app = _BarrierDriver(("app_service",))
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((app,)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        await _stage(topo, "normal-apply", dns=False)
        req = await _prepare_apply_input(planner, "normal-apply")

        result = await rt.invoke("planner", "apply", req.model_dump(mode="json"), actor="op", channel="api")
        assert isinstance(result, ApplyResult) and result.status == "completed"
        audits = await _apply_audits(rt)
        assert len(audits) == 1 and audits[0][:3] == ("op", "api", "ok")
    finally:
        await rt.stop()


async def test_cancellation_while_commit_draft_fails_with_conflict_runs_compensating_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rb_log: list[str] = []
    app = _BarrierDriver(("app_service",), rollback_log=rb_log)
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((app,)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        await _stage(topo, "cancel-during-409", dns=False)
        req = await _prepare_apply_input(planner, "cancel-during-409")

        entered = asyncio.Event()
        gate = asyncio.Event()

        async def gated_conflict(*_args: Any, **_kwargs: Any) -> TopologyGraph:
            entered.set()
            await gate.wait()
            raise ActionError("simulated revision conflict", status=409)

        monkeypatch.setattr(topo, "commit_draft", gated_conflict)

        task = asyncio.create_task(planner.apply(req))
        await entered.wait()
        task.cancel()
        await asyncio.sleep(0)
        assert not task.done()
        gate.set()
        with pytest.raises(asyncio.CancelledError):
            await task

        assert rb_log == [APP]
        assert planner.state.active_run is None
        run = planner.state.recent_runs[-1]
        assert run.status == "rolled_back"
        assert run.rollback_reason == "commit conflict: simulated revision conflict"
        audits = await _apply_audits(rt)
        assert len(audits) == 1 and audits[0][2] == "rolled_back"
    finally:
        await rt.stop()


async def test_non_exception_base_exception_in_apply_step_is_not_converted_to_action_error(tmp_path: Path) -> None:
    class _FatalSignal(BaseException):
        pass

    rb_log: list[str] = []

    class _FatalDriver(_BarrierDriver):
        async def apply_step(
            self, step: PlanStep, before: TopologyGraph, after: TopologyGraph, ctx: DriverContext
        ) -> StepOutcome:
            self.held_steps.add(step.step_id)
            raise _FatalSignal("fatal interrupt")

    app = _FatalDriver(("app_service",), rollback_log=rb_log)
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((app,)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        await _stage(topo, "fatal-sig", dns=False)

        with pytest.raises(_FatalSignal, match="fatal interrupt"):
            await _apply(planner, "fatal-sig")

        assert rb_log == [APP]
        assert planner.state.active_run is None
        assert planner.state.recent_runs[-1].status == "rolled_back"
        audits = await _apply_audits(rt)
        assert len(audits) == 1 and audits[0][2] == "rolled_back"
    finally:
        await rt.stop()


# ---------------------------------------------------------------------------
# Issue #28: confirm_run database/non-ActionError rollback and cancellation shielding
# ---------------------------------------------------------------------------


class _ConfirmFatalSignal(BaseException):
    pass


@contextlib.asynccontextmanager
async def _gated_task[T](operation: Coroutine[Any, Any, T], *gates: asyncio.Event) -> AsyncIterator[asyncio.Task[T]]:
    task = asyncio.create_task(operation)
    try:
        yield task
    finally:
        for gate in gates:
            gate.set()
        await asyncio.gather(task, return_exceptions=True)


async def _action_audits(rt: Runtime, action: str) -> list[tuple[str, str, str, str]]:
    return [
        (entry.actor, entry.channel, entry.outcome, entry.summary)
        for entry in await rt.db.list_audit()
        if entry.action == action
    ]


@contextlib.asynccontextmanager
async def _armed_confirm_env(
    tmp_path: Path,
    draft_id: str,
    *,
    app: _BarrierDriver,
    dns: _BarrierDriver,
) -> AsyncIterator[tuple[Runtime, TopologyService, PlannerService, str, asyncio.Task[None]]]:
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((app, dns)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        await _stage(topo, draft_id)
        armed = await _apply(planner, draft_id)
        assert armed.status == "awaiting_dead_man_confirm" and armed.run_id is not None
        pending = planner._pending_dead_man
        assert pending is not None and pending.timer_task is not None
        yield rt, topo, planner, armed.run_id, pending.timer_task
    finally:
        await rt.stop()


@pytest.mark.parametrize(
    ("inject_at", "error", "expected_reason_fragment", "secret_fragment"),
    [
        (
            "db",
            sqlite3.OperationalError("database is locked (Bearer secret-db-token-999)"),
            "database is locked",
            "secret-db-token-999",
        ),
        ("topo", OSError("No space left on device"), "No space left on device", None),
        ("topo", _ConfirmFatalSignal("fatal confirm interrupt"), "fatal confirm interrupt", None),
    ],
    ids=["sqlite-operational-error", "os-error", "base-exception"],
)
async def test_confirm_run_non_action_error_rolls_back_disarms_and_reraises(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    inject_at: str,
    error: BaseException,
    expected_reason_fragment: str,
    secret_fragment: str | None,
) -> None:
    rb_attempts: list[str] = []
    rb_log: list[str] = []
    release_log: list[str] = []
    app = _BarrierDriver(("app_service",), rollback_attempts=rb_attempts, rollback_log=rb_log, release_log=release_log)
    dns = _BarrierDriver(("pihole_dns",), rollback_attempts=rb_attempts, rollback_log=rb_log, release_log=release_log)
    async with _armed_confirm_env(tmp_path, "confirm-db-err", app=app, dns=dns) as (
        rt,
        topo,
        planner,
        run_id,
        timer_task,
    ):
        before_rev = topo.committed.revision

        async def _boom(*_args: Any, **_kwargs: Any) -> Any:
            raise error

        async with rt.bus.subscribe() as events:
            with monkeypatch.context() as mp:
                if inject_at == "db":
                    mp.setattr(rt.db, "commit_topology_atomic", _boom)
                else:
                    mp.setattr(topo, "commit_draft", _boom)
                with pytest.raises(type(error)) as raised:
                    await planner.confirm_run(RunRef(run_id=run_id))

            assert raised.value is error
            assert rb_attempts == [DNS, APP]
            assert rb_log == [DNS, APP]
            assert release_log == []
            assert planner._pending_dead_man is None
            assert planner.state.active_run is None
            assert timer_task.done()

            run = planner.state.recent_runs[-1]
            assert run.run_id == run_id
            assert run.status == "rolled_back"
            assert run.finished_at is not None
            assert run.rollback_reason is not None
            assert run.rollback_reason.startswith("commit failed during confirmation: ")
            assert expected_reason_fragment in run.rollback_reason

            rolled_back_events: list[EventEnvelope] = []
            while not events.empty():
                ev = events.get_nowait()
                if ev.type == "planner.rolled_back":
                    rolled_back_events.append(ev)
            assert len(rolled_back_events) == 1

            audits = await _action_audits(rt, "planner.rollback-run")
            assert len(audits) == 1 and audits[0][:3] == ("dead-man-daemon", "system", "rolled_back")
            if secret_fragment is not None:
                assert secret_fragment not in run.rollback_reason
                assert secret_fragment not in str(rolled_back_events[0].data)
                assert secret_fragment not in audits[0][3]

            committed_row = await rt.db.kv_get("topology", "committed")
            assert isinstance(committed_row, dict) and committed_row["revision"] == before_rev
            assert await rt.db.kv_get("drafts", "confirm-db-err") is not None

            with pytest.raises(ActionError) as missing:
                await planner.confirm_run(RunRef(run_id=run_id))
            assert missing.value.status == 404

            # Armed state is truly cleared: a follow-up apply is not blocked with 409.
            follow_up = await _apply(planner, "confirm-db-err")
            assert follow_up.status == "awaiting_dead_man_confirm"


@pytest.mark.parametrize("break_audit", [False, True], ids=["healthy-audit", "broken-audit"])
async def test_confirm_run_db_error_with_partial_rollback_failure_and_broken_audit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    break_audit: bool,
) -> None:
    rb_attempts: list[str] = []
    rb_log: list[str] = []
    release_log: list[str] = []
    app = _BarrierDriver(("app_service",), rollback_attempts=rb_attempts, rollback_log=rb_log, release_log=release_log)
    dns = _BarrierDriver(
        ("pihole_dns",),
        rollback_attempts=rb_attempts,
        rollback_log=rb_log,
        release_log=release_log,
        fail_rollback={DNS},
    )
    async with _armed_confirm_env(tmp_path, "confirm-partial-rb", app=app, dns=dns) as (
        rt,
        topo,
        planner,
        run_id,
        timer_task,
    ):
        before_rev = topo.committed.revision
        db_error = sqlite3.OperationalError("database is locked")

        async def _fail_commit(*_args: Any, **_kwargs: Any) -> Any:
            raise db_error

        async def _fail_audit(*_args: Any, **_kwargs: Any) -> Any:
            raise sqlite3.OperationalError("audit table locked")

        monkeypatch.setattr(rt.db, "commit_topology_atomic", _fail_commit)
        if break_audit:
            monkeypatch.setattr(rt.db, "record_audit", _fail_audit)

        async with rt.bus.subscribe() as events:
            with pytest.raises(sqlite3.OperationalError) as raised:
                await rt.invoke("planner", "confirm-run", {"run_id": run_id})

            assert raised.value is db_error
            assert topo.committed.revision == before_rev
            assert rb_attempts == [DNS, APP]
            assert rb_log == [APP]
            assert release_log == []
            assert planner._pending_dead_man is None
            assert planner.state.active_run is None
            assert timer_task.done()

            run = planner.state.recent_runs[-1]
            assert run.run_id == run_id
            assert run.status == "failed"
            assert run.rollback_reason == (
                "commit failed during confirmation: database is locked; compensating rollback FAILED for pihole-1"
            )
            assert _drain_events(events, "planner.rolled_back") == 0

            if not break_audit:
                audits = await _action_audits(rt, "planner.rollback-run")
                assert len(audits) == 1 and audits[0][:3] == ("dead-man-daemon", "system", "error:rollback_failed")
                assert "compensating rollback FAILED for pihole-1" in audits[0][3]


@pytest.mark.parametrize(
    ("mode", "fail_dns_rb"),
    [("raw", False), ("raw", True), ("anyio", False)],
    ids=["raw-clean", "raw-failed-rb", "anyio-clean"],
)
async def test_confirm_run_cancellation_during_rollback_completes_undo_and_records_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    fail_dns_rb: bool,
) -> None:
    rb_attempts: list[str] = []
    rb_log: list[str] = []
    release_log: list[str] = []
    timeline: list[str] = []
    dns_entered = asyncio.Event()
    dns_gate = asyncio.Event()
    app = _BarrierDriver(
        ("app_service",),
        rollback_attempts=rb_attempts,
        rollback_log=rb_log,
        release_log=release_log,
        timeline=timeline,
    )
    dns = _BarrierDriver(
        ("pihole_dns",),
        rollback_attempts=rb_attempts,
        rollback_log=rb_log,
        release_log=release_log,
        fail_rollback={DNS} if fail_dns_rb else set(),
        rollback_entered={DNS: dns_entered},
        rollback_gate={DNS: dns_gate},
        timeline=timeline,
    )
    async with _armed_confirm_env(tmp_path, "confirm-cancel-rb", app=app, dns=dns) as (
        rt,
        topo,
        planner,
        run_id,
        timer_task,
    ):

        async def _db_boom(*_args: Any, **_kwargs: Any) -> Any:
            raise sqlite3.OperationalError("database is locked")

        monkeypatch.setattr(topo, "commit_draft", _db_boom)
        real_record_audit = rt.record_audit

        async def _tracked_audit(*args: Any, **kwargs: Any) -> Any:
            result = await real_record_audit(*args, **kwargs)
            timeline.append("audit")
            return result

        monkeypatch.setattr(rt, "record_audit", _tracked_audit)

        scope = anyio.CancelScope()

        async def _confirm() -> None:
            with scope:
                await planner.confirm_run(RunRef(run_id=run_id))

        async with rt.bus.subscribe() as events:
            async with _gated_task(_confirm(), dns_gate) as task:
                task.add_done_callback(lambda _t: timeline.append("outer_done"))
                await asyncio.wait_for(dns_entered.wait(), timeout=5)
                if mode == "raw":
                    for _ in range(2):
                        task.cancel()
                        await asyncio.sleep(0)
                        assert not task.done()
                    dns_gate.set()
                    with pytest.raises(asyncio.CancelledError):
                        await asyncio.wait_for(asyncio.shield(task), timeout=5)
                else:
                    scope.cancel()
                    await asyncio.sleep(0)
                    assert not task.done()
                    dns_gate.set()
                    await asyncio.wait_for(asyncio.shield(task), timeout=5)
                    assert scope.cancelled_caught

            assert rb_attempts == [DNS, APP]
            assert rb_log == ([APP] if fail_dns_rb else [DNS, APP])
            assert release_log == []
            assert planner._pending_dead_man is None
            assert planner.state.active_run is None
            assert timer_task.done()

            run = planner.state.recent_runs[-1]
            assert run.run_id == run_id
            assert run.status == ("failed" if fail_dns_rb else "rolled_back")
            assert [(step.node_id, step.status) for step in run.step_results[-2:]] == [
                (DNS, "failed" if fail_dns_rb else "rolled_back"),
                (APP, "rolled_back"),
            ]
            assert _drain_events(events, "planner.rolled_back") == (0 if fail_dns_rb else 1)
            audits = await _action_audits(rt, "planner.rollback-run")
            assert len(audits) == 1 and audits[0][2] == ("error:rollback_failed" if fail_dns_rb else "rolled_back")
            assert timeline == [*(f"rb:{node_id}" for node_id in rb_log), "audit", "outer_done"]


@pytest.mark.parametrize(
    "phase",
    ["commit-succeeds", "commit-db-error", "release-rollbacks"],
)
async def test_confirm_run_cancellation_during_commit_and_release_preserves_consistency(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    phase: str,
) -> None:
    rb_attempts: list[str] = []
    rb_log: list[str] = []
    release_log: list[str] = []
    release_entered = asyncio.Event()
    release_gate = asyncio.Event()
    app = _BarrierDriver(
        ("app_service",),
        rollback_attempts=rb_attempts,
        rollback_log=rb_log,
        release_log=release_log,
        release_entered={APP: release_entered} if phase == "release-rollbacks" else {},
        release_gate={APP: release_gate} if phase == "release-rollbacks" else {},
    )
    dns = _BarrierDriver(("pihole_dns",), rollback_attempts=rb_attempts, rollback_log=rb_log, release_log=release_log)
    async with _armed_confirm_env(tmp_path, f"confirm-cancel-{phase}", app=app, dns=dns) as (
        rt,
        topo,
        planner,
        run_id,
        timer_task,
    ):
        before_rev = topo.committed.revision
        commit_entered = asyncio.Event()
        commit_gate = asyncio.Event()
        real_commit = topo.commit_draft

        if phase in {"commit-succeeds", "commit-db-error"}:

            async def _gated_commit(*args: Any, **kwargs: Any) -> TopologyGraph:
                commit_entered.set()
                await commit_gate.wait()
                if phase == "commit-db-error":
                    raise sqlite3.OperationalError("database is locked")
                return await real_commit(*args, **kwargs)

            monkeypatch.setattr(topo, "commit_draft", _gated_commit)

        async with rt.bus.subscribe() as events:
            confirmation = rt.invoke("planner", "confirm-run", {"run_id": run_id}, actor="alice", channel="api")
            async with _gated_task(confirmation, commit_gate, release_gate) as task:
                gate_entered = release_entered if phase == "release-rollbacks" else commit_entered
                gate_open = release_gate if phase == "release-rollbacks" else commit_gate
                await asyncio.wait_for(gate_entered.wait(), timeout=5)
                task.cancel()
                await asyncio.sleep(0)
                assert not task.done()
                gate_open.set()
                with pytest.raises(asyncio.CancelledError):
                    await asyncio.wait_for(asyncio.shield(task), timeout=5)

            assert planner._pending_dead_man is None
            assert planner.state.active_run is None
            assert timer_task.done()
            run = planner.state.recent_runs[-1]
            assert run.run_id == run_id

            if phase == "commit-db-error":
                assert topo.committed.revision == before_rev
                assert rb_attempts == [DNS, APP]
                assert rb_log == [DNS, APP]
                assert release_log == []
                assert run.status == "rolled_back"
                assert _drain_events(events, "planner.rolled_back") == 1
                assert len(await _action_audits(rt, "planner.rollback-run")) == 1
                assert await _action_audits(rt, "planner.confirm-run") == []
            else:
                assert topo.committed.revision == before_rev + 1
                assert rb_attempts == []
                assert release_log == [APP, DNS]
                assert planner.state.applied_count == 1
                assert planner.state.last_plan is None
                assert run.status == "completed"
                assert run.dead_man_confirmed_at is not None
                assert _drain_events(events, "planner.applied") == 1
                confirm_audits = await _action_audits(rt, "planner.confirm-run")
                assert len(confirm_audits) == 1 and confirm_audits[0][:3] == ("alice", "api", "ok")


async def test_confirm_run_pre_cancelled_anyio_scope_keeps_dead_man_armed(tmp_path: Path) -> None:
    rb_attempts: list[str] = []
    release_log: list[str] = []
    app = _BarrierDriver(("app_service",), rollback_attempts=rb_attempts, release_log=release_log)
    dns = _BarrierDriver(("pihole_dns",), rollback_attempts=rb_attempts, release_log=release_log)
    async with _armed_confirm_env(tmp_path, "confirm-pre-cancel", app=app, dns=dns) as (
        rt,
        topo,
        planner,
        run_id,
        timer_task,
    ):
        before_rev = topo.committed.revision
        with anyio.CancelScope() as scope:
            scope.cancel()
            await planner.confirm_run(RunRef(run_id=run_id))

        assert scope.cancelled_caught is True
        assert planner._pending_dead_man is not None
        assert not timer_task.done()
        assert rb_attempts == []
        assert topo.committed.revision == before_rev

        # A subsequent uncancelled confirm through Runtime.invoke commits cleanly with one ok audit.
        confirmed = await rt.invoke("planner", "confirm-run", {"run_id": run_id}, actor="op", channel="api")
        assert isinstance(confirmed, ApplyResult) and confirmed.status == "completed"
        assert topo.committed.revision == before_rev + 1
        assert planner._pending_dead_man is None
        assert timer_task.done()
        confirm_audits = await _action_audits(rt, "planner.confirm-run")
        assert len(confirm_audits) == 1 and confirm_audits[0][:3] == ("op", "api", "ok")


async def test_confirm_run_post_commit_base_exception_in_release_still_clears_armed_run(tmp_path: Path) -> None:
    rb_attempts: list[str] = []

    class _ReleaseAbortDriver(_BarrierDriver):
        async def release_rollback(self, step: PlanStep, _ctx: DriverContext) -> None:
            raise _ConfirmFatalSignal(f"release interrupted on {step.node_id}")

    app = _ReleaseAbortDriver(("app_service",), rollback_attempts=rb_attempts)
    dns = _BarrierDriver(("pihole_dns",), rollback_attempts=rb_attempts)
    async with _armed_confirm_env(tmp_path, "confirm-release-base-exc", app=app, dns=dns) as (
        _rt,
        topo,
        planner,
        run_id,
        timer_task,
    ):
        before_rev = topo.committed.revision
        with pytest.raises(_ConfirmFatalSignal, match="release interrupted"):
            await planner.confirm_run(RunRef(run_id=run_id))

        assert topo.committed.revision == before_rev + 1
        assert rb_attempts == []
        assert planner._pending_dead_man is None
        assert planner.state.active_run is None
        assert planner.state.applied_count == 1
        assert timer_task.done()
        run = planner.state.recent_runs[-1]
        assert run.run_id == run_id and run.status == "completed" and run.dead_man_confirmed_at is not None


async def test_confirm_run_listener_error_keeps_committed_live_changes(tmp_path: Path) -> None:
    rb_attempts: list[str] = []
    release_log: list[str] = []
    app = _BarrierDriver(("app_service",), rollback_attempts=rb_attempts, release_log=release_log)
    dns = _BarrierDriver(("pihole_dns",), rollback_attempts=rb_attempts, release_log=release_log)
    draft_id = "confirm-listener-error"
    async with _armed_confirm_env(tmp_path, draft_id, app=app, dns=dns) as (rt, topo, planner, run_id, timer_task):
        expected_revision = topo.committed.revision + 1
        notification_error = OSError("listener failed after commit")

        def _fail_new_revision(graph: TopologyGraph) -> None:
            if graph.revision == expected_revision:
                raise notification_error

        topo.listen(_fail_new_revision)
        with pytest.raises(OSError) as raised:
            await planner.confirm_run(RunRef(run_id=run_id))

        assert raised.value is notification_error
        committed_row = await rt.db.kv_get("topology", "committed")
        assert isinstance(committed_row, dict) and committed_row["revision"] == expected_revision
        assert await rt.db.kv_get("drafts", draft_id) is None
        assert rb_attempts == []
        assert release_log == [APP, DNS]
        assert planner._pending_dead_man is None and planner.state.active_run is None
        assert timer_task.done()
        run = planner.state.recent_runs[-1]
        assert run.run_id == run_id and run.status == "completed" and run.dead_man_confirmed_at is not None


@pytest.mark.parametrize("fail_dns", [False, True], ids=["rolled-back", "failed-rollback"])
async def test_runtime_stop_rolls_back_armed_run_and_persists_audit(live: _Live, fail_dns: bool) -> None:
    if fail_dns:
        live.dns.fail_rollback.add(DNS)
    draft_id = "shutdown-armed"
    run_id = await _arm(live, draft_id)
    before, drafts, *_ = await live.rt.db.read_planning_snapshot()
    pending = live.planner._pending_dead_man
    assert pending is not None and pending.timer_task is not None

    await live.rt.stop()

    assert live.app.rolled_back == [APP]
    assert live.dns.rolled_back == ([] if fail_dns else [DNS])
    assert pending.timer_task.done()
    assert live.planner._pending_dead_man is None
    assert live.planner.state.active_run is None
    (run,) = live.planner.state.recent_runs
    assert run.run_id == run_id
    assert run.finished_at is not None
    assert run.status == ("failed" if fail_dns else "rolled_back")
    assert [(step.node_id, step.status) for step in run.step_results[-2:]] == [
        (DNS, "failed" if fail_dns else "rolled_back"),
        (APP, "rolled_back"),
    ]
    reason = "planner service stopped before dead-man confirmation"
    if fail_dns:
        reason += f"; rollback FAILED for {DNS}"
    assert run.rollback_reason == reason
    assert live.drain_rolled_back_events() == (0 if fail_dns else 1)

    reopened = Runtime(live.rt.paths)
    await reopened.open()
    try:
        ((actor, channel, outcome, summary),) = await _action_audits(reopened, "planner.rollback-run")
        assert (actor, channel, outcome) == (
            "dead-man-daemon",
            "system",
            "error:rollback_failed" if fail_dns else "rolled_back",
        )
        assert run_id in summary and reason in summary
        committed, remaining_drafts, *_ = await reopened.db.read_planning_snapshot()
        assert committed == before
        assert remaining_drafts[draft_id] == drafts[draft_id]
    finally:
        await reopened.stop()


@pytest.mark.parametrize("stop_runtime", [False, True], ids=["planner", "runtime"])
async def test_cancelled_stop_waits_for_apply_then_records_rollback(
    tmp_path: Path, stop_runtime: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    apply_entered, apply_gate = asyncio.Event(), asyncio.Event()
    rollback_entered, rollback_gate = asyncio.Event(), asyncio.Event()
    audit_entered, audit_gate = asyncio.Event(), asyncio.Event()
    audit_finished = asyncio.Event()
    rollback_attempts: list[str] = []
    app = _BarrierDriver(("app_service",), rollback_attempts=rollback_attempts)
    dns = _BarrierDriver(
        ("pihole_dns",),
        apply_entered={DNS: apply_entered},
        apply_gate={DNS: apply_gate},
        rollback_entered={DNS: rollback_entered},
        rollback_gate={DNS: rollback_gate},
        rollback_attempts=rollback_attempts,
    )
    rt = build_runtime(DataPaths(tmp_path / "data"), driver_registry=LiveDriverRegistry((app, dns)))
    await rt.start()
    try:
        topo, planner = rt.services["topology"], rt.services["planner"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        draft_id = "stop-during-apply"
        await _stage(topo, draft_id)
        record_audit = rt.record_audit

        async def gated_audit(**kwargs: str) -> AuditEntry | None:
            if kwargs["action"] != "planner.rollback-run":
                return await record_audit(**kwargs)
            audit_entered.set()
            await audit_gate.wait()
            entry = await record_audit(**kwargs)
            audit_finished.set()
            return entry

        async def stop_and_check_audit() -> None:
            stop = rt.stop if stop_runtime else planner.stop
            try:
                await stop()
            finally:
                assert audit_finished.is_set()

        monkeypatch.setattr(rt, "record_audit", gated_audit)
        async with _gated_task(_apply(planner, draft_id), apply_gate) as applying:
            await asyncio.wait_for(apply_entered.wait(), timeout=5)
            assert planner._pending_dead_man is None
            async with _gated_task(stop_and_check_audit(), apply_gate, rollback_gate, audit_gate) as stopping:
                await asyncio.sleep(0)
                stopping.cancel()
                await asyncio.sleep(0)
                assert not stopping.done()
                apply_gate.set()
                armed = await asyncio.wait_for(applying, timeout=5)
                assert armed.status == "awaiting_dead_man_confirm"
                await asyncio.wait_for(rollback_entered.wait(), timeout=5)

                stopping.cancel()
                await asyncio.sleep(0)
                assert not stopping.done()
                rollback_gate.set()
                await asyncio.wait_for(audit_entered.wait(), timeout=5)
                assert not stopping.done()
                audit_gate.set()
                with pytest.raises(asyncio.CancelledError):
                    await asyncio.wait_for(stopping, timeout=5)

        assert rollback_attempts == [DNS, APP]
        assert planner._pending_dead_man is None
        assert planner.state.active_run is None
        (run,) = planner.state.recent_runs
        assert run.run_id == armed.run_id and run.status == "rolled_back"
    finally:
        await rt.stop()

    reopened = Runtime(rt.paths)
    await reopened.open()
    try:
        ((_, channel, outcome, summary),) = await _action_audits(reopened, "planner.rollback-run")
        assert channel == "system" and outcome == "rolled_back"
        assert run.run_id in summary
    finally:
        await reopened.stop()


async def test_one_shot_cli_refuses_live_dead_man_apply_before_mutation(
    live: _Live, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from homelab_fleet.cli import _run_apply

    draft_id = "cli-dead-man"
    await _stage(live.topo, draft_id)
    request = await _prepare_apply_input(live.planner, draft_id)
    registry = LiveDriverRegistry((live.app, live.dns))
    monkeypatch.setattr("homelab_fleet.cli.build_runtime", lambda paths: build_runtime(paths, driver_registry=registry))

    exit_code = await _run_apply(draft_id, request.approval_token, request.expected_topology_hash, live.rt.paths.root)

    output = capsys.readouterr()
    assert exit_code == 1 and not output.out
    assert "requires dead-man confirmation" in output.err and "WebUI" in output.err
    assert live.app.applied == live.dns.applied == []
    armed = await live.rt.invoke(
        "planner", "apply", request.model_dump(mode="json"), actor="operator", channel="api", tier="full_operator"
    )
    assert isinstance(armed, ApplyResult) and armed.status == "awaiting_dead_man_confirm"
