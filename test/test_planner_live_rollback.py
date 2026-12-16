"""Live-apply rollback in PlannerService: a run whose undo left a node changed is `failed` and names the node."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from homelab_fleet.core.events import EventEnvelope
from homelab_fleet.core.paths import DataPaths
from homelab_fleet.core.runtime import Runtime
from homelab_fleet.core.service import ActionError
from homelab_fleet.domain.planner import PlanStep
from homelab_fleet.domain.topology import AppServiceConfig, FleetNode, NodeKind, PiholeDnsConfig, TopologyGraph
from homelab_fleet.drivers.protocol import (
    ApplySnapshot,
    DriverContext,
    DriverError,
    DriverRecoveryError,
    LiveDriverRegistry,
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
