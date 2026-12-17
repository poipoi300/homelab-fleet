"""Tests for `homelab_fleet.core.cancellation.run_shielded` under asyncio and AnyIO cancel scopes."""

from __future__ import annotations

import asyncio
import gc
from typing import Any

import anyio
import pytest

from homelab_fleet.core.cancellation import run_shielded


async def test_run_shielded_returns_value_and_propagates_errors_without_cancellation() -> None:
    async def ok() -> str:
        await asyncio.sleep(0)
        return "done"

    async def boom() -> None:
        await asyncio.sleep(0)
        raise ValueError("inner failure")

    assert await run_shielded(ok()) == "done"
    with pytest.raises(ValueError, match="inner failure"):
        await run_shielded(boom())


async def test_run_shielded_survives_multiple_raw_cancels_before_outer_task_completes() -> None:
    entered = asyncio.Event()
    gate = asyncio.Event()
    timeline: list[str] = []

    async def work() -> str:
        entered.set()
        await gate.wait()
        await asyncio.sleep(0)
        timeline.append("work_done")
        return "ok"

    outer = asyncio.create_task(run_shielded(work()))
    outer.add_done_callback(lambda _t: timeline.append("outer_done"))

    await entered.wait()
    for _ in range(3):
        outer.cancel()
        await asyncio.sleep(0)
        # Every repeated cancellation must be absorbed until `work()` finishes.
        assert not outer.done()

    gate.set()
    with pytest.raises(asyncio.CancelledError):
        await outer

    assert timeline == ["work_done", "outer_done"]


async def test_run_shielded_does_not_busy_spin_under_anyio_cancel_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    wait_calls = 0
    real_wait = asyncio.wait

    async def counting_wait(*args: Any, **kwargs: Any) -> Any:
        nonlocal wait_calls
        wait_calls += 1
        return await real_wait(*args, **kwargs)

    monkeypatch.setattr(asyncio, "wait", counting_wait)

    entered = asyncio.Event()
    gate = asyncio.Event()
    completed = False

    async def work() -> None:
        nonlocal completed
        entered.set()
        await gate.wait()
        completed = True

    async def releaser() -> None:
        await entered.wait()
        for _ in range(6):
            await asyncio.sleep(0)
        gate.set()

    rel = asyncio.create_task(releaser())
    async with anyio.create_task_group() as tg:
        tg.start_soon(run_shielded, work())
        await entered.wait()
        tg.cancel_scope.cancel()
    await rel

    assert completed is True
    assert wait_calls == 1


async def test_run_shielded_completes_inside_pre_cancelled_anyio_scope() -> None:
    completed = False

    async def work() -> None:
        nonlocal completed
        await asyncio.sleep(0)
        completed = True

    with anyio.CancelScope() as scope:
        scope.cancel()
        await run_shielded(work())

    assert scope.cancelled_caught is True
    assert completed is True


@pytest.mark.parametrize("mode", ["raw", "anyio"])
async def test_run_shielded_cancellation_takes_precedence_over_inner_exception(mode: str) -> None:
    loop = asyncio.get_running_loop()
    loop_errors: list[dict[str, Any]] = []
    previous_handler = loop.get_exception_handler()
    loop.set_exception_handler(lambda _loop, ctx: loop_errors.append(ctx))

    entered = asyncio.Event()
    gate = asyncio.Event()
    raised = False

    async def failing_work() -> None:
        nonlocal raised
        entered.set()
        await gate.wait()
        raised = True
        raise ValueError("inner boom")

    try:
        if mode == "raw":
            outer = asyncio.create_task(run_shielded(failing_work()))
            await entered.wait()
            outer.cancel()
            await asyncio.sleep(0)
            gate.set()
            with pytest.raises(asyncio.CancelledError):
                await outer
        else:
            with anyio.CancelScope() as scope:
                scope.cancel()
                gate.set()
                await run_shielded(failing_work())
            assert scope.cancelled_caught is True

        assert raised is True
        gc.collect()
        await asyncio.sleep(0)
        assert loop_errors == []
    finally:
        loop.set_exception_handler(previous_handler)


async def test_run_shielded_propagates_inner_self_cancellation() -> None:
    async def self_cancel() -> None:
        await asyncio.sleep(0)
        raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        await run_shielded(self_cancel())
