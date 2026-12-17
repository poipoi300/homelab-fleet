"""Event-driven tests for `Runtime.stop()` cancellation preservation and bounded resource cleanup."""

from __future__ import annotations

import asyncio
import contextlib
import gc
import logging
from pathlib import Path
from typing import Any, override

import anyio
import pytest
from pydantic import BaseModel

from homelab_fleet.core.paths import DataPaths
from homelab_fleet.core.runtime import Runtime
from homelab_fleet.core.service import Service


class _EmptyConfig(BaseModel):
    pass


class _EmptyState(BaseModel):
    pass


class _StubService(Service[_EmptyConfig, _EmptyState]):
    Config = _EmptyConfig
    State = _EmptyState

    def __init__(
        self,
        runtime: Runtime,
        events: list[str],
        *,
        fail_with: Exception | None = None,
        assert_not_cancelling: bool = False,
        entered_stop: asyncio.Event | None = None,
        release_stop: asyncio.Event | None = None,
    ) -> None:
        self._events = events
        self._fail_with = fail_with
        self._assert_not_cancelling = assert_not_cancelling
        self._entered_stop = entered_stop
        self._release_stop = release_stop
        super().__init__(runtime)

    @override
    async def stop(self) -> None:
        if self._assert_not_cancelling:
            current = asyncio.current_task()
            assert current is not None
            if current.cancelling() > 0:
                raise asyncio.CancelledError("service saw stale cancelling count")
        if self._entered_stop is not None:
            self._entered_stop.set()
        if self._release_stop is not None:
            await self._release_stop.wait()
        self._events.append(f"service:{self.id}")
        if self._fail_with is not None:
            raise self._fail_with


def _make_stub_service(
    runtime: Runtime,
    service_id: str,
    events: list[str],
    **kwargs: Any,
) -> _StubService:
    class _NamedStubService(_StubService):
        id = service_id
        title = service_id

    return _NamedStubService(runtime, events, **kwargs)


class _StubDatabase:
    def __init__(
        self,
        name: str,
        events: list[str],
        *,
        fail_with: Exception | None = None,
        entered_close: asyncio.Event | None = None,
        release_close: asyncio.Event | None = None,
    ) -> None:
        self._name = name
        self._events = events
        self._fail_with = fail_with
        self._entered_close = entered_close
        self._release_close = release_close
        self.close_calls = 0

    async def close(self) -> None:
        self.close_calls += 1
        if self._entered_close is not None:
            self._entered_close.set()
        if self._release_close is not None:
            await self._release_close.wait()
        self._events.append(f"db:{self._name}")
        if self._fail_with is not None:
            raise self._fail_with


def _make_runtime(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    service_specs: list[tuple[str, dict[str, Any]]] | None = None,
    metrics_db_kwargs: dict[str, Any] | None = None,
    db_kwargs: dict[str, Any] | None = None,
) -> tuple[Runtime, list[str], _StubDatabase, _StubDatabase]:
    events: list[str] = []
    rt = Runtime(DataPaths(tmp_path / "unused"))
    specs = service_specs if service_specs is not None else [("first", {}), ("second", {})]
    rt.register(_make_stub_service(rt, svc_id, events, **kwargs) for svc_id, kwargs in specs)
    metrics_db = _StubDatabase("metrics", events, **(metrics_db_kwargs or {}))
    db = _StubDatabase("main", events, **(db_kwargs or {}))
    monkeypatch.setattr(rt, "_metrics_db", metrics_db)
    monkeypatch.setattr(rt, "_db", db)
    return rt, events, metrics_db, db


def _assert_released(
    rt: Runtime,
    events: list[str],
    metrics_db: _StubDatabase,
    db: _StubDatabase,
    *,
    expected_events: list[str] | None = None,
) -> None:
    assert rt._watch_task is None
    assert rt._metrics_db is None
    assert rt._db is None
    assert metrics_db.close_calls == 1
    assert db.close_calls == 1
    assert events == (
        expected_events if expected_events is not None else ["service:second", "service:first", "db:metrics", "db:main"]
    )


async def _attach_finally_watcher(
    rt: Runtime,
) -> tuple[asyncio.Task[None], asyncio.Event, asyncio.Event]:
    started = asyncio.Event()
    entered_finally = asyncio.Event()
    release_watcher = asyncio.Event()

    async def _watcher() -> None:
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            entered_finally.set()
            await release_watcher.wait()

    watch_task = asyncio.create_task(_watcher())
    rt._watch_task = watch_task
    await started.wait()
    return watch_task, entered_finally, release_watcher


async def test_normal_stop_tolerates_watcher_cancellation_and_releases_resources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rt, events, metrics_db, db = _make_runtime(tmp_path, monkeypatch)
    watch_task, entered_finally, release_watcher = await _attach_finally_watcher(rt)

    stop_task = asyncio.create_task(rt.stop())
    await entered_finally.wait()
    release_watcher.set()
    await stop_task

    assert stop_task.cancelled() is False
    assert stop_task.cancelling() == 0
    assert watch_task.done() is True
    assert watch_task.cancelled() is True
    _assert_released(rt, events, metrics_db, db)

    await rt.stop()
    assert metrics_db.close_calls == 1
    assert db.close_calls == 1


async def test_caller_cancelled_stop_preserves_cancellation_and_releases_resources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rt, events, metrics_db, db = _make_runtime(tmp_path, monkeypatch)
    watch_task, entered_finally, release_watcher = await _attach_finally_watcher(rt)

    stop_task = asyncio.create_task(rt.stop())
    await entered_finally.wait()
    stop_task.cancel("caller shutdown timeout")
    release_watcher.set()

    with pytest.raises(asyncio.CancelledError, match="caller shutdown timeout"):
        await stop_task

    assert stop_task.cancelled() is True
    assert watch_task.done() is True
    _assert_released(rt, events, metrics_db, db)

    await rt.stop()
    assert metrics_db.close_calls == 1
    assert db.close_calls == 1


async def test_caller_cancelled_stop_preserves_cancellation_when_watcher_returns_none(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mirror `_watch_db_loop`'s `except CancelledError: return` path when the caller cancels `stop()`."""
    rt, events, metrics_db, db = _make_runtime(tmp_path, monkeypatch)
    started = asyncio.Event()
    entered_handler = asyncio.Event()
    release_watcher = asyncio.Event()

    async def _returning_watcher() -> None:
        started.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            entered_handler.set()
            try:
                await release_watcher.wait()
            except asyncio.CancelledError:
                return
            return

    watch_task = asyncio.create_task(_returning_watcher())
    rt._watch_task = watch_task
    await started.wait()

    stop_task = asyncio.create_task(rt.stop())
    await entered_handler.wait()
    stop_task.cancel("cancel returning watcher")
    release_watcher.set()

    with pytest.raises(asyncio.CancelledError, match="cancel returning watcher"):
        await stop_task

    assert stop_task.cancelled() is True
    assert watch_task.done() is True
    assert watch_task.cancelled() is False
    assert watch_task.result() is None
    _assert_released(rt, events, metrics_db, db)

    await rt.stop()
    assert metrics_db.close_calls == 1
    assert db.close_calls == 1


async def test_caller_cancelled_stop_breaks_blocked_watcher_without_releasing_event(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Caller cancellation still forwards to the watcher so a blocked `finally:` does not stall shutdown."""
    rt, events, metrics_db, db = _make_runtime(tmp_path, monkeypatch)
    watch_task, entered_finally, release_watcher = await _attach_finally_watcher(rt)

    stop_task = asyncio.create_task(rt.stop())
    try:
        await entered_finally.wait()
        stop_task.cancel()
        done, _pending = await asyncio.wait({stop_task}, timeout=5.0)
        assert stop_task in done, "caller cancellation must not be blocked behind an unreleased watcher"
        with pytest.raises(asyncio.CancelledError):
            stop_task.result()
        assert watch_task.done() is True
    finally:
        release_watcher.set()
        if not watch_task.done():
            watch_task.cancel()
            await asyncio.wait({watch_task})

    assert stop_task.cancelled() is True
    _assert_released(rt, events, metrics_db, db)


@pytest.mark.parametrize("watcher_already_done", [False, True])
async def test_precancelled_caller_before_stop_preserves_cancellation_and_cleans_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, watcher_already_done: bool
) -> None:
    rt, events, metrics_db, db = _make_runtime(tmp_path, monkeypatch)
    if watcher_already_done:

        async def _already_done() -> None:
            return

        watch_task: asyncio.Task[None] = asyncio.create_task(_already_done())
        await watch_task
    else:
        started = asyncio.Event()

        async def _waiting_watcher() -> None:
            started.set()
            await asyncio.Event().wait()

        watch_task = asyncio.create_task(_waiting_watcher())
        await started.wait()
    rt._watch_task = watch_task

    async def _run_precancelled_stop() -> None:
        current = asyncio.current_task()
        assert current is not None
        current.cancel("pre-cancelled")
        await rt.stop()

    task = asyncio.create_task(_run_precancelled_stop())
    try:
        with pytest.raises(asyncio.CancelledError, match="pre-cancelled"):
            await task
        assert watch_task.done() is True
    finally:
        if not watch_task.done():
            watch_task.cancel()
            await asyncio.wait({watch_task})

    assert task.cancelled() is True
    _assert_released(rt, events, metrics_db, db)


@pytest.mark.parametrize("cancel_again_during_stop", [False, True])
async def test_stop_inside_cancelled_finally_handles_inherited_vs_new_cancellation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cancel_again_during_stop: bool
) -> None:
    rt, events, metrics_db, db = _make_runtime(tmp_path, monkeypatch)
    _watch_task, entered_finally, release_watcher = await _attach_finally_watcher(rt)
    worker_started = asyncio.Event()
    post_stop_ran = False

    async def _worker() -> None:
        nonlocal post_stop_ran
        worker_started.set()
        try:
            await asyncio.Event().wait()
        finally:
            await rt.stop()
            post_stop_ran = True

    worker = asyncio.create_task(_worker())
    await worker_started.wait()
    worker.cancel("outer cancel")
    await entered_finally.wait()
    if cancel_again_during_stop:
        worker.cancel("second cancel during stop")
    release_watcher.set()

    expected_msg = "second cancel during stop" if cancel_again_during_stop else "outer cancel"
    with pytest.raises(asyncio.CancelledError, match=expected_msg):
        await worker

    assert worker.cancelled() is True
    assert post_stop_ran is (not cancel_again_during_stop)
    _assert_released(rt, events, metrics_db, db)


async def test_repeated_cancels_during_stubborn_watcher_and_shielded_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    svc_entered = asyncio.Event()
    svc_release = asyncio.Event()
    db_entered = asyncio.Event()
    db_release = asyncio.Event()
    rt, events, metrics_db, db = _make_runtime(
        tmp_path,
        monkeypatch,
        service_specs=[
            ("first", {}),
            ("second", {"entered_stop": svc_entered, "release_stop": svc_release}),
        ],
        metrics_db_kwargs={"entered_close": db_entered, "release_close": db_release},
    )

    watcher_started = asyncio.Event()
    first_forwarded = asyncio.Event()
    second_forwarded = asyncio.Event()

    async def _stubborn_watcher() -> None:
        watcher_started.set()
        try:
            await asyncio.Event().wait()
        finally:
            # Absorb the first forwarded cancel so a second caller cancel exercises the inner retry loop.
            first_forwarded.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                second_forwarded.set()
                await asyncio.Event().wait()

    watch_task = asyncio.create_task(_stubborn_watcher())
    rt._watch_task = watch_task
    await watcher_started.wait()

    stop_task = asyncio.create_task(rt.stop())
    await first_forwarded.wait()
    stop_task.cancel("first caller cancel")
    await second_forwarded.wait()
    stop_task.cancel("second caller cancel")

    await svc_entered.wait()
    stop_task.cancel("cancel during service stop")
    svc_release.set()

    await db_entered.wait()
    stop_task.cancel("cancel during db close")
    db_release.set()

    with pytest.raises(asyncio.CancelledError, match="cancel during db close"):
        await stop_task

    assert stop_task.cancelled() is True
    assert watch_task.done() is True
    _assert_released(rt, events, metrics_db, db)


async def test_anyio_cancel_scope_preserves_cancellation_without_busy_spin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rt, events, metrics_db, db = _make_runtime(tmp_path, monkeypatch)
    watcher_started = asyncio.Event()
    entered_teardown = asyncio.Event()
    cancel_deliveries = 0

    async def _multi_tick_watcher() -> None:
        nonlocal cancel_deliveries
        watcher_started.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancel_deliveries += 1
            entered_teardown.set()
            for _ in range(5):
                try:
                    await asyncio.sleep(0)
                except asyncio.CancelledError:
                    cancel_deliveries += 1
            return

    watch_task = asyncio.create_task(_multi_tick_watcher())
    rt._watch_task = watch_task
    await watcher_started.wait()

    with anyio.CancelScope() as scope:
        async with anyio.create_task_group() as tg:

            async def _canceller() -> None:
                await entered_teardown.wait()
                scope.cancel()

            tg.start_soon(rt.stop)
            tg.start_soon(_canceller)

    current = asyncio.current_task()
    assert current is not None
    assert scope.cancelled_caught is True
    assert current.cancelling() == 0
    assert cancel_deliveries == 2
    assert watch_task.done() is True
    _assert_released(rt, events, metrics_db, db)


async def test_shielded_cleanup_isolates_cancelling_services_and_survives_service_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    rt, events, metrics_db, db = _make_runtime(
        tmp_path,
        monkeypatch,
        service_specs=[
            ("early", {}),
            ("failing", {"fail_with": RuntimeError("service stop failed")}),
            ("sampler", {"assert_not_cancelling": True}),
        ],
    )
    _watch_task, entered_finally, release_watcher = await _attach_finally_watcher(rt)

    stop_task = asyncio.create_task(rt.stop())
    await entered_finally.wait()
    stop_task.cancel("cancel before service cleanup")
    release_watcher.set()

    with caplog.at_level(logging.ERROR, logger="homelab_fleet"), pytest.raises(asyncio.CancelledError):
        await stop_task

    assert stop_task.cancelled() is True
    assert "service failing failed to stop" in caplog.text
    _assert_released(
        rt,
        events,
        metrics_db,
        db,
        expected_events=["service:sampler", "service:failing", "service:early", "db:metrics", "db:main"],
    )


@pytest.mark.parametrize("cancel_caller", [False, True])
async def test_watcher_exception_propagates_normally_and_yields_to_caller_cancellation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cancel_caller: bool
) -> None:
    loop = asyncio.get_running_loop()
    loop_errors: list[dict[str, Any]] = []
    previous_handler = loop.get_exception_handler()
    loop.set_exception_handler(lambda _loop, ctx: loop_errors.append(ctx))

    rt, events, metrics_db, db = _make_runtime(tmp_path, monkeypatch)
    started = asyncio.Event()
    entered_finally = asyncio.Event()
    release_watcher = asyncio.Event()

    async def _exploding_watcher() -> None:
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            entered_finally.set()
            with contextlib.suppress(asyncio.CancelledError):
                await release_watcher.wait()
            raise RuntimeError("watcher exploded")

    try:
        watch_task = asyncio.create_task(_exploding_watcher())
        rt._watch_task = watch_task
        await started.wait()

        stop_task = asyncio.create_task(rt.stop())
        await entered_finally.wait()
        if cancel_caller:
            stop_task.cancel("caller beats watcher error")
        release_watcher.set()

        if cancel_caller:
            with pytest.raises(asyncio.CancelledError, match="caller beats watcher error"):
                await stop_task
            assert stop_task.cancelled() is True
        else:
            with pytest.raises(RuntimeError, match="watcher exploded"):
                await stop_task

        _assert_released(rt, events, metrics_db, db)

        del watch_task, stop_task
        gc.collect()
        await asyncio.sleep(0)
        assert loop_errors == []
    finally:
        loop.set_exception_handler(previous_handler)


@pytest.mark.parametrize("cancel_mode", ["none", "raw", "anyio"])
async def test_db_close_error_propagates_normally_and_logs_under_cancellation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    cancel_mode: str,
) -> None:
    loop = asyncio.get_running_loop()
    loop_errors: list[dict[str, Any]] = []
    previous_handler = loop.get_exception_handler()
    loop.set_exception_handler(lambda _loop, ctx: loop_errors.append(ctx))

    rt, events, metrics_db, db = _make_runtime(
        tmp_path,
        monkeypatch,
        metrics_db_kwargs={"fail_with": OSError("metrics close boom")},
    )
    _watch_task, entered_finally, release_watcher = await _attach_finally_watcher(rt)

    try:
        with caplog.at_level(logging.ERROR, logger="homelab_fleet"):
            if cancel_mode == "anyio":
                with anyio.CancelScope() as scope:
                    async with anyio.create_task_group() as tg:

                        async def _canceller() -> None:
                            await entered_finally.wait()
                            scope.cancel()
                            release_watcher.set()

                        tg.start_soon(rt.stop)
                        tg.start_soon(_canceller)
                assert scope.cancelled_caught is True
                assert "cleanup failed while propagating shutdown cancellation" in caplog.text
                assert "metrics close boom" in caplog.text
            else:
                stop_task = asyncio.create_task(rt.stop())
                await entered_finally.wait()
                if cancel_mode == "raw":
                    stop_task.cancel("caller beats db close error")
                release_watcher.set()
                if cancel_mode == "raw":
                    with pytest.raises(asyncio.CancelledError, match="caller beats db close error"):
                        await stop_task
                    assert stop_task.cancelled() is True
                    assert "cleanup failed while propagating shutdown cancellation" in caplog.text
                    assert "metrics close boom" in caplog.text
                else:
                    with pytest.raises(OSError, match="metrics close boom"):
                        await stop_task
                del stop_task

        _assert_released(rt, events, metrics_db, db)

        await rt.stop()
        assert metrics_db.close_calls == 1
        assert db.close_calls == 1

        gc.collect()
        await asyncio.sleep(0)
        assert loop_errors == []
    finally:
        loop.set_exception_handler(previous_handler)
