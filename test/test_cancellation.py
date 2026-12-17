"""An interrupted statement, cancelled or failed, leaves SQLite clean and current, and `Runtime.stop()` finishes
even when a background loop swallows or converts its cancellation."""

from __future__ import annotations

import asyncio
import sqlite3
import threading
from collections.abc import Callable, Coroutine
from pathlib import Path
from typing import Any

import aiosqlite
import pytest

from homelab_fleet.core.db import Database
from homelab_fleet.core.paths import DataPaths
from homelab_fleet.server import build_runtime
from homelab_fleet.services.inventory import InventoryService
from homelab_fleet.services.topology import CreateDraftInput, TopologyService


def _cancel_caller_on(mp: pytest.MonkeyPatch, connection: aiosqlite.Connection, statement: str) -> None:
    """Cancel the awaiting task as `statement` is queued, the way `Task.cancel()` reaches a pending aiosqlite call.

    aiosqlite still runs the queued statement on its worker thread; only the awaiting coroutine sees the cancellation.
    """
    original = connection.execute
    fired = False

    def execute(sql: str, *args: Any, **kwargs: Any) -> Any:
        nonlocal fired
        if sql == statement and not fired:
            fired = True
            task = asyncio.current_task()
            assert task is not None
            task.cancel()
        return original(sql, *args, **kwargs)

    mp.setattr(connection, "execute", execute)


def _cancel_caller_at_the_next_statement(mp: pytest.MonkeyPatch, connection: aiosqlite.Connection) -> threading.Event:
    """Cancel the task that queues the next SQL statement on `connection`; the returned event is set once it ran.

    This wraps aiosqlite's private `_execute`, the queue every call goes through (opening a cursor, running a
    statement, fetching, closing), because nothing public tells when the worker thread has run a call whose caller
    was already cancelled. Only a statement's call carries its SQL as the first argument.
    """
    original: Callable[..., Any] = connection._execute  # aiosqlite leaves it unannotated
    ran = threading.Event()
    fired = False

    def queue(function: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        nonlocal fired
        if fired or not (args and isinstance(args[0], str)):
            return original(function, *args, **kwargs)
        fired = True

        def run(*args: Any, **kwargs: Any) -> Any:
            try:
                return function(*args, **kwargs)
            finally:
                ran.set()

        task = asyncio.current_task()
        assert task is not None
        task.cancel()
        return original(run, *args, **kwargs)

    mp.setattr(connection, "_execute", queue)
    return ran


@pytest.mark.parametrize("read", ["kv_get", "kv_all", "data_version"])
async def test_a_cancelled_read_does_not_pin_a_stale_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, read: str
) -> None:
    path = tmp_path / "fleet.sqlite"
    db = await Database.open(path)
    other_process = await Database.open(path)
    reads: dict[str, Callable[[], Coroutine[Any, Any, object]]] = {
        "kv_get": lambda: db.kv_get("ns", "key"),
        "kv_all": lambda: db.kv_all("ns"),
        "data_version": db.data_version,
    }
    try:
        await db.kv_put("ns", "key", 1)
        before = await reads[read]()
        with monkeypatch.context() as mp:
            ran = _cancel_caller_at_the_next_statement(
                mp, db._connection if read == "data_version" else db._read_connection
            )
            # Keep the task: like any task whose result nobody retrieved, it keeps the cancelled read's frames alive.
            cancelled_read = asyncio.create_task(reads[read]())
            await asyncio.wait({cancelled_read})
            assert cancelled_read.cancelled()
            assert await asyncio.to_thread(ran.wait, 10)

        await other_process.kv_put("ns", "key", 2)
        assert await reads[read]() != before
        assert cancelled_read.done()
    finally:
        await other_process.close()
        await db.close()


async def test_a_read_that_fails_on_a_row_does_not_pin_a_stale_snapshot(tmp_path: Path) -> None:
    path = tmp_path / "fleet.sqlite"
    db = await Database.open(path)
    other_process = await Database.open(path)
    try:
        await db.kv_put("ns", "key", 1)
        await db.execute(
            "INSERT INTO kv (namespace, key, value, updated_at) VALUES ('ns', 'undecodable', CAST(X'FF' AS TEXT), 0)"
        )
        # Keep the error, as a task does until someone retrieves it: its traceback must not keep the query open.
        with pytest.raises(sqlite3.OperationalError, match="decode") as failed:
            await db.kv_all("ns")

        await other_process.kv_put("ns", "key", 2)
        assert await db.kv_get("ns", "key") == 2
        assert failed.value.__traceback__ is not None
    finally:
        await other_process.close()
        await db.close()


@pytest.mark.parametrize("statement", ["BEGIN", "COMMIT"])
async def test_cancelled_planning_snapshot_propagates_and_leaves_reader_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, statement: str
) -> None:
    db = await Database.open(tmp_path / "fleet.sqlite")
    try:
        await db.kv_put("topology", "committed", {"revision": 1})
        with monkeypatch.context() as mp:
            _cancel_caller_on(mp, db._read_connection, statement)
            snapshot = asyncio.create_task(db.read_planning_snapshot())
            with pytest.raises(asyncio.CancelledError):
                await snapshot

        await db.kv_put("topology", "committed", {"revision": 2})
        committed, _drafts, _profiles, _mixins, _version = await db.read_planning_snapshot()
        assert committed == {"revision": 2}
        assert not db._read_connection.in_transaction
    finally:
        await db.close()


@pytest.mark.parametrize("statement", ["BEGIN IMMEDIATE", "COMMIT"])
async def test_cancelled_write_transaction_propagates_and_releases_the_writer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, statement: str
) -> None:
    path = tmp_path / "fleet.sqlite"
    db = await Database.open(path)
    other_process = await Database.open(path)
    try:
        with monkeypatch.context() as mp:
            _cancel_caller_on(mp, db._connection, statement)
            write = asyncio.create_task(
                db.execute_many(
                    "INSERT INTO kv (namespace, key, value, updated_at) VALUES (?, ?, ?, ?)",
                    [("cancel", "row", '"written"', 1.0)],
                )
            )
            with pytest.raises(asyncio.CancelledError):
                await write

        # One round trip on the writer runs everything still queued behind the cancelled statement.
        await db.data_version()
        assert not db._connection.in_transaction
        await other_process.kv_put("cancel", "other-process", "still writable")
        # A cancelled COMMIT still ran on aiosqlite's worker thread; a cancelled BEGIN never got to write.
        assert await db.kv_get("cancel", "row") == ("written" if statement == "COMMIT" else None)
    finally:
        await other_process.close()
        await db.close()


async def test_begin_that_fails_on_a_locked_database_keeps_its_own_error(tmp_path: Path) -> None:
    path = tmp_path / "fleet.sqlite"
    db = await Database.open(path)
    other_process = await aiosqlite.connect(path, isolation_level=None)
    try:
        await db._connection.execute("PRAGMA busy_timeout=0")
        await other_process.execute("BEGIN IMMEDIATE")
        with pytest.raises(sqlite3.OperationalError, match="database is locked"):
            await db.execute_many(
                "INSERT INTO kv (namespace, key, value, updated_at) VALUES ('a', 'b', '1', 1.0)", [()]
            )
        await other_process.rollback()

        assert not db._connection.in_transaction
        await db.kv_put("after", "lock", "released")
        assert await db.kv_get("after", "lock") == "released"
    finally:
        await other_process.close()
        await db.close()


async def test_a_failed_rollback_is_noted_on_the_original_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = await Database.open(tmp_path / "fleet.sqlite")
    try:
        rollback = db._connection.rollback

        async def failing_rollback() -> None:
            raise sqlite3.OperationalError("disk I/O error")

        with monkeypatch.context() as mp:
            mp.setattr(db._connection, "rollback", failing_rollback)
            with pytest.raises(sqlite3.IntegrityError) as caught:
                await db.execute_many(
                    "INSERT INTO kv (namespace, key, value, updated_at) VALUES (?, ?, ?, ?)",
                    [("dup", "row", "1", 1.0), ("dup", "row", "2", 1.0)],
                )
        assert caught.value.__notes__ == [
            "rolling back after IntegrityError also failed: OperationalError('disk I/O error')"
        ]
        await rollback()
    finally:
        await db.close()


async def test_runtime_stop_during_watcher_snapshot_commit_finishes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression for #7: `stop()` cancelling the watcher while it awaits the snapshot COMMIT used to hang forever."""
    paths = DataPaths(tmp_path / "shared")
    rt = build_runtime(paths)
    other = build_runtime(paths)
    await rt.start()
    await other.start()
    stopping: asyncio.Task[None] | None = None
    stop_started = asyncio.Event()
    try:
        reader = rt.db._read_connection
        original = reader.execute

        def execute(sql: str, *args: Any, **kwargs: Any) -> Any:
            nonlocal stopping
            if sql == "COMMIT" and stopping is None and asyncio.current_task() is rt._watch_task:
                stopping = asyncio.create_task(rt.stop())
                stop_started.set()
            return original(sql, *args, **kwargs)

        monkeypatch.setattr(reader, "execute", execute)
        other_topology = other.services["topology"]
        assert isinstance(other_topology, TopologyService)
        await other_topology.create_draft(CreateDraftInput(draft_id="external", title="External"))

        await asyncio.wait_for(stop_started.wait(), timeout=10)
        assert stopping is not None
        done, _pending = await asyncio.wait({stopping}, timeout=10)
        assert stopping in done, "Runtime.stop() must finish when it cancels the watcher mid-COMMIT"
        stopping.result()
    finally:
        await other.stop()
        if stopping is None:
            await rt.stop()


async def test_runtime_stop_finishes_when_a_reload_turns_cancellation_into_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = DataPaths(tmp_path / "shared")
    rt = build_runtime(paths)
    other = build_runtime(paths)
    await rt.start()
    await other.start()
    stopping: asyncio.Task[None] | None = None
    try:
        topology = rt.services["topology"]
        other_topology = other.services["topology"]
        assert isinstance(topology, TopologyService)
        assert isinstance(other_topology, TopologyService)
        reloading = asyncio.Event()
        converted = False

        async def _reload_that_fails_when_cancelled() -> None:
            # Convert only the first cancellation, so a regression fails the assertion below instead of also
            # hanging the event loop teardown that cancels the watcher again.
            nonlocal converted
            if converted:
                return
            reloading.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                converted = True
                raise RuntimeError("cleanup failed while cancelling") from None

        monkeypatch.setattr(topology, "reload_from_db", _reload_that_fails_when_cancelled)
        await other_topology.create_draft(CreateDraftInput(draft_id="external", title="External"))
        await asyncio.wait_for(reloading.wait(), timeout=10)

        stopping = asyncio.create_task(rt.stop())
        done, _pending = await asyncio.wait({stopping}, timeout=10)
        assert stopping in done, "Runtime.stop() must finish even when a reload converts its cancellation"
        stopping.result()
    finally:
        await other.stop()
        if stopping is None:
            await rt.stop()


async def test_runtime_stop_finishes_when_a_sample_turns_cancellation_into_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rt = build_runtime(DataPaths(tmp_path / "sampler"), enable_background_sampler=True)
    inventory = rt.services["inventory"]
    assert isinstance(inventory, InventoryService)
    sampling = asyncio.Event()
    converted = False

    async def _sample_that_fails_when_cancelled() -> None:
        nonlocal converted
        if converted:
            return
        sampling.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            converted = True
            raise RuntimeError("cleanup failed while cancelling") from None

    monkeypatch.setattr(inventory, "_sample_once", _sample_that_fails_when_cancelled)
    # Skip the 10 s minimum poll interval; the sampler rereads it every tick.
    inventory.config = inventory.config.model_copy(update={"poll_interval_s": 0})
    await rt.start()
    stopping: asyncio.Task[None] | None = None
    try:
        await asyncio.wait_for(sampling.wait(), timeout=10)
        stopping = asyncio.create_task(rt.stop())
        done, _pending = await asyncio.wait({stopping}, timeout=10)
        assert stopping in done, "Runtime.stop() must finish even when a sample converts its cancellation"
        stopping.result()
    finally:
        if stopping is None:
            await rt.stop()
