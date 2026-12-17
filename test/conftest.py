"""Hermetic pytest fixtures, plus a per-phase timeout that turns a hung test into a fast failure with stack dumps."""

from __future__ import annotations

import asyncio
import faulthandler
import gc
import os
import signal
import sys
from collections.abc import Generator
from types import FrameType, SimpleNamespace

import psutil
import pytest

_STUB_LISTEN_CONNS = (SimpleNamespace(status=psutil.CONN_LISTEN, laddr=SimpleNamespace(port=22)),)

# A dump written to fd 2 during a test lands in pytest's capture file, which is lost when the run exits early.
_REAL_STDERR = pytest.StashKey[int]()
# On POSIX the SIGALRM handler reports first; faulthandler only steps in if Python code cannot run at all. pytest's
# own `faulthandler_timeout` must stay unset: it shares faulthandler's one timer, so the two would cancel each other.
_FAULTHANDLER_GRACE_S = 15.0
# Objects that step an async generator or wrap `anext(..., default)`; they expose no attributes, so the task report
# follows their first GC referent (the wrapped awaitable or async generator).
_ASYNC_GENERATOR_STEPS = frozenset({"anext_awaitable", "async_generator_asend", "async_generator_athrow"})


@pytest.fixture(autouse=True)
def _isolate_host_listening_ports(monkeypatch: pytest.MonkeyPatch) -> None:
    """Return a deterministic stub listener (port 22) so live host services (e.g. :8000) never leak into tests."""
    monkeypatch.setattr(psutil, "net_connections", lambda kind="inet": list(_STUB_LISTEN_CONNS))


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addini(
        "phase_timeout",
        "Seconds a test's setup, call or teardown may run before the run stops with asyncio and thread stacks "
        "(0 disables it, for example while debugging)",
        default="120",
    )


def pytest_configure(config: pytest.Config) -> None:
    config.stash[_REAL_STDERR] = os.dup(2)


def pytest_unconfigure(config: pytest.Config) -> None:
    fd = config.stash.get(_REAL_STDERR, None)
    if fd is None:
        return
    timeout = _phase_timeout(config)
    if timeout <= 0:
        os.close(fd)
        return
    # A test that leaks a non-daemon thread, such as an unclosed aiosqlite connection, hangs interpreter exit while
    # `threading` joins it. This timer stays armed through that join, so `fd` stays open for it until the process exits.
    faulthandler.dump_traceback_later(timeout, exit=True, file=fd)


def _phase_timeout(config: pytest.Config) -> float:
    return float(str(config.getini("phase_timeout")))


@pytest.hookimpl(wrapper=True)
def pytest_runtest_setup(item: pytest.Item) -> Generator[None, None, None]:
    return (yield from _bounded_phase(item))


@pytest.hookimpl(wrapper=True)
def pytest_runtest_call(item: pytest.Item) -> Generator[None, None, None]:
    return (yield from _bounded_phase(item))


@pytest.hookimpl(wrapper=True)
def pytest_runtest_teardown(item: pytest.Item) -> Generator[None, None, None]:
    return (yield from _bounded_phase(item))


def _bounded_phase(item: pytest.Item) -> Generator[None, None, None]:
    """Stop the run if this phase hangs. Each phase gets its own timer, so a hung teardown after a failure is caught."""
    timeout = _phase_timeout(item.config)
    if timeout <= 0:
        return (yield)
    fd = item.config.stash[_REAL_STDERR]
    if sys.platform == "win32":
        # Windows has no SIGALRM: faulthandler dumps every thread and exits.
        faulthandler.dump_traceback_later(timeout, exit=True, file=fd)
        try:
            return (yield)
        finally:
            faulthandler.cancel_dump_traceback_later()

    def on_timeout(_signum: int, _frame: FrameType | None) -> None:
        header = f"\n{item.nodeid}: a test phase ran past phase_timeout={timeout:g}s\n"
        os.write(fd, (header + _pending_task_report()).encode(errors="replace"))
        faulthandler.dump_traceback(file=fd, all_threads=True)
        os._exit(1)

    previous = signal.signal(signal.SIGALRM, on_timeout)
    signal.setitimer(signal.ITIMER_REAL, timeout)
    faulthandler.dump_traceback_later(timeout + _FAULTHANDLER_GRACE_S, exit=True, file=fd)
    try:
        return (yield)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
        faulthandler.cancel_dump_traceback_later()


def _pending_task_report() -> str:
    """Describe every pending asyncio task with its await chain; thread stacks alone only show an idle selector."""
    # gc also finds tasks on other threads' loops, such as the TestClient portal that runs the app.
    tasks = [obj for obj in gc.get_objects() if isinstance(obj, asyncio.Task) and not obj.done()]
    lines = [f"{len(tasks)} pending asyncio task(s), innermost await last:"]
    for task in tasks:
        lines.append(f"{task!r}")
        awaitable: object = task.get_coro()
        seen: set[int] = set()
        while awaitable is not None and id(awaitable) not in seen:
            seen.add(id(awaitable))
            # The steps of an async generator, such as an `@asynccontextmanager`, expose nothing but references, and
            # `anext` with a default wraps the awaited object in one more: its first referent is what it awaits.
            while type(awaitable).__name__ in _ASYNC_GENERATOR_STEPS:
                referents = gc.get_referents(awaitable)
                if not referents or id(referents[0]) in seen:
                    break
                awaitable = referents[0]
                seen.add(id(awaitable))
            frame = _first_attribute(awaitable, "cr_frame", "gi_frame", "ag_frame")
            if not isinstance(frame, FrameType):
                lines.append(f"    awaiting {awaitable!r}")
                break
            code = frame.f_code
            lines.append(f'  File "{code.co_filename}", line {frame.f_lineno}, in {code.co_qualname}')
            awaitable = _first_attribute(awaitable, "cr_await", "gi_yieldfrom", "ag_await")
    return "\n".join(lines) + "\n\n"


def _first_attribute(obj: object, *names: str) -> object:
    """Return the first of `names` set on `obj`; coroutines, generators and async generators name them differently."""
    return next((value for name in names if (value := getattr(obj, name, None)) is not None), None)
