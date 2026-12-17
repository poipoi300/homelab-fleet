"""The conftest phase timeout stops a hung run quickly and reports where it hung."""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

_INNER_INI = """[pytest]
asyncio_mode = auto
asyncio_default_fixture_loop_scope = function
phase_timeout = 1
"""

_HUNG_CALL = """
import asyncio
import contextlib

import aiosqlite


async def never_yields():
    await asyncio.Event().wait()
    yield


@contextlib.asynccontextmanager
async def closes_slowly():
    yield
    await anext(never_yields(), None)


async def test_hangs_with_an_open_connection(tmp_path):
    # aiosqlite's worker thread is not a daemon, so a hang here would also block interpreter exit.
    connection = await aiosqlite.connect(tmp_path / "inner.sqlite")
    async with closes_slowly():
        pass
"""

_LEAKED_CONNECTION = """
import aiosqlite


async def test_fails_before_closing_its_connection(tmp_path):
    connection = await aiosqlite.connect(tmp_path / "inner.sqlite")
    assert False
"""

_HUNG_TEARDOWN = """
import time

import pytest


@pytest.fixture
def slow_teardown():
    yield
    time.sleep(600)


def test_fails_then_teardown_hangs(slow_teardown):
    assert False
"""


def _run_inner_suite(tmp_path: Path, source: str) -> tuple[subprocess.CompletedProcess[str], float]:
    conftest = Path(__file__).with_name("conftest.py").read_text(encoding="utf-8")
    (tmp_path / "conftest.py").write_text(conftest, encoding="utf-8")
    (tmp_path / "pytest.ini").write_text(_INNER_INI, encoding="utf-8")
    (tmp_path / "test_inner.py").write_text(source, encoding="utf-8")
    started = time.monotonic()
    completed = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "test_inner.py"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    return completed, time.monotonic() - started


def test_hung_async_call_exits_with_its_await_chain(tmp_path: Path) -> None:
    completed, elapsed = _run_inner_suite(tmp_path, _HUNG_CALL)
    output = completed.stdout + completed.stderr
    assert completed.returncode == 1, output
    assert elapsed < 60, output
    if sys.platform == "win32":
        assert "Timeout (" in output
        return
    assert "test_inner.py::test_hangs_with_an_open_connection: a test phase ran past phase_timeout=1s" in output
    assert "in test_hangs_with_an_open_connection" in output
    assert "in closes_slowly" in output
    assert "in never_yields" in output
    assert "most recent call first" in output


def test_teardown_hang_after_a_failure_is_still_bounded(tmp_path: Path) -> None:
    # pytest's own `faulthandler_timeout` is cancelled once a test fails, so it would not catch this teardown.
    completed, elapsed = _run_inner_suite(tmp_path, _HUNG_TEARDOWN)
    output = completed.stdout + completed.stderr
    assert completed.returncode == 1, output
    assert elapsed < 60, output
    assert "in slow_teardown" in output
    if sys.platform != "win32":
        assert "test_inner.py::test_fails_then_teardown_hangs: a test phase ran past phase_timeout=1s" in output


def test_a_thread_leaked_by_a_failed_test_cannot_hang_exit(tmp_path: Path) -> None:
    # No test phase is running once pytest finishes, so the conftest re-arms faulthandler for interpreter shutdown.
    completed, elapsed = _run_inner_suite(tmp_path, _LEAKED_CONNECTION)
    output = completed.stdout + completed.stderr
    assert completed.returncode == 1, output
    assert elapsed < 60, output
    assert "1 failed" in output
    assert "_connection_worker_thread" in output
