"""Exercise the SSH boundary with local Python stand-ins and synthetic CLI output."""

import asyncio
import sys
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest

from homelab_fleet.drivers import worker_github

_CONFIG = Path("operator config")
_PROMPT = "! First copy your one-time code: A1BC-23DE"


class FakeSSH:
    def __init__(self) -> None:
        self.script = ""
        self.args: tuple[str, ...] = ()
        self.process: asyncio.subprocess.Process | None = None
        self.spawn = asyncio.create_subprocess_exec

    async def run(self, program: str, *args: str, **kwargs: Any) -> asyncio.subprocess.Process:
        assert program == "ssh"
        assert kwargs["stderr"] == asyncio.subprocess.DEVNULL
        assert kwargs["stdin"] == (
            asyncio.subprocess.PIPE if "gh auth login" in args[-1] else asyncio.subprocess.DEVNULL
        )
        self.args = args
        self.process = await self.spawn(sys.executable, "-c", self.script, **kwargs)
        return self.process


@pytest.fixture
def ssh(monkeypatch: pytest.MonkeyPatch) -> FakeSSH:
    fake = FakeSSH()
    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake.run)
    return fake


@pytest.mark.parametrize(
    ("exit_code", "message", "expected"),
    [
        (0, "", "ready"),
        (4, "", "sign_in_required"),
        (1, "gh: rate limited (HTTP 403)", "unavailable"),
        (1, "error connecting to api.github.com", "unavailable"),
        (127, "", "missing_cli"),
        (126, "", "unavailable"),
        (255, "gh: Bad credentials (HTTP 401)", "unavailable"),
    ],
)
async def test_probe(ssh: FakeSSH, exit_code: int, message: str, expected: str) -> None:
    ssh.script = f"print({message!r}); raise SystemExit({exit_code})"
    assert await worker_github.probe(_CONFIG, "worker-1") == expected
    args = ssh.args
    assert args[args.index("-F") + 1] == str(_CONFIG)
    assert {"-a", "-x", "-T", "ClearAllForwardings=yes", "BatchMode=yes", "StrictHostKeyChecking=yes"} <= set(args)
    assert {"UpdateHostKeys=no", "VerifyHostKeyDNS=no", "ControlPath=none"} <= set(args)
    assert any(arg.startswith("ConnectTimeout=") for arg in args)
    assert args[-2] == "fleet-worker-1"
    assert "timeout -k 2 12 gh api --hostname github.com --silent user" in args[-1]
    assert "worker-1" not in args[-1]


async def test_invalid_alias_never_spawns_ssh(ssh: FakeSSH) -> None:
    assert await worker_github.probe(_CONFIG, "user@hostname") == "unavailable"
    assert not await worker_github.login(_CONFIG, "worker; echo test", pytest.fail)
    assert ssh.process is None


async def test_ssh_spawn_error_is_private(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    monkeypatch.setattr(asyncio, "create_subprocess_exec", AsyncMock(side_effect=FileNotFoundError("private detail")))
    assert await worker_github.probe(_CONFIG, "worker") == "unavailable"
    assert not await worker_github.login(_CONFIG, "worker", pytest.fail)
    assert "private detail" not in caplog.text


async def test_only_first_cli_user_code_is_released(
    ssh: FakeSSH, caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    ssh.script = f"""
import sys
print('private detail GH_TOKEN=REDA-CTED')
print('! First copy your one-time code: ABCD-EFGH', file=sys.stderr)
print('! First copy your one-time code: ABCD-EFGH extra text')
print('! First copy your one-time code: abcd-EFGH')
print({_PROMPT!r})
print('! First copy your one-time code: ZZZZ-ZZZZ')
"""
    codes: list[str] = []
    assert await worker_github.login(_CONFIG, "worker", codes.append)
    assert codes == ["A1BC-23DE"]
    assert ssh.args[-2] == "fleet-worker"
    command = ssh.args[-1]
    assert "gh auth login --web --hostname github.com" in command
    assert "--git-protocol" not in command
    assert "GH_BROWSER=/bin/false" in command and "GH_PROMPT_DISABLED=1" in command
    assert "2>&1" in command and "sudo" not in command
    assert capsys.readouterr() == ("", "")
    assert "private detail" not in caplog.text and codes[0] not in caplog.text


@pytest.mark.parametrize("script", ["print('ABCD-EFGH')", f"print({_PROMPT!r}); raise SystemExit(1)"])
async def test_login_needs_both_prompt_and_success(ssh: FakeSSH, script: str) -> None:
    ssh.script = script
    assert not await worker_github.login(_CONFIG, "worker", lambda _: None)


@pytest.mark.parametrize("payload", ["b'x'*1000000", "b'0123456789\\n'*100000"])
async def test_output_limit_reaps_flooding_process(ssh: FakeSSH, payload: str) -> None:
    ssh.script = f"import sys, time; sys.stdout.buffer.write({payload}); time.sleep(60)"
    assert await asyncio.wait_for(worker_github.probe(_CONFIG, "worker"), 5) == "unavailable"
    assert ssh.process is not None and ssh.process.returncode is not None


async def test_timeout_reaps_ssh(ssh: FakeSSH, monkeypatch: pytest.MonkeyPatch) -> None:
    ssh.script = "import time; time.sleep(60)"
    monkeypatch.setattr(worker_github, "_PROBE_TIMEOUT", 0.2)
    assert await worker_github.probe(_CONFIG, "worker") == "unavailable"
    assert ssh.process is not None and ssh.process.returncode is not None


async def test_cancel_reaps_unresponsive_ssh(ssh: FakeSSH, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(worker_github, "_CANCEL_TIMEOUT", 0.1)
    ssh.script = f"import time; print({_PROMPT!r}, flush=True); time.sleep(60)"
    received = asyncio.Event()
    task = asyncio.create_task(worker_github.login(_CONFIG, "worker", lambda _: received.set()))
    try:
        await asyncio.wait_for(received.wait(), 5)
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert ssh.process is not None and ssh.process.returncode is not None


async def test_failed_prompt_delivery_reaps_ssh_without_exposing_code(
    ssh: FakeSSH, caplog: pytest.LogCaptureFixture
) -> None:
    ssh.script = f"import sys; print({_PROMPT!r}, flush=True); sys.stdin.read()"

    def rejected(code: str) -> None:
        raise RuntimeError(f"cannot accept {code}")

    assert not await worker_github.login(_CONFIG, "worker", rejected)
    assert ssh.process is not None and ssh.process.returncode is not None
    assert "A1BC-23DE" not in caplog.text


@pytest.fixture
def worker_shell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """Execute the actual worker commands with only fixture tools and GNU timeout on PATH."""
    if sys.platform != "linux":
        pytest.skip("The workers run Linux.")
    (tmp_path / "timeout").symlink_to("/usr/bin/timeout")
    uid = tmp_path / "id"
    uid.write_text("#!/bin/sh\necho 1000\n", encoding="utf-8")
    uid.chmod(0o700)
    env = {"PATH": str(tmp_path)}
    spawn = asyncio.create_subprocess_exec

    async def local_shell(*args: str, **kwargs: Any) -> asyncio.subprocess.Process:
        return await spawn("/bin/sh", "-c", args[-1], env=env, cwd=tmp_path, **kwargs)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", local_shell)
    return env


@pytest.mark.parametrize("override", ["GH_TOKEN", "GITHUB_TOKEN", None])
async def test_fixed_remote_commands_with_fake_worker_tools(
    tmp_path: Path, worker_shell: dict[str, str], override: str | None
) -> None:
    gh = tmp_path / "gh"
    gh.write_text(
        """#!/bin/sh
test "$GH_PROMPT_DISABLED" = 1 && test "$GH_BROWSER" = /bin/false || exit 2
case "$1" in
    api) echo "$MESSAGE" >&2; exit "$RESULT" ;;
    auth) test "$*" = "auth login --web --hostname github.com" || exit 2
          echo '! First copy your one-time code: A1BC-23DE' >&2 ;;
esac
""",
        encoding="utf-8",
    )
    gh.chmod(0o700)
    worker_shell["RESULT"] = "1"
    worker_shell["MESSAGE"] = "gh: Forbidden (HTTP 403)"
    assert await worker_github.probe(_CONFIG, "worker") == "unavailable"
    assert not await worker_github.login(_CONFIG, "worker", pytest.fail)
    worker_shell["MESSAGE"] = "gh: HTTP 401"
    assert await worker_github.probe(_CONFIG, "worker") == "sign_in_required"
    worker_shell["MESSAGE"] = "gh: Bad credentials (HTTP 401)"
    if override:
        worker_shell[override] = "synthetic-override"
    assert await worker_github.probe(_CONFIG, "worker") == ("unavailable" if override else "sign_in_required")
    worker_shell["RESULT"] = "0"
    assert await worker_github.probe(_CONFIG, "worker") == "ready"
    codes: list[str] = []
    # A replacement worker or a completed login between connections must not be overwritten.
    assert not await worker_github.login(_CONFIG, "worker", codes.append)
    assert not codes
    worker_shell["RESULT"] = "1"
    assert await worker_github.login(_CONFIG, "worker", codes.append) == (override is None)
    assert codes == ([] if override else ["A1BC-23DE"])


@pytest.mark.usefixtures("worker_shell")
async def test_cancel_stops_remote_login_before_it_can_write(tmp_path: Path) -> None:
    gh = tmp_path / "gh"
    gh.write_text(
        f"""#!{sys.executable}
import os, sys, time
from pathlib import Path
if sys.argv[1] == "api": sys.exit(4)
assert sys.stdin.read() == ""
Path("pid").write_text(str(os.getpid()))
print({_PROMPT!r}, file=sys.stderr, flush=True)
time.sleep(0.5)
Path("completed").touch()
""",
        encoding="utf-8",
    )
    gh.chmod(0o700)
    received = asyncio.Event()
    task = asyncio.create_task(worker_github.login(_CONFIG, "worker", lambda _: received.set()))
    try:
        await asyncio.wait_for(received.wait(), 5)
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    pid = (tmp_path / "pid").read_text(encoding="utf-8")
    assert not (tmp_path / "completed").exists()
    assert not Path("/proc", pid).exists()
