"""Bounded GitHub CLI checks and operator-initiated device login on pinned SSH aliases."""

import asyncio
import re
import shlex
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from typing import Literal

from homelab_fleet.domain.topology import validate_slug

type ProbeStatus = Literal["ready", "sign_in_required", "unavailable", "missing_cli"]

_PROBE_TIMEOUT = 15
LOGIN_TIMEOUT_S = 900
_CANCEL_TIMEOUT = 6
_MAX_OUTPUT = 16 * 1024
_CODE = re.compile(rb"! First copy your one-time code: ([A-Z0-9]{4}-[A-Z0-9]{4})")

# Check the account inside the very same SSH session that can start a login. A
# previous observation can be stale or have used a different operator SSH config.
# gh 2.45 may exit zero from auth status even for invalid accounts. The silent
# /user call distinguishes an absent or rejected login from network errors.
_CHECK = """
test "$(id -u)" -gt 0 || exit 126
command -v gh >/dev/null || exit 127
unset GH_DEBUG DEBUG GH_FORCE_TTY CLICOLOR_FORCE
export GH_NO_UPDATE_NOTIFIER=1 NO_COLOR=1 GH_PROMPT_DISABLED=1 GH_BROWSER=/bin/false
diagnostic=$(timeout -k 2 12 gh api --hostname github.com --silent user </dev/null 2>&1)
status=$?
[ "$status" -eq 0 ] && exit 0
test -n "${GH_TOKEN:+set}${GITHUB_TOKEN:+set}" && exit 126
case "$status:$diagnostic" in
    4:*|1:"gh: HTTP 401"|1:"gh: "*' (HTTP 401)') ;;
    *) exit 126 ;;
esac
"""
_PROBE = _CHECK + "exit 4"
# SSH without a PTY does not signal remote processes on disconnect. Reserve stdin for
# an EOF watcher and keep it out of gh. GNU timeout forwards TERM to the login group.
_LOGIN = (
    _CHECK
    + f"""
exec 3<&0
timeout -k 5 {LOGIN_TIMEOUT_S} gh auth login --web --hostname github.com </dev/null 3<&- 2>&1 &
login=$!
(read -r _ <&3 || kill "$login" 2>/dev/null) &
watcher=$!
wait "$login"
status=$?
kill "$watcher" 2>/dev/null
wait "$watcher" 2>/dev/null
exit "$status"
"""
)


async def probe(config: Path, node_id: str) -> ProbeStatus:
    """Check the selected worker user's active github.com login."""
    return await _run(config, node_id, None)


async def login(config: Path, node_id: str, on_code: Callable[[str], None]) -> bool:
    """Deliver one device prompt in memory, then wait for gh to finish sign-in."""
    return await _run(config, node_id, on_code) == "ready"


async def _run(config: Path, node_id: str, on_code: Callable[[str], None] | None) -> ProbeStatus:
    try:
        alias = "fleet-" + validate_slug(node_id, "worker id")
        async with asyncio.timeout(_PROBE_TIMEOUT if on_code is None else LOGIN_TIMEOUT_S):
            proc = await asyncio.create_subprocess_exec(
                "ssh",
                "-F",
                str(config),
                "-T",
                "-a",
                "-x",
                "-o",
                "BatchMode=yes",
                "-o",
                "StdinNull=no",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "VerifyHostKeyDNS=no",
                "-o",
                "UpdateHostKeys=no",
                "-o",
                "ClearAllForwardings=yes",
                "-o",
                "ControlPath=none",
                "-o",
                "ConnectTimeout=5",
                alias,
                "/bin/sh -c " + shlex.quote(_PROBE if on_code is None else _LOGIN),
                stdin=asyncio.subprocess.DEVNULL if on_code is None else asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
                limit=_MAX_OUTPUT,
            )
            try:
                return await _result(proc, on_code)
            finally:
                if proc.stdin is not None and proc.returncode is None:
                    proc.stdin.close()
                    with suppress(TimeoutError):
                        await asyncio.wait_for(proc.wait(), _CANCEL_TIMEOUT)
                if proc.returncode is None:
                    with suppress(ProcessLookupError):
                        proc.kill()
                # An exited child can still have a paused pipe after an overflow.
                await proc.communicate()
    except (OSError, ValueError):
        return "unavailable"


async def _result(proc: asyncio.subprocess.Process, on_code: Callable[[str], None] | None) -> ProbeStatus:
    assert proc.stdout is not None
    remaining = _MAX_OUTPUT
    async for line in proc.stdout:
        remaining -= len(line)
        if remaining < 0:
            return "unavailable"
        line = line.rstrip(b"\r\n")
        if on_code is not None and (match := _CODE.fullmatch(line)):
            try:
                on_code(match[1].decode("ascii"))
            except Exception:
                # Delivery errors may contain the prompt itself.
                return "unavailable"
            on_code = None

    status = await proc.wait()
    if status == 0 and on_code is None:
        return "ready"
    if status == 4:
        return "sign_in_required"
    if status == 127:
        return "missing_cli"
    return "unavailable"
