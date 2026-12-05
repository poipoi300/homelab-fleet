"""Caddyfile snippet mode: the snippet file homelab-fleet owns on a Caddyfile-managed Caddy, and its Caddy commands.

The operator's Caddyfile imports the snippet. homelab-fleet rewrites only that file, then has Caddy adapt and validate
the whole Caddyfile before reloading it, so hand-written site blocks are never edited and changes survive restarts.
"""

from __future__ import annotations

import json
import os
import re
import stat
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from pydantic import JsonValue

from homelab_fleet.domain.secrets import scrub_secrets_in_text
from homelab_fleet.domain.topology import CaddyProxyConfig
from homelab_fleet.drivers.protocol import CommandRunner, DriverError

# Identity headers Authelia sets; clients must never be able to supply them to an upstream.
IDENTITY_HEADERS = ("Remote-User", "Remote-Groups", "Remote-Name", "Remote-Email")
# Caddy's `private_ranges` shorthand spelled out, since its JSON `remote_ip` matcher does not accept the shorthand.
PRIVATE_RANGES = ("192.168.0.0/16", "172.16.0.0/12", "10.0.0.0/8", "127.0.0.0/8", "fd00::/8", "::1")
AUTHELIA_FORWARD_AUTH_URI = "/api/authz/forward-auth"
# First line of every snippet homelab-fleet writes; a file without it is someone else's and is never overwritten.
SNIPPET_HEADER = "# Managed by homelab-fleet."
# Each site block sets this variable to its edge id, so the adapted config proves the Caddyfile imports the snippet.
ROUTE_MARKER_VAR = "homelab_fleet_route"
_LAN_MATCHER = "homelab_fleet_lan"
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:-]+$")
_DEFAULT_MODE = 0o644
_STDERR_LIMIT = 300


@dataclass(frozen=True)
class CaddyRoute:
    """One compiled `http_upstream` route, shared by the Admin JSON and Caddyfile renderers."""

    edge_id: str
    hostname: str
    entrypoint: Literal["https", "lan_http"]
    dial: str
    tls_upstream: bool
    authelia_addr: str | None


def _token(value: str, what: str) -> str:
    """Return `value` unchanged, refusing anything that could break out of its Caddyfile token."""
    if not _SAFE_TOKEN_RE.fullmatch(value):
        raise DriverError(f"refusing to render Caddyfile {what} {value!r}: unexpected characters")
    return value


def _site_block(route: CaddyRoute, *, http_port: int, https_port: int) -> list[str]:
    """Render one site; `route` keeps the handlers in written order, so headers are stripped before the auth check."""
    host = _token(route.hostname, "hostname")
    body = [f"vars {ROUTE_MARKER_VAR} {_token(route.edge_id, 'route id')}"]
    body += [f"request_header -{header}" for header in IDENTITY_HEADERS]
    if route.authelia_addr is not None:
        body += [
            f"forward_auth {_token(route.authelia_addr, 'Authelia address')} {{",
            f"\turi {AUTHELIA_FORWARD_AUTH_URI}",
            f"\tcopy_headers {' '.join(IDENTITY_HEADERS)}",
            "}",
        ]
    scheme = "https://" if route.tls_upstream else ""
    body.append(f"reverse_proxy {scheme}{_token(route.dial, 'upstream')}")
    inner = [f"\t\t{line}" for line in body]
    if route.entrypoint == "https":
        return [f"https://{host}:{https_port} {{", "\troute {", *inner, "\t}", "}"]
    return [
        f"http://{host}:{http_port} {{",
        f"\t@{_LAN_MATCHER} remote_ip {' '.join(PRIVATE_RANGES)}",
        f"\troute @{_LAN_MATCHER} {{",
        *inner,
        "\t}",
        "\trespond 403",
        "}",
    ]


def render_caddyfile_snippet(proxy_id: str, routes: Iterable[CaddyRoute], *, http_port: int, https_port: int) -> str:
    """Render the snippet: one site block per route, `lan_http` sites answering 403 outside private ranges.

    Raises:
        DriverError: A hostname, route id or address holds characters that could change the Caddyfile's structure.
    """
    lines = [f"{SNIPPET_HEADER} Every apply rewrites this file for {_token(proxy_id, 'proxy id')}; edit the topology."]
    for route in routes:
        lines += ["", *_site_block(route, http_port=http_port, https_port=https_port)]
    return "\n".join(lines) + "\n"


def route_markers(doc: JsonValue) -> set[str]:
    """Collect the route ids the snippet's `vars` markers left in an adapted Caddy JSON config."""
    found: set[str] = set()
    stack: list[JsonValue] = [doc]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            marker = item.get(ROUTE_MARKER_VAR)
            if item.get("handler") == "vars" and isinstance(marker, str):
                found.add(marker)
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return found


def read_owned_snippet(path: Path) -> str | None:
    """Return the snippet's text, None when absent, or refuse a file homelab-fleet did not write.

    An empty file counts as owned, so an operator can create it before the first apply.

    Raises:
        DriverError: The path is not a regular file (a symlink, say), cannot be read, or lacks `SNIPPET_HEADER`.
    """
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as error:
        raise DriverError(f"cannot inspect {path}: {type(error).__name__}") from error
    if not stat.S_ISREG(info.st_mode):
        raise DriverError(f"refusing to manage {path}: it is not a regular file")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as handle:
            text = handle.read().decode("utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise DriverError(f"cannot read {path}: {type(error).__name__}") from error
    if text and not text.startswith(SNIPPET_HEADER):
        raise DriverError(f"refusing to overwrite {path}: homelab-fleet did not write it (no {SNIPPET_HEADER!r} line)")
    return text


def replace_snippet(path: Path, text: str | None) -> None:
    """Atomically replace the snippet with `text`, keeping its mode, or remove it when `text` is None.

    Raises:
        DriverError: The directory is missing, or the write or removal failed.
    """
    try:
        if text is None:
            path.unlink(missing_ok=True)
            return
        if not path.parent.is_dir():
            raise DriverError(f"{path.parent} does not exist; create it and import the snippet from the Caddyfile")
        try:
            mode = stat.S_IMODE(path.lstat().st_mode)
        except FileNotFoundError:
            mode = _DEFAULT_MODE
        fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".homelab-fleet-", suffix=".tmp")
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(text.encode("utf-8"))
                handle.flush()
                os.fsync(handle.fileno())
            tmp.chmod(mode)
            tmp.replace(path)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    except OSError as error:
        raise DriverError(f"writing {path} failed: {type(error).__name__}") from error


def caddy_argv(cfg: CaddyProxyConfig, *args: str) -> list[str]:
    """Build a `caddy` command against the Caddyfile, run inside the container under docker_compose."""
    prefix = ["docker", "exec", cfg.container_name, "caddy"] if cfg.deployment == "docker_compose" else ["caddy"]
    return [*prefix, *args, "--config", cfg.caddyfile_path, "--adapter", "caddyfile"]


async def _run_caddy(cmd: CommandRunner, cfg: CaddyProxyConfig, timeout_s: float, *args: str) -> str:
    rc, out, err = await cmd.run(caddy_argv(cfg, *args), timeout_s=max(timeout_s, 60.0))
    if rc != 0:
        detail = scrub_secrets_in_text(err.strip())[-_STDERR_LIMIT:]
        raise DriverError(f"caddy {' '.join(args)} exited {rc}: {detail}")
    return out


async def validate_caddyfile(
    cmd: CommandRunner, cfg: CaddyProxyConfig, timeout_s: float, expected_route_ids: set[str]
) -> None:
    """Adapt and provision the whole Caddyfile without running it, and check it serves every snippet route.

    Raises:
        DriverError: Caddy rejects the Caddyfile, or it does not import the snippet.
    """
    out = await _run_caddy(cmd, cfg, timeout_s, "adapt", "--validate")
    try:
        doc: JsonValue = json.loads(out)
    except ValueError as error:
        raise DriverError("caddy adapt printed no JSON config") from error
    missing = expected_route_ids - route_markers(doc)
    if missing:
        raise DriverError(
            f"{cfg.caddyfile_path} does not import {cfg.caddyfile_snippet_path}: routes {', '.join(sorted(missing))} "
            "are missing from the adapted config. Add an `import` of the snippet (at the path Caddy sees) at the top "
            "level of the Caddyfile."
        )


async def reload_caddy(cmd: CommandRunner, cfg: CaddyProxyConfig, timeout_s: float) -> None:
    """Load the Caddyfile into the running Caddy; Caddy keeps its previous config when the reload fails.

    Raises:
        DriverError: The reload failed.
    """
    await _run_caddy(cmd, cfg, timeout_s, "reload")
