"""Caddyfile snippet mode: the snippet file homelab-fleet owns on a Caddyfile-managed Caddy, and its adapt checks.

The operator's Caddyfile imports the snippet. homelab-fleet rewrites only that file, has the running Caddy adapt the
whole Caddyfile through its Admin API (`POST /adapt`, so imports resolve on Caddy's own filesystem), checks the result
serves the snippet's sites and nothing else claims them, and loads exactly that JSON. Hand-written site blocks are never
edited, and a restart reads the same files back.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import stat
import tempfile
from collections.abc import Iterable, Iterator, Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import httpx
from pydantic import JsonValue

from homelab_fleet.domain.secrets import scrub_secrets_in_text
from homelab_fleet.drivers.protocol import DriverError, DriverRecoveryError

# Identity headers Authelia sets; clients must never be able to supply them to an upstream.
IDENTITY_HEADERS = ("Remote-User", "Remote-Groups", "Remote-Name", "Remote-Email")
# Caddy's `private_ranges` shorthand spelled out, since its JSON `remote_ip` matcher does not accept the shorthand.
PRIVATE_RANGES = ("192.168.0.0/16", "172.16.0.0/12", "10.0.0.0/8", "127.0.0.0/8", "fd00::/8", "::1")
AUTHELIA_FORWARD_AUTH_URI = "/api/authz/forward-auth"
# First line of every snippet homelab-fleet writes; a file without it is someone else's and is never overwritten.
SNIPPET_HEADER = "# Managed by homelab-fleet."
# Each site block sets this variable to its edge id, so the adapted config proves the Caddyfile imports the snippet,
ROUTE_MARKER_VAR = "homelab_fleet_route"
# and this one to a digest of the whole render, so a stale copy or another snippet with the same ids is told apart.
RENDER_MARKER_VAR = "homelab_fleet_render"
DEFAULT_SNIPPET_MODE = 0o644
_LAN_MATCHER = "homelab_fleet_lan"
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:-]+$")
# A dial address: a host name or IPv4 literal, or a bracketed IPv6 literal, and a port.
_ADDRESS_RE = re.compile(r"^(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\]):[0-9]+$")
_ERROR_LIMIT = 300
_DEFAULT_HTTP_PORT = 80
_DEFAULT_HTTPS_PORT = 443
# Caddy `ParseNetworkAddress` networks that carry a host:port listener (excludes unix/unix+mode/fd sockets).
_PORT_NETWORKS = frozenset({"tcp", "tcp4", "tcp6", "udp", "udp4", "udp6"})


@dataclass(frozen=True)
class CaddyRoute:
    """One compiled `http_upstream` route, shared by the Admin JSON and Caddyfile renderers."""

    edge_id: str
    hostname: str
    entrypoint: Literal["https", "lan_http"]
    dial: str
    tls_upstream: bool
    authelia_addr: str | None


@dataclass(frozen=True)
class RenderedSnippet:
    """A rendered snippet, and the digest each of its site blocks carries in `RENDER_MARKER_VAR`."""

    text: str
    render_id: str


@dataclass(frozen=True)
class SnippetFile:
    """A snippet file's content and permission bits, as read before an apply replaces it."""

    text: str
    mode: int


def _token(value: str, what: str, pattern: re.Pattern[str] = _SAFE_TOKEN_RE) -> str:
    """Return `value` unchanged, refusing anything that could break out of its Caddyfile token."""
    if not pattern.fullmatch(value):
        raise DriverError(f"refusing to render Caddyfile {what} {value!r}: unexpected characters")
    return value


def _site_block(route: CaddyRoute, *, http_port: int, https_port: int, render_id: str) -> list[str]:
    """Render one site; `route` keeps the handlers in written order, so headers are stripped before the auth check."""
    host = _token(route.hostname, "hostname")
    # Quoted, so an id such as `123` or `true` stays a string in the adapted JSON.
    body = [
        "vars {",
        f'\t{ROUTE_MARKER_VAR} "{_token(route.edge_id, "route id")}"',
        f'\t{RENDER_MARKER_VAR} "{render_id}"',
        "}",
    ]
    body += [f"request_header -{header}" for header in IDENTITY_HEADERS]
    if route.authelia_addr is not None:
        body += [
            f"forward_auth {_token(route.authelia_addr, 'Authelia address', _ADDRESS_RE)} {{",
            f"\turi {AUTHELIA_FORWARD_AUTH_URI}",
            f"\tcopy_headers {' '.join(IDENTITY_HEADERS)}",
            "}",
        ]
    upstream = _token(route.dial, "upstream", _ADDRESS_RE)
    if route.tls_upstream:
        # A transport block, not an `https://` address, so TLS works on any modeled port (Caddy rejects https on :80).
        body += [f"reverse_proxy {upstream} {{", "\ttransport http {", "\t\ttls", "\t}", "}"]
    else:
        body.append(f"reverse_proxy {upstream}")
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


def render_caddyfile_snippet(
    proxy_id: str, routes: Iterable[CaddyRoute], *, http_port: int, https_port: int
) -> RenderedSnippet:
    """Render the snippet: one site block per route, `lan_http` sites answering 403 outside private ranges.

    Every site carries the render's id: a digest of the snippet rendered without it.

    Raises:
        DriverError: A hostname, route id or address holds characters that could change the Caddyfile's structure.
    """
    routes = list(routes)

    def render(render_id: str) -> str:
        lines = [
            f"{SNIPPET_HEADER} Every apply rewrites this file for {_token(proxy_id, 'proxy id')}; edit the topology."
        ]
        for route in routes:
            lines += ["", *_site_block(route, http_port=http_port, https_port=https_port, render_id=render_id)]
        return "\n".join(lines) + "\n"

    render_id = hashlib.sha256(render("").encode("utf-8")).hexdigest()[:16]
    return RenderedSnippet(render(render_id), render_id)


def _vars_handlers(doc: JsonValue) -> Iterator[dict[str, JsonValue]]:
    """Yield every `vars` handler anywhere in an adapted Caddy JSON config."""
    stack: list[JsonValue] = [doc]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            if item.get("handler") == "vars":
                yield item
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)


def route_markers(doc: JsonValue) -> set[str]:
    """Collect the route ids the snippet's `vars` markers left anywhere in an adapted Caddy JSON config."""
    return {marker for handler in _vars_handlers(doc) if isinstance(marker := handler.get(ROUTE_MARKER_VAR), str)}


def render_markers(doc: JsonValue) -> set[str | None]:
    """Collect the render id each homelab-fleet `vars` marker carries, None for one that carries none."""
    return {
        render_id if isinstance(render_id := handler.get(RENDER_MARKER_VAR), str) else None
        for handler in _vars_handlers(doc)
        if ROUTE_MARKER_VAR in handler or RENDER_MARKER_VAR in handler
    }


def _route_hosts(route: JsonValue) -> set[str]:
    matchers = route.get("match") if isinstance(route, dict) else None
    hosts: set[str] = set()
    for matcher in matchers if isinstance(matchers, list) else []:
        names = matcher.get("host") if isinstance(matcher, dict) else None
        if isinstance(names, list):
            hosts.update(name.lower() for name in names if isinstance(name, str))
    return hosts


def _claimed_hosts(route: JsonValue) -> set[str]:
    """The hosts a route matches, including `host` matchers on the routes of its subroutes.

    A wildcard or host-less site serves a named host that way (`@app host app.example` with `handle @app`), and the
    snippet's exact-host route would take that host from it.
    """
    hosts: set[str] = set()
    stack: list[JsonValue] = [route]
    while stack:
        item = stack.pop()
        hosts |= _route_hosts(item)
        handlers = item.get("handle") if isinstance(item, dict) else None
        for handler in handlers if isinstance(handlers, list) else []:
            if isinstance(handler, dict) and handler.get("handler") == "subroute":
                routes = handler.get("routes")
                stack.extend(routes if isinstance(routes, list) else [])
    return hosts


def _http_app(doc: JsonValue) -> dict[str, JsonValue] | None:
    """Return `doc["apps"]["http"]` when present as a dict, otherwise None."""
    apps = doc.get("apps") if isinstance(doc, dict) else None
    http_app = apps.get("http") if isinstance(apps, dict) else None
    return http_app if isinstance(http_app, dict) else None


def _listener_ports(name: str, server: JsonValue) -> frozenset[str]:
    """The ports a server listens on (`:80`, `192.0.2.1:80`, `udp/[::]:443` all give the port), or its own name."""
    listen = server.get("listen") if isinstance(server, dict) else None
    addresses = listen if isinstance(listen, list) else []
    ports = {address.rsplit(":", 1)[-1] for address in addresses if isinstance(address, str)}
    return frozenset(ports) if ports else frozenset({f"server {name}"})


def _parse_port_range(text: str) -> tuple[int, int] | None:
    """Parse a Caddy port (`80`) or inclusive port range (`80-82`) into `(start, end)`."""
    parts = text.split("-")
    if len(parts) not in (1, 2) or not all(part.isascii() and part.isdigit() for part in parts):
        return None
    start = int(parts[0])
    end = int(parts[-1])
    if not (1 <= start <= end <= 65535):
        return None
    return (start, end)


def _normalize_bind_host(host: str) -> tuple[str | None, int | None]:
    """Return the normalized host and known IP family, leaving wildcard hosts unspecified."""
    if host in {"", "*"}:
        return (None, None)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return (host.lower(), None)
    if isinstance(ip, ipaddress.IPv6Address) and ip.scope_id is None and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    # An unspecified address (including a scoped `::`) covers both families unless the network restricts it.
    return (None, None) if ip.is_unspecified else (str(ip).lower(), ip.version)


@dataclass(frozen=True)
class _ListenAddress:
    address: str
    ports: tuple[int, int]
    host: str | None
    family: int | None

    def overlaps(self, other: _ListenAddress) -> bool:
        return (
            self.ports[0] <= other.ports[1]
            and other.ports[0] <= self.ports[1]
            and (self.family is None or other.family is None or self.family == other.family)
            and (self.host is None or other.host is None or self.host == other.host)
        )


def _parse_listen_address(address: str) -> _ListenAddress | None:
    """Parse a Caddy `listen` entry that binds a host and port range."""
    network, separator, rest = address.partition("/")
    network = network.lower() if separator else "tcp"
    if network not in _PORT_NETWORKS:
        return None
    if not separator:
        rest = address
    if rest.startswith("["):
        end_bracket = rest.find("]:")
        if end_bracket == -1:
            return None
        host = rest[1:end_bracket]
        port_text = rest[end_bracket + 2 :]
    else:
        if rest.count(":") != 1:
            return None
        host, port_text = rest.split(":", 1)
    port_range = _parse_port_range(port_text)
    if port_range is None:
        return None
    normalized_host, family = _normalize_bind_host(host)
    if network.endswith(("4", "6")):
        family = int(network[-1])
    return _ListenAddress(address, port_range, normalized_host, family)


def split_bind_listeners(doc: JsonValue) -> list[str]:
    """Return sorted listener conflicts where another server overlaps a snippet server's port and bind address.

    Catches a hand-written site with `bind <addr>` (or `bind 0.0.0.0` / `bind ::`) on one of the snippet's ports,
    which gets a server of its own and can take connections that were meant for the snippet. Also catches overlapping
    multi-address or re-prefixed specific binds. Disjoint addresses and IP families can share a port.
    """
    http_app = _http_app(doc)
    servers = http_app.get("servers") if http_app is not None else None
    parsed: list[tuple[str, bool, list[_ListenAddress]]] = []
    for name, server in servers.items() if isinstance(servers, dict) else []:
        if not isinstance(server, dict):
            continue
        routes = server.get("routes")
        has_snippet = any(bool(route_markers(route)) for route in (routes if isinstance(routes, list) else []))
        listen = server.get("listen")
        entries = [
            binding
            for addr in (listen if isinstance(listen, list) else [])
            if isinstance(addr, str) and (binding := _parse_listen_address(addr)) is not None
        ]
        parsed.append((name, has_snippet, entries))
    conflicts: set[str] = set()
    for name, has_snippet, entries in parsed:
        if not has_snippet:
            continue
        for other_name, _other_has_snippet, other_entries in parsed:
            if other_name == name:
                continue
            for listener in entries:
                for other in other_entries:
                    if listener.overlaps(other):
                        conflicts.add(f"{other.address} vs {listener.address}")
    return sorted(conflicts)


def _configured_http_port(http_app: Mapping[str, JsonValue], key: str, default: int, caddyfile_path: str) -> int:
    raw = http_app.get(key)
    if raw is None or (isinstance(raw, int) and not isinstance(raw, bool) and raw == 0):
        return default
    if isinstance(raw, int) and not isinstance(raw, bool) and 1 <= raw <= 65535:
        return raw
    raise DriverError(f"{caddyfile_path} adapted an invalid apps.http.{key}: {raw!r}")


def _check_http_ports(
    doc: JsonValue, expected_route_ids: AbstractSet[str], caddyfile_path: str, *, http_port: int, https_port: int
) -> None:
    """Compare ports with the node when Caddy emits an HTTP app for its sites."""
    if not isinstance(doc, dict):
        raise DriverError(f"{caddyfile_path} adapted to a non-object config")
    apps = doc.get("apps")
    if apps is None:
        if expected_route_ids:
            raise DriverError(f"{caddyfile_path} adapted config has no apps.http")
        return
    if not isinstance(apps, dict):
        raise DriverError(f"{caddyfile_path} adapted config has a non-object apps section")
    http_app = apps.get("http")
    if http_app is None:
        if expected_route_ids:
            raise DriverError(f"{caddyfile_path} adapted config has no apps.http")
        return
    if not isinstance(http_app, dict):
        raise DriverError(f"{caddyfile_path} adapted config has a non-object apps.http section")
    adapted_http = _configured_http_port(http_app, "http_port", _DEFAULT_HTTP_PORT, caddyfile_path)
    adapted_https = _configured_http_port(http_app, "https_port", _DEFAULT_HTTPS_PORT, caddyfile_path)
    mismatches: list[str] = []
    if adapted_http != http_port:
        mismatches.append(f"http_port is {adapted_http} (node has {http_port})")
    if adapted_https != https_port:
        mismatches.append(f"https_port is {adapted_https} (node has {https_port})")
    if mismatches:
        raise DriverError(
            f"{caddyfile_path} uses different HTTP/HTTPS ports than the Caddy node ({'; '.join(mismatches)}), "
            "so the snippet's sites would open on different ports than the Caddyfile's; align the Caddy node's "
            "http_port/https_port or the Caddyfile's global options before applying."
        )


def shadowed_hosts(doc: JsonValue) -> list[str]:
    """Return snippet hosts that another site block also serves on the same port.

    Caddy rejects two site blocks with the same address, but `app.example` and `https://app.example:443` differ as
    text: it merges them into one route whose first site silently wins, or keeps overlapping routes side by side. A
    site bound to one address (`bind`) gets a server of its own on the same port, which wins for that address. A
    wildcard or host-less site that names the host in a matcher of its own serves it too.
    """
    http_app = _http_app(doc)
    servers = http_app.get("servers") if http_app is not None else None
    shadowed: set[str] = set()
    listeners: list[tuple[frozenset[str], set[str], set[str]]] = []
    for name, server in servers.items() if isinstance(servers, dict) else []:
        routes = server.get("routes") if isinstance(server, dict) else None
        ours: set[str] = set()
        theirs: set[str] = set()
        for route in routes if isinstance(routes, list) else []:
            handlers = route.get("handle") if isinstance(route, dict) else None
            if not route_markers(route):
                theirs |= _claimed_hosts(route)
            elif isinstance(handlers, list) and len(handlers) > 1:
                shadowed |= _route_hosts(route)
            else:
                ours |= _route_hosts(route)
        listeners.append((_listener_ports(name, server), ours, theirs))
    for ports, ours, _theirs in listeners:
        for other_ports, _ours, theirs in listeners:
            if ports & other_ports:
                shadowed |= ours & theirs
    return sorted(shadowed)


def _check_directory(directory: Path) -> None:
    """Refuse a snippet directory that is missing, a symlink, or writable by other users."""
    try:
        info = directory.lstat()
    except FileNotFoundError as error:
        raise DriverError(f"{directory} does not exist; create it and import the snippet from the Caddyfile") from error
    except OSError as error:
        raise DriverError(f"cannot inspect {directory}: {type(error).__name__}") from error
    if not stat.S_ISDIR(info.st_mode):
        raise DriverError(f"refusing snippet directory {directory}: it is not a directory (symlinks are refused)")
    if info.st_mode & 0o022:
        raise DriverError(f"refusing snippet directory {directory}: other users can write to it")


def read_owned_snippet(path: Path) -> SnippetFile | None:
    """Return the snippet's text and mode, None when absent, or refuse a file homelab-fleet did not write.

    An empty file counts as owned, so an operator can create it before the first apply.

    Raises:
        DriverError: The directory is untrusted, or the path is not a regular file (a symlink, say), cannot be read, or
            lacks `SNIPPET_HEADER`.
    """
    _check_directory(path.parent)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as error:
        raise DriverError(f"cannot inspect {path}: {type(error).__name__}") from error
    if not stat.S_ISREG(info.st_mode):
        raise DriverError(f"refusing to manage {path}: it is not a regular file")
    if info.st_mode & 0o022:
        raise DriverError(f"refusing to manage {path}: other users can write to it")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as handle:
            text = handle.read().decode("utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise DriverError(f"cannot read {path}: {type(error).__name__}") from error
    if text and not text.startswith(SNIPPET_HEADER):
        raise DriverError(f"refusing to overwrite {path}: homelab-fleet did not write it (no {SNIPPET_HEADER!r} line)")
    return SnippetFile(text, stat.S_IMODE(info.st_mode))


def replace_snippet(path: Path, snippet: SnippetFile | None) -> None:
    """Atomically replace the file at `path` with `snippet`, or remove it for None.

    Raises:
        DriverError: The write or removal failed.
    """
    try:
        if snippet is None:
            path.unlink(missing_ok=True)
            return
        fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".homelab-fleet-", suffix=".tmp")
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(snippet.text.encode("utf-8"))
                handle.flush()
                os.fsync(handle.fileno())
            tmp.chmod(snippet.mode)
            tmp.replace(path)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    except OSError as error:
        raise DriverError(f"writing {path} failed: {type(error).__name__}") from error


def restore_snippets(priors: Mapping[Path, SnippetFile | None], error: BaseException) -> None:
    """Put the snippet files back as they were before an apply that failed with `error`.

    Attempts every path even if an earlier restore fails, so one unwritable directory does not abandon restoring
    another file.

    Raises:
        DriverRecoveryError: One or more files could not be restored.
    """
    failures: list[str] = []
    for path, prior in priors.items():
        try:
            replace_snippet(path, prior)
        except DriverError as recovery_error:
            failures.append(str(recovery_error))
    if failures:
        detail = "; ".join(failures)
        raise DriverRecoveryError(f"{error}; restoring the previous Caddy snippet failed: {detail}") from error


async def adapt_caddyfile(client: httpx.AsyncClient, base: str, caddyfile_path: str) -> JsonValue:
    """Have the running Caddy adapt its Caddyfile, imports included, without loading it.

    Raises:
        DriverError: Caddy rejected the Caddyfile (a syntax error or an ambiguous site, say).
    """
    resp = await client.post(
        f"{base}/adapt", content=f"import {caddyfile_path}\n", headers={"Content-Type": "text/caddyfile"}
    )
    if resp.status_code >= 400:
        detail = scrub_secrets_in_text(resp.text.strip())[:_ERROR_LIMIT]
        raise DriverError(f"Caddy could not adapt {caddyfile_path} with homelab-fleet's snippet: {detail}")
    try:
        body = resp.json()
    except ValueError as error:
        raise DriverError("Caddy POST /adapt returned no JSON") from error
    if not isinstance(body, dict) or not isinstance(body.get("result"), dict):
        raise DriverError("Caddy POST /adapt returned no adapted config")
    result: JsonValue = body["result"]
    return result


def check_adapted(
    doc: JsonValue,
    expected_route_ids: AbstractSet[str],
    render_id: str,
    caddyfile_path: str,
    snippet_path: str,
    *,
    http_port: int,
    https_port: int,
) -> None:
    """Check the adapted config serves the written snippet on matching ports without split or shadowing sites.

    Raises:
        DriverError: The Caddyfile does not import the snippet; it imports homelab-fleet sites from another file or a
            stale copy; the adapted `apps.http.http_port`/`https_port` differ from the Caddy node's; a hand-written
            site shadows one of the snippet's hosts; or another server overlaps a snippet server's port via a `bind`
            or all-addresses listener split.
    """
    found = route_markers(doc)
    missing = expected_route_ids - found
    if missing:
        raise DriverError(
            f"{caddyfile_path} does not import {snippet_path}: routes {', '.join(sorted(missing))} are missing "
            "from the adapted config. Add an `import` of the snippet (at the path Caddy sees) at the top level of "
            "the Caddyfile."
        )
    foreign = sorted(found - expected_route_ids)
    if foreign or render_markers(doc) - {render_id}:
        extra = f" (routes {', '.join(foreign)})" if foreign else ""
        raise DriverError(
            f"{caddyfile_path} imports homelab-fleet sites that are not the ones just written to {snippet_path}"
            f"{extra}: another snippet file in the import, or a stale copy where Caddy looks for the snippet. Remove "
            "it, or fix the mount so Caddy reads the file homelab-fleet writes."
        )
    _check_http_ports(doc, expected_route_ids, caddyfile_path, http_port=http_port, https_port=https_port)
    shadowed = shadowed_hosts(doc)
    if shadowed:
        raise DriverError(
            f"{caddyfile_path} also serves {', '.join(shadowed)} outside homelab-fleet's snippet, so one site would "
            "silently override the other; remove the hand-written block before applying."
        )
    split = split_bind_listeners(doc)
    if split:
        raise DriverError(
            f"{caddyfile_path} splits listeners on a snippet port ({', '.join(split)}). Connections may reach a "
            "server without homelab-fleet's routes. Remove `bind` from the hand-written site, align `default_bind`, "
            "or move the site to another port before applying."
        )
