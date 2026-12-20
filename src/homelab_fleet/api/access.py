"""Host/Origin defense and fail-closed trusted-proxy identity extraction (Authelia/Caddy SSO)."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from urllib.parse import urlsplit

from fastapi import FastAPI
from starlette.datastructures import Headers
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from homelab_fleet.core.service import ActionError, CapabilityTier

LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_LOOPBACK_PEERS: frozenset[str] = frozenset({"127.0.0.1", "::1", "localhost"})
_DNS_LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")


def _ip_literal(name: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(name)
    except ValueError:
        return None


def normalize_peer_ip(client_host: str | None) -> str | None:
    """Normalize IP literals, unwrapping IPv4-mapped IPv6 addresses (e.g. `::ffff:127.0.0.1` -> `127.0.0.1`)."""
    if not client_host:
        return None
    cleaned = client_host.strip().lower()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    literal = _ip_literal(cleaned)
    if literal is None:
        return cleaned
    if isinstance(literal, ipaddress.IPv6Address) and literal.ipv4_mapped is not None:
        return literal.ipv4_mapped.compressed
    return literal.compressed


def parse_host_name(text: str) -> str:
    """Validate and normalize one plain hostname or IP literal (no wildcards, ports, or schemes)."""
    name = text.strip().lower()
    if name.startswith("[") and name.endswith("]"):
        name = name[1:-1]
    literal = _ip_literal(name)
    if literal is not None:
        if isinstance(literal, ipaddress.IPv6Address) and literal.ipv4_mapped is not None:
            return literal.ipv4_mapped.compressed
        return literal.compressed
    if name and all(_DNS_LABEL.fullmatch(label) for label in name.split(".")):
        return name
    raise ValueError(f"{text!r} is not a plain host name or IP address")


def origin_host(origin: str) -> str | None:
    """Extract normalized host from an http(s) Origin header."""
    parsed = origin_host_and_port(origin)
    return None if parsed is None else parsed[0]


def origin_scheme_host_port(origin: str) -> tuple[str, str, int] | None:
    """Extract `(scheme, normalized_host, effective_port)` from an http(s) Origin header."""
    if any(ch in origin for ch in ("?", "#", " ", "\t", "\r", "\n")) or any(
        ord(ch) < 32 or ord(ch) == 127 for ch in origin
    ):
        return None
    try:
        parts = urlsplit(origin)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if (
        scheme not in ("http", "https")
        or not host
        or parts.username is not None
        or parts.password is not None
        or parts.path not in ("", "/")
        or parts.query
        or parts.fragment
    ):
        return None
    if parts.path == "/":
        return None
    normalized = normalize_peer_ip(host) or host.lower()
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    return scheme, normalized, effective_port


def origin_host_and_port(origin: str) -> tuple[str, int] | None:
    """Extract `(normalized_host, effective_port)` from an http(s) Origin header."""
    parsed = origin_scheme_host_port(origin)
    return None if parsed is None else (parsed[1], parsed[2])


def _scope_peer_ip(scope: Scope) -> str | None:
    client = scope.get("client")
    if isinstance(client, (tuple, list)) and client and isinstance(client[0], str):
        return normalize_peer_ip(client[0])
    return None


def _parse_host_header(raw: str) -> tuple[str, int | None] | None:
    """Strictly parse a Host / X-Forwarded-Host header (`host` or `host:port`), rejecting URL/injection syntax."""
    if not raw or any(ord(ch) <= 0x20 or ord(ch) == 0x7F or ch in "/?#@\\" for ch in raw):
        return None
    if raw.endswith(":"):
        return None
    try:
        parts = urlsplit(f"http://{raw}")
        port = parts.port
    except ValueError:
        return None
    if parts.hostname is None or (port is not None and not 1 <= port <= 65535):
        return None
    try:
        normalized_host = parse_host_name(parts.hostname)
    except ValueError:
        return None
    return normalized_host, port


def _request_effective_scheme_and_port(
    scope: Scope,
    headers: Headers,
    trusted_proxies: frozenset[str],
) -> tuple[str, int | None]:
    peer = _scope_peer_ip(scope)
    is_proxied = _is_trusted_proxy_peer(peer, trusted_proxies)

    raw_scheme = str(scope.get("scheme", "http")).lower()
    if is_proxied:
        x_proto = headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        if x_proto in ("https", "wss", "http", "ws"):
            raw_scheme = x_proto
    expected_scheme = "https" if raw_scheme in ("https", "wss") else "http"
    default_port = 443 if expected_scheme == "https" else 80

    host_header = headers.get("x-forwarded-host", "").split(",")[0].strip() if is_proxied else ""
    if not host_header:
        host_header = headers.get("host", "").strip()
    if host_header:
        parsed_host = _parse_host_header(host_header)
        if parsed_host is None:
            return expected_scheme, None
        _hostname, parsed_port = parsed_host
        if parsed_port is not None:
            return expected_scheme, parsed_port
        if is_proxied:
            x_port = headers.get("x-forwarded-port", "").split(",")[0].strip()
            if x_port.isdigit():
                port_num = int(x_port)
                if 1 <= port_num <= 65535:
                    return expected_scheme, port_num
        return expected_scheme, default_port
    server = scope.get("server")
    if isinstance(server, (tuple, list)) and len(server) >= 2 and isinstance(server[1], int):
        return expected_scheme, server[1]
    return expected_scheme, default_port


def is_loopback_peer(client_host: str | None) -> bool:
    """Return True strictly when the direct TCP peer is local loopback."""
    normalized = normalize_peer_ip(client_host)
    if not normalized:
        return False
    if normalized in _LOOPBACK_PEERS:
        return True
    literal = _ip_literal(normalized)
    return literal is not None and literal.is_loopback


def _is_trusted_proxy_peer(peer: str | None, trusted_proxies: frozenset[str]) -> bool:
    if not peer or not trusted_proxies:
        return False
    normalized_proxies = {normalize_peer_ip(proxy) for proxy in trusted_proxies}
    if peer in normalized_proxies:
        return True
    # Fail-closed loopback proxy rule: if any loopback proxy is configured (e.g. --trusted-proxy 127.0.0.1),
    # ALL loopback peers (::1, ::ffff:127.0.0.1, 127.0.0.2) must authenticate as proxied requests.
    return is_loopback_peer(peer) and any(is_loopback_peer(proxy) for proxy in normalized_proxies)


def secure_operator_id(scope: Scope, trusted_proxies: frozenset[str], actor: str) -> str | None:
    """Device approval codes require HTTPS beyond the local operator's own machine."""
    peer = _scope_peer_ip(scope)
    if is_loopback_peer(peer) and not _is_trusted_proxy_peer(peer, trusted_proxies):
        return "local"
    scheme, _ = _request_effective_scheme_and_port(scope, Headers(scope=scope), trusted_proxies)
    # A trusted proxy can legitimately have an SSO account called "local".
    return f"proxy:{actor}" if scheme == "https" else None


def _rate_limit_key(ip_text: str) -> str:
    """Normalize IPv6 addresses to their /64 prefix so /64 cycling cannot exhaust the rate-limit table."""
    literal = _ip_literal(ip_text)
    if isinstance(literal, ipaddress.IPv6Address) and not literal.is_loopback:
        return str(ipaddress.IPv6Network((literal, 64), strict=False))
    return ip_text


def resolve_enroll_client_key(
    headers: Headers,
    client_host: str | None,
    trusted_proxies: frozenset[str],
) -> str:
    """Resolve a normalized rate-limiter key for `/api/enroll` (honoring X-Forwarded-For only from trusted proxies)."""
    peer = normalize_peer_ip(client_host)
    if _is_trusted_proxy_peer(peer, trusted_proxies):
        xff_values = headers.getlist("x-forwarded-for")
        chain = [normalize_peer_ip(part) for header in xff_values for part in header.split(",") if part.strip()]
        for candidate in reversed(chain):
            if candidate and not _is_trusted_proxy_peer(candidate, trusted_proxies):
                return _rate_limit_key(candidate)
    return _rate_limit_key(peer) if peer else "unknown"


def _extract_remote_user(headers: Headers) -> str | None:
    users = [value.strip() for value in headers.getlist("remote-user") if value.strip()]
    if len(users) > 1:
        raise ActionError("multiple Remote-User headers are not allowed", status=401)
    return users[0] if users else None


def resolve_http_identity(
    headers: Headers,
    client_host: str | None,
    trusted_proxies: frozenset[str],
    *,
    allow_local_operator: bool = True,
) -> tuple[str, CapabilityTier]:
    """Authenticate an HTTP caller into `(actor, tier)` enforcing fail-closed trusted-proxy SSO boundaries.

    - Direct peer matching `trusted_proxies` (including any loopback address when a loopback proxy is configured):
      requires a single non-empty `Remote-User` (else 401) and at most one `Remote-Groups` header (duplicate
      `Remote-Groups` headers fail closed with 401):
      - `fleet-operator` or `admins` -> `full_operator`
      - `fleet-apply-safe` -> `apply_safe`
      - `fleet-planner` -> `plan_only`
      - missing or unrecognized group -> `read_only`
    - Direct local loopback peer (`127.0.0.1` / `::1`) when NO loopback proxy is configured and
      `allow_local_operator=True`: `("local", "full_operator")`.
    - Untrusted non-loopback peer (or direct loopback when `allow_local_operator=False`): rejected with HTTP 403.
    """
    peer = normalize_peer_ip(client_host)
    if _is_trusted_proxy_peer(peer, trusted_proxies):
        remote_user = _extract_remote_user(headers)
        if not remote_user:
            raise ActionError("trusted proxy request missing Remote-User header", status=401)
        raw_groups = headers.getlist("remote-groups")
        if len(raw_groups) > 1:
            raise ActionError("multiple Remote-Groups headers are not allowed", status=401)
        groups = {part.strip().lower() for raw_header in raw_groups for part in raw_header.split(",") if part.strip()}
        if "fleet-operator" in groups or "admins" in groups:
            return remote_user, "full_operator"
        if "fleet-apply-safe" in groups:
            return remote_user, "apply_safe"
        if "fleet-planner" in groups:
            return remote_user, "plan_only"
        return remote_user, "read_only"
    if allow_local_operator and is_loopback_peer(peer):
        return "local", "full_operator"
    if not allow_local_operator and is_loopback_peer(peer):
        raise ActionError("direct local operator access is disabled; authenticate through a trusted proxy", status=403)
    raise ActionError("direct non-loopback requests require an authenticated trusted reverse proxy", status=403)


def resolve_actor(headers: Headers, client_host: str | None, trusted_proxies: frozenset[str]) -> str:
    """Honor `Remote-User` strictly when the direct TCP peer matches `trusted_proxies`."""
    peer = normalize_peer_ip(client_host)
    if _is_trusted_proxy_peer(peer, trusted_proxies):
        remote_user = _extract_remote_user(headers)
        if remote_user:
            return remote_user
    return "local"


class OriginGuard:
    """Reject browser HTTP requests and WebSockets whose Origin scheme, host, or port mismatches the server."""

    def __init__(
        self,
        app: ASGIApp,
        allowed_hosts: frozenset[str],
        trusted_proxies: frozenset[str] = frozenset(),
    ) -> None:
        self.app = app
        self.allowed_hosts = allowed_hosts
        self.trusted_proxies = trusted_proxies

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] in ("http", "websocket"):
            headers = Headers(scope=scope)
            peer = _scope_peer_ip(scope)
            proxied_host: str | None = None
            if _is_trusted_proxy_peer(peer, self.trusted_proxies) and "x-forwarded-host" in headers:
                xfh_headers = headers.getlist("x-forwarded-host")
                xfh_tokens = [part.strip() for header in xfh_headers for part in header.split(",")]
                parsed_entries = [_parse_host_header(token) for token in xfh_tokens]
                first_entry = parsed_entries[0] if parsed_entries else None
                if (
                    not parsed_entries
                    or any(entry is None or entry[0] not in self.allowed_hosts for entry in parsed_entries)
                    or first_entry is None
                ):
                    if scope["type"] == "websocket":
                        await send({"type": "websocket.close", "code": 1008})
                        return
                    await PlainTextResponse("Malformed or unauthorized X-Forwarded-Host", status_code=403)(
                        scope, receive, send
                    )
                    return
                proxied_host = first_entry[0]
            origins = headers.getlist("origin")
            if len(origins) > 1:
                if scope["type"] == "websocket":
                    await send({"type": "websocket.close", "code": 1008})
                    return
                await PlainTextResponse("Forbidden origin", status_code=403)(scope, receive, send)
                return
            origin = origins[0] if origins else None
            if origin is not None:
                parsed = origin_scheme_host_port(origin)
                expected_scheme, expected_port = _request_effective_scheme_and_port(
                    scope, headers, self.trusted_proxies
                )
                effective_host: str | None = proxied_host
                if effective_host is None:
                    raw_host = headers.get("host", "").strip()
                    if raw_host:
                        parsed_host_hdr = _parse_host_header(raw_host)
                        effective_host = parsed_host_hdr[0] if parsed_host_hdr is not None else ""
                host_ok = (
                    parsed is not None
                    and parsed[1] in self.allowed_hosts
                    and (effective_host is None or parsed[1] == effective_host)
                )
                if (
                    parsed is None
                    or parsed[0] != expected_scheme
                    or not host_ok
                    or expected_port is None
                    or parsed[2] != expected_port
                ):
                    if scope["type"] == "websocket":
                        await send({"type": "websocket.close", "code": 1008})
                        return
                    await PlainTextResponse("Forbidden origin", status_code=403)(scope, receive, send)
                    return
        await self.app(scope, receive, send)


def restrict_access(
    app: FastAPI,
    allowed_hosts: Iterable[str],
    trusted_proxies: Iterable[str] = (),
) -> None:
    """Restrict HTTP and WebSocket traffic to explicit host names and origins."""
    hosts = frozenset(parse_host_name(name) for name in allowed_hosts)
    proxies = frozenset(parse_host_name(ip) for ip in trusted_proxies)
    app.add_middleware(OriginGuard, allowed_hosts=hosts, trusted_proxies=proxies)
    patterns = [f"[{host}]" if ":" in host else host for host in sorted(hosts)]
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=patterns, www_redirect=False)
