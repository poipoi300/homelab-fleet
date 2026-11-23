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
    try:
        parts = urlsplit(origin)
        host = parts.hostname
    except ValueError:
        return None
    return host.lower() if parts.scheme in ("http", "https") and host else None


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


def resolve_http_identity(
    headers: Headers,
    client_host: str | None,
    trusted_proxies: frozenset[str],
) -> tuple[str, CapabilityTier]:
    """Authenticate an HTTP caller into `(actor, tier)` enforcing fail-closed trusted-proxy SSO boundaries.

    - Direct peer matching `trusted_proxies` (including any loopback address when a loopback proxy is configured):
      requires non-empty `Remote-User` (else 401); maps `Remote-Groups` fail-closed:
      - `fleet-operator` or `admins` -> `full_operator`
      - `fleet-apply-safe` -> `apply_safe`
      - `fleet-planner` -> `plan_only`
      - missing or unrecognized group -> `read_only`
    - Direct local loopback peer (`127.0.0.1` / `::1`) when NO loopback proxy is configured:
      `("local", "full_operator")`.
    - Untrusted non-loopback peer: rejected with HTTP 403.
    """
    peer = normalize_peer_ip(client_host)
    if _is_trusted_proxy_peer(peer, trusted_proxies):
        remote_user = headers.get("remote-user", "").strip()
        if not remote_user:
            raise ActionError("trusted proxy request missing Remote-User header", status=401)
        groups = {part.strip().lower() for part in headers.get("remote-groups", "").split(",") if part.strip()}
        if "fleet-operator" in groups or "admins" in groups:
            return remote_user, "full_operator"
        if "fleet-apply-safe" in groups:
            return remote_user, "apply_safe"
        if "fleet-planner" in groups:
            return remote_user, "plan_only"
        return remote_user, "read_only"
    if is_loopback_peer(peer):
        return "local", "full_operator"
    raise ActionError("direct non-loopback requests require an authenticated trusted reverse proxy", status=403)


def resolve_actor(headers: Headers, client_host: str | None, trusted_proxies: frozenset[str]) -> str:
    """Honor `Remote-User` strictly when the direct TCP peer matches `trusted_proxies`."""
    peer = normalize_peer_ip(client_host)
    if _is_trusted_proxy_peer(peer, trusted_proxies):
        remote_user = headers.get("remote-user", "").strip()
        if remote_user:
            return remote_user
    return "local"


class OriginGuard:
    """Reject browser requests and WebSockets whose Origin host is not allow-listed."""

    def __init__(self, app: ASGIApp, allowed_hosts: frozenset[str]) -> None:
        self.app = app
        self.allowed_hosts = allowed_hosts

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] in ("http", "websocket"):
            origin = Headers(scope=scope).get("origin")
            if origin is not None and origin_host(origin) not in self.allowed_hosts:
                await PlainTextResponse("Forbidden origin", status_code=403)(scope, receive, send)
                return
        await self.app(scope, receive, send)


def restrict_access(app: FastAPI, allowed_hosts: Iterable[str]) -> None:
    """Restrict HTTP and WebSocket traffic to explicit host names and origins."""
    hosts = frozenset(parse_host_name(name) for name in allowed_hosts)
    app.add_middleware(OriginGuard, allowed_hosts=hosts)
    patterns = [f"[{host}]" if ":" in host else host for host in sorted(hosts)]
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=patterns, www_redirect=False)
