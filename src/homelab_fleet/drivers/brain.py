"""Brain-1 (`.2`) hub drivers: Caddy Admin API, Authelia YAML rules, bare-metal WireGuard, and App Services."""

from __future__ import annotations

import asyncio
import copy
import json
import time
from collections.abc import Coroutine, Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import yaml
from pydantic import JsonValue

from homelab_fleet.domain.planner import PlanStep, auth_policy_sort_key, effective_auth_policy
from homelab_fleet.domain.rack import management_ip_of
from homelab_fleet.domain.secrets import scrub_secrets_in_text
from homelab_fleet.domain.topology import (
    AppServiceConfig,
    AutheliaAuthConfig,
    AuthPolicyEdgeData,
    CaddyProxyConfig,
    FleetNode,
    HttpUpstreamEdgeData,
    NodeKind,
    TopologyGraph,
    WireGuardPeerEdgeData,
    WireGuardVpnConfig,
)
from homelab_fleet.drivers.base import NodeObservation
from homelab_fleet.drivers.caddyfile import (
    AUTHELIA_FORWARD_AUTH_URI,
    DEFAULT_SNIPPET_MODE,
    IDENTITY_HEADERS,
    PRIVATE_RANGES,
    CaddyRoute,
    SnippetFile,
    adapt_caddyfile,
    check_adapted,
    read_owned_snippet,
    render_caddyfile_snippet,
    replace_snippet,
    restore_snippets,
)
from homelab_fleet.drivers.protocol import (
    ApplySnapshot,
    DriverContext,
    DriverError,
    DriverRecoveryError,
    StepOutcome,
    host_identity_matches,
)
from homelab_fleet.drivers.service_contract import resolve_verified_contract, systemd_user_bus_available


def _join_host_port(host: str, port: int) -> str:
    """`host:port`, with an IPv6 literal in brackets so its colons cannot be read as the port's."""
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _caddy_admin_url(node: FleetNode, graph: TopologyGraph) -> str:
    override_url = node.overrides.get("admin_url")
    if isinstance(override_url, str) and override_url.strip():
        return override_url.strip().rstrip("/")
    assert isinstance(node.config, CaddyProxyConfig)
    host = graph.node_map().get(node.config.host_node_id)
    ip = management_ip_of(host) if host is not None else None
    return f"http://{_join_host_port(ip or '127.0.0.1', 2019)}"


def _authelia_health_url(node: FleetNode, graph: TopologyGraph) -> str:
    assert isinstance(node.config, AutheliaAuthConfig)
    host = graph.node_map().get(node.config.host_node_id)
    ip = management_ip_of(host) if host is not None else None
    return f"http://{_join_host_port(ip or '127.0.0.1', node.config.port)}/api/health"


CADDY_MANAGED_SERVER_PREFIX = "homelab_fleet_"
CADDY_MANAGED_ROUTE_ID_PREFIX = "homelab-fleet:"
_CADDY_SERVER_NAMES: dict[str, str] = {"https": "homelab_fleet_https", "lan_http": "homelab_fleet_lan_http"}
_UNMANAGED_PREVIEW_LIMIT = 5
_CADDY_ERROR_LIMIT = 300


def _forward_auth_handler(authelia_addr: str) -> JsonValue:
    """Authelia check in the JSON shape `caddy adapt` emits for the Caddyfile `forward_auth` directive.

    A 2xx answer copies each non-empty `Remote-*` header from Authelia onto the request and lets the chain continue
    to the upstream; any other answer (a login redirect or 401) is sent to the client as is.
    """
    copy_routes: list[JsonValue] = [{"handle": [{"handler": "vars"}]}]
    for header in IDENTITY_HEADERS:
        placeholder = f"{{http.reverse_proxy.header.{header}}}"
        copy_routes.append(
            {
                "handle": [{"handler": "headers", "request": {"set": {header: [placeholder]}}}],
                "match": [{"not": [{"vars": {placeholder: [""]}}]}],
            }
        )
    return {
        "handler": "reverse_proxy",
        "upstreams": [{"dial": authelia_addr}],
        "rewrite": {"method": "GET", "uri": AUTHELIA_FORWARD_AUTH_URI},
        "headers": {
            "request": {
                "set": {"X-Forwarded-Method": ["{http.request.method}"], "X-Forwarded-Uri": ["{http.request.uri}"]}
            }
        },
        "handle_response": [{"match": {"status_code": [2]}, "routes": copy_routes}],
    }


def _caddy_route(route: CaddyRoute) -> JsonValue:
    handlers: list[JsonValue] = [{"handler": "headers", "request": {"delete": list(IDENTITY_HEADERS)}}]
    if route.authelia_addr is not None:
        handlers.append({"handler": "subroute", "routes": [{"handle": [_forward_auth_handler(route.authelia_addr)]}]})
    handlers.append(
        {
            "handler": "reverse_proxy",
            "upstreams": [{"dial": route.dial}],
            "transport": {"protocol": "http", **({"tls": {}} if route.tls_upstream else {})},
        }
    )
    matcher: dict[str, JsonValue] = {"host": [route.hostname]}
    if route.entrypoint == "lan_http":
        matcher["remote_ip"] = {"ranges": list(PRIVATE_RANGES)}
    return {
        "@id": f"{CADDY_MANAGED_ROUTE_ID_PREFIX}{route.edge_id}",
        "match": [matcher],
        "handle": handlers,
        "terminal": True,
    }


def collect_caddy_routes(node: FleetNode, graph: TopologyGraph) -> list[CaddyRoute]:
    """Compile the proxy's `http_upstream` edges, in edge-id order, with the Authelia check each one needs.

    Raises:
        DriverError: A route requires authentication but the graph has no live Authelia node to enforce it.
    """
    assert isinstance(node.config, CaddyProxyConfig)
    node_map = graph.node_map()
    authelia_node = next(
        (n for n in graph.nodes if isinstance(n.config, AutheliaAuthConfig) and n.lifecycle == "live"),
        None,
    )
    authelia_addr = "authelia:9091"
    if authelia_node is not None and isinstance(authelia_node.config, AutheliaAuthConfig):
        authelia_host = node_map.get(authelia_node.config.host_node_id)
        host_ip = management_ip_of(authelia_host) if authelia_host is not None else None
        if host_ip:
            authelia_addr = _join_host_port(host_ip, authelia_node.config.port)

    routes: list[CaddyRoute] = []
    for edge in sorted(graph.edges, key=lambda e: e.id):
        if edge.source_node != node.id or not isinstance(edge.data, HttpUpstreamEdgeData):
            continue
        target = node_map.get(edge.target_node)
        upstream_ip = management_ip_of(target) if target else None
        if upstream_ip is None and target is not None and isinstance(target.config, AppServiceConfig):
            host = node_map.get(target.config.host_node_id)
            upstream_ip = management_ip_of(host) if host else None
        dial = _join_host_port(upstream_ip or "127.0.0.1", edge.data.upstream_port)
        matched_policy = effective_auth_policy(graph, node.id, edge.data.hostname)
        bypass = (not edge.data.auth_required) or (matched_policy is not None and matched_policy.policy == "bypass")
        if not bypass and authelia_node is None:
            raise DriverError(
                f"Caddy route {edge.data.hostname!r} requires authentication but no live Authelia node enforces it"
            )
        routes.append(
            CaddyRoute(
                edge_id=edge.id,
                hostname=edge.data.hostname,
                entrypoint=edge.data.entrypoint,
                dial=dial,
                tls_upstream=edge.data.tls_upstream,
                authelia_addr=None if bypass else authelia_addr,
            )
        )
    return routes


def render_caddy_servers(node: FleetNode, graph: TopologyGraph) -> dict[str, JsonValue]:
    """Compile the homelab-fleet-owned Caddy servers from `http_upstream` and `auth_policy` edges.

    `https` routes land on a TLS server on the proxy's HTTPS port and `lan_http` routes on a plain-HTTP server on its
    HTTP port, mirroring a Caddyfile's `https://` and `http://` site blocks. `lan_http` routes match only clients
    from private ranges (LAN, WireGuard), and TLS and plain HTTP are set explicitly so non-default ports behave the
    same as 443 and 80. A server is emitted only when it has routes, so an instance never binds a port homelab-fleet
    has nothing to serve on. Every route carries an `@id` under `CADDY_MANAGED_ROUTE_ID_PREFIX` so ownership can be
    checked on the live instance.

    Raises:
        DriverError: A route requires authentication but the graph has no live Authelia node to enforce it.
    """
    assert isinstance(node.config, CaddyProxyConfig)
    routes_by_entrypoint: dict[str, list[JsonValue]] = {name: [] for name in _CADDY_SERVER_NAMES}
    for route in collect_caddy_routes(node, graph):
        routes_by_entrypoint[route.entrypoint].append(_caddy_route(route))
    servers: dict[str, JsonValue] = {}
    if routes_by_entrypoint["https"]:
        servers[_CADDY_SERVER_NAMES["https"]] = {
            "listen": [f":{node.config.https_port}"],
            "routes": routes_by_entrypoint["https"],
            "tls_connection_policies": [{}],
        }
    if routes_by_entrypoint["lan_http"]:
        servers[_CADDY_SERVER_NAMES["lan_http"]] = {
            "listen": [f":{node.config.http_port}"],
            "routes": routes_by_entrypoint["lan_http"],
            "automatic_https": {"disable": True},
        }
    return servers


def render_caddy_config(node: FleetNode, graph: TopologyGraph) -> dict[str, JsonValue]:
    """Deterministically compile the Caddy Admin JSON config a fresh instance would run for `node`."""
    return merge_managed_caddy_servers({}, render_caddy_servers(node, graph))


def _route_hosts(route: JsonValue) -> list[str]:
    matchers = route.get("match") if isinstance(route, dict) else None
    if not isinstance(matchers, list):
        return []
    hosts: list[str] = []
    for matcher in matchers:
        names = matcher.get("host") if isinstance(matcher, dict) else None
        if isinstance(names, list):
            hosts.extend(name for name in names if isinstance(name, str))
    return hosts


def _is_managed_route(route: JsonValue) -> bool:
    route_id = route.get("@id") if isinstance(route, dict) else None
    return isinstance(route_id, str) and route_id.startswith(CADDY_MANAGED_ROUTE_ID_PREFIX)


def _describe_unmanaged(server_name: str, routes: list[JsonValue]) -> str:
    hosts = sorted({host for route in routes for host in _route_hosts(route)})
    return f"server {server_name!r} ({', '.join(hosts) if hosts else f'{len(routes)} route(s) without host matcher'})"


def partition_caddy_config(doc: JsonValue) -> tuple[dict[str, JsonValue], list[str]]:
    """Split a live Caddy config into homelab-fleet-owned servers and descriptions of everything it does not own.

    A server is owned when its name starts with `CADDY_MANAGED_SERVER_PREFIX`; any route inside it without a managed
    `@id` (for example one added by hand through the Admin API) is reported as unmanaged. Non-HTTP apps and top-level
    settings (`admin`, `logging`, `storage`) are neither owned nor sites, so they are not reported.
    """
    if doc is None:
        return {}, []
    if not isinstance(doc, dict):
        return {}, ["non-object config document"]
    apps = doc.get("apps", {})
    http_app = apps.get("http", {}) if isinstance(apps, dict) else None
    servers = http_app.get("servers", {}) if isinstance(http_app, dict) else None
    if not isinstance(servers, dict):
        return {}, ["unparseable apps.http.servers"]
    managed: dict[str, JsonValue] = {}
    unmanaged: list[str] = []
    for name, server in sorted(servers.items()):
        raw_routes = server.get("routes", []) if isinstance(server, dict) else None
        routes: list[JsonValue] = raw_routes if isinstance(raw_routes, list) else []
        if not name.startswith(CADDY_MANAGED_SERVER_PREFIX) or not isinstance(raw_routes, list):
            unmanaged.append(_describe_unmanaged(name, routes))
            continue
        foreign = [route for route in routes if not _is_managed_route(route)]
        if foreign:
            unmanaged.append(_describe_unmanaged(name, foreign))
        managed[name] = server
    return managed, unmanaged


def merge_managed_caddy_servers(live: JsonValue, managed: Mapping[str, JsonValue]) -> dict[str, JsonValue]:
    """Return `live` with its homelab-fleet-owned servers replaced by `managed`, leaving everything else intact."""
    doc: dict[str, JsonValue] = copy.deepcopy(live) if isinstance(live, dict) else {}
    apps = doc.get("apps")
    apps = apps if isinstance(apps, dict) else {}
    http_app = apps.get("http")
    http_app = http_app if isinstance(http_app, dict) else {}
    servers = http_app.get("servers")
    servers = servers if isinstance(servers, dict) else {}
    kept = {name: srv for name, srv in servers.items() if not name.startswith(CADDY_MANAGED_SERVER_PREFIX)}
    owned = {name: managed[name] for name in sorted(managed) if name.startswith(CADDY_MANAGED_SERVER_PREFIX)}
    http_app["servers"] = {**kept, **owned}
    apps["http"] = http_app
    doc["apps"] = apps
    return doc


async def _read_caddy_config(client: httpx.AsyncClient, base: str) -> tuple[JsonValue, str]:
    """GET the whole live config and its `Etag`, which later writes send back as `If-Match`."""
    resp = await client.get(f"{base}/config/")
    if resp.status_code >= 400:
        raise DriverError(f"Caddy GET /config/ failed (HTTP {resp.status_code})")
    etag = resp.headers.get("Etag")
    if not etag:
        raise DriverError(
            "Caddy GET /config/ returned no Etag, so writes cannot be guarded with If-Match; check that nothing in "
            "front of the Admin API strips response headers"
        )
    doc: JsonValue = resp.json()
    return doc, etag


# Statuses a proxy in front of the Admin API answers with; Caddy itself answers a refused load with 4xx or 500.
_GATEWAY_STATUSES = frozenset({502, 503, 504})


async def _write_caddy_config(client: httpx.AsyncClient, base: str, doc: JsonValue, etag: str) -> None:
    """Replace the whole running config; Caddy keeps the previous one when it refuses the new one.

    Raises:
        DriverError: Caddy refused the config, so it still runs the previous one.
        httpx.HTTPError: No answer from Caddy itself (a lost response, or a gateway's 502-504): it may run either.
    """
    resp = await client.post(
        f"{base}/config/",
        content=json.dumps(doc),
        headers={"Content-Type": "application/json", "If-Match": etag},
    )
    if resp.status_code == 412:
        raise DriverError("Caddy config changed during the write (HTTP 412); re-run the plan", retryable=True)
    if resp.status_code in _GATEWAY_STATUSES:
        # A proxy answered, not Caddy, which may have loaded the config anyway: as uncertain as a cut-off request.
        raise httpx.HTTPStatusError(
            f"a gateway answered Caddy POST /config/ with HTTP {resp.status_code}", request=resp.request, response=resp
        )
    if resp.status_code >= 400:
        detail = scrub_secrets_in_text(resp.text.strip())[:_CADDY_ERROR_LIMIT]
        raise DriverError(f"Caddy POST /config/ failed (HTTP {resp.status_code}): {detail}")


def _same_config(left: JsonValue, right: JsonValue) -> bool:
    """Type-sensitive JSON equality: Python's `==` takes `1` for `true`, Caddy does not."""
    return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)


def _admin_settings(doc: JsonValue) -> JsonValue:
    return doc.get("admin") if isinstance(doc, dict) else None


async def _put_back_running(client: httpx.AsyncClient, base: str, running: JsonValue, installed: JsonValue) -> None:
    """Load `running` back if Caddy runs `installed`; refuse to overwrite any third config someone else loaded.

    Raises:
        DriverError: Caddy runs a config this apply did not load, or the read or load failed.
    """
    live, etag = await _read_caddy_config(client, base)
    if _same_config(live, running):
        return
    if not _same_config(live, installed):
        raise _changed_since_load()
    await _write_caddy_config(client, base, running, etag)


def _changed_since_load() -> DriverError:
    return DriverError(
        "Caddy's running config changed after homelab-fleet's load, so it is left as it is; check it and reload "
        "the Caddyfile by hand"
    )


async def _recover_cut_off_load(
    ctx: DriverContext, base: str, running: JsonValue, installed: JsonValue, error: BaseException
) -> None:
    """After a load cut off mid-request, make sure Caddy runs `running` again, on a client of its own.

    Raises:
        DriverRecoveryError: The previous config could not be confirmed or loaded back.
    """
    try:
        async with ctx.http_client() as client:
            await _put_back_running(client, base, running, installed)
    except (DriverError, httpx.HTTPError, ValueError) as recovery_error:
        raise DriverRecoveryError(f"{error}; restoring Caddy's previous config failed: {recovery_error}") from error


async def _finish[T](recovery: Coroutine[Any, Any, T]) -> T:
    """Await `recovery` to its end even if this task is cancelled meanwhile, so a failed recovery is never lost.

    `asyncio.shield` alone would let the caller see only `CancelledError` while the recovery's error went unseen.
    The cancellation is re-raised once the recovery succeeded; a recovery error takes its place.
    """
    task = asyncio.ensure_future(recovery)
    cancellation: asyncio.CancelledError | None = None
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError as error:
            if task.cancelled():
                raise
            cancellation = error
    result = task.result()
    if cancellation is not None:
        raise cancellation
    return result


def _moved_snippet(before: object, snippet_path: str) -> Path | None:
    """Return the snippet file an apply moves away from, which must not stay imported beside its replacement.

    A moved snippet left in place would define every site twice. None when nothing is left to remove: the snippet did
    not move, the old path names the same file through a symlink, or the old directory is gone (a copy that Caddy
    still sees through a mount of its own is refused once the Caddyfile is adapted).
    """
    if not isinstance(before, CaddyProxyConfig) or before.management != "caddyfile_snippet":
        return None
    if before.caddyfile_snippet_path is None:
        return None
    old = Path(before.caddyfile_snippet_path)
    try:
        same = old.resolve() == Path(snippet_path).resolve()
        parent_exists = old.parent.is_dir()
    except (OSError, RuntimeError) as error:
        raise DriverError(f"cannot inspect previous Caddy snippet path {old}: {type(error).__name__}") from error
    if same or not parent_exists:
        return None
    return old


def _require_unchanged_since_apply(change: _SnippetChange, path: Path) -> None:
    """Refuse a snippet file that is neither what the apply wrote nor what it replaced: someone changed it since.

    Raises:
        DriverError: The file changed since the apply, or it cannot be read.
    """
    if read_owned_snippet(path) not in (change.written[path], change.priors[path]):
        raise DriverError(
            f"refusing to roll back {path}: it changed after homelab-fleet wrote it; check it and reload the "
            "Caddyfile by hand"
        )


def _restore_files(change: _SnippetChange, target: Mapping[Path, SnippetFile | None]) -> None:
    """Put each snippet file to `target`, checking just before each write that it is still one this apply knows.

    Raises:
        DriverError: A file changed since the apply wrote it (it is neither that nor the prior), or a write failed.
    """
    for path, wanted in target.items():
        _require_unchanged_since_apply(change, path)
        replace_snippet(path, wanted)


def _match_files(live: JsonValue, change: _SnippetChange, error: BaseException) -> bool:
    """After a rollback step failed with `error`, leave on disk the snippet files of the config Caddy runs (`live`).

    Returns:
        Whether Caddy runs the config from before the apply, so the files are the previous ones too.

    Raises:
        DriverRecoveryError: Caddy runs a third config, or the files could not be put back.
    """
    if not _same_config(live, change.running) and not _same_config(live, change.installed):
        raise DriverRecoveryError(f"{error}; {_changed_since_load()}") from error
    restored = _same_config(live, change.running)
    try:
        _restore_files(change, change.priors if restored else change.written)
    except DriverError as recovery_error:
        raise DriverRecoveryError(f"{error}; restoring the previous Caddy snippet failed: {recovery_error}") from error
    return restored


async def _match_files_to_running(ctx: DriverContext, change: _SnippetChange, error: BaseException) -> bool:
    """After a rollback load was cut off, re-read Caddy and leave on disk the snippet files of the config it runs.

    Returns:
        Whether Caddy runs the config from before the apply, so the files are the previous ones too.

    Raises:
        DriverRecoveryError: Caddy's config could not be read, it runs a third config, or the files could not be put
            back.
    """
    try:
        async with ctx.http_client() as client:
            live, _etag = await _read_caddy_config(client, change.base)
    except (DriverError, httpx.HTTPError, ValueError) as read_error:
        raise DriverRecoveryError(f"{error}; could not read which config Caddy runs: {read_error}") from error
    return _match_files(live, change, error)


def render_authelia_access_control(node: FleetNode, graph: TopologyGraph) -> str:
    """Render deterministic Authelia `access_control` YAML rules ranked by specificity (exact > deeper wildcard)."""
    assert isinstance(node.config, AutheliaAuthConfig)
    auth_edges = sorted(
        (
            (edge.id, edge.data)
            for edge in graph.edges
            if edge.source_node == node.id and isinstance(edge.data, AuthPolicyEdgeData)
        ),
        key=auth_policy_sort_key,
    )
    rules: list[dict[str, Any]] = []
    for _edge_id, data in auth_edges:
        rule: dict[str, Any] = {"domain": data.domain_pattern, "policy": data.policy}
        if data.justification:
            rule["comment"] = data.justification
        rules.append(rule)

    doc = {
        "access_control": {
            "default_policy": node.config.default_policy,
            "rules": rules,
        }
    }
    return yaml.safe_dump(doc, sort_keys=False, default_flow_style=False, allow_unicode=False)


@dataclass(frozen=True)
class _AdminChange:
    """The homelab-fleet servers an admin_api apply replaced, read by the same GET its guarded write used."""

    base: str
    prior_managed: dict[str, JsonValue]


@dataclass(frozen=True)
class _SnippetChange:
    """What a caddyfile_snippet apply replaced: the snippet files (None: absent) and the config Caddy was running."""

    base: str
    priors: dict[Path, SnippetFile | None]
    written: dict[Path, SnippetFile | None]
    running: JsonValue
    installed: JsonValue


def _require_caddy_host(node: FleetNode, graph: TopologyGraph, ctx: DriverContext) -> None:
    """Refuse snippet writes unless the control plane runs on the Caddy node's host, the only place it can write."""
    assert isinstance(node.config, CaddyProxyConfig)
    host_id = node.config.host_node_id
    if ctx.local_host_node_id is None or host_id != ctx.local_host_node_id:
        raise DriverError(
            f"refusing to write the Caddy snippet for {node.id!r} on remote host {host_id!r} (local host is "
            f"{ctx.local_host_node_id!r}); caddyfile_snippet mode applies only on the Caddy host itself"
        )
    if not host_identity_matches(graph.node_map().get(host_id), ctx.observed_hostname):
        raise DriverError(
            f"refusing to write the Caddy snippet for {node.id!r}: observed host {ctx.observed_hostname!r} does not "
            f"match {host_id!r}"
        )


class CaddyDriver:
    """Caddy driver with two management modes; it never edits configuration it did not write.

    `admin_api` owns only the `homelab_fleet_*` servers: writes go through `POST /config/` guarded by `If-Match`,
    carry every setting and app outside those servers over verbatim, and are refused while the instance serves sites
    homelab-fleet does not manage, since its servers would collide with those sites' listeners and a Caddyfile reload
    would discard the write anyway. `caddyfile_snippet` serves a Caddyfile-managed Caddy instead: it rewrites only the
    snippet file the Caddyfile imports, has Caddy adapt the whole Caddyfile, checks the result, and loads exactly that.
    Each apply records what it replaced from the same read its guarded write used, so rollback restores exactly that.
    """

    node_kinds: tuple[NodeKind, ...] = ("caddy_proxy",)
    supports_apply: bool = True

    def __init__(self) -> None:
        # step_id -> what that step's apply replaced; dropped once its run commits or the rollback succeeds.
        self._applied: dict[str, _AdminChange | _SnippetChange] = {}

    async def observe(self, node: FleetNode, graph: TopologyGraph, ctx: DriverContext) -> NodeObservation:
        if not isinstance(node.config, CaddyProxyConfig):
            raise DriverError(f"CaddyDriver cannot observe node kind {node.kind!r}")
        now = time.time()
        base = _caddy_admin_url(node, graph)
        try:
            async with ctx.http_client() as client:
                resp = await client.get(f"{base}/config/")
                if resp.status_code >= 400:
                    return NodeObservation(
                        node_id=node.id,
                        status="degraded",
                        observed_at=now,
                        detail=f"Caddy Admin API returned HTTP {resp.status_code}",
                    )
                doc = resp.json()
                servers = doc.get("apps", {}).get("http", {}).get("servers", {}) if isinstance(doc, dict) else {}
                route_count = sum(
                    len(srv.get("routes", []))
                    for srv in servers.values()
                    if isinstance(srv, dict) and isinstance(srv.get("routes"), list)
                )
                _managed, unmanaged = partition_caddy_config(doc)
                blocked = (
                    f"; live apply blocked by {len(unmanaged)} unmanaged site group(s)"
                    if unmanaged and node.config.management == "admin_api"
                    else ""
                )
                return NodeObservation(
                    node_id=node.id,
                    status="online",
                    observed_at=now,
                    detail=f"Caddy Admin API online ({route_count} routes{blocked})",
                    listening_ports=[node.config.http_port, node.config.https_port],
                    metrics={"routes": route_count, "unmanaged_site_groups": len(unmanaged)},
                )
        except (httpx.HTTPError, ValueError) as error:
            return NodeObservation(
                node_id=node.id,
                status="offline",
                observed_at=now,
                detail=f"Caddy Admin API unreachable: {type(error).__name__}",
            )

    async def snapshot(self, node: FleetNode, graph: TopologyGraph, ctx: DriverContext) -> ApplySnapshot:
        """Capture only the homelab-fleet-owned servers; rollback never needs, or touches, anything else."""
        if not isinstance(node.config, CaddyProxyConfig):
            raise DriverError(f"CaddyDriver cannot snapshot node kind {node.kind!r}")
        if node.config.management == "caddyfile_snippet":
            # The apply records the snippet files and running config it replaces, from the read its write uses.
            return ApplySnapshot(
                node_id=node.id, driver_kind="caddy_proxy", payload={"management": "caddyfile_snippet"}
            )
        base = _caddy_admin_url(node, graph)
        try:
            async with ctx.http_client() as client:
                doc, _etag = await _read_caddy_config(client, base)
        except (httpx.HTTPError, ValueError, DriverError) as error:
            # Every apply records what it replaces from the endpoint it writes, so rollback never needs this read.
            # The committed endpoint may be unreachable, for example while switching to caddyfile_snippet at a new
            # admin_url; only a rollback with no apply record falls back to the snapshot, and refuses without one.
            return ApplySnapshot(
                node_id=node.id, driver_kind="caddy_proxy", payload={"admin_api_unavailable": type(error).__name__}
            )
        managed, _unmanaged = partition_caddy_config(doc)
        return ApplySnapshot(node_id=node.id, driver_kind="caddy_proxy", payload={"managed_servers": managed})

    async def apply_step(
        self,
        step: PlanStep,
        before_graph: TopologyGraph,
        after_graph: TopologyGraph,
        ctx: DriverContext,
    ) -> StepOutcome:
        started = time.perf_counter()
        node = after_graph.node_map().get(step.node_id)
        if node is None or not isinstance(node.config, CaddyProxyConfig):
            return StepOutcome(
                step_id=step.step_id,
                node_id=step.node_id,
                status="skipped",
                detail="Caddy node absent in after_graph",
            )
        if node.config.management == "caddyfile_snippet":
            return await self._apply_snippet(step, node, before_graph, after_graph, ctx, started)
        rendered = render_caddy_servers(node, after_graph)
        base = _caddy_admin_url(node, after_graph)
        try:
            async with ctx.http_client() as client:
                live, etag = await _read_caddy_config(client, base)
                managed, unmanaged = partition_caddy_config(live)
                if unmanaged:
                    preview = "; ".join(unmanaged[:_UNMANAGED_PREVIEW_LIMIT])
                    more = len(unmanaged) - _UNMANAGED_PREVIEW_LIMIT
                    raise DriverError(
                        f"Refusing to write Caddy config on {node.id}: it serves sites homelab-fleet does not manage "
                        f"({preview}{f'; +{more} more' if more > 0 else ''}). The instance is likely "
                        "Caddyfile-managed: homelab-fleet's servers would collide with those sites' listeners, and "
                        "the next Caddyfile reload would discard any change made through the Admin API. Set the "
                        "node's management to caddyfile_snippet to manage its routes through an imported snippet, "
                        "or model every site as an http_upstream edge and run Caddy from its Admin API config (no "
                        "Caddyfile) before applying."
                    )
                desired = merge_managed_caddy_servers(live, rendered)
                if _same_config(desired, live):
                    self._applied[step.step_id] = _AdminChange(base, managed)
                    return StepOutcome(
                        step_id=step.step_id,
                        node_id=node.id,
                        status="ok",
                        detail="Caddy managed servers already match the desired config",
                        duration_ms=int((time.perf_counter() - started) * 1000),
                    )
                try:
                    await _write_caddy_config(client, base, desired, etag)
                except DriverError:
                    raise  # Caddy answered, and a refused load leaves its previous config running.
                except BaseException as error:
                    # Cut off mid-request (a lost response, or a cancelled apply): Caddy may run either config.
                    await _finish(_recover_cut_off_load(ctx, base, live, desired, error))
                    raise
                # Recorded before the client closes, so a cancellation during the close cannot lose it.
                self._applied[step.step_id] = _AdminChange(base, managed)
        except (httpx.HTTPError, ValueError) as error:
            raise DriverError(f"Caddy apply failed: {type(error).__name__}", retryable=True) from error
        return StepOutcome(
            step_id=step.step_id,
            node_id=node.id,
            status="ok",
            detail=f"Wrote {len(rendered)} homelab-fleet Caddy server(s) via Admin API",
            duration_ms=int((time.perf_counter() - started) * 1000),
            changes=sorted(rendered),
        )

    async def rollback_step(
        self,
        step: PlanStep,
        snapshot: ApplySnapshot,
        before_graph: TopologyGraph,
        ctx: DriverContext,
    ) -> StepOutcome:
        """Restore what the apply replaced, as it recorded it; the record is dropped only once that succeeded."""
        started = time.perf_counter()
        change = self._applied.get(step.step_id)
        if isinstance(change, _SnippetChange):
            outcome = await self._rollback_snippet(step, change, ctx, started)
        else:
            outcome = await self._rollback_admin(step, snapshot, change, before_graph, ctx, started)
        self._applied.pop(step.step_id, None)
        return outcome

    @staticmethod
    async def _rollback_admin(
        step: PlanStep,
        snapshot: ApplySnapshot,
        change: _AdminChange | None,
        before_graph: TopologyGraph,
        ctx: DriverContext,
        started: float,
    ) -> StepOutcome:
        """Put the replaced homelab-fleet servers back (the snapshot's when the apply recorded none: not live yet)."""
        node = before_graph.node_map().get(snapshot.node_id)
        if change is None and (node is None or not isinstance(node.config, CaddyProxyConfig)):
            return StepOutcome(
                step_id=step.step_id,
                node_id=snapshot.node_id,
                status="skipped",
                detail="Caddy node absent in before_graph",
            )
        if change is None:
            assert node is not None and isinstance(node.config, CaddyProxyConfig)
            if "admin_api_unavailable" in snapshot.payload:
                raise DriverError(
                    "Caddy rollback has nothing to restore: the apply recorded no prior state and the snapshot could "
                    f"not read the Admin API ({snapshot.payload['admin_api_unavailable']})"
                )
            if "management" in snapshot.payload or node.config.management == "caddyfile_snippet":
                # A snippet node's snapshot holds no servers: only the apply's record says what to put back.
                raise DriverError(
                    "Caddy rollback has nothing to restore: the snippet apply recorded no previous files or config"
                )
        prior = change.prior_managed if change is not None else snapshot.payload.get("managed_servers", {})
        if not isinstance(prior, dict):
            raise DriverError("Caddy rollback snapshot has no managed_servers object")
        if change is not None:
            base = change.base
        else:
            assert node is not None
            base = _caddy_admin_url(node, before_graph)
        try:
            async with ctx.http_client() as client:
                live, etag = await _read_caddy_config(client, base)
                await _write_caddy_config(client, base, merge_managed_caddy_servers(live, prior), etag)
        except (httpx.HTTPError, ValueError) as error:
            raise DriverError(f"Caddy rollback failed: {type(error).__name__}", retryable=True) from error
        return StepOutcome(
            step_id=step.step_id,
            node_id=snapshot.node_id,
            status="rolled_back",
            detail="Restored prior homelab-fleet Caddy servers",
            duration_ms=int((time.perf_counter() - started) * 1000),
        )

    async def release_rollback(self, step: PlanStep, _ctx: DriverContext) -> None:
        """Forget a committed step's snippet record; the files on disk are already the desired ones."""
        self._applied.pop(step.step_id, None)

    async def _apply_snippet(
        self,
        step: PlanStep,
        node: FleetNode,
        before_graph: TopologyGraph,
        after_graph: TopologyGraph,
        ctx: DriverContext,
        started: float,
    ) -> StepOutcome:
        """Write the snippet, have Caddy adapt and check the whole Caddyfile, and load exactly the result."""
        cfg = node.config
        assert isinstance(cfg, CaddyProxyConfig) and cfg.caddyfile_snippet_path is not None
        _require_caddy_host(node, after_graph, ctx)
        routes = collect_caddy_routes(node, after_graph)
        rendered = render_caddyfile_snippet(node.id, routes, http_port=cfg.http_port, https_port=cfg.https_port)
        desired: dict[Path, str | None] = {Path(cfg.caddyfile_snippet_path): rendered.text}
        before = before_graph.node_map().get(node.id)
        moved_from = _moved_snippet(before.config if before is not None else None, cfg.caddyfile_snippet_path)
        if moved_from is not None:
            desired[moved_from] = None
        priors = {path: read_owned_snippet(path) for path in desired}
        written = {
            path: None
            if content is None
            else SnippetFile(content, prior.mode if (prior := priors[path]) else DEFAULT_SNIPPET_MODE)
            for path, content in desired.items()
        }
        changed = sorted(
            str(path)
            for path, content in desired.items()
            if (prior.text if (prior := priors[path]) else None) != content
        )
        base = _caddy_admin_url(node, after_graph)
        try:
            async with ctx.http_client() as client:
                running, etag = await _read_caddy_config(client, base)
                route_ids = {route.edge_id for route in routes}
                installed = await self._write_and_load(
                    ctx, client, base, cfg, written, priors, running, etag, route_ids, rendered.render_id
                )
                # Recorded before the client closes, so a cancellation during the close cannot lose it.
                self._applied[step.step_id] = _SnippetChange(base, priors, written, running, installed)
        except (httpx.HTTPError, ValueError) as error:
            raise DriverError(f"Caddy apply failed: {type(error).__name__}", retryable=True) from error
        loaded = not _same_config(installed, running)
        return StepOutcome(
            step_id=step.step_id,
            node_id=node.id,
            status="ok",
            detail=(
                f"Loaded {len(routes)} route(s) from {cfg.caddyfile_snippet_path} into Caddy"
                if loaded
                else "Caddy already runs the desired snippet"
            ),
            duration_ms=int((time.perf_counter() - started) * 1000),
            changes=[*(f"file:{path}" for path in changed), *(["caddy:load"] if loaded else [])],
        )

    @staticmethod
    async def _write_and_load(
        ctx: DriverContext,
        client: httpx.AsyncClient,
        base: str,
        cfg: CaddyProxyConfig,
        written: Mapping[Path, SnippetFile | None],
        priors: Mapping[Path, SnippetFile | None],
        running: JsonValue,
        etag: str,
        expected_route_ids: AbstractSet[str],
        render_id: str,
    ) -> JsonValue:
        """Write the snippet files, adapt and check the Caddyfile, and load the result guarded by `etag`.

        The load always goes out with the `etag` read with `running`, even when nothing changed: Caddy skips an
        identical config, and a config changed meanwhile is refused instead of reported as current. Every failure
        puts the previous files back, and a load cut off mid-request also loads `running` back.

        Returns:
            The adapted config Caddy now runs.
        """
        assert cfg.caddyfile_snippet_path is not None
        for path in written:
            # Read again after the config read, so a file someone wrote meanwhile is refused, not overwritten.
            if read_owned_snippet(path) != priors[path]:
                raise DriverError(f"refusing to write {path}: it changed while homelab-fleet read Caddy's config")
        touched: dict[Path, SnippetFile | None] = {}
        try:
            for path, snippet in written.items():
                replace_snippet(path, snippet)
                touched[path] = priors[path]
            adapted = await adapt_caddyfile(client, base, cfg.caddyfile_path)
            check_adapted(adapted, expected_route_ids, render_id, cfg.caddyfile_path, cfg.caddyfile_snippet_path)
            if not _same_config(_admin_settings(adapted), _admin_settings(running)):
                # A moved or reconfigured Admin API could leave the dead-man rollback unable to reach Caddy.
                raise DriverError(
                    f"{cfg.caddyfile_path} changes Caddy's admin settings, which homelab-fleet would then lose to roll "
                    "back through; reload the Caddyfile by hand first, then apply"
                )
        except BaseException as error:
            if touched:
                restore_snippets(touched, error)
            raise
        try:
            await _write_caddy_config(client, base, adapted, etag)
        except DriverError as error:
            # Caddy answered, and a refused load leaves its previous config running.
            restore_snippets(priors, error)
            raise
        except BaseException as error:
            # Cut off mid-request (a dropped connection, or a cancelled apply): Caddy may run either config, and
            # `running` goes back even when the files cannot.
            try:
                restore_snippets(priors, error)
            except DriverRecoveryError as files_error:
                await _finish(_recover_cut_off_load(ctx, base, running, adapted, files_error))
                raise
            await _finish(_recover_cut_off_load(ctx, base, running, adapted, error))
            raise
        return adapted

    @staticmethod
    async def _rollback_snippet(
        step: PlanStep, change: _SnippetChange, ctx: DriverContext, started: float
    ) -> StepOutcome:
        """Load back the config Caddy ran before the apply, if it still runs ours, then put the snippet files back.

        One read decides, and the load always goes out guarded by its `Etag` before any file changes (Caddy skips an
        identical config), so a config someone else loaded meanwhile is refused with the files untouched. So is a
        snippet file changed since the apply wrote it. When the load is cut off or restoring the files fails, the files
        are matched back to whatever Caddy then runs, so a restart loads the same config.
        """
        try:
            async with ctx.http_client() as client:
                live, etag = await _read_caddy_config(client, change.base)
                if not _same_config(live, change.running) and not _same_config(live, change.installed):
                    raise _changed_since_load()
                for path in change.written:
                    # Checked before the load too, so a refusal leaves Caddy as it is.
                    _require_unchanged_since_apply(change, path)
                try:
                    await _write_caddy_config(client, change.base, change.running, etag)
                except DriverError:
                    raise  # Caddy answered: it still runs what it ran, and no file changed.
                except BaseException as error:
                    # Cut off mid-request: a lost response is no failure once Caddy is confirmed restored.
                    restored = await _finish(_match_files_to_running(ctx, change, error))
                    if not restored or not isinstance(error, httpx.HTTPError):
                        raise
                else:
                    try:
                        _restore_files(change, change.priors)
                    except DriverError as error:
                        _match_files(change.running, change, error)
                        raise
        except (httpx.HTTPError, ValueError) as error:
            raise DriverError(f"Caddy rollback failed: {type(error).__name__}", retryable=True) from error
        return StepOutcome(
            step_id=step.step_id,
            node_id=step.node_id,
            status="rolled_back",
            detail="Restored the previous Caddy snippet and running config",
            duration_ms=int((time.perf_counter() - started) * 1000),
        )


class AutheliaDriver:
    """Authelia health observer and deterministic `access_control` YAML compiler."""

    node_kinds: tuple[NodeKind, ...] = ("authelia_auth",)
    supports_apply: bool = True

    async def observe(self, node: FleetNode, graph: TopologyGraph, ctx: DriverContext) -> NodeObservation:
        if not isinstance(node.config, AutheliaAuthConfig):
            raise DriverError(f"AutheliaDriver cannot observe node kind {node.kind!r}")
        now = time.time()
        try:
            async with ctx.http_client() as client:
                resp = await client.get(_authelia_health_url(node, graph))
                ok = 200 <= resp.status_code < 400
                return NodeObservation(
                    node_id=node.id,
                    status="online" if ok else "degraded",
                    observed_at=now,
                    detail=f"Authelia health HTTP {resp.status_code}",
                    listening_ports=[node.config.port],
                )
        except httpx.HTTPError as error:
            return NodeObservation(
                node_id=node.id,
                status="offline",
                observed_at=now,
                detail=f"Authelia unreachable: {type(error).__name__}",
            )

    async def snapshot(self, node: FleetNode, graph: TopologyGraph, _ctx: DriverContext) -> ApplySnapshot:
        if not isinstance(node.config, AutheliaAuthConfig):
            raise DriverError(f"AutheliaDriver cannot snapshot node kind {node.kind!r}")
        return ApplySnapshot(
            node_id=node.id,
            driver_kind="authelia_auth",
            payload={"access_control_yaml": render_authelia_access_control(node, graph)},
        )

    async def apply_step(
        self,
        step: PlanStep,
        _before_graph: TopologyGraph,
        after_graph: TopologyGraph,
        _ctx: DriverContext,
    ) -> StepOutcome:
        started = time.perf_counter()
        node = after_graph.node_map().get(step.node_id)
        if node is None or not isinstance(node.config, AutheliaAuthConfig):
            return StepOutcome(
                step_id=step.step_id,
                node_id=step.node_id,
                status="skipped",
                detail="Authelia node absent in after_graph",
            )
        rendered = render_authelia_access_control(node, after_graph)
        rule_count = len(yaml.safe_load(rendered)["access_control"]["rules"])
        return StepOutcome(
            step_id=step.step_id,
            node_id=node.id,
            status="ok",
            detail=(
                f"Validated Authelia access_control policy ({rule_count} rules, default={node.config.default_policy})"
            ),
            duration_ms=int((time.perf_counter() - started) * 1000),
            changes=[f"rules={rule_count}"],
        )

    async def rollback_step(
        self,
        step: PlanStep,
        snapshot: ApplySnapshot,
        _before_graph: TopologyGraph,
        _ctx: DriverContext,
    ) -> StepOutcome:
        return StepOutcome(
            step_id=step.step_id,
            node_id=snapshot.node_id,
            status="rolled_back",
            detail="Restored prior Authelia access_control policy snapshot",
        )


class WireGuardDriver:
    """Bare-metal WireGuard driver using strict argv `wg show` / `wg set` (never touches private keys)."""

    node_kinds: tuple[NodeKind, ...] = ("wireguard_vpn",)
    supports_apply: bool = True

    def _parse_wg_dump(self, dump_text: str) -> list[dict[str, JsonValue]]:
        """Parse `wg show <iface> dump` peer lines only (skipping line 0 which contains the interface private key!)."""
        lines = [line for line in dump_text.splitlines() if line.strip()]
        peers: list[dict[str, JsonValue]] = []
        for line in lines[1:]:
            cols = line.split("\t")
            if len(cols) < 8:
                continue
            peers.append(
                {
                    "public_key": cols[0],
                    "allowed_ips": [ip for ip in cols[3].split(",") if ip],
                    "latest_handshake": int(cols[4]) if cols[4].isdigit() else 0,
                    "rx_bytes": int(cols[5]) if cols[5].isdigit() else 0,
                    "tx_bytes": int(cols[6]) if cols[6].isdigit() else 0,
                    "keepalive": int(cols[7]) if cols[7].isdigit() else 0,
                }
            )
        return peers

    async def observe(self, node: FleetNode, _graph: TopologyGraph, ctx: DriverContext) -> NodeObservation:
        if not isinstance(node.config, WireGuardVpnConfig):
            raise DriverError(f"WireGuardDriver cannot observe node kind {node.kind!r}")
        now = time.time()
        rc, stdout, _stderr = await ctx.cmd.run(
            ["wg", "show", node.config.interface, "dump"],
            timeout_s=ctx.timeout_s,
        )
        if rc != 0:
            return NodeObservation(
                node_id=node.id,
                status="offline",
                observed_at=now,
                detail=f"wg show {node.config.interface} exited {rc}",
            )
        peers = self._parse_wg_dump(stdout)
        return NodeObservation(
            node_id=node.id,
            status="online",
            observed_at=now,
            detail=f"Bare-metal WireGuard {node.config.interface} online ({len(peers)} peers)",
            listening_ports=[node.config.listen_port],
            metrics={"peers": len(peers), "interface": node.config.interface},
        )

    async def snapshot(self, node: FleetNode, _graph: TopologyGraph, ctx: DriverContext) -> ApplySnapshot:
        if not isinstance(node.config, WireGuardVpnConfig):
            raise DriverError(f"WireGuardDriver cannot snapshot node kind {node.kind!r}")
        rc, stdout, _stderr = await ctx.cmd.run(
            ["wg", "show", node.config.interface, "dump"],
            timeout_s=ctx.timeout_s,
        )
        if rc != 0:
            raise DriverError(f"wg show {node.config.interface} dump failed (exit {rc})")
        peers = self._parse_wg_dump(stdout)
        # Strip raw base64 public_key from snapshot if needed? Public keys are allowed under `wireguard_public_key`.
        safe_peers: list[JsonValue] = [
            {
                "wireguard_public_key": p["public_key"],
                "allowed_ips": p["allowed_ips"],
                "keepalive": p["keepalive"],
            }
            for p in peers
        ]
        return ApplySnapshot(
            node_id=node.id,
            driver_kind="wireguard_vpn",
            payload={"interface": node.config.interface, "peers": safe_peers},
        )

    async def apply_step(
        self,
        step: PlanStep,
        before_graph: TopologyGraph,
        after_graph: TopologyGraph,
        ctx: DriverContext,
    ) -> StepOutcome:
        started = time.perf_counter()
        node = after_graph.node_map().get(step.node_id)
        if node is None or not isinstance(node.config, WireGuardVpnConfig):
            return StepOutcome(
                step_id=step.step_id,
                node_id=step.node_id,
                status="skipped",
                detail="WireGuard node absent in after_graph",
            )
        changes: list[str] = []
        desired_pubkeys: set[str] = set()
        for edge in sorted(after_graph.edges, key=lambda e: e.id):
            if edge.source_node != node.id or not isinstance(edge.data, WireGuardPeerEdgeData):
                continue
            pubkey = ctx.enrolled_wg_pubkeys.get(edge.target_node)
            if not pubkey:
                continue
            desired_pubkeys.add(pubkey)
            argv = [
                "wg",
                "set",
                node.config.interface,
                "peer",
                pubkey,
                "allowed-ips",
                ",".join(edge.data.allowed_ips),
            ]
            if edge.data.keepalive_s is not None:
                argv.extend(["persistent-keepalive", str(edge.data.keepalive_s)])
            rc, _stdout, _stderr = await ctx.cmd.run(argv, timeout_s=ctx.timeout_s)
            if rc != 0:
                raise DriverError(f"wg set peer for {edge.target_node} exited {rc}")
            changes.append(f"+peer:{edge.target_node}")
        # Remove peers that existed in before_graph but were removed in after_graph
        for edge in sorted(before_graph.edges, key=lambda e: e.id):
            if edge.source_node != node.id or not isinstance(edge.data, WireGuardPeerEdgeData):
                continue
            pubkey = ctx.enrolled_wg_pubkeys.get(edge.target_node)
            if not pubkey or pubkey in desired_pubkeys:
                continue
            rc, _stdout, _stderr = await ctx.cmd.run(
                ["wg", "set", node.config.interface, "peer", pubkey, "remove"],
                timeout_s=ctx.timeout_s,
            )
            if rc != 0:
                raise DriverError(f"wg remove peer for {edge.target_node} exited {rc}")
            changes.append(f"-peer:{edge.target_node}")
        return StepOutcome(
            step_id=step.step_id,
            node_id=node.id,
            status="ok",
            detail=f"Synced {len(changes)} WireGuard peer change(s) on {node.config.interface}",
            duration_ms=int((time.perf_counter() - started) * 1000),
            changes=changes,
        )

    async def rollback_step(
        self,
        step: PlanStep,
        snapshot: ApplySnapshot,
        before_graph: TopologyGraph,
        ctx: DriverContext,
    ) -> StepOutcome:
        started = time.perf_counter()
        node = before_graph.node_map().get(snapshot.node_id)
        if node is None or not isinstance(node.config, WireGuardVpnConfig):
            return StepOutcome(
                step_id=step.step_id,
                node_id=snapshot.node_id,
                status="skipped",
                detail="WireGuard node absent in before_graph",
            )
        raw_peers = snapshot.payload.get("peers", [])
        peers = raw_peers if isinstance(raw_peers, list) else []
        snap_pubkeys: set[str] = set()
        restored = 0
        for item in peers:
            if not isinstance(item, dict):
                continue
            pubkey = item.get("wireguard_public_key")
            allowed = item.get("allowed_ips")
            if not isinstance(pubkey, str) or not isinstance(allowed, list):
                continue
            snap_pubkeys.add(pubkey)
            argv = [
                "wg",
                "set",
                node.config.interface,
                "peer",
                pubkey,
                "allowed-ips",
                ",".join(str(ip) for ip in allowed),
            ]
            keepalive = item.get("keepalive")
            if isinstance(keepalive, str) and keepalive.isdigit():
                argv.extend(["persistent-keepalive", keepalive])
            elif isinstance(keepalive, int) and keepalive >= 0:
                argv.extend(["persistent-keepalive", str(keepalive)])
            rc, _stdout, _stderr = await ctx.cmd.run(argv, timeout_s=ctx.timeout_s)
            if rc != 0:
                raise DriverError(f"wg rollback peer exited {rc}")
            restored += 1
        # Remove any peers added after the snapshot was taken
        rc_dump, dump_out, _err = await ctx.cmd.run(
            ["wg", "show", node.config.interface, "dump"],
            timeout_s=ctx.timeout_s,
        )
        removed = 0
        if rc_dump == 0:
            for live_peer in self._parse_wg_dump(dump_out):
                live_pub = live_peer.get("public_key")
                if isinstance(live_pub, str) and live_pub not in snap_pubkeys:
                    rc_rm, _o, _e = await ctx.cmd.run(
                        ["wg", "set", node.config.interface, "peer", live_pub, "remove"],
                        timeout_s=ctx.timeout_s,
                    )
                    if rc_rm != 0:
                        raise DriverError(f"wg rollback remove peer exited {rc_rm}")
                    removed += 1
        return StepOutcome(
            step_id=step.step_id,
            node_id=node.id,
            status="rolled_back",
            detail=f"Restored {restored} and removed {removed} WireGuard peer(s) on {node.config.interface}",
            duration_ms=int((time.perf_counter() - started) * 1000),
        )


class AppServiceDriver:
    """HTTP health observer and safe start/stop toggle driver for modeled `app_service` workloads."""

    node_kinds: tuple[NodeKind, ...] = ("app_service",)
    supports_apply: bool = True

    async def observe(self, node: FleetNode, _graph: TopologyGraph, ctx: DriverContext) -> NodeObservation:
        if not isinstance(node.config, AppServiceConfig):
            raise DriverError(f"AppServiceDriver cannot observe node kind {node.kind!r}")
        now = time.time()
        base = node.config.launch_url.rstrip("/")
        health_path = node.config.health_path or ""
        probe_url = (
            f"{base}{health_path}" if health_path.startswith("/") else f"{base}/{health_path}" if health_path else base
        )
        try:
            async with ctx.http_client() as client:
                resp = await client.get(probe_url)
                online = 200 <= resp.status_code < 400
                return NodeObservation(
                    node_id=node.id,
                    status="online" if online else "degraded",
                    observed_at=now,
                    detail=f"HTTP probe returned {resp.status_code}",
                    listening_ports=[node.config.port] if online else [],
                )
        except httpx.HTTPError as error:
            return NodeObservation(
                node_id=node.id,
                status="offline",
                observed_at=now,
                detail=f"HTTP probe failed: {type(error).__name__}",
            )

    async def snapshot(self, node: FleetNode, _graph: TopologyGraph, _ctx: DriverContext) -> ApplySnapshot:
        if not isinstance(node.config, AppServiceConfig):
            raise DriverError(f"AppServiceDriver cannot snapshot node kind {node.kind!r}")
        return ApplySnapshot(
            node_id=node.id,
            driver_kind="app_service",
            payload={"enabled": node.config.enabled, "runtime": node.config.runtime},
        )

    @staticmethod
    def _requires_runtime_command(
        step: PlanStep,
        before_graph: TopologyGraph,
        after_graph: TopologyGraph,
    ) -> bool:
        """Return True ONLY when a step actually transitions running state (never for pins/policy/metadata edits)."""
        if step.operation in {"start", "stop"}:
            return True
        before_node = before_graph.node_map().get(step.node_id)
        after_node = after_graph.node_map().get(step.node_id)
        if before_node is not None and after_node is not None:
            if isinstance(before_node.config, AppServiceConfig) and isinstance(after_node.config, AppServiceConfig):
                return before_node.config.enabled != after_node.config.enabled
            return False
        return (
            step.operation == "create"
            and after_node is not None
            and isinstance(after_node.config, AppServiceConfig)
            and after_node.config.lifecycle_policy == "desired_state"
            and after_node.config.enabled
        )

    @staticmethod
    def _rollback_requires_runtime_command(step: PlanStep) -> bool:
        if step.operation in {"start", "stop"}:
            return True
        return any(change.field == "config.enabled" for change in step.changes)

    @staticmethod
    def _check_local_execution(node: FleetNode, graph: TopologyGraph, ctx: DriverContext) -> None:
        assert isinstance(node.config, AppServiceConfig)
        if ctx.local_host_node_id is None or node.config.host_node_id != ctx.local_host_node_id:
            raise DriverError(
                f"refusing to execute local runtime control for {node.id!r} on remote host "
                f"{node.config.host_node_id!r} (local host is {ctx.local_host_node_id!r})"
            )
        host_node = graph.node_map().get(node.config.host_node_id)
        if not host_identity_matches(host_node, ctx.observed_hostname):
            raise DriverError(
                f"refusing to execute local runtime control for {node.id!r}: "
                f"observed host {ctx.observed_hostname!r} does not match {node.config.host_node_id!r}"
            )

    @staticmethod
    def _assert_user_bus_available(ctx: DriverContext) -> None:
        bus_ok = ctx.user_bus_available if ctx.user_bus_available is not None else systemd_user_bus_available()
        if not bus_ok:
            raise DriverError("systemd user session bus (XDG_RUNTIME_DIR/bus) is unavailable")

    async def _toggle_runtime(
        self,
        node: FleetNode,
        graph: TopologyGraph,
        enabled: bool,
        ctx: DriverContext,
        *,
        require_local: bool = False,
    ) -> str:
        assert isinstance(node.config, AppServiceConfig)
        contract_id = node.config.service_contract_id
        if contract_id is not None:
            self._check_local_execution(node, graph, ctx)
            expected_sha = node.config.descriptor_sha256
            if expected_sha is None:
                raise DriverError(
                    f"service {node.id!r} references contract {contract_id!r} without a pinned descriptor_sha256; "
                    "pin and approve the descriptor first"
                )
            doc = resolve_verified_contract(
                ctx.contract_scan_roots,
                contract_id=contract_id,
                expected_sha256=expected_sha,
            )
            lc = doc.capabilities.lifecycle
            if lc is None or not lc.enabled:
                raise DriverError(f"service contract {contract_id!r} has not opted into lifecycle control")
            self._assert_user_bus_available(ctx)
            unit = lc.supervisor.unit
            verb = "start" if enabled else "stop"
            argv = (
                ["systemctl", "--user", verb, "--no-block", unit]
                if node.config.lifecycle_policy == "on_demand"
                else ["systemctl", "--user", verb, unit]
            )
            rc, _out, _err = await ctx.cmd.run(argv, timeout_s=ctx.timeout_s)
            if rc != 0:
                raise DriverError(f"systemctl --user {verb} {unit} exited {rc}")
            return f"contract:{verb}:{unit}"

        override_unit = node.overrides.get("systemd_unit")
        compose_file = node.overrides.get("compose_file")
        compose_service = node.overrides.get("compose_service")
        will_exec_systemd = node.config.runtime == "systemd" and isinstance(override_unit, str) and bool(override_unit)
        will_exec_compose = (
            node.config.runtime == "docker"
            and isinstance(compose_file, str)
            and bool(compose_file)
            and isinstance(compose_service, str)
            and bool(compose_service)
        )
        if require_local or will_exec_systemd or will_exec_compose:
            self._check_local_execution(node, graph, ctx)
        if will_exec_systemd:
            assert isinstance(override_unit, str)
            self._assert_user_bus_available(ctx)
            verb = "start" if enabled else "stop"
            argv = (
                ["systemctl", "--user", verb, "--no-block", override_unit]
                if node.config.lifecycle_policy == "on_demand"
                else ["systemctl", "--user", verb, override_unit]
            )
            rc, _out, _err = await ctx.cmd.run(argv, timeout_s=ctx.timeout_s)
            if rc != 0:
                raise DriverError(f"systemctl --user {verb} {override_unit} exited {rc}")
            return f"systemctl:{verb}:{override_unit}"
        if will_exec_compose:
            assert isinstance(compose_file, str) and isinstance(compose_service, str)
            argv = (
                ["docker", "compose", "-f", compose_file, "up", "-d", compose_service]
                if enabled
                else ["docker", "compose", "-f", compose_file, "stop", compose_service]
            )
            rc, _out, _err = await ctx.cmd.run(argv, timeout_s=ctx.timeout_s)
            if rc != 0:
                raise DriverError(f"docker compose toggle for {compose_service} exited {rc}")
            return f"compose:{'up' if enabled else 'stop'}:{compose_service}"
        return f"desired_state:enabled={enabled}"

    async def invoke_contract_action(
        self,
        node: FleetNode,
        graph: TopologyGraph,
        action_id: str,
        ctx: DriverContext,
    ) -> StepOutcome:
        """Execute an allowlisted action declared in a verified `fleet.service.json` contract."""
        started = time.perf_counter()
        if not isinstance(node.config, AppServiceConfig):
            raise DriverError(f"node {node.id!r} is not an app_service")
        self._check_local_execution(node, graph, ctx)
        contract_id = node.config.service_contract_id
        expected_sha = node.config.descriptor_sha256
        if contract_id is None or expected_sha is None:
            raise DriverError(f"service {node.id!r} does not have a pinned fleet.service.json contract")
        doc = resolve_verified_contract(
            ctx.contract_scan_roots,
            contract_id=contract_id,
            expected_sha256=expected_sha,
        )
        spec = next((item for item in doc.capabilities.actions if item.id == action_id), None)
        if spec is None:
            raise DriverError(f"action {action_id!r} is not declared in service contract {contract_id!r}")
        lc = doc.capabilities.lifecycle
        if lc is None or not lc.enabled:
            raise DriverError(f"service contract {contract_id!r} has no enabled lifecycle supervisor for actions")
        self._assert_user_bus_available(ctx)
        unit = lc.supervisor.unit
        verb = "restart" if spec.kind == "systemctl_restart" else "reload"
        rc, _out, _err = await ctx.cmd.run(["systemctl", "--user", verb, "--no-block", unit], timeout_s=ctx.timeout_s)
        if rc != 0:
            raise DriverError(f"systemctl --user {verb} {unit} exited {rc}")
        return StepOutcome(
            step_id=f"action-{node.id}-{action_id}",
            node_id=node.id,
            status="ok",
            detail=f"Executed contract action {action_id!r} ({verb} {unit})",
            duration_ms=int((time.perf_counter() - started) * 1000),
            changes=[f"contract:{verb}:{unit}"],
        )

    async def apply_step(
        self,
        step: PlanStep,
        before_graph: TopologyGraph,
        after_graph: TopologyGraph,
        ctx: DriverContext,
    ) -> StepOutcome:
        started = time.perf_counter()
        node = after_graph.node_map().get(step.node_id)
        if node is None or not isinstance(node.config, AppServiceConfig):
            return StepOutcome(
                step_id=step.step_id,
                node_id=step.node_id,
                status="skipped",
                detail="App service absent in after_graph",
            )
        if not self._requires_runtime_command(step, before_graph, after_graph):
            return StepOutcome(
                step_id=step.step_id,
                node_id=node.id,
                status="ok",
                detail="Applied app service metadata/policy (no runtime command)",
                duration_ms=int((time.perf_counter() - started) * 1000),
                changes=["desired_state:metadata_only"],
            )
        change = await self._toggle_runtime(
            node,
            after_graph,
            node.config.enabled,
            ctx,
            require_local=step.operation in {"start", "stop"},
        )
        return StepOutcome(
            step_id=step.step_id,
            node_id=node.id,
            status="ok",
            detail=f"Applied app service state ({change})",
            duration_ms=int((time.perf_counter() - started) * 1000),
            changes=[change],
        )

    async def rollback_step(
        self,
        step: PlanStep,
        snapshot: ApplySnapshot,
        before_graph: TopologyGraph,
        ctx: DriverContext,
    ) -> StepOutcome:
        started = time.perf_counter()
        node = before_graph.node_map().get(snapshot.node_id)
        if node is None or not isinstance(node.config, AppServiceConfig):
            return StepOutcome(
                step_id=step.step_id,
                node_id=snapshot.node_id,
                status="skipped",
                detail="App service absent in before_graph",
            )
        if not self._rollback_requires_runtime_command(step):
            return StepOutcome(
                step_id=step.step_id,
                node_id=node.id,
                status="rolled_back",
                detail="Restored app service metadata/policy (no runtime command)",
                duration_ms=int((time.perf_counter() - started) * 1000),
                changes=["desired_state:metadata_only"],
            )
        prior_enabled = bool(snapshot.payload.get("enabled", True))
        change = await self._toggle_runtime(
            node,
            before_graph,
            prior_enabled,
            ctx,
            require_local=step.operation in {"start", "stop"},
        )
        return StepOutcome(
            step_id=step.step_id,
            node_id=node.id,
            status="rolled_back",
            detail=f"Restored app service state ({change})",
            duration_ms=int((time.perf_counter() - started) * 1000),
            changes=[change],
        )
