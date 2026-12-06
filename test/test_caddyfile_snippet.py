"""CaddyDriver `caddyfile_snippet` mode rewrites only its imported snippet on a Caddyfile-managed Caddy (issue #18)."""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import re
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import JsonValue, ValidationError

from homelab_fleet.core.paths import DataPaths
from homelab_fleet.domain.planner import PlanStep, VerificationSpec
from homelab_fleet.domain.seed import default_topology
from homelab_fleet.domain.topology import (
    CaddyProxyConfig,
    FleetNode,
    HttpUpstreamEdgeData,
    TopologyEdge,
    TopologyGraph,
)
from homelab_fleet.drivers.brain import CaddyDriver
from homelab_fleet.drivers.caddyfile import (
    CaddyRoute,
    SnippetFile,
    read_owned_snippet,
    render_caddyfile_snippet,
    replace_snippet,
    route_markers,
    shadowed_hosts,
)
from homelab_fleet.drivers.protocol import (
    ApplySnapshot,
    DriverContext,
    DriverError,
    DriverRecoveryError,
    LiveDriverRegistry,
)
from homelab_fleet.server import build_runtime
from homelab_fleet.services.inventory import InventoryConfig, InventoryService
from homelab_fleet.services.planner import (
    ApplyPlanInput,
    MintApprovalInput,
    PlannerConfig,
    PlannerService,
    RunRef,
    SimulateInput,
)
from homelab_fleet.services.topology import CreateDraftInput, TopologyService, UpsertEdgeInput, UpsertNodeInput

POSIX_ONLY = pytest.mark.skipif(sys.platform == "win32", reason="snippet and Caddyfile paths are absolute POSIX paths")

# brain-1's Caddyfile shape: global options, a public TLS site and a LAN-only `.box` site, written by hand.
_HAND_WRITTEN = """{
\temail ops@homelab.example
}

IMPORT_LINE
auth.homelab.example {
\treverse_proxy authelia:9091
}

http://fleet.box {
\t@outside not remote_ip private_ranges
\trespond @outside 403
\treverse_proxy homelab-fleet:8780
}
"""
_OLD_SNIPPET = (
    "# Managed by homelab-fleet. Older render.\n\n"
    'https://old.home.arpa:443 {\n\troute {\n\t\tvars homelab_fleet_route "http-old"\n\t}\n}\n'
)
_SITE_RE = re.compile(r"^(https?://)?([a-z0-9.-]+)(?::(\d+))? \{$")
_MARKER_RE = re.compile(r'homelab_fleet_route "([^"]+)"')


class _FakeCaddyHost:
    """A Caddy whose Admin API adapts the Caddyfile on disk the way Caddy does, and loads configs atomically.

    `/adapt` follows `import` lines (globs included), rejects two site blocks with the same address, and merges two
    addresses for the same host and port into one route with a subroute per site, as Caddy v2.11.9 does.
    """

    def __init__(self) -> None:
        self.config: JsonValue = {"apps": {"http": {"servers": {"booted": {"listen": [":443"]}}}}}
        self.adapt_status = 200
        self.write_status = 200
        self.on_write: Callable[[httpx.Request], None] | None = None
        self.on_adapt: Callable[[httpx.Request], None] | None = None
        self.before_write: Callable[[httpx.Request], None] | None = None
        self.adapts = 0
        self.loads: list[set[str]] = []

    @property
    def etag(self) -> str:
        return f'"/config/ {hashlib.sha256(json.dumps(self.config, sort_keys=True).encode()).hexdigest()[:8]}"'

    @staticmethod
    def _lines(path: Path) -> list[str]:
        lines: list[str] = []
        for line in path.read_text().splitlines():
            if line.startswith("import "):
                pattern = Path(line.removeprefix("import ").strip())
                for imported in sorted(pattern.parent.glob(pattern.name)):
                    lines += _FakeCaddyHost._lines(imported)
            else:
                lines.append(line)
        return lines

    def _adapt(self, caddyfile: Path) -> JsonValue:
        sites: dict[int, dict[str, list[str | None]]] = {}
        keys: set[str] = set()
        lines = self._lines(caddyfile)
        for index, line in enumerate(lines):
            site = _SITE_RE.match(line)
            if site is None:
                continue
            if line in keys:
                raise ValueError(f"ambiguous site definition: {line[:-2]}")
            keys.add(line)
            body = lines[index + 1 : lines.index("}", index)]
            marker = next((found.group(1) for text in body if (found := _MARKER_RE.search(text))), None)
            port = int(site.group(3) or (80 if site.group(1) == "http://" else 443))
            sites.setdefault(port, {}).setdefault(site.group(2), []).append(marker)
        servers: dict[str, JsonValue] = {}
        for port, hosts in sorted(sites.items()):
            routes: list[JsonValue] = []
            for host, markers in hosts.items():
                handle: list[JsonValue] = [
                    {
                        "handler": "subroute",
                        "routes": [
                            {"handle": [{"handler": "vars", "homelab_fleet_route": m} if m else {"handler": "file"}]}
                        ],
                    }
                    for m in markers
                ]
                routes.append({"match": [{"host": [host]}], "handle": handle, "terminal": True})
            servers[f"srv{port}"] = {"listen": [f":{port}"], "routes": routes}
        return {"apps": {"http": {"servers": servers}}}

    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/adapt":
            self.adapts += 1
            if self.on_adapt is not None:
                self.on_adapt(request)
            if self.adapt_status >= 400:
                return httpx.Response(self.adapt_status, json={"error": "adapting config using caddyfile: boom"})
            try:
                result = self._adapt(Path(request.content.decode().removeprefix("import ").strip()))
            except ValueError as error:
                return httpx.Response(400, json={"error": f"adapting config using caddyfile: {error}"})
            return httpx.Response(200, json={"warnings": [], "result": result})
        if request.url.path != "/config/":
            return httpx.Response(404)
        if request.method == "GET":
            return httpx.Response(200, content=json.dumps(self.config), headers={"Etag": self.etag})
        if self.before_write is not None:
            self.before_write(request)
        if request.headers.get("If-Match") != self.etag:
            return httpx.Response(412)
        if self.write_status >= 400:
            return httpx.Response(self.write_status, json={"error": "loading new config: provision http: boom"})
        loaded = json.loads(request.content)
        if loaded == self.config:
            return httpx.Response(200)  # Caddy skips a config identical to the running one.
        self.config = loaded
        self.loads.append(route_markers(self.config))
        if self.on_write is not None:
            self.on_write(request)
        return httpx.Response(200)

    def routed(self, request: httpx.Request) -> httpx.Response:
        """Answer only at the snippet node's `admin_url`; any other Admin API address is unreachable."""
        if request.url.host != "caddy.test":
            raise httpx.ConnectError("connection refused", request=request)
        return self.handler(request)

    def context(self, *, local: str | None = "brain-1", hostname: str = "brain-1") -> DriverContext:
        transport = httpx.MockTransport(self.routed)
        return DriverContext(
            http_client_factory=lambda timeout_s, _verify: httpx.AsyncClient(transport=transport, timeout=timeout_s),
            local_host_node_id=local,
            observed_hostname=hostname,
        )


def _step(step_id: str = "step-caddy") -> PlanStep:
    return PlanStep(
        step_id=step_id,
        node_id="caddy-1",
        node_kind="caddy_proxy",
        driver="caddy_proxy",
        operation="update",
        risk="control_plane_critical",
        summary="update caddy-1",
        verification=VerificationSpec(check_kind="driver_observe", target="caddy-1"),
    )


_NO_SNAPSHOT = ApplySnapshot(node_id="caddy-1", driver_kind="caddy_proxy")


def _box_edge() -> TopologyEdge:
    return TopologyEdge(
        id="http-fleet-box",
        source_node="caddy-1",
        source_socket="upstreams",
        target_node="bitwarden-app",
        target_socket="http-in",
        data=HttpUpstreamEdgeData(hostname="vault.box", entrypoint="lan_http", upstream_port=8222, auth_required=False),
    )


def _snippet_node(snippet: Path, caddyfile: Path) -> FleetNode:
    caddy = default_topology().node_map()["caddy-1"]
    config = CaddyProxyConfig.model_validate(
        {
            **caddy.config.model_dump(),
            "management": "caddyfile_snippet",
            "caddyfile_snippet_path": str(snippet),
            "caddyfile_path": str(caddyfile),
        }
    )
    return caddy.model_copy(update={"config": config, "overrides": {"admin_url": "http://caddy.test:2019"}})


def _with_node(graph: TopologyGraph, node: FleetNode, *extra_edges: TopologyEdge) -> TopologyGraph:
    nodes = [node if n.id == node.id else n for n in graph.nodes]
    return TopologyGraph(racks=graph.racks, nodes=nodes, edges=[*graph.edges, *extra_edges])


def _host(tmp_path: Path, *, imports_snippet: bool = True) -> tuple[Path, Path, TopologyGraph]:
    """A Caddy host directory: the hand-written Caddyfile, an empty `fleet.d/`, and the snippet-mode graph."""
    snippet = tmp_path / "fleet.d" / "homelab-fleet.caddy"
    snippet.parent.mkdir(parents=True)
    snippet.parent.chmod(0o755)
    caddyfile = tmp_path / "Caddyfile"
    import_line = f"import {snippet.parent}/*.caddy\n" if imports_snippet else ""
    caddyfile.write_text(_HAND_WRITTEN.replace("IMPORT_LINE\n", import_line))
    graph = _with_node(default_topology(), _snippet_node(snippet, caddyfile), _box_edge())
    return snippet, caddyfile, graph


def test_snippet_renders_ordered_site_blocks() -> None:
    routes = [
        CaddyRoute("http-dns-ui", "dns.home.arpa", "https", "192.168.2.3:80", True, "192.168.2.2:9091"),
        CaddyRoute("123", "vault.box", "lan_http", "192.168.2.2:8222", False, None),
    ]
    assert render_caddyfile_snippet("caddy-1", routes, http_port=80, https_port=443) == (
        "# Managed by homelab-fleet. Every apply rewrites this file for caddy-1; edit the topology.\n"
        "\n"
        "https://dns.home.arpa:443 {\n"
        "\troute {\n"
        '\t\tvars homelab_fleet_route "http-dns-ui"\n'
        "\t\trequest_header -Remote-User\n"
        "\t\trequest_header -Remote-Groups\n"
        "\t\trequest_header -Remote-Name\n"
        "\t\trequest_header -Remote-Email\n"
        "\t\tforward_auth 192.168.2.2:9091 {\n"
        "\t\t\turi /api/authz/forward-auth\n"
        "\t\t\tcopy_headers Remote-User Remote-Groups Remote-Name Remote-Email\n"
        "\t\t}\n"
        "\t\treverse_proxy 192.168.2.3:80 {\n"
        "\t\t\ttransport http {\n"
        "\t\t\t\ttls\n"
        "\t\t\t}\n"
        "\t\t}\n"
        "\t}\n"
        "}\n"
        "\n"
        "http://vault.box:80 {\n"
        "\t@homelab_fleet_lan remote_ip 192.168.0.0/16 172.16.0.0/12 10.0.0.0/8 127.0.0.0/8 fd00::/8 ::1\n"
        "\troute @homelab_fleet_lan {\n"
        '\t\tvars homelab_fleet_route "123"\n'
        "\t\trequest_header -Remote-User\n"
        "\t\trequest_header -Remote-Groups\n"
        "\t\trequest_header -Remote-Name\n"
        "\t\trequest_header -Remote-Email\n"
        "\t\treverse_proxy 192.168.2.2:8222\n"
        "\t}\n"
        "\trespond 403\n"
        "}\n"
    )


@pytest.mark.parametrize(
    "route",
    [
        CaddyRoute("http-x", "evil.example {\n\trespond 200", "https", "10.0.0.1:80", False, None),
        CaddyRoute("http-x", "ok.example", "https", "10.0.0.1:80 {", False, None),
        CaddyRoute('http-x"\n}', "ok.example", "https", "10.0.0.1:80", False, None),
        CaddyRoute("http-x", "ok.example", "https", "10.0.0.1:80", False, "auth:9091\n\turi /"),
    ],
)
def test_snippet_refuses_tokens_that_could_add_directives(route: CaddyRoute) -> None:
    with pytest.raises(DriverError, match="unexpected characters"):
        render_caddyfile_snippet("caddy-1", [route], http_port=80, https_port=443)


def _route(host: str, *handlers: JsonValue) -> JsonValue:
    return {"match": [{"host": [host]}], "handle": list(handlers)}


def _servers(**servers: list[JsonValue]) -> JsonValue:
    return {"apps": {"http": {"servers": {name: {"routes": routes} for name, routes in servers.items()}}}}


def test_route_markers_and_shadowed_hosts() -> None:
    ours: JsonValue = {"handler": "subroute", "routes": [{"handle": [{"handler": "vars", "homelab_fleet_route": "x"}]}]}
    theirs: JsonValue = {"handler": "subroute", "routes": [{"handle": [{"handler": "static_response"}]}]}

    assert route_markers(_servers(srv0=[_route("a.example", ours)])) == {"x"}
    assert route_markers({"handler": "vars", "other": "y"}) == set()
    assert shadowed_hosts(_servers(srv0=[_route("a.example", ours), _route("b.example", theirs)])) == []
    # Two addresses for one host merged into a single route: the first site silently wins.
    assert shadowed_hosts(_servers(srv0=[_route("a.example", ours, theirs)])) == ["a.example"]
    # Overlapping routes side by side on one listener.
    assert shadowed_hosts(_servers(srv0=[_route("A.example", ours), _route("a.example", theirs)])) == ["a.example"]
    assert shadowed_hosts(_servers(s1=[_route("a.example", ours)], s2=[_route("a.example", theirs)])) == []
    # A hand-written site with `bind` gets its own server on the same port, which wins for its address.
    bound: JsonValue = {
        "apps": {
            "http": {
                "servers": {
                    "srv80": {"listen": [":80"], "routes": [_route("vault.box", ours)]},
                    "srv_bound": {"listen": ["192.168.2.2:80"], "routes": [_route("vault.box", theirs)]},
                    "srv443": {"listen": ["udp/[::]:443"], "routes": [_route("other.example", theirs)]},
                }
            }
        }
    }
    assert shadowed_hosts(bound) == ["vault.box"]


@pytest.mark.parametrize(
    ("update", "error"),
    [
        ({"management": "caddyfile_snippet"}, "needs caddyfile_snippet_path"),
        ({"caddyfile_snippet_path": "fleet.d/homelab-fleet.caddy"}, "absolute '.caddy'"),
        ({"caddyfile_snippet_path": "/srv/homelab/Caddy/Caddyfile"}, "absolute '.caddy'"),
        ({"caddyfile_snippet_path": "/srv/homelab/../etc/x.caddy"}, "absolute '.caddy'"),
        ({"caddyfile_path": "/etc/caddy/../Caddyfile"}, "caddyfile_path"),
        ({"caddyfile_path": "/etc/caddy/Caddyfile\nrespond 200"}, "caddyfile_path"),
    ],
)
def test_snippet_settings_are_validated(update: dict[str, str], error: str) -> None:
    with pytest.raises(ValidationError, match=re.escape(error)):
        CaddyProxyConfig.model_validate({"host_node_id": "brain-1", **update})


@POSIX_ONLY
async def test_apply_writes_only_the_snippet_and_loads_what_caddy_adapted(tmp_path: Path) -> None:
    snippet, caddyfile, graph = _host(tmp_path)
    hand_written = caddyfile.read_bytes()
    caddy = _FakeCaddyHost()
    booted = copy.deepcopy(caddy.config)
    driver = CaddyDriver()

    outcome = await driver.apply_step(_step(), default_topology(), graph, caddy.context())

    assert outcome.status == "ok" and outcome.changes == [f"file:{snippet}", "caddy:load"]
    assert caddy.loads == [{"http-fleet-box", "http-vault"}]
    assert caddyfile.read_bytes() == hand_written
    assert sorted(p.name for p in snippet.parent.iterdir()) == ["homelab-fleet.caddy"]
    assert (snippet.stat().st_mode & 0o777) == 0o644 and read_owned_snippet(snippet) is not None

    again = await driver.apply_step(_step("step-again"), graph, graph, caddy.context())
    assert again.status == "ok" and again.changes == [] and caddy.adapts == 2 and len(caddy.loads) == 1

    rolled = await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())
    assert rolled.status == "rolled_back"
    assert not snippet.exists() and caddy.config == booted
    assert caddyfile.read_bytes() == hand_written


@POSIX_ONLY
async def test_unchanged_snippet_still_proves_the_import(tmp_path: Path) -> None:
    snippet, caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    await CaddyDriver().apply_step(_step(), graph, graph, caddy.context())
    caddyfile.write_text(caddyfile.read_text().replace(f"import {snippet.parent}/*.caddy\n", ""))

    with pytest.raises(DriverError, match="does not import"):
        await CaddyDriver().apply_step(_step("again"), graph, graph, caddy.context())

    assert "vault.box" in snippet.read_text()


def _fail_adapt(caddy: _FakeCaddyHost, _caddyfile: Path) -> None:
    caddy.adapt_status = 400


def _duplicate_site(_caddy: _FakeCaddyHost, caddyfile: Path) -> None:
    caddyfile.write_text(caddyfile.read_text().replace("http://fleet.box {", "http://vault.box:80 {"))


def _shadowing_site(_caddy: _FakeCaddyHost, caddyfile: Path) -> None:
    caddyfile.write_text(caddyfile.read_text() + "\nhttp://vault.box {\n\trespond 200\n}\n")


def _drop_import(_caddy: _FakeCaddyHost, caddyfile: Path) -> None:
    caddyfile.write_text(caddyfile.read_text().replace("import ", "# import "))


def _refuse_load(caddy: _FakeCaddyHost, _caddyfile: Path) -> None:
    caddy.write_status = 500


@POSIX_ONLY
@pytest.mark.parametrize(
    ("mutate", "error"),
    [
        (_fail_adapt, "could not adapt"),
        (_duplicate_site, "ambiguous site definition"),
        (_shadowing_site, "also serves vault.box"),
        (_drop_import, "does not import"),
        (_refuse_load, "HTTP 500"),
    ],
)
async def test_refused_changes_restore_the_previous_snippet_and_running_config(
    tmp_path: Path, mutate: Callable[[_FakeCaddyHost, Path], None], error: str
) -> None:
    snippet, caddyfile, graph = _host(tmp_path)
    snippet.write_text(_OLD_SNIPPET)
    snippet.chmod(0o640)
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)
    mutate(caddy, caddyfile)

    with pytest.raises(DriverError, match=error) as failed:
        await CaddyDriver().apply_step(_step(), graph, graph, caddy.context())

    assert not isinstance(failed.value, DriverRecoveryError)
    assert snippet.read_text() == _OLD_SNIPPET and (snippet.stat().st_mode & 0o777) == 0o640
    assert caddy.config == running


@POSIX_ONLY
async def test_a_config_changed_since_the_read_is_never_overwritten(tmp_path: Path) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    edited: JsonValue = {"apps": {"http": {"servers": {"edited": {"listen": [":8443"]}}}}}

    def edit(_request: httpx.Request) -> None:
        caddy.config = edited

    caddy.on_adapt = edit
    with pytest.raises(DriverError, match="HTTP 412") as failed:
        await CaddyDriver().apply_step(_step(), graph, graph, caddy.context())

    assert failed.value.retryable and not snippet.exists() and caddy.config == edited


@POSIX_ONLY
async def test_a_load_cut_off_mid_request_puts_the_previous_config_back(tmp_path: Path) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)

    def drop_connection(request: httpx.Request) -> None:
        caddy.on_write = None
        raise httpx.ReadError("connection reset", request=request)

    caddy.on_write = drop_connection
    with pytest.raises(DriverError, match="ReadError"):
        await CaddyDriver().apply_step(_step(), graph, graph, caddy.context())

    assert not snippet.exists() and caddy.config == running and len(caddy.loads) == 2


@POSIX_ONLY
async def test_a_cut_off_load_that_cannot_be_undone_is_a_recovery_error(tmp_path: Path) -> None:
    _snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()

    def drop_connection(request: httpx.Request) -> None:
        caddy.write_status = 500
        raise httpx.ReadError("connection reset", request=request)

    caddy.on_write = drop_connection
    with pytest.raises(DriverRecoveryError, match="restoring Caddy's previous config failed"):
        await CaddyDriver().apply_step(_step(), graph, graph, caddy.context())


@POSIX_ONLY
async def test_cancellation_after_the_write_restores_the_previous_snippet(tmp_path: Path) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    snippet.write_text(_OLD_SNIPPET)
    caddy = _FakeCaddyHost()

    def cancel(_request: httpx.Request) -> None:
        assert "vault.box" in snippet.read_text()
        raise asyncio.CancelledError

    caddy.on_adapt = cancel
    with pytest.raises(asyncio.CancelledError):
        await CaddyDriver().apply_step(_step(), graph, graph, caddy.context())

    assert snippet.read_text() == _OLD_SNIPPET


@POSIX_ONLY
async def test_files_and_directories_homelab_fleet_does_not_own_are_refused(tmp_path: Path) -> None:
    snippet, caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    snippet.write_text("vault.box {\n\treverse_proxy 10.0.0.9:80\n}\n")
    with pytest.raises(DriverError, match="did not write it"):
        await CaddyDriver().apply_step(_step(), graph, graph, caddy.context())
    assert snippet.read_text().startswith("vault.box {")

    target = tmp_path / "elsewhere.caddy"
    target.write_text("# Managed by homelab-fleet.\n")
    snippet.unlink()
    snippet.symlink_to(target)
    with pytest.raises(DriverError, match="not a regular file"):
        await CaddyDriver().apply_step(_step(), graph, graph, caddy.context())
    assert target.read_text() == "# Managed by homelab-fleet.\n"

    snippet.unlink()
    snippet.parent.chmod(0o775)
    with pytest.raises(DriverError, match="other users can write"):
        await CaddyDriver().apply_step(_step(), graph, graph, caddy.context())
    snippet.parent.chmod(0o755)

    real_dir = tmp_path / "real.d"
    real_dir.mkdir()
    real_dir.chmod(0o755)
    linked = tmp_path / "linked.d"
    linked.symlink_to(real_dir)
    linked_graph = _with_node(graph, _snippet_node(linked / "homelab-fleet.caddy", caddyfile))
    with pytest.raises(DriverError, match="symlinks are refused"):
        await CaddyDriver().apply_step(_step(), linked_graph, linked_graph, caddy.context())
    assert list(real_dir.iterdir()) == [] and caddy.adapts == 0


@POSIX_ONLY
@pytest.mark.parametrize(("local", "hostname"), [(None, "brain-1"), ("pihole-host", "brain-1"), ("brain-1", "other")])
async def test_snippet_mode_applies_only_on_the_caddy_host(tmp_path: Path, local: str | None, hostname: str) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()

    with pytest.raises(DriverError, match="refusing to write the Caddy snippet"):
        await CaddyDriver().apply_step(_step(), graph, graph, caddy.context(local=local, hostname=hostname))

    assert not snippet.exists() and caddy.adapts == 0


@POSIX_ONLY
async def test_moving_the_snippet_removes_the_old_file_and_rollback_restores_both(tmp_path: Path) -> None:
    snippet, caddyfile, before = _host(tmp_path)
    snippet.write_text(_OLD_SNIPPET)
    snippet.chmod(0o600)
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)
    moved = tmp_path / "fleet.d" / "moved.caddy"
    after = _with_node(before, _snippet_node(moved, caddyfile))
    driver = CaddyDriver()

    outcome = await driver.apply_step(_step(), before, after, caddy.context())

    assert outcome.changes == [f"file:{snippet}", f"file:{moved}", "caddy:load"]
    assert not snippet.exists() and moved.exists() and caddy.loads == [{"http-fleet-box", "http-vault"}]
    await driver.rollback_step(_step(), _NO_SNAPSHOT, before, caddy.context())
    assert snippet.read_text() == _OLD_SNIPPET and (snippet.stat().st_mode & 0o777) == 0o600
    assert not moved.exists() and caddy.config == running


@POSIX_ONLY
async def test_a_failed_rollback_keeps_its_record_for_a_retry(tmp_path: Path) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)
    driver = CaddyDriver()
    await driver.apply_step(_step(), graph, graph, caddy.context())

    written = snippet.read_text()
    caddy.write_status = 500
    with pytest.raises(DriverError, match="HTTP 500") as failed:
        await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())
    # Caddy still runs the applied config, so its snippet goes back on disk for a restart to load the same.
    assert not isinstance(failed.value, DriverRecoveryError) and snippet.read_text() == written
    caddy.write_status = 200
    await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())

    assert caddy.config == running and not snippet.exists() and driver._applied == {}


async def test_admin_api_rollback_restores_what_the_apply_itself_read() -> None:
    """Switching back from caddyfile_snippet: its snapshot holds no servers, so rollback uses the apply's own read."""
    prior: dict[str, Any] = {"homelab_fleet_https": {"listen": [":443"], "routes": [], "tls_connection_policies": [{}]}}
    caddy = _FakeCaddyHost()
    caddy.config = {"apps": {"http": {"servers": copy.deepcopy(prior)}}}
    base = default_topology()
    node = base.node_map()["caddy-1"].model_copy(update={"overrides": {"admin_url": "http://caddy.test:2019"}})
    graph = _with_node(base, node)
    driver = CaddyDriver()
    snippet_snapshot = ApplySnapshot(
        node_id="caddy-1", driver_kind="caddy_proxy", payload={"management": "caddyfile_snippet"}
    )

    await driver.apply_step(_step(), graph, graph, caddy.context())
    assert caddy.config != {"apps": {"http": {"servers": prior}}}
    await driver.rollback_step(_step(), snippet_snapshot, graph, caddy.context())

    assert caddy.config == {"apps": {"http": {"servers": prior}}}


@POSIX_ONLY
async def test_a_caddyfile_that_moves_the_admin_api_is_refused(tmp_path: Path) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    caddy.config = {"admin": {"listen": "localhost:2019"}, "apps": {}}

    with pytest.raises(DriverError, match="changes Caddy's admin settings"):
        await CaddyDriver().apply_step(_step(), graph, graph, caddy.context())

    assert not snippet.exists() and caddy.loads == []


@POSIX_ONLY
async def test_a_group_writable_snippet_is_refused(tmp_path: Path) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    snippet.write_text(_OLD_SNIPPET)
    snippet.chmod(0o664)

    with pytest.raises(DriverError, match="other users can write to it"):
        await CaddyDriver().apply_step(_step(), graph, graph, _FakeCaddyHost().context())

    assert snippet.read_text() == _OLD_SNIPPET


@POSIX_ONLY
async def test_an_edit_after_the_read_is_not_reported_as_current(tmp_path: Path) -> None:
    _snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    driver = CaddyDriver()
    await driver.apply_step(_step(), graph, graph, caddy.context())
    applied = copy.deepcopy(caddy.config)
    edited: JsonValue = {"apps": {"http": {"servers": {"edited": {"listen": [":8443"]}}}}}

    def edit(_request: httpx.Request) -> None:
        caddy.config = edited

    caddy.on_adapt = edit
    with pytest.raises(DriverError, match="HTTP 412"):
        await driver.apply_step(_step("again"), graph, graph, caddy.context())

    assert caddy.config == edited and applied != edited


@POSIX_ONLY
async def test_rollback_leaves_a_config_someone_else_loaded(tmp_path: Path) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    driver = CaddyDriver()
    await driver.apply_step(_step(), graph, graph, caddy.context())
    written = snippet.read_text()
    edited: JsonValue = {"apps": {"http": {"servers": {"edited": {"listen": [":8443"]}}}}}
    caddy.config = edited

    with pytest.raises(DriverError, match="changed after homelab-fleet's load"):
        await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())

    assert caddy.config == edited and snippet.read_text() == written and "step-caddy" in driver._applied


@POSIX_ONLY
async def test_a_cut_off_load_never_overwrites_a_third_config(tmp_path: Path) -> None:
    _snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    edited: JsonValue = {"apps": {"http": {"servers": {"edited": {"listen": [":8443"]}}}}}

    def drop_connection_after_an_edit(request: httpx.Request) -> None:
        caddy.on_write = None
        caddy.config = edited
        raise httpx.ReadError("connection reset", request=request)

    caddy.on_write = drop_connection_after_an_edit
    with pytest.raises(DriverRecoveryError, match="changed after homelab-fleet's load"):
        await CaddyDriver().apply_step(_step(), graph, graph, caddy.context())

    assert caddy.config == edited


@POSIX_ONLY
async def test_cancellation_mid_load_still_puts_the_previous_config_back(tmp_path: Path) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)

    def cancel_after_load(_request: httpx.Request) -> None:
        caddy.on_write = None
        raise asyncio.CancelledError

    caddy.on_write = cancel_after_load
    with pytest.raises(asyncio.CancelledError):
        await CaddyDriver().apply_step(_step(), graph, graph, caddy.context())

    assert caddy.config == running and not snippet.exists()


@POSIX_ONLY
async def test_with_no_routes_there_is_nothing_to_prove_and_the_caddyfile_loads_as_is(tmp_path: Path) -> None:
    """No route means no marker, so a missing import cannot be detected, and it does not matter: nothing is served."""
    snippet, _caddyfile, graph = _host(tmp_path, imports_snippet=False)
    routeless = TopologyGraph(
        racks=graph.racks,
        nodes=graph.nodes,
        edges=[e for e in graph.edges if not isinstance(e.data, HttpUpstreamEdgeData)],
    )
    caddy = _FakeCaddyHost()

    outcome = await CaddyDriver().apply_step(_step(), routeless, routeless, caddy.context())

    assert outcome.status == "ok" and caddy.loads == [set()]
    assert snippet.read_text().startswith("# Managed by homelab-fleet.") and "{" not in snippet.read_text()


async def test_admin_api_rollback_writes_to_the_endpoint_the_apply_changed() -> None:
    caddy = _FakeCaddyHost()
    caddy.config = {}
    base = default_topology()
    node = base.node_map()["caddy-1"].model_copy(update={"overrides": {"admin_url": "http://caddy.test:2019"}})
    applied_graph = _with_node(base, node)
    moved_graph = _with_node(base, node.model_copy(update={"overrides": {"admin_url": "http://elsewhere.test:2019"}}))
    driver = CaddyDriver()

    await driver.apply_step(_step(), applied_graph, applied_graph, caddy.context())
    assert caddy.config != {"apps": {"http": {"servers": {}}}}
    await driver.rollback_step(_step(), _NO_SNAPSHOT, moved_graph, caddy.context())

    assert caddy.config == {"apps": {"http": {"servers": {}}}}


@POSIX_ONLY
async def test_rollback_tells_a_retyped_value_from_its_own_config(tmp_path: Path) -> None:
    """`1` and `true` are equal to Python but not to Caddy: an edit that only retypes a value is still an edit."""
    _snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    driver = CaddyDriver()
    await driver.apply_step(_step(), graph, graph, caddy.context())
    retyped = json.loads(json.dumps(caddy.config).replace('"terminal": true', '"terminal": 1'))
    assert retyped == caddy.config and json.dumps(retyped) != json.dumps(caddy.config)
    caddy.config = retyped

    with pytest.raises(DriverError, match="changed after homelab-fleet's load"):
        await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())

    assert json.dumps(caddy.config) == json.dumps(retyped)


@POSIX_ONLY
@pytest.mark.parametrize("restored_by_hand", [False, True])
async def test_rollback_never_overwrites_a_config_loaded_during_it(tmp_path: Path, restored_by_hand: bool) -> None:
    """The guarded load goes out before any file changes, even when Caddy already runs the previous config."""
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)
    driver = CaddyDriver()
    await driver.apply_step(_step(), graph, graph, caddy.context())
    written = snippet.read_text()
    if restored_by_hand:
        caddy.config = running
    edited: JsonValue = {"apps": {"http": {"servers": {"edited": {"listen": [":8443"]}}}}}

    def edit(_request: httpx.Request) -> None:
        caddy.before_write = None
        caddy.config = edited

    caddy.before_write = edit
    with pytest.raises(DriverError, match="HTTP 412"):
        await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())

    assert caddy.config == edited and snippet.read_text() == written and "step-caddy" in driver._applied


@POSIX_ONLY
@pytest.mark.parametrize("cancelled", [False, True])
async def test_a_rollback_whose_response_is_lost_succeeds_once_caddy_is_confirmed_restored(
    tmp_path: Path, cancelled: bool
) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)
    driver = CaddyDriver()
    await driver.apply_step(_step(), graph, graph, caddy.context())

    def lose_the_response(request: httpx.Request) -> None:
        caddy.on_write = None
        if cancelled:
            raise asyncio.CancelledError
        raise httpx.ReadTimeout("response lost", request=request)

    caddy.on_write = lose_the_response
    if cancelled:
        with pytest.raises(asyncio.CancelledError):
            await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())
        assert "step-caddy" in driver._applied
    else:
        outcome = await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())
        assert outcome.status == "rolled_back" and driver._applied == {}
    assert caddy.config == running and not snippet.exists()


@POSIX_ONLY
@pytest.mark.parametrize(
    ("replacement", "refusal"),
    [
        ("vault.box {\n\treverse_proxy 10.0.0.9:80\n}\n", "homelab-fleet did not write it"),
        ("# Managed by homelab-fleet.\nvault.box {\n\trespond 503\n}\n", "changed after homelab-fleet wrote it"),
    ],
)
async def test_rollback_leaves_a_snippet_changed_since_the_apply(
    tmp_path: Path, replacement: str, refusal: str
) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    driver = CaddyDriver()
    await driver.apply_step(_step(), graph, graph, caddy.context())
    installed = copy.deepcopy(caddy.config)
    snippet.write_text(replacement)

    with pytest.raises(DriverError, match=refusal):
        await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())

    assert snippet.read_text() == replacement and caddy.config == installed and "step-caddy" in driver._applied


@POSIX_ONLY
@pytest.mark.parametrize("retry_fails", [False, True])
async def test_a_failed_file_restore_leaves_the_files_of_the_config_caddy_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, retry_fails: bool
) -> None:
    """Moving the snippet back fails halfway: the files must still match what Caddy runs, or the error says not."""
    snippet, caddyfile, before = _host(tmp_path)
    snippet.write_text(_OLD_SNIPPET)
    snippet.chmod(0o600)
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)
    moved = tmp_path / "fleet.d" / "moved.caddy"
    after = _with_node(before, _snippet_node(moved, caddyfile))
    driver = CaddyDriver()
    await driver.apply_step(_step(), before, after, caddy.context())

    failures = 0

    def unwritable_old_directory(path: Path, file: SnippetFile | None) -> None:
        nonlocal failures
        if path == snippet and (retry_fails or failures == 0):
            failures += 1
            raise DriverError(f"writing {path} failed: PermissionError")
        replace_snippet(path, file)

    monkeypatch.setattr("homelab_fleet.drivers.brain.replace_snippet", unwritable_old_directory)
    if retry_fails:
        with pytest.raises(DriverRecoveryError, match="restoring the previous Caddy snippet failed"):
            await driver.rollback_step(_step(), _NO_SNAPSHOT, before, caddy.context())
    else:
        with pytest.raises(DriverError, match="PermissionError") as failed:
            await driver.rollback_step(_step(), _NO_SNAPSHOT, before, caddy.context())
        assert not isinstance(failed.value, DriverRecoveryError)
        assert snippet.read_text() == _OLD_SNIPPET and not moved.exists()
    assert caddy.config == running and "step-caddy" in driver._applied


@POSIX_ONLY
@pytest.mark.parametrize("recovery_fails", [False, True])
async def test_a_cancellation_during_recovery_never_hides_its_outcome(tmp_path: Path, recovery_fails: bool) -> None:
    """Cancelled while a cut-off load is recovered: the caller still learns when the recovery failed."""
    _snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)
    recovering = asyncio.Event()
    cancelled = asyncio.Event()

    def lose_the_response(request: httpx.Request) -> None:
        caddy.on_write = None
        if recovery_fails:
            caddy.write_status = 500
        recovering.set()
        raise httpx.ReadError("connection reset", request=request)

    async def handler(request: httpx.Request) -> httpx.Response:
        if recovering.is_set() and request.method == "GET":
            await cancelled.wait()  # The recovery's read is in flight when the apply is cancelled.
        return caddy.routed(request)

    caddy.on_write = lose_the_response
    ctx = caddy.context()
    transport = httpx.MockTransport(handler)
    ctx.http_client_factory = lambda timeout_s, _verify: httpx.AsyncClient(transport=transport, timeout=timeout_s)
    apply = asyncio.create_task(CaddyDriver().apply_step(_step(), graph, graph, ctx))
    await recovering.wait()
    await asyncio.sleep(0)
    apply.cancel()
    cancelled.set()

    if recovery_fails:
        with pytest.raises(DriverRecoveryError, match="HTTP 500"):
            await apply
        assert caddy.config != running
    else:
        with pytest.raises(asyncio.CancelledError):
            await apply
        assert caddy.config == running


class _CancelledOnClose(httpx.AsyncClient):
    """A client whose close is cancelled, as when the apply task is cancelled while the connection shuts down."""

    async def __aexit__(self, *args: Any) -> None:
        await super().__aexit__(*args)
        raise asyncio.CancelledError


@POSIX_ONLY
async def test_a_cancellation_while_the_client_closes_keeps_the_rollback_record(tmp_path: Path) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)
    ctx = caddy.context()
    transport = httpx.MockTransport(caddy.routed)
    ctx.http_client_factory = lambda timeout_s, _verify: _CancelledOnClose(transport=transport, timeout=timeout_s)
    driver = CaddyDriver()

    with pytest.raises(asyncio.CancelledError):
        await driver.apply_step(_step(), graph, graph, ctx)
    assert "step-caddy" in driver._applied and snippet.exists()

    await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())
    assert caddy.config == running and not snippet.exists()


def _admin_graph() -> TopologyGraph:
    base = default_topology()
    node = base.node_map()["caddy-1"].model_copy(update={"overrides": {"admin_url": "http://caddy.test:2019"}})
    return _with_node(base, node)


@POSIX_ONLY
@pytest.mark.parametrize("response_lost", [False, True])
async def test_rollback_never_erases_a_snippet_replaced_during_its_load(tmp_path: Path, response_lost: bool) -> None:
    """Ownership is checked again just before each file is touched, not only before the load."""
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)
    driver = CaddyDriver()
    await driver.apply_step(_step(), graph, graph, caddy.context())
    replacement = "vault.box {\n\treverse_proxy 10.0.0.9:80\n}\n"

    def replace_during_the_load(request: httpx.Request) -> None:
        caddy.on_write = None
        snippet.write_text(replacement)
        if response_lost:
            raise httpx.ReadTimeout("response lost", request=request)

    caddy.on_write = replace_during_the_load
    with pytest.raises(DriverRecoveryError, match="homelab-fleet did not write it"):
        await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())

    assert snippet.read_text() == replacement and caddy.config == running and "step-caddy" in driver._applied


async def test_a_recovery_keeps_the_cancellation_it_outlived(tmp_path: Path) -> None:
    """The cancellation re-raised after a recovery is the caller's own, message included (AnyIO deadlines use it)."""
    _snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)
    recovering = asyncio.Event()
    cancelled = asyncio.Event()

    def lose_the_response(request: httpx.Request) -> None:
        caddy.on_write = None
        recovering.set()
        raise httpx.ReadError("connection reset", request=request)

    async def handler(request: httpx.Request) -> httpx.Response:
        if recovering.is_set() and request.method == "GET":
            await cancelled.wait()
        return caddy.routed(request)

    caddy.on_write = lose_the_response
    ctx = caddy.context()
    transport = httpx.MockTransport(handler)
    ctx.http_client_factory = lambda timeout_s, _verify: httpx.AsyncClient(transport=transport, timeout=timeout_s)
    seen: list[tuple[object, ...]] = []

    async def apply_and_record() -> None:
        try:
            await CaddyDriver().apply_step(_step(), graph, graph, ctx)
        except asyncio.CancelledError as error:
            seen.append(error.args)  # What the driver raised, before the task wraps it.
            raise

    apply = asyncio.create_task(apply_and_record())
    await recovering.wait()
    await asyncio.sleep(0)
    apply.cancel("deadline")
    cancelled.set()

    with pytest.raises(asyncio.CancelledError):
        await apply
    assert seen == [("deadline",)] and caddy.config == running


def _gateway_after_load(caddy: _FakeCaddyHost) -> tuple[DriverContext, Callable[[], None]]:
    """A context whose next `POST /config/` reaches Caddy, which loads it, but is answered 504 by a proxy in between."""
    armed = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal armed
        response = caddy.routed(request)
        if armed and request.method == "POST" and request.url.path == "/config/":
            armed = False
            return httpx.Response(504)
        return response

    def arm() -> None:
        nonlocal armed
        armed = True

    ctx = caddy.context()
    transport = httpx.MockTransport(handler)
    ctx.http_client_factory = lambda timeout_s, _verify: httpx.AsyncClient(transport=transport, timeout=timeout_s)
    return ctx, arm


@POSIX_ONLY
@pytest.mark.parametrize("stage", ["snippet apply", "admin_api apply", "snippet rollback"])
async def test_a_gateway_answer_after_caddy_loaded_is_recovered_like_a_cut_off(tmp_path: Path, stage: str) -> None:
    """A proxy's 504 does not mean Caddy kept its previous config: the driver re-reads it before trusting either."""
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    if stage == "admin_api apply":
        caddy.config = {}
        graph = _admin_graph()
    running = copy.deepcopy(caddy.config)
    ctx, arm = _gateway_after_load(caddy)
    driver = CaddyDriver()

    if stage == "snippet rollback":
        await driver.apply_step(_step(), graph, graph, ctx)
        arm()
        outcome = await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, ctx)
        assert outcome.status == "rolled_back" and driver._applied == {}
    else:
        arm()
        with pytest.raises(DriverError, match="HTTPStatusError") as failed:
            await driver.apply_step(_step(), graph, graph, ctx)
        assert not isinstance(failed.value, DriverRecoveryError) and driver._applied == {}
    assert caddy.config == running and not snippet.exists()


@pytest.mark.parametrize("cancelled", [False, True])
async def test_an_admin_api_load_cut_off_mid_request_puts_the_previous_config_back(cancelled: bool) -> None:
    caddy = _FakeCaddyHost()
    caddy.config = {}
    graph = _admin_graph()

    def lose_the_response(request: httpx.Request) -> None:
        caddy.on_write = None
        if cancelled:
            raise asyncio.CancelledError
        raise httpx.ReadTimeout("response lost", request=request)

    caddy.on_write = lose_the_response
    with pytest.raises(asyncio.CancelledError if cancelled else DriverError):
        await CaddyDriver().apply_step(_step(), graph, graph, caddy.context())

    assert caddy.config == {} and len(caddy.loads) == 2


@POSIX_ONLY
async def test_live_planner_switches_to_snippet_mode_and_leaves_the_caddyfile_byte_identical(tmp_path: Path) -> None:
    """Live `planner.apply` changes only the snippet; every hand-written block stays byte-identical."""
    snippet, caddyfile, graph = _host(tmp_path / "host")
    hand_written = caddyfile.read_bytes()
    caddy = _FakeCaddyHost()
    booted = copy.deepcopy(caddy.config)
    driver = CaddyDriver()
    rt = build_runtime(
        DataPaths(tmp_path / "runtime"), driver_registry=LiveDriverRegistry((driver,)), driver_context=caddy.context()
    )
    await rt.start()
    try:
        topo, planner, inventory = rt.services["topology"], rt.services["planner"], rt.services["inventory"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        assert isinstance(inventory, InventoryService)
        await inventory.update_config(InventoryConfig(local_host_node_id="brain-1"))
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))

        async def apply(draft_id: str) -> str:
            await topo.create_draft(CreateDraftInput(draft_id=draft_id, title="Serve vault.box from the snippet"))
            await topo.upsert_node(UpsertNodeInput(draft_id=draft_id, node=graph.node_map()["caddy-1"]))
            await topo.upsert_edge(UpsertEdgeInput(draft_id=draft_id, edge=_box_edge()))
            plan = await planner.simulate(SimulateInput(draft_id=draft_id))
            assert not plan.blocked and [s.node_id for s in plan.all_steps()] == ["caddy-1"]
            approval = await planner.mint_approval(
                MintApprovalInput(draft_id=draft_id, expected_topology_hash=plan.topology_hash)
            )
            result = await planner.apply(
                ApplyPlanInput(
                    draft_id=draft_id, expected_topology_hash=plan.topology_hash, approval_token=approval.approval_token
                )
            )
            assert result.status == "awaiting_dead_man_confirm" and result.run_id is not None
            assert caddyfile.read_bytes() == hand_written and "vault.box" in snippet.read_text()
            return result.run_id

        rolled_back = await planner.rollback_run(RunRef(run_id=await apply("snippet-try")))
        assert rolled_back.status == "rolled_back"
        assert not snippet.exists() and caddyfile.read_bytes() == hand_written and caddy.config == booted

        confirmed = await planner.confirm_run(RunRef(run_id=await apply("snippet-keep")))
        assert confirmed.status == "completed"
        assert "vault.box" in snippet.read_text() and caddyfile.read_bytes() == hand_written
        assert route_markers(caddy.config) == {"http-fleet-box", "http-vault"} and driver._applied == {}
    finally:
        await rt.stop()
