"""CaddyDriver `caddyfile_snippet` mode rewrites only its imported snippet on a Caddyfile-managed Caddy (issue #18)."""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from typing import Any

import anyio
import httpx
import pytest
from pydantic import JsonValue, ValidationError

from homelab_fleet.core.paths import DataPaths
from homelab_fleet.domain.planner import PlanStep, VerificationSpec
from homelab_fleet.domain.seed import default_topology
from homelab_fleet.domain.topology import (
    AppServiceConfig,
    AutheliaAuthConfig,
    CaddyProxyConfig,
    FleetNode,
    HttpUpstreamEdgeData,
    LinuxHostConfig,
    NodeKind,
    TopologyEdge,
    TopologyGraph,
)
from homelab_fleet.drivers.brain import (
    CaddyDriver,
    _carry_fence,
    _fence_id,
    _fenced,
    _same_ignoring_fence,
    _strip_fence,
    collect_caddy_routes,
    partition_caddy_config,
)
from homelab_fleet.drivers.caddyfile import (
    SNIPPET_HEADER,
    CaddyRoute,
    RenderedSnippet,
    SnippetFile,
    check_adapted,
    read_owned_snippet,
    render_caddyfile_snippet,
    replace_snippet,
    route_markers,
    shadowed_hosts,
    split_bind_listeners,
)
from homelab_fleet.drivers.protocol import (
    ApplySnapshot,
    DriverContext,
    DriverError,
    DriverRecoveryError,
    LiveDriverRegistry,
    StepOutcome,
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
_RENDER_RE = re.compile(r'homelab_fleet_render "([^"]+)"')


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
        self.on_read: Callable[[httpx.Request], None] | None = None
        self.hold_writes = 0
        self.held: list[httpx.Request] = []
        self.adapts = 0
        self.loads: list[set[str]] = []

    def deliver(self, request: httpx.Request) -> httpx.Response:
        """Deliver a previously held `POST /config/` through the same Etag-checked handler."""
        return self.handler(request)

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
        sites: dict[tuple[tuple[str, ...], int], dict[str, list[dict[str, JsonValue] | None]]] = {}
        keys: set[str] = set()
        lines = self._lines(caddyfile)
        global_http_port: int | None = None
        global_https_port: int | None = None
        if lines and lines[0].strip() == "{":
            for option in lines[1 : lines.index("}")]:
                parts = option.strip().split()
                if len(parts) == 2 and parts[0] == "http_port" and parts[1].isdigit():
                    global_http_port = int(parts[1])
                elif len(parts) == 2 and parts[0] == "https_port" and parts[1].isdigit():
                    global_https_port = int(parts[1])
        default_http = global_http_port or 80
        default_https = global_https_port or 443
        for index, line in enumerate(lines):
            site = _SITE_RE.match(line)
            if site is None:
                continue
            if line in keys:
                raise ValueError(f"ambiguous site definition: {line[:-2]}")
            keys.add(line)
            body = lines[index + 1 : lines.index("}", index)]
            marker = next((found.group(1) for text in body if (found := _MARKER_RE.search(text))), None)
            render = next((found.group(1) for text in body if (found := _RENDER_RE.search(text))), None)
            binds: list[str] = []
            for text in body:
                stripped = text.strip()
                if stripped.startswith("bind "):
                    binds.extend(stripped.split()[1:])
            bind_addrs = tuple(binds) if binds else ("",)
            marker_vars: dict[str, JsonValue] | None = None
            if marker is not None:
                marker_vars = {"handler": "vars", "homelab_fleet_route": marker}
                if render is not None:
                    marker_vars["homelab_fleet_render"] = render
            port = int(site.group(3) or (default_http if site.group(1) == "http://" else default_https))
            sites.setdefault((bind_addrs, port), {}).setdefault(site.group(2), []).append(marker_vars)
        servers: dict[str, JsonValue] = {}
        for (bind_addrs, port), hosts in sorted(sites.items()):
            routes: list[JsonValue] = []
            for host, markers in hosts.items():
                handle: list[JsonValue] = [
                    {
                        "handler": "subroute",
                        "routes": [{"handle": [m if m else {"handler": "file"}]}],
                    }
                    for m in markers
                ]
                routes.append({"match": [{"host": [host]}], "handle": handle, "terminal": True})
            server_name = f"srv{port}" if bind_addrs == ("",) else f"srv{port}_{'_'.join(bind_addrs)}"
            listen: list[JsonValue] = [f"{addr}:{port}" for addr in bind_addrs]
            servers[server_name] = {"listen": listen, "routes": routes}
        http_app: dict[str, JsonValue] = {"servers": servers}
        if global_http_port is not None:
            http_app["http_port"] = global_http_port
        if global_https_port is not None:
            http_app["https_port"] = global_https_port
        return {"apps": {"http": http_app}}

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
            if self.on_read is not None:
                self.on_read(request)
            return httpx.Response(200, content=json.dumps(self.config), headers={"Etag": self.etag})
        if self.hold_writes > 0:
            self.hold_writes -= 1
            self.held.append(request)
            raise httpx.ReadTimeout("request held in flight", request=request)
        if self.before_write is not None:
            self.before_write(request)
        if request.headers.get("If-Match") != self.etag:
            return httpx.Response(412)
        if self.write_status >= 400:
            return httpx.Response(self.write_status, json={"error": "loading new config: provision http: boom"})
        loaded = json.loads(request.content)
        if json.dumps(loaded, sort_keys=True) == json.dumps(self.config, sort_keys=True):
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


_CADDY_BIN = os.environ.get("HOMELAB_FLEET_TEST_CADDY", "")
# The fake above imitates Caddy; these run the same flows against a real one, so the imitation cannot drift unseen.
REAL_CADDY = pytest.mark.skipif(
    not _CADDY_BIN or sys.platform == "win32",
    reason="set HOMELAB_FLEET_TEST_CADDY to a Caddy binary to run against a real, loopback-only Caddy",
)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
        return port


class _RealCaddy:
    """A real Caddy process on loopback, with HOME and its data under `root`, run from a Caddyfile like brain-1's.

    `global_options` keep it on 127.0.0.1 and random ports, issue certificates from Caddy's local CA (no ACME, so no
    network) and never install that CA into the system trust store.
    """

    def __init__(self, binary: str, root: Path) -> None:
        self.binary = binary
        self.root = root
        root.mkdir(parents=True)
        self.admin_port, self.http_port, self.https_port = _free_port(), _free_port(), _free_port()
        self.base = f"http://127.0.0.1:{self.admin_port}"
        self.global_options = (
            f"\tadmin 127.0.0.1:{self.admin_port}\n\tdefault_bind 127.0.0.1\n\thttp_port {self.http_port}\n"
            f"\thttps_port {self.https_port}\n\tlocal_certs\n\tskip_install_trust\n"
        )
        self._env = {
            "PATH": os.defpath,
            "HOME": str(root / "home"),
            "XDG_DATA_HOME": str(root / "data"),
            "XDG_CONFIG_HOME": str(root / "config"),
        }
        self._process: subprocess.Popen[bytes] | None = None

    def start(self, caddyfile: Path) -> None:
        with (self.root / "caddy.log").open("ab") as log:
            self._process = subprocess.Popen(
                [self.binary, "run", "--config", str(caddyfile), "--adapter", "caddyfile"],
                env=self._env,
                stdout=log,
                stderr=log,
            )
        deadline = time.monotonic() + 15
        while True:
            try:
                httpx.get(f"{self.base}/config/", timeout=1).raise_for_status()
                return
            except httpx.HTTPError:
                if self._process.poll() is not None or time.monotonic() > deadline:
                    self.stop()
                    log_tail = (self.root / "caddy.log").read_text()[-2000:]
                    raise RuntimeError(f"Caddy did not start:\n{log_tail}") from None
                time.sleep(0.05)

    def wait_for_tls(self, hostname: str, trusted: ssl.SSLContext) -> None:
        """Wait for Caddy's background issuance to make this hostname usable over TLS."""
        deadline = time.monotonic() + 15
        while True:
            try:
                with (
                    socket.create_connection(("127.0.0.1", self.https_port), timeout=1) as connection,
                    trusted.wrap_socket(connection, server_hostname=hostname),
                ):
                    return
            except OSError as error:
                # Caddy sends this alert if the listener has started but has no certificate for the hostname yet.
                if (
                    isinstance(error, ssl.SSLError)
                    and error.reason == "TLSV1_ALERT_INTERNAL_ERROR"
                    and time.monotonic() < deadline
                ):
                    time.sleep(0.05)
                    continue
                if self._process is not None and (status := self._process.poll()) is not None:
                    error.add_note(f"Caddy exited with status {status}")
                log_tail = (self.root / "caddy.log").read_text()[-2000:]
                error.add_note(f"Caddy TLS did not become ready for {hostname}:\n{log_tail}")
                raise

    def stop(self) -> None:
        if self._process is not None:
            self._process.terminate()
            try:
                self._process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self._process.kill()
                self._process.wait()
            self._process = None

    @property
    def config(self) -> JsonValue:
        resp = httpx.get(f"{self.base}/config/", timeout=5)
        resp.raise_for_status()
        doc: JsonValue = resp.json()
        return doc

    def cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        """Run the Caddy CLI with this instance's environment, as `docker exec caddy caddy ...` would."""
        return subprocess.run([self.binary, *args], env=self._env, capture_output=True, text=True, check=False)

    def cli_adapt(self, caddyfile: Path) -> JsonValue:
        adapted = self.cli("adapt", "--config", str(caddyfile), "--adapter", "caddyfile")
        assert adapted.returncode == 0, adapted.stderr
        doc: JsonValue = json.loads(adapted.stdout)
        return doc

    def cli_validates(self, caddyfile: Path) -> bool:
        return self.cli("validate", "--config", str(caddyfile), "--adapter", "caddyfile").returncode == 0

    @staticmethod
    def context() -> DriverContext:
        return DriverContext(local_host_node_id="brain-1", observed_hostname="brain-1")


@pytest.fixture
def real_caddy(tmp_path: Path) -> Iterator[_RealCaddy]:
    caddy = _RealCaddy(_CADDY_BIN, tmp_path / "caddy")
    try:
        yield caddy
    finally:
        caddy.stop()


class _LoopbackServer(ThreadingHTTPServer):
    """A loopback HTTP server that records each request's headers and answers with `answer(headers)`.

    `answer` returns a status and the response headers; the body is always `ok`.
    """

    def __init__(self, answer: Callable[[dict[str, str]], tuple[int, dict[str, str]]] = lambda _: (200, {})) -> None:
        self.seen: list[dict[str, str]] = []
        seen = self.seen

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                headers = {name.lower(): value for name, value in self.headers.items()}
                seen.append(headers)
                status, extra = answer(headers)
                self.send_response(status)
                for name, value in extra.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, format: str, *args: object) -> None:
                return

        super().__init__(("127.0.0.1", 0), Handler)
        self.port: int = self.server_address[1]
        threading.Thread(target=self.serve_forever, daemon=True).start()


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


def _box_edge(upstream_port: int = 8222) -> TopologyEdge:
    return TopologyEdge(
        id="http-fleet-box",
        source_node="caddy-1",
        source_socket="upstreams",
        target_node="bitwarden-app",
        target_socket="http-in",
        data=HttpUpstreamEdgeData(
            hostname="vault.box", entrypoint="lan_http", upstream_port=upstream_port, auth_required=False
        ),
    )


def _caddy_host_path(path: Path) -> PurePosixPath:
    """`path` as the POSIX path the Caddy host contract needs; a Windows temp file has none, so the test skips there."""
    if not isinstance(path, PurePosixPath):
        pytest.skip("snippet and Caddyfile paths are absolute POSIX paths on the Caddy host")
    return path


def _snippet_node(snippet: PurePosixPath, caddyfile: PurePosixPath, real: _RealCaddy | None = None) -> FleetNode:
    """caddy-1 in snippet mode. Its paths are POSIX paths on the Caddy host: a native Windows `Path` never validates."""
    caddy = default_topology().node_map()["caddy-1"]
    ports = {} if real is None else {"http_port": real.http_port, "https_port": real.https_port}
    config = CaddyProxyConfig.model_validate(
        {
            **caddy.config.model_dump(),
            **ports,
            "management": "caddyfile_snippet",
            "caddyfile_snippet_path": str(snippet),
            "caddyfile_path": str(caddyfile),
        }
    )
    admin_url = "http://caddy.test:2019" if real is None else real.base
    return caddy.model_copy(update={"config": config, "overrides": {"admin_url": admin_url}})


def _with_node(graph: TopologyGraph, node: FleetNode, *extra_edges: TopologyEdge) -> TopologyGraph:
    nodes = [node if n.id == node.id else n for n in graph.nodes]
    return TopologyGraph(racks=graph.racks, nodes=nodes, edges=[*graph.edges, *extra_edges])


def _host(
    tmp_path: Path, *, imports_snippet: bool = True, real: _RealCaddy | None = None, upstream_port: int = 8222
) -> tuple[Path, Path, TopologyGraph]:
    """A Caddy host directory: the hand-written Caddyfile, an empty `fleet.d/`, and the snippet-mode graph.

    With `real`, the Caddyfile also pins Caddy to loopback, random ports and local certificates. The graph puts
    brain-1 at 127.0.0.1 for local upstreams such as `vault.box` at `upstream_port`.
    """
    snippet = tmp_path / "fleet.d" / "homelab-fleet.caddy"
    snippet.parent.mkdir(parents=True)
    snippet.parent.chmod(0o755)
    caddyfile = tmp_path / "Caddyfile"
    import_line = f"import {snippet.parent}/*.caddy\n" if imports_snippet else ""
    hand_written = _HAND_WRITTEN if real is None else _HAND_WRITTEN.replace("{\n", "{\n" + real.global_options, 1)
    caddyfile.write_text(hand_written.replace("IMPORT_LINE\n", import_line))
    graph = _with_node(
        default_topology(),
        _snippet_node(_caddy_host_path(snippet), _caddy_host_path(caddyfile), real),
        _box_edge(upstream_port),
    )
    if real is not None:
        brain = graph.node_map()["brain-1"]
        loopback = brain.config.model_copy(update={"management_ip": "127.0.0.1"})
        graph = _with_node(graph, brain.model_copy(update={"config": loopback}))
    return snippet, caddyfile, graph


def test_snippet_renders_ordered_site_blocks() -> None:
    routes = [
        CaddyRoute("http-dns-ui", "dns.home.arpa", "https", "192.168.2.3:80", True, "192.168.2.2:9091"),
        CaddyRoute("123", "vault.box", "lan_http", "192.168.2.2:8222", False, None),
    ]
    rendered = render_caddyfile_snippet("caddy-1", routes, http_port=80, https_port=443)
    # The render id is a digest of the snippet rendered with an empty one.
    unmarked = rendered.text.replace(rendered.render_id, "")
    assert rendered.render_id == hashlib.sha256(unmarked.encode()).hexdigest()[:16]
    assert rendered.text == (
        "# Managed by homelab-fleet. Every apply rewrites this file for caddy-1; edit the topology.\n"
        "\n"
        "https://dns.home.arpa:443 {\n"
        "\troute {\n"
        "\t\tvars {\n"
        '\t\t\thomelab_fleet_route "http-dns-ui"\n'
        f'\t\t\thomelab_fleet_render "{rendered.render_id}"\n'
        "\t\t}\n"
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
        "\t\tvars {\n"
        '\t\t\thomelab_fleet_route "123"\n'
        f'\t\t\thomelab_fleet_render "{rendered.render_id}"\n'
        "\t\t}\n"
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


def test_ipv6_addresses_are_bracketed_for_caddy() -> None:
    """Unbracketed, Caddy would read an IPv6 address's last group as its port, or dial the whole address on :80."""
    snippet, caddyfile = (
        PurePosixPath("/srv/homelab/Caddy/fleet.d/homelab-fleet.caddy"),
        PurePosixPath("/etc/caddy/Caddyfile"),
    )
    authenticated = TopologyEdge(
        id="http-app",
        source_node="caddy-1",
        source_socket="upstreams",
        target_node="bitwarden-app",
        target_socket="http-in",
        data=HttpUpstreamEdgeData(hostname="app.homelab.example", upstream_port=8222, auth_required=True),
    )
    graph = _with_node(default_topology(), _snippet_node(snippet, caddyfile), authenticated)
    brain = graph.node_map()["brain-1"]
    v6 = brain.config.model_copy(update={"management_ip": "fd00::2"})
    graph = _with_node(graph, brain.model_copy(update={"config": v6}))

    routes = collect_caddy_routes(graph.node_map()["caddy-1"], graph)
    text = render_caddyfile_snippet("caddy-1", routes, http_port=80, https_port=443).text

    app = next(route for route in routes if route.edge_id == "http-app")
    assert app.dial == "[fd00::2]:8222" and app.authelia_addr == "[fd00::2]:9091"
    assert "forward_auth [fd00::2]:9091 {" in text and "reverse_proxy [fd00::2]:8222\n" in text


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
                    "srv443": {"listen": [":443"], "routes": [_route("app.example", ours)]},
                    "srv_v6": {"listen": ["udp/[::]:443"], "routes": [_route("app.example", theirs)]},
                }
            }
        }
    }
    assert shadowed_hosts(bound) == ["app.example", "vault.box"]


@pytest.mark.parametrize(
    ("update", "error"),
    [
        ({"management": "caddyfile_snippet"}, "needs caddyfile_snippet_path"),
        ({"caddyfile_snippet_path": "fleet.d/homelab-fleet.caddy"}, "absolute '.caddy'"),
        ({"caddyfile_snippet_path": "/srv/homelab/Caddy/Caddyfile"}, "absolute '.caddy'"),
        ({"caddyfile_snippet_path": "/srv/homelab/../etc/x.caddy"}, "absolute '.caddy'"),
        ({"caddyfile_snippet_path": "/srv/homelab/./x.caddy"}, "absolute '.caddy'"),
        ({"caddyfile_snippet_path": "/srv/homelab//x.caddy"}, "absolute '.caddy'"),
        ({"caddyfile_path": "/etc/caddy/../Caddyfile"}, "caddyfile_path"),
        ({"caddyfile_path": "/etc/caddy/./Caddyfile"}, "caddyfile_path"),
        ({"caddyfile_path": "/etc/caddy//Caddyfile"}, "caddyfile_path"),
        ({"caddyfile_path": "/etc/caddy/"}, "caddyfile_path"),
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
    assert caddy.loads == [{"http-fleet-box", "http-sillytavern", "http-vault"}]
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


@POSIX_ONLY
@pytest.mark.parametrize("leftover", ["another snippet", "stale copy", "copy without a digest"])
async def test_homelab_fleet_sites_it_did_not_just_write_are_refused(tmp_path: Path, leftover: str) -> None:
    """A leftover fleet snippet, or a stale copy Caddy reads instead of the file just written, never passes as current.

    Either would otherwise keep serving routes (or an auth check) the topology no longer has.
    """
    snippet, caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)
    routes = collect_caddy_routes(graph.node_map()["caddy-1"], graph)
    if leftover == "another snippet":
        old = CaddyRoute("http-old", "old.box", "lan_http", "10.0.0.9:80", False, None)
        old_text = render_caddyfile_snippet("caddy-1", [old], http_port=80, https_port=443).text
        (snippet.parent / "old.caddy").write_text(old_text)
    else:
        stale_dir = tmp_path / "stale.d"
        stale_dir.mkdir()
        stale = [replace(route, dial="10.0.0.8:1") for route in routes] if leftover == "stale copy" else routes
        stale_text = render_caddyfile_snippet("caddy-1", stale, http_port=80, https_port=443).text
        if leftover == "copy without a digest":
            # The same sites, written without the render digest: the route ids alone match.
            stale_text = "".join(line for line in stale_text.splitlines(True) if "homelab_fleet_render" not in line)
        (stale_dir / "homelab-fleet.caddy").write_text(stale_text)
        caddyfile.write_text(caddyfile.read_text().replace(str(snippet.parent), str(stale_dir)))

    with pytest.raises(DriverError, match="not the ones just written"):
        await CaddyDriver().apply_step(_step(), graph, graph, caddy.context())

    assert not snippet.exists() and caddy.config == running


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


def _bind_split_site(_caddy: _FakeCaddyHost, caddyfile: Path) -> None:
    caddyfile.write_text(caddyfile.read_text() + "\nhttp://other.box:80 {\n\tbind 127.0.0.2\n\trespond 200\n}\n")


def _http_port_mismatch(_caddy: _FakeCaddyHost, caddyfile: Path) -> None:
    caddyfile.write_text(caddyfile.read_text().replace("{\n", "{\n\thttp_port 8080\n", 1))


def _https_port_mismatch(_caddy: _FakeCaddyHost, caddyfile: Path) -> None:
    caddyfile.write_text(caddyfile.read_text().replace("{\n", "{\n\thttps_port 8443\n", 1))


@POSIX_ONLY
@pytest.mark.parametrize(
    ("mutate", "error"),
    [
        (_fail_adapt, "could not adapt"),
        (_duplicate_site, "ambiguous site definition"),
        (_shadowing_site, "also serves vault.box"),
        (_bind_split_site, "splits listeners on a snippet port"),
        (_http_port_mismatch, "http_port is 8080"),
        (_https_port_mismatch, "https_port is 8443"),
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
    driver = CaddyDriver()
    step = _step()

    with pytest.raises(DriverError, match=error) as failed:
        await driver.apply_step(step, graph, graph, caddy.context())

    assert not isinstance(failed.value, DriverRecoveryError)
    assert snippet.read_text() == _OLD_SNIPPET and (snippet.stat().st_mode & 0o777) == 0o640
    assert caddy.config == running and caddy.loads == []
    assert not driver.holds_rollback(step)


@POSIX_ONLY
async def test_custom_node_ports_refuse_default_caddyfile_and_apply_matching_caddyfile(tmp_path: Path) -> None:
    """`CaddyDriver` passes the node's `http_port`/`https_port` to `check_adapted` on non-default ports."""
    snippet, caddyfile, graph = _host(tmp_path)
    snippet.write_text(_OLD_SNIPPET)
    snippet.chmod(0o640)
    caddy_node = graph.node_map()["caddy-1"]
    assert isinstance(caddy_node.config, CaddyProxyConfig)
    custom_cfg = caddy_node.config.model_copy(update={"http_port": 8080, "https_port": 8443})
    custom_graph = _with_node(graph, caddy_node.model_copy(update={"config": custom_cfg}))
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)
    driver = CaddyDriver()
    step = _step()

    with pytest.raises(DriverError, match=r"http_port is 80 \(node has 8080\); https_port is 443 \(node has 8443\)"):
        await driver.apply_step(step, graph, custom_graph, caddy.context())

    assert snippet.read_text() == _OLD_SNIPPET and (snippet.stat().st_mode & 0o777) == 0o640
    assert caddy.config == running and caddy.loads == [] and not driver.holds_rollback(step)

    caddyfile.write_text(caddyfile.read_text().replace("{\n", "{\n\thttp_port 8080\n\thttps_port 8443\n", 1))
    outcome = await driver.apply_step(step, graph, custom_graph, caddy.context())
    assert outcome.status == "ok" and caddy.loads == [{"http-fleet-box", "http-sillytavern", "http-vault"}]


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
async def test_a_cut_off_load_puts_the_config_back_even_when_the_files_cannot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)

    def drop_connection(request: httpx.Request) -> None:
        caddy.on_write = None  # Caddy loaded the config; only its answer is lost.
        raise httpx.ReadError("connection reset", request=request)

    def unwritable(path: Path, _snippet: SnippetFile | None) -> None:
        raise DriverError(f"writing {path} failed: PermissionError")

    caddy.on_write = drop_connection
    # Only the restore fails: the apply's own write goes through brain's import of replace_snippet.
    monkeypatch.setattr("homelab_fleet.drivers.caddyfile.replace_snippet", unwritable)
    with pytest.raises(DriverRecoveryError, match="restoring the previous Caddy snippet failed"):
        await CaddyDriver().apply_step(_step(), graph, graph, caddy.context())

    assert caddy.config == running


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
    for bad_dir_mode in (0o775, 0o757):
        snippet.parent.chmod(bad_dir_mode)
        with pytest.raises(DriverError, match="other users can write"):
            await CaddyDriver().apply_step(_step(), graph, graph, caddy.context())
    snippet.parent.chmod(0o755)

    real_dir = tmp_path / "real.d"
    real_dir.mkdir()
    real_dir.chmod(0o755)
    linked = tmp_path / "linked.d"
    linked.symlink_to(real_dir)
    linked_graph = _with_node(
        graph, _snippet_node(_caddy_host_path(linked / "homelab-fleet.caddy"), _caddy_host_path(caddyfile))
    )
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


async def test_snippet_mode_refuses_a_non_posix_control_plane(monkeypatch: pytest.MonkeyPatch) -> None:
    """On Windows, the snippet's POSIX path would name a file on the current drive that Caddy never reads."""
    graph = _with_node(
        default_topology(),
        _snippet_node(
            PurePosixPath("/srv/homelab/Caddy/fleet.d/homelab-fleet.caddy"), PurePosixPath("/etc/caddy/Caddyfile")
        ),
    )
    caddy = _FakeCaddyHost()
    reads: list[httpx.Request] = []
    caddy.on_read = reads.append

    def no_snippet_io(*_args: object) -> None:
        raise AssertionError("a refused apply must not touch any snippet file")

    monkeypatch.setattr("homelab_fleet.drivers.brain._POSIX_CONTROL_PLANE", False)
    monkeypatch.setattr("homelab_fleet.drivers.brain.read_owned_snippet", no_snippet_io)
    monkeypatch.setattr("homelab_fleet.drivers.brain.replace_snippet", no_snippet_io)
    monkeypatch.setattr("homelab_fleet.drivers.brain._moved_snippet", no_snippet_io)

    # The context names brain-1 on brain-1, so only the platform check can refuse.
    with pytest.raises(DriverError, match="needs a POSIX control plane") as refused:
        await CaddyDriver().apply_step(_step(), graph, graph, caddy.context())

    assert "/srv/homelab/Caddy/fleet.d/homelab-fleet.caddy" in str(refused.value)
    assert reads == [] and caddy.adapts == 0 and caddy.loads == []


@POSIX_ONLY
async def test_moving_the_snippet_removes_the_old_file_and_rollback_restores_both(tmp_path: Path) -> None:
    snippet, caddyfile, before = _host(tmp_path)
    snippet.write_text(_OLD_SNIPPET)
    snippet.chmod(0o600)
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)
    moved = tmp_path / "fleet.d" / "moved.caddy"
    after = _with_node(before, _snippet_node(_caddy_host_path(moved), _caddy_host_path(caddyfile)))
    driver = CaddyDriver()

    outcome = await driver.apply_step(_step(), before, after, caddy.context())

    assert outcome.changes == [f"file:{snippet}", f"file:{moved}", "caddy:load"]
    assert (
        not snippet.exists()
        and moved.exists()
        and caddy.loads == [{"http-fleet-box", "http-sillytavern", "http-vault"}]
    )
    await driver.rollback_step(_step(), _NO_SNAPSHOT, before, caddy.context())
    assert snippet.read_text() == _OLD_SNIPPET and (snippet.stat().st_mode & 0o777) == 0o600
    assert not moved.exists() and caddy.config == running


@POSIX_ONLY
@pytest.mark.parametrize("old", ["same file through a symlink", "directory removed"])
async def test_a_move_that_leaves_nothing_behind_removes_nothing(tmp_path: Path, old: str) -> None:
    """A path that names the same file, or a directory that is gone, is not an old snippet to remove."""
    snippet, caddyfile, after = _host(tmp_path)
    if old == "same file through a symlink":
        (tmp_path / "alias").symlink_to(tmp_path)
        before_path = tmp_path / "alias" / "fleet.d" / snippet.name
    else:
        before_path = tmp_path / "removed.d" / snippet.name
    before = _with_node(after, _snippet_node(_caddy_host_path(before_path), _caddy_host_path(caddyfile)))
    caddy = _FakeCaddyHost()

    outcome = await CaddyDriver().apply_step(_step(), before, after, caddy.context())

    assert outcome.changes == [f"file:{snippet}", "caddy:load"]
    assert snippet.read_text().startswith(SNIPPET_HEADER) and caddy.loads == [
        {"http-fleet-box", "http-sillytavern", "http-vault"}
    ]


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


async def test_a_snippet_rollback_without_the_apply_record_refuses() -> None:
    """A snippet node's snapshot holds no servers: without the apply's record there is nothing to put back."""
    snippet, caddyfile = (
        PurePosixPath("/srv/homelab/Caddy/fleet.d/homelab-fleet.caddy"),
        PurePosixPath("/etc/caddy/Caddyfile"),
    )
    graph = _with_node(default_topology(), _snippet_node(snippet, caddyfile))
    caddy = _FakeCaddyHost()
    snapshot = await CaddyDriver().snapshot(graph.node_map()["caddy-1"], graph, caddy.context())

    with pytest.raises(DriverError, match="recorded no previous files or config"):
        await CaddyDriver().rollback_step(_step(), snapshot, graph, caddy.context())

    assert caddy.loads == []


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
@pytest.mark.parametrize("mode", [0o664, 0o646])
async def test_a_group_or_world_writable_snippet_is_refused(tmp_path: Path, mode: int) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    snippet.write_text(_OLD_SNIPPET)
    snippet.chmod(mode)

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
@pytest.mark.parametrize(
    ("written_during_read", "expected_error"),
    [
        ("vault.box {\n\treverse_proxy 10.0.0.9:80\n}\n", "homelab-fleet did not write it"),
        (
            "# Managed by homelab-fleet.\nvault.box {\n\treverse_proxy 10.0.0.9:80\n}\n",
            "changed while homelab-fleet read Caddy's config",
        ),
    ],
)
async def test_a_snippet_written_during_the_config_read_is_never_overwritten(
    tmp_path: Path, written_during_read: str, expected_error: str
) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()

    def write_concurrently(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/config/":
            snippet.write_text(written_during_read)
            snippet.chmod(0o644)
        return caddy.routed(request)

    transport = httpx.MockTransport(write_concurrently)
    ctx = DriverContext(
        http_client_factory=lambda timeout_s, _verify: httpx.AsyncClient(transport=transport, timeout=timeout_s),
        local_host_node_id="brain-1",
        observed_hostname="brain-1",
    )
    with pytest.raises(DriverError, match=expected_error):
        await CaddyDriver().apply_step(_step(), graph, graph, ctx)

    assert snippet.read_text() == written_during_read and caddy.loads == []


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
    after = _with_node(before, _snippet_node(_caddy_host_path(moved), _caddy_host_path(caddyfile)))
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


def _gateway_after_load(caddy: _FakeCaddyHost, *, status: int = 504) -> tuple[DriverContext, Callable[[], None]]:
    """A context whose next `POST /config/` reaches Caddy, which loads it, but is answered with a gateway status."""
    armed = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal armed
        response = caddy.routed(request)
        if armed and request.method == "POST" and request.url.path == "/config/":
            armed = False
            return httpx.Response(status)
        return response

    def arm() -> None:
        nonlocal armed
        armed = True

    ctx = caddy.context()
    transport = httpx.MockTransport(handler)
    ctx.http_client_factory = lambda timeout_s, _verify: httpx.AsyncClient(transport=transport, timeout=timeout_s)
    return ctx, arm


@POSIX_ONLY
@pytest.mark.parametrize("status", [502, 503, 504])
@pytest.mark.parametrize("stage", ["snippet apply", "admin_api apply", "snippet rollback"])
async def test_a_gateway_answer_after_caddy_loaded_is_recovered_like_a_cut_off(
    tmp_path: Path, stage: str, status: int
) -> None:
    """A proxy's 502-504 does not mean Caddy kept its previous config: the driver re-reads it before trusting either."""
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    if stage == "admin_api apply":
        caddy.config = {}
        graph = _admin_graph()
    running = copy.deepcopy(caddy.config)
    ctx, arm = _gateway_after_load(caddy, status=status)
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
        assert not isinstance(failed.value, DriverRecoveryError) and driver.holds_rollback(_step())
        assert caddy.config == running and not snippet.exists()
        outcome = await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, ctx)
        assert outcome.status == "rolled_back" and not driver.holds_rollback(_step())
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
        assert (
            route_markers(caddy.config) == {"http-fleet-box", "http-sillytavern", "http-vault"}
            and driver._applied == {}
        )
    finally:
        await rt.stop()


def _old_real_snippet(real: _RealCaddy) -> str:
    """An earlier homelab-fleet render on the real Caddy's ports, so it boots there."""
    old = CaddyRoute("http-old", "old.box", "lan_http", "127.0.0.1:9", tls_upstream=False, authelia_addr=None)
    return render_caddyfile_snippet("caddy-1", [old], http_port=real.http_port, https_port=real.https_port).text


@REAL_CADDY
async def test_real_caddy_runs_what_caddy_adapt_makes_of_the_files_and_rolls_back(
    real_caddy: _RealCaddy, tmp_path: Path
) -> None:
    """The issue's `caddy validate` + `caddy reload`, done through the Admin API, against a real Caddy.

    Caddy's `POST /adapt` gives exactly what `caddy adapt` gives for the same files, the load serves the snippet's
    sites (stripping client-sent identity headers), a restart from the Caddyfile runs the same config, and rollback
    puts the booted config and files back.
    """
    upstream = _LoopbackServer()
    try:
        snippet, caddyfile, graph = _host(tmp_path / "host", real=real_caddy, upstream_port=upstream.port)
        hand_written = caddyfile.read_bytes()
        real_caddy.start(caddyfile)  # The import glob matches no file yet, and Caddy starts anyway.
        booted = real_caddy.config
        assert booted == real_caddy.cli_adapt(caddyfile)
        driver = CaddyDriver()

        outcome = await driver.apply_step(_step(), default_topology(), graph, real_caddy.context())

        assert outcome.changes == [f"file:{snippet}", "caddy:load"] and caddyfile.read_bytes() == hand_written
        installed = real_caddy.config
        assert route_markers(installed) == {"http-fleet-box", "http-sillytavern", "http-vault"}
        assert installed == real_caddy.cli_adapt(caddyfile) and real_caddy.cli_validates(caddyfile)
        served = httpx.get(
            f"http://127.0.0.1:{real_caddy.http_port}/", headers={"Host": "vault.box", "Remote-User": "admin"}
        )
        assert served.status_code == 200 and served.text == "ok"
        assert len(upstream.seen) == 1 and "remote-user" not in upstream.seen[0]
        # Caddy hands back the loaded config verbatim, so applying again changes nothing.
        again = await driver.apply_step(_step("step-again"), graph, graph, real_caddy.context())
        assert again.changes == [] and real_caddy.config == installed
        await driver.release_rollback(_step("step-again"), real_caddy.context())

        real_caddy.stop()
        real_caddy.start(caddyfile)
        assert real_caddy.config == installed

        rolled = await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, real_caddy.context())

        assert rolled.status == "rolled_back" and real_caddy.config == booted
        assert not snippet.exists() and caddyfile.read_bytes() == hand_written
        real_caddy.stop()
        real_caddy.start(caddyfile)
        assert real_caddy.config == booted
    finally:
        upstream.shutdown()
        upstream.server_close()


@REAL_CADDY
@pytest.mark.parametrize(
    ("hand_edit", "error", "caddy_validate_passes"),
    [
        pytest.param("http://broken.box {\n\tno_such_directive\n}\n", "could not adapt", False, id="syntax"),
        pytest.param(
            "http://broken.box {\n\t@bad path_regexp [\n\trespond @bad 200\n}\n", "HTTP 500", False, id="provision"
        ),
        # `caddy validate` never binds ports, so it passes; the load also starts the config, and refuses.
        pytest.param("http://busy.box:BUSY_PORT {\n\trespond 200\n}\n", "HTTP 500", True, id="port-in-use"),
        pytest.param("http://vault.box {\n\trespond 200\n}\n", "also serves vault.box", True, id="shadowed"),
        pytest.param(
            "http://vault.box:HTTP_PORT {\n\trespond 200\n}\n", "ambiguous site definition", False, id="ambiguous"
        ),
    ],
)
async def test_real_caddy_refusals_keep_the_previous_snippet_and_running_config(
    real_caddy: _RealCaddy, tmp_path: Path, hand_edit: str, error: str, caddy_validate_passes: bool
) -> None:
    """Whatever `caddy validate` or the load refuses, the previous snippet is back and Caddy runs what it ran.

    The Caddyfile is edited after Caddy booted, as an operator mid-edit would leave it.
    """
    snippet, caddyfile, graph = _host(tmp_path / "host", real=real_caddy)
    old = _old_real_snippet(real_caddy)
    snippet.write_text(old)
    snippet.chmod(0o640)
    real_caddy.start(caddyfile)
    booted = real_caddy.config
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        edit = hand_edit.replace("BUSY_PORT", str(busy.getsockname()[1]))
        caddyfile.write_text(caddyfile.read_text() + "\n" + edit.replace("HTTP_PORT", str(real_caddy.http_port)))

        with pytest.raises(DriverError, match=error) as failed:
            await CaddyDriver().apply_step(_step(), graph, graph, real_caddy.context())

        assert not isinstance(failed.value, DriverRecoveryError)
        assert snippet.read_text() == old and (snippet.stat().st_mode & 0o777) == 0o640
        assert real_caddy.config == booted
        # What the issue's `caddy validate` says about the same files: it misses only what fails at start.
        node = graph.node_map()["caddy-1"]
        snippet.write_text(
            render_caddyfile_snippet(
                "caddy-1",
                collect_caddy_routes(node, graph),
                http_port=real_caddy.http_port,
                https_port=real_caddy.https_port,
            ).text
        )
        assert real_caddy.cli_validates(caddyfile) is caddy_validate_passes


# Real `caddy adapt` output for brain-1's Caddyfile importing a snippet of every route shape, recorded so the import
# and shadow checks run on what Caddy produces on every platform, not only on the fake's imitation.
_ADAPT_RECORDING = Path(__file__).parent / "fixtures" / "caddy_adapt.json"
_RECORDED_ROUTES = (
    CaddyRoute("http-auth", "app.homelab.example", "https", "10.0.0.5:8080", False, "10.0.0.2:9091"),
    CaddyRoute("http-box", "vault.box", "lan_http", "10.0.0.5:8222", False, None),
    CaddyRoute("http-tls", "nas.homelab.example", "https", "10.0.0.6:443", True, None),
    CaddyRoute("123", "num.box", "lan_http", "10.0.0.7:80", False, None),
)
_NOT_WRITTEN = "not the ones just written"
_APP_SERVED_TWICE = (["app.homelab.example"], "also serves app.homelab.example")
_BOX_SERVED_TWICE = (["vault.box"], "also serves vault.box")
_SPLIT_LISTENERS: tuple[list[str], str] = ([], "splits listeners on a snippet port")
# case -> (hand-written site added to the Caddyfile, what it imports, snippet hosts served twice, check_adapted error).
# Imports: "snippet" (fleet.d/ holding the snippet just rendered), "none", "plus_other" (fleet.d/ also holding another
# homelab-fleet render), "stale_copy" (another directory holding an older render of the same routes).
_ADAPT_CASES: dict[str, tuple[str, str, list[str], str | None]] = {
    "imported": ("", "snippet", [], None),
    "not_imported": ("", "none", [], "does not import"),
    "plus_other_snippet": ("", "plus_other", [], _NOT_WRITTEN),
    "stale_copy": ("", "stale_copy", [], _NOT_WRITTEN),
    "bare_http_host": ("http://vault.box {\n\trespond 200\n}\n", "snippet", *_BOX_SERVED_TWICE),
    "bare_https_host": ("app.homelab.example {\n\trespond 200\n}\n", "snippet", *_APP_SERVED_TWICE),
    "bind_pinned": ("http://vault.box:80 {\n\tbind 127.0.0.2\n\trespond 200\n}\n", "snippet", *_BOX_SERVED_TWICE),
    "bind_split": ("http://other.box:80 {\n\tbind 127.0.0.2\n\trespond 200\n}\n", "snippet", *_SPLIT_LISTENERS),
    "bind_split_wildcard": ("http://other.box:80 {\n\tbind 0.0.0.0\n\trespond 200\n}\n", "snippet", *_SPLIT_LISTENERS),
    "http_port_mismatch": ("http://vault.box {\n\trespond 200\n}\n", "snippet", [], "http_port is 8080"),
    "https_port_mismatch": ("app.homelab.example {\n\trespond 200\n}\n", "snippet", [], "https_port is 8443"),
    "uppercase": ("http://VAULT.box {\n\trespond 200\n}\n", "snippet", *_BOX_SERVED_TWICE),
    "wildcard": ("*.homelab.example {\n\trespond 200\n}\n", "snippet", [], None),
    "wildcard_naming_the_host": (
        "*.homelab.example {\n\t@app host app.homelab.example\n\thandle @app {\n\t\trespond 200\n\t}\n}\n",
        "snippet",
        *_APP_SERVED_TWICE,
    ),
    "wildcard_excluding_the_host": (
        "*.homelab.example {\n\t@other not host app.homelab.example\n\thandle @other {\n\t\trespond 200\n\t}\n}\n",
        "snippet",
        [],
        None,
    ),
    "catch_all_naming_the_host": (
        ":80 {\n\t@box host vault.box\n\thandle @box {\n\t\trespond 200\n\t}\n}\n",
        "snippet",
        *_BOX_SERVED_TWICE,
    ),
}
_ADAPT_GLOBAL_OPTIONS: dict[str, str] = {
    "http_port_mismatch": "\thttp_port 8080\n",
    "https_port_mismatch": "\thttps_port 8443\n",
}


def _recorded_render() -> RenderedSnippet:
    return render_caddyfile_snippet("caddy-1", _RECORDED_ROUTES, http_port=80, https_port=443)


def _adapt_case_caddyfile(root: Path, case: str) -> Path:
    edit, imports, _shadowed, _error = _ADAPT_CASES[case]
    fleet = root / "fleet.d"
    fleet.mkdir(parents=True)
    (fleet / "homelab-fleet.caddy").write_text(_recorded_render().text)
    imported = fleet
    if imports == "plus_other":
        old = CaddyRoute("http-old", "old.box", "lan_http", "10.0.0.9:80", False, None)
        (fleet / "old.caddy").write_text(render_caddyfile_snippet("caddy-1", [old], http_port=80, https_port=443).text)
    elif imports == "stale_copy":
        imported = root / "stale.d"
        imported.mkdir()
        stale = [replace(r, dial="10.0.0.8:8222") if r.edge_id == "http-box" else r for r in _RECORDED_ROUTES]
        stale_text = render_caddyfile_snippet("caddy-1", stale, http_port=80, https_port=443).text
        (imported / "homelab-fleet.caddy").write_text(stale_text)
    caddyfile = root / "Caddyfile"
    import_line = "" if imports == "none" else f"import {imported}/*.caddy\n"
    global_extra = _ADAPT_GLOBAL_OPTIONS.get(case, "")
    hand_written = _HAND_WRITTEN.replace("{\n", "{\n" + global_extra, 1) if global_extra else _HAND_WRITTEN
    caddyfile.write_text(hand_written.replace("IMPORT_LINE\n", import_line) + edit)
    return caddyfile


def test_the_recorded_snippet_is_what_homelab_fleet_renders() -> None:
    """A renderer change must re-record the adapter output below (see the test after it)."""
    assert json.loads(_ADAPT_RECORDING.read_text())["snippet"] == _recorded_render().text


@pytest.mark.parametrize("case", sorted(_ADAPT_CASES))
def test_import_and_shadow_checks_on_real_caddy_adapter_output(case: str) -> None:
    _edit, _imports, shadowed, error = _ADAPT_CASES[case]
    adapted: JsonValue = json.loads(_ADAPT_RECORDING.read_text())["adapted"][case]
    route_ids = {route.edge_id for route in _RECORDED_ROUTES}
    paths = ("/etc/caddy/Caddyfile", "/srv/fleet.d/homelab-fleet.caddy")

    assert shadowed_hosts(adapted) == shadowed
    if error is None:
        check_adapted(adapted, route_ids, _recorded_render().render_id, *paths, http_port=80, https_port=443)
    else:
        with pytest.raises(DriverError, match=error):
            check_adapted(adapted, route_ids, _recorded_render().render_id, *paths, http_port=80, https_port=443)


@pytest.mark.parametrize(
    ("case", "http_port", "https_port"),
    [("http_port_mismatch", 8080, 443), ("https_port_mismatch", 80, 8443)],
)
def test_recorded_port_mismatch_fixtures_pass_when_node_ports_match(case: str, http_port: int, https_port: int) -> None:
    adapted: JsonValue = json.loads(_ADAPT_RECORDING.read_text())["adapted"][case]
    route_ids = {route.edge_id for route in _RECORDED_ROUTES}
    check_adapted(
        adapted,
        route_ids,
        _recorded_render().render_id,
        "/etc/caddy/Caddyfile",
        "/srv/fleet.d/homelab-fleet.caddy",
        http_port=http_port,
        https_port=https_port,
    )


def test_split_bind_listeners_and_port_check_edge_cases() -> None:
    ours: JsonValue = {
        "handler": "subroute",
        "routes": [{"handle": [{"handler": "vars", "homelab_fleet_route": "r1", "homelab_fleet_render": "rid"}]}],
    }
    theirs: JsonValue = {"handler": "subroute", "routes": [{"handle": [{"handler": "static_response"}]}]}

    def doc(
        servers: dict[str, JsonValue], *, http_port: JsonValue = None, https_port: JsonValue = None
    ) -> dict[str, JsonValue]:
        http: dict[str, JsonValue] = {"servers": servers}
        if http_port is not None:
            http["http_port"] = http_port
        if https_port is not None:
            http["https_port"] = https_port
        return {"apps": {"http": http}}

    # Wildcard forms vs specific addresses (both directions), wildcard vs wildcard, overlapping specific binds, ranges.
    conflict_pairs: list[tuple[list[JsonValue], list[JsonValue]]] = [
        ([":80"], ["127.0.0.2:80"]),
        (["127.0.0.1:80"], ["0.0.0.0:80"]),
        ([":80"], ["[::1]:80"]),
        (["[::]:80"], ["[::%eth0]:80"]),
        (["tcp6/[::%lo]:80"], ["tcp6/[::1]:80"]),
        (["*:80"], ["localhost:80"]),
        (["tcp4/0.0.0.0:80"], ["127.0.0.2:80"]),
        (["tcp6/[::]:80"], ["[::1]:80"]),
        (["[::ffff:0.0.0.0]:80"], ["127.0.0.2:80"]),
        ([":80"], ["0.0.0.0:80"]),
        (["192.168.2.2:80", "10.0.0.1:80"], ["192.168.2.2:80"]),
        (["tcp4/127.0.0.1:80"], ["[::ffff:127.0.0.1]:80"]),
        (["LOCALHOST:80"], ["localhost:80"]),
        ([":80-81"], ["127.0.0.2:81"]),
    ]
    for s_listen, o_listen in conflict_pairs:
        assert split_bind_listeners(
            doc({"s": {"listen": s_listen, "routes": [_route("a.box", ours)]}, "o": {"listen": o_listen}})
        ), (s_listen, o_listen)

    # Disjoint specific binds, different ports, non-port sockets, and malformed listen entries do not conflict.
    safe_pairs: list[tuple[list[JsonValue], list[JsonValue]]] = [
        (["127.0.0.1:80"], ["127.0.0.2:80"]),
        (["[fe80::1%eth0]:80"], ["[fe80::1%eth1]:80"]),
        (["tcp4/0.0.0.0:80"], ["tcp6/[::1]:80"]),
        (["tcp6/[::]:80"], ["127.0.0.2:80"]),
        ([":80"], ["127.0.0.2:8081"]),
        ([":80-81"], ["127.0.0.2:82"]),
        ([":80"], ["unix//tmp/a:80.sock", "unix+0600//run/svc:80", "fd/3:80", "/bad:80"]),
        ([":80"], ["[unclosed", "bad:0", "bad:70000", "bad:81-80", "bad:+80", "fe80::1:80", "noport"]),
    ]
    for s_listen, o_listen in safe_pairs:
        assert (
            split_bind_listeners(
                doc(
                    {
                        "s": {"listen": s_listen, "routes": [_route("a.box", ours)]},
                        "o": {"listen": o_listen, "routes": [_route("b.box", theirs)]},
                        "bad_server": "ignored",
                    }
                )
            )
            == []
        ), (s_listen, o_listen)

    # Caddy drops the HTTP app and its port settings when there are no HTTP sites to serve.
    paths = ("/etc/caddy/Caddyfile", "/srv/fleet.d/homelab-fleet.caddy")
    check_adapted({}, set(), "rid", *paths, http_port=8080, https_port=8443)
    check_adapted({"apps": {}}, set(), "rid", *paths, http_port=8080, https_port=8443)
    valid = doc({"s": {"listen": [":80"], "routes": [_route("a.box", ours)]}}, http_port=0, https_port=443)
    check_adapted(valid, {"r1"}, "rid", *paths, http_port=80, https_port=443)

    bad_cases: list[tuple[JsonValue, set[str], str]] = [
        ([], set(), "non-object config"),
        ({"apps": []}, set(), "non-object apps"),
        ({"apps": {"http": []}}, set(), "non-object apps.http"),
        ({"handler": "vars", "homelab_fleet_route": "r1", "homelab_fleet_render": "rid"}, {"r1"}, "no apps.http"),
        (
            {"apps": {"other": {"handler": "vars", "homelab_fleet_route": "r1", "homelab_fleet_render": "rid"}}},
            {"r1"},
            "no apps.http",
        ),
        (
            doc({"s": {"listen": [":80"], "routes": [_route("a.box", ours)]}}, http_port=True),
            {"r1"},
            "invalid apps.http.http_port",
        ),
        (
            doc({"s": {"listen": [":80"], "routes": [_route("a.box", ours)]}}, https_port="443"),
            {"r1"},
            "invalid apps.http.https_port",
        ),
    ]
    for bad_doc, route_ids, match in bad_cases:
        with pytest.raises(DriverError, match=match):
            check_adapted(bad_doc, route_ids, "rid", *paths, http_port=80, https_port=443)


@REAL_CADDY
@pytest.mark.parametrize(
    ("kind", "error"),
    [
        ("bind-split", "splits listeners on a snippet port"),
        ("caddyfile-http-port", "http_port is"),
        ("node-https-port", "https_port is"),
    ],
)
async def test_real_caddy_refuses_bind_split_and_port_mismatch_and_restores_snippet(
    real_caddy: _RealCaddy, tmp_path: Path, kind: str, error: str
) -> None:
    """Real Caddy v2.11.9 `POST /adapt` output for bind-split and port mismatches is refused before any load."""
    snippet, caddyfile, graph = _host(tmp_path / "host", real=real_caddy)
    old = _old_real_snippet(real_caddy)
    snippet.write_text(old)
    snippet.chmod(0o640)
    real_caddy.start(caddyfile)
    booted = real_caddy.config

    if kind == "bind-split":
        # `_RealCaddy` sets `default_bind 127.0.0.1`; `bind 0.0.0.0` splits port `http_port` onto a wildcard server.
        caddyfile.write_text(
            caddyfile.read_text() + f"\nhttp://other.box:{real_caddy.http_port} {{\n\tbind 0.0.0.0\n\trespond 200\n}}\n"
        )
    elif kind == "caddyfile-http-port":
        other_port = _free_port()
        caddyfile.write_text(
            caddyfile.read_text().replace(f"http_port {real_caddy.http_port}", f"http_port {other_port}", 1)
        )
    else:
        caddy_node = graph.node_map()["caddy-1"]
        assert isinstance(caddy_node.config, CaddyProxyConfig)
        mismatched = caddy_node.config.model_copy(update={"https_port": _free_port()})
        graph = _with_node(graph, caddy_node.model_copy(update={"config": mismatched}))

    async def forbid_config_load(request: httpx.Request) -> None:
        if request.method == "POST" and request.url.path == "/config/":
            raise AssertionError("refused apply must never POST /config/ to Caddy")

    guarded_ctx = DriverContext(
        http_client_factory=lambda timeout_s, verify: httpx.AsyncClient(
            timeout=timeout_s, verify=verify, event_hooks={"request": [forbid_config_load]}
        ),
        local_host_node_id="brain-1",
        observed_hostname="brain-1",
    )
    driver = CaddyDriver()
    step = _step()

    with pytest.raises(DriverError, match=error) as failed:
        await driver.apply_step(step, graph, graph, guarded_ctx)

    assert not isinstance(failed.value, DriverRecoveryError)
    assert snippet.read_text() == old and (snippet.stat().st_mode & 0o777) == 0o640
    assert real_caddy.config == booted and not driver.holds_rollback(step)


@REAL_CADDY
def test_the_recorded_adapter_output_is_what_this_caddy_produces(real_caddy: _RealCaddy, tmp_path: Path) -> None:
    """Re-adapt every case; with HOMELAB_FLEET_RECORD_CADDY_ADAPT=1 this rewrites the recording instead."""
    recorded = json.loads(_ADAPT_RECORDING.read_text())
    version = (real_caddy.cli("version").stdout.split() or ["unknown"])[0]
    adapted: dict[str, JsonValue] = {
        case: real_caddy.cli_adapt(_adapt_case_caddyfile(tmp_path / case, case)) for case in _ADAPT_CASES
    }
    fresh: dict[str, JsonValue] = {
        # A source build may not know its version; keep the recorded one rather than write "unknown".
        "recorded_with": f"Caddy {version}" if version.startswith("v") else recorded["recorded_with"],
        "snippet": _recorded_render().text,
        "adapted": adapted,
    }
    if os.environ.get("HOMELAB_FLEET_RECORD_CADDY_ADAPT") == "1":
        # One line per case keeps the file small and its diffs readable.
        cases = ",\n".join(f"  {json.dumps(case)}: {json.dumps(doc, sort_keys=True)}" for case, doc in adapted.items())
        head = f'{{\n "recorded_with": {json.dumps(fresh["recorded_with"])},\n'
        head += f' "snippet": {json.dumps(fresh["snippet"])},\n "adapted": {{\n'
        _ADAPT_RECORDING.write_text(f"{head}{cases}\n }}\n}}\n")
        recorded = json.loads(_ADAPT_RECORDING.read_text())
    assert fresh == recorded


@REAL_CADDY
async def test_real_caddy_checks_authelia_before_the_upstream_and_drops_forged_identity_headers(
    real_caddy: _RealCaddy, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An authenticated https route: the upstream sees only the identity Authelia vouched for, or nothing at all."""

    def authelia(headers: dict[str, str]) -> tuple[int, dict[str, str]]:
        return (200, {"Remote-User": "alice"}) if headers.get("cookie") == "session=ok" else (401, {})

    upstream, auth = _LoopbackServer(), _LoopbackServer(authelia)
    try:
        snippet, caddyfile, graph = _host(tmp_path / "host", real=real_caddy)
        nodes = graph.node_map()
        auth_host_ip = "192.0.2.2"
        auth_host = FleetNode(
            id="auth-test-host",
            label="Authelia test host",
            config=LinuxHostConfig(hostname="auth-test-host", management_ip=auth_host_ip),
        )
        authelia_node = nodes["authelia-1"]
        assert isinstance(authelia_node.config, AutheliaAuthConfig)
        auth_config = authelia_node.config.model_copy(update={"host_node_id": auth_host.id, "port": auth.port})
        nodes[auth_host.id] = auth_host
        nodes[authelia_node.id] = authelia_node.model_copy(update={"config": auth_config})
        app = TopologyEdge(
            id="http-app",
            source_node="caddy-1",
            source_socket="upstreams",
            target_node="bitwarden-app",
            target_socket="http-in",
            data=HttpUpstreamEdgeData(hostname="app.homelab.example", upstream_port=upstream.port, auth_required=True),
        )
        edges = [
            edge.model_copy(update={"source_node": auth_host.id}) if edge.id == "host-brain-authelia" else edge
            for edge in graph.edges
        ]
        graph = TopologyGraph(racks=graph.racks, nodes=list(nodes.values()), edges=[*edges, app])

        def collect_loopback_routes(node: FleetNode, graph: TopologyGraph) -> list[CaddyRoute]:
            # Validate the modeled endpoint before mapping it to the fixture's loopback listener.
            routes = collect_caddy_routes(node, graph)
            assert [route.authelia_addr for route in routes if route.edge_id == app.id] == [
                f"{auth_host_ip}:{auth.port}"
            ]
            return [
                replace(route, authelia_addr=f"127.0.0.1:{auth.port}") if route.edge_id == app.id else route
                for route in routes
            ]

        monkeypatch.setattr("homelab_fleet.drivers.brain.collect_caddy_routes", collect_loopback_routes)
        real_caddy.start(caddyfile)
        await CaddyDriver().apply_step(_step(), graph, graph, real_caddy.context())
        assert "forward_auth" in snippet.read_text()
        root_ca = real_caddy.root / "data" / "caddy" / "pki" / "authorities" / "local" / "root.crt"
        trusted = ssl.create_default_context(cafile=str(root_ca))
        real_caddy.wait_for_tls("app.homelab.example", trusted)

        def get(cookie: str | None) -> httpx.Response:
            forged = {"Remote-User": "mallory", "Remote-Groups": "admins"}
            with httpx.Client(verify=trusted) as client:
                return client.get(
                    f"https://127.0.0.1:{real_caddy.https_port}/",
                    headers={"Host": "app.homelab.example", **forged, **({"Cookie": cookie} if cookie else {})},
                    extensions={"sni_hostname": "app.homelab.example"},
                )

        assert get(None).status_code == 401 and upstream.seen == []
        assert get("session=ok").status_code == 200
        # Authelia never sees the forged headers, and the upstream gets Authelia's user and no forged group.
        assert all("remote-groups" not in seen and "remote-user" not in seen for seen in auth.seen)
        assert len(upstream.seen) == 1 and upstream.seen[0]["remote-user"] == "alice"
        assert "remote-groups" not in upstream.seen[0]
    finally:
        for server in (upstream, auth):
            server.shutdown()
            server.server_close()


@POSIX_ONLY
@pytest.mark.parametrize("endpoint", ["/adapt", "/config/"])
async def test_caddy_error_responses_have_secrets_scrubbed(tmp_path: Path, endpoint: str) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    secret = "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
    # Place the secret across the 300-char error-limit boundary so scrubbing must happen before truncation.
    body = ("x" * 284) + " " + secret

    def fail_with_secret(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == endpoint:
            return httpx.Response(400, text=body)
        return caddy.routed(request)

    ctx = caddy.context()
    transport = httpx.MockTransport(fail_with_secret)
    ctx.http_client_factory = lambda timeout_s, _verify: httpx.AsyncClient(transport=transport, timeout=timeout_s)

    with pytest.raises(DriverError, match=r"\[REDACTED\]") as failed:
        await CaddyDriver().apply_step(_step(), graph, graph, ctx)

    assert "ghp_" not in str(failed.value) and not snippet.exists()


@POSIX_ONLY
async def test_a_cut_off_apply_that_never_reached_caddy_recovers_cleanly(tmp_path: Path) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)

    def fail_before_load(request: httpx.Request) -> None:
        caddy.before_write = None
        raise httpx.ConnectError("connection dropped before Caddy received it", request=request)

    caddy.before_write = fail_before_load
    with pytest.raises(DriverError, match="ConnectError") as failed:
        await CaddyDriver().apply_step(_step(), graph, graph, caddy.context())

    assert not isinstance(failed.value, DriverRecoveryError)
    assert caddy.config == running and caddy.loads == [] and not snippet.exists()


@POSIX_ONLY
@pytest.mark.parametrize("error_cls", [httpx.ReadTimeout, httpx.ConnectError], ids=["post-send", "never-sent"])
async def test_a_cut_off_rollback_that_never_reached_caddy_fails_and_keeps_its_record(
    tmp_path: Path, error_cls: type[httpx.RequestError]
) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    driver = CaddyDriver()
    await driver.apply_step(_step(), graph, graph, caddy.context())
    installed = copy.deepcopy(caddy.config)
    written = snippet.read_text()

    def fail_before_load(request: httpx.Request) -> None:
        caddy.before_write = None
        raise error_cls("dropped before Caddy saw rollback", request=request)

    caddy.before_write = fail_before_load
    with pytest.raises(DriverError, match=error_cls.__name__) as failed:
        await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())

    assert not isinstance(failed.value, DriverRecoveryError)
    assert snippet.read_text() == written and driver.holds_rollback(_step())
    if error_cls is httpx.ReadTimeout:
        # Post-send cut-off fences `installed` so a late rollback cannot flip Caddy behind the snippet files' back.
        assert _same_ignoring_fence(caddy.config, installed) and _fence_id(caddy.config) is not None
    else:
        assert caddy.config == installed and _fence_id(caddy.config) is None


@POSIX_ONLY
async def test_a_cut_off_rollback_with_a_third_config_refuses_without_overwriting_snippets(tmp_path: Path) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    driver = CaddyDriver()
    await driver.apply_step(_step(), graph, graph, caddy.context())
    written = snippet.read_text()
    edited: JsonValue = {"apps": {"http": {"servers": {"edited": {"listen": [":8443"]}}}}}

    def replace_with_third_config(request: httpx.Request) -> None:
        caddy.on_write = None
        caddy.config = edited
        raise httpx.ReadTimeout("connection dropped", request=request)

    caddy.on_write = replace_with_third_config
    with pytest.raises(DriverRecoveryError, match="changed after homelab-fleet's load"):
        await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())

    assert caddy.config == edited and snippet.read_text() == written and "step-caddy" in driver._applied


@POSIX_ONLY
async def test_an_empty_preexisting_snippet_file_is_accepted_and_replaced(tmp_path: Path) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    snippet.write_text("")
    snippet.chmod(0o644)
    caddy = _FakeCaddyHost()

    outcome = await CaddyDriver().apply_step(_step(), graph, graph, caddy.context())

    assert outcome.status == "ok" and read_owned_snippet(snippet) is not None


@POSIX_ONLY
async def test_observe_in_snippet_mode_does_not_report_unmanaged_site_blocking(tmp_path: Path) -> None:
    _snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    node = graph.node_map()["caddy-1"]

    obs = await CaddyDriver().observe(node, graph, caddy.context())

    assert obs.status == "online" and "live apply blocked" not in obs.detail


async def test_noop_admin_api_apply_records_rollback_state() -> None:
    graph = _admin_graph()
    caddy = _FakeCaddyHost()
    caddy.config = {}
    driver = CaddyDriver()
    # First apply installs the desired servers; second apply is a no-op on Caddy.
    await driver.apply_step(_step("first"), graph, graph, caddy.context())
    installed = copy.deepcopy(caddy.config)
    outcome = await driver.apply_step(_step("noop"), graph, graph, caddy.context())
    assert outcome.status == "ok" and "noop" in driver._applied

    # Even with an empty/snippet snapshot, the recorded _AdminChange allows rollback.
    rollback = await driver.rollback_step(_step("noop"), _NO_SNAPSHOT, graph, caddy.context())
    assert rollback.status == "rolled_back" and caddy.config == installed and "noop" not in driver._applied


@pytest.mark.skipif(
    sys.platform == "win32" or os.geteuid() == 0, reason="needs POSIX modes that bind a non-root writer"
)
async def test_readonly_snippet_dir_fails_with_driver_error_not_recovery_error(tmp_path: Path) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    snippet.write_text(_OLD_SNIPPET)
    snippet.chmod(0o644)
    snippet.parent.chmod(0o555)
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)
    try:
        with pytest.raises(DriverError, match="writing") as failed:
            await CaddyDriver().apply_step(_step(), graph, graph, caddy.context())
        assert not isinstance(failed.value, DriverRecoveryError)
        assert snippet.read_text() == _OLD_SNIPPET and caddy.config == running
    finally:
        snippet.parent.chmod(0o755)


@POSIX_ONLY
async def test_snippet_rollback_with_empty_snapshot_and_no_apply_record_refuses(tmp_path: Path) -> None:
    _snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)
    empty_snapshot = ApplySnapshot(node_id="caddy-1", driver_kind="caddy_proxy", payload={})

    with pytest.raises(DriverError, match="recorded no previous files or config"):
        await CaddyDriver().rollback_step(_step(), empty_snapshot, graph, caddy.context())

    assert caddy.config == running and caddy.loads == []


@POSIX_ONLY
async def test_restore_snippets_still_restores_other_paths_when_one_restore_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from homelab_fleet.drivers.caddyfile import restore_snippets

    first = tmp_path / "first.caddy"
    second = tmp_path / "second.caddy"
    prior_first = SnippetFile(_OLD_SNIPPET, 0o644)
    prior_second = SnippetFile("# Managed by homelab-fleet.\n# second\n", 0o640)

    def fail_only_first(path: Path, file: SnippetFile | None) -> None:
        if path == first:
            raise DriverError(f"writing {path} failed: PermissionError")
        replace_snippet(path, file)

    monkeypatch.setattr("homelab_fleet.drivers.caddyfile.replace_snippet", fail_only_first)
    with pytest.raises(DriverRecoveryError, match="PermissionError"):
        restore_snippets({first: prior_first, second: prior_second}, DriverError("adapt failed"))

    assert second.read_text() == prior_second.text and (second.stat().st_mode & 0o777) == 0o640


async def test_rollback_of_newly_created_admin_api_node_restores_recorded_state() -> None:
    after = _admin_graph()
    before = TopologyGraph(
        schema_version=after.schema_version,
        revision=after.revision,
        racks=after.racks,
        nodes=[n for n in after.nodes if n.id != "caddy-1"],
        edges=[e for e in after.edges if e.source_node != "caddy-1" and e.target_node != "caddy-1"],
    )
    caddy = _FakeCaddyHost()
    caddy.config = {}
    driver = CaddyDriver()
    await driver.apply_step(_step(), before, after, caddy.context())
    assert caddy.config != {}

    outcome = await driver.rollback_step(
        _step(), ApplySnapshot(node_id="caddy-1", driver_kind="caddy_proxy", payload={}), before, caddy.context()
    )
    assert outcome.status == "rolled_back" and caddy.config == {"apps": {"http": {"servers": {}}}}


@POSIX_ONLY
async def test_moving_snippet_from_symlink_loop_raises_driver_error(tmp_path: Path) -> None:
    snippet, caddyfile, after = _host(tmp_path)
    loop_a = tmp_path / "loop_a"
    loop_b = tmp_path / "loop_b"
    loop_a.symlink_to(loop_b)
    loop_b.symlink_to(loop_a)
    before = _with_node(after, _snippet_node(_caddy_host_path(loop_a / "old.caddy"), _caddy_host_path(caddyfile)))

    with pytest.raises(DriverError, match="cannot inspect previous Caddy snippet path"):
        await CaddyDriver().apply_step(_step(), before, after, _FakeCaddyHost().context())

    assert not snippet.exists()


# ---------------------------------------------------------------------------
# Issue #25 Phase 2: CaddyDriver record retention, delayed-write fencing, and
# interrupted rollbacks (caddyfile_snippet and admin_api modes)
# ---------------------------------------------------------------------------


@POSIX_ONLY
@pytest.mark.parametrize("deliver_before_rollback", [True, False], ids=["stray-before-rb", "stray-after-rb"])
async def test_cut_off_snippet_apply_keeps_record_and_fence_blocks_stray_even_after_rollback(
    tmp_path: Path, deliver_before_rollback: bool
) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)
    caddy.hold_writes = 1
    driver = CaddyDriver()

    with pytest.raises(DriverError, match="ReadTimeout") as failed:
        await driver.apply_step(_step(), graph, graph, caddy.context())

    assert not isinstance(failed.value, DriverRecoveryError)
    assert driver.holds_rollback(_step()) and not snippet.exists()
    fence_marker = _fence_id(caddy.config)
    assert fence_marker is not None and _same_ignoring_fence(caddy.config, running)
    assert len(caddy.held) == 1

    if deliver_before_rollback:
        assert caddy.deliver(caddy.held[0]).status_code == 412

    outcome = await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())
    assert outcome.status == "rolled_back" and not driver.holds_rollback(_step())
    # Rollback must carry the fence marker forward rather than reopening the pre-fence Etag.
    assert _fence_id(caddy.config) == fence_marker and _same_ignoring_fence(caddy.config, running)
    assert not snippet.exists()

    if not deliver_before_rollback:
        assert caddy.deliver(caddy.held[0]).status_code == 412
        assert _same_ignoring_fence(caddy.config, running)


@POSIX_ONLY
async def test_stray_delivered_between_recovery_read_and_fence_triggers_412_retry_and_restores(
    tmp_path: Path,
) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)
    caddy.hold_writes = 1
    driver = CaddyDriver()
    delivered = False

    def deliver_stray_before_fence(_request: httpx.Request) -> None:
        nonlocal delivered
        if caddy.held and not delivered:
            delivered = True
            caddy.before_write = None
            assert caddy.deliver(caddy.held[0]).status_code == 200

    caddy.before_write = deliver_stray_before_fence
    with pytest.raises(DriverError, match="ReadTimeout") as failed:
        await driver.apply_step(_step(), graph, graph, caddy.context())

    assert not isinstance(failed.value, DriverRecoveryError)
    assert delivered and caddy.config == running and not snippet.exists()
    assert driver.holds_rollback(_step())


@POSIX_ONLY
async def test_failed_fence_keeps_record_so_later_rollback_restores_stray_that_landed_after_recovery(
    tmp_path: Path,
) -> None:
    """Issue #25 done-when #3: cut-off apply keeps its record; later rollback loads prior config after late stray."""
    snippet, _caddyfile, graph = _host(tmp_path)
    snippet.parent.mkdir(parents=True, exist_ok=True)
    snippet.write_text(_OLD_SNIPPET, encoding="utf-8")
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)
    caddy.hold_writes = 1
    caddy.write_status = 500
    driver = CaddyDriver()

    with pytest.raises(DriverRecoveryError, match="HTTP 500"):
        await driver.apply_step(_step(), graph, graph, caddy.context())

    assert driver.holds_rollback(_step()) and snippet.read_text(encoding="utf-8") == _OLD_SNIPPET
    assert caddy.config == running

    # Caddy recovers and the delayed stray POST /config/ finally arrives with the old Etag.
    caddy.write_status = 200
    assert caddy.deliver(caddy.held[0]).status_code == 200
    assert route_markers(caddy.config) == {"http-fleet-box", "http-sillytavern", "http-vault"}

    # Later rollback_step uses the kept record to restore the previous running config and snippet.
    outcome = await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())
    assert outcome.status == "rolled_back" and not driver.holds_rollback(_step())
    assert caddy.config == running and snippet.read_text(encoding="utf-8") == _OLD_SNIPPET


@POSIX_ONLY
@pytest.mark.parametrize("stray_races_rollback", [False, True], ids=["stray-after-rb", "stray-races-rb-412"])
async def test_rollback_after_failed_fence_fences_still_held_stray_or_retries_on_412(
    tmp_path: Path, stray_races_rollback: bool
) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)
    caddy.hold_writes = 1
    caddy.write_status = 500
    driver = CaddyDriver()

    with pytest.raises(DriverRecoveryError, match="HTTP 500"):
        await driver.apply_step(_step(), graph, graph, caddy.context())
    assert driver.holds_rollback(_step()) and caddy.config == running

    caddy.write_status = 200
    race_fired = False
    if stray_races_rollback:

        def land_stray_before_rb_fence(_request: httpx.Request) -> None:
            nonlocal race_fired
            race_fired = True
            caddy.before_write = None
            assert caddy.deliver(caddy.held[0]).status_code == 200

        caddy.before_write = land_stray_before_rb_fence

    outcome = await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())
    assert outcome.status == "rolled_back" and not driver.holds_rollback(_step())
    assert _same_ignoring_fence(caddy.config, running) and not snippet.exists()
    if stray_races_rollback:
        assert race_fired
    else:
        assert _fence_id(caddy.config) is not None
        assert caddy.deliver(caddy.held[0]).status_code == 412


@POSIX_ONLY
@pytest.mark.parametrize("stray_landed", [False, True], ids=["stray-held-refuses", "stray-landed-restores"])
async def test_operator_root_id_is_never_overwritten_and_preserved_on_restore(
    tmp_path: Path, stray_landed: bool
) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    caddy.config = {"@id": "operator-root", "apps": {"http": {"servers": {"booted": {"listen": [":443"]}}}}}
    running = copy.deepcopy(caddy.config)
    assert not _same_ignoring_fence(running, {"apps": {"http": {"servers": {"booted": {"listen": [":443"]}}}}})
    caddy.hold_writes = 1
    driver = CaddyDriver()

    with pytest.raises(DriverRecoveryError, match="already has an @id homelab-fleet did not set"):
        await driver.apply_step(_step(), graph, graph, caddy.context())
    assert driver.holds_rollback(_step()) and caddy.config == running

    if stray_landed:
        assert caddy.deliver(caddy.held[0]).status_code == 200
        outcome = await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())
        assert outcome.status == "rolled_back" and not driver.holds_rollback(_step())
        assert caddy.config == running and not snippet.exists()
    else:
        # While the stray is still armed and cannot be fenced, rollback must refuse rather than falsely succeed.
        with pytest.raises(DriverError, match="already has an @id homelab-fleet did not set"):
            await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())
        assert driver.holds_rollback(_step()) and caddy.config == running


async def test_null_running_config_fences_cleanly_and_never_equates_third_party_empty_dict() -> None:
    graph = _admin_graph()
    caddy = _FakeCaddyHost()
    caddy.config = None
    caddy.hold_writes = 1
    driver = CaddyDriver()

    with pytest.raises(DriverError, match="ReadTimeout") as failed:
        await driver.apply_step(_step(), graph, graph, caddy.context())
    assert not isinstance(failed.value, DriverRecoveryError) and driver.holds_rollback(_step())
    marker = _fence_id(caddy.config)
    assert marker is not None and marker.startswith("homelab-fleet-fence-null-")
    assert _same_ignoring_fence(caddy.config, None)
    assert not _same_ignoring_fence({}, None)
    assert caddy.deliver(caddy.held[0]).status_code == 412

    outcome = await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())
    assert outcome.status == "rolled_back" and _fence_id(caddy.config) == marker
    assert caddy.deliver(caddy.held[0]).status_code == 412


@POSIX_ONLY
async def test_repeated_cut_offs_rotate_fence_nonce_and_next_apply_drops_marker_and_reports_load(
    tmp_path: Path,
) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)
    driver = CaddyDriver()

    caddy.hold_writes = 1
    with pytest.raises(DriverError, match="ReadTimeout"):
        await driver.apply_step(_step("s1"), graph, graph, caddy.context())
    first_fence = _fence_id(caddy.config)
    assert first_fence is not None

    caddy.hold_writes = 1
    with pytest.raises(DriverError, match="ReadTimeout"):
        await driver.apply_step(_step("s2"), graph, graph, caddy.context())
    second_fence = _fence_id(caddy.config)
    assert second_fence is not None and second_fence != first_fence
    assert _same_ignoring_fence(caddy.config, running)
    # Rolling back s2 keeps the newer fence nonce (never reopening first_fence's Etag).
    rb2 = await driver.rollback_step(_step("s2"), _NO_SNAPSHOT, graph, caddy.context())
    assert rb2.status == "rolled_back" and not driver.holds_rollback(_step("s2"))
    assert _fence_id(caddy.config) == second_fence and _same_ignoring_fence(caddy.config, running)
    assert caddy.deliver(caddy.held[0]).status_code == 412
    assert caddy.deliver(caddy.held[1]).status_code == 412

    # Next successful snippet apply clears the fence marker and reports `caddy:load`.
    applied = await driver.apply_step(_step("s3"), graph, graph, caddy.context())
    assert applied.status == "ok" and "caddy:load" in applied.changes
    assert _fence_id(caddy.config) is None and snippet.exists()


async def test_admin_api_cut_off_fence_rollback_and_marker_cleanup() -> None:
    graph = _admin_graph()
    caddy = _FakeCaddyHost()
    caddy.config = {}
    driver = CaddyDriver()

    # Cut-off apply fences `{}` and keeps the record; rollback keeps the fence so stray stays blocked.
    caddy.hold_writes = 1
    with pytest.raises(DriverError, match="ReadTimeout"):
        await driver.apply_step(_step("a1"), graph, graph, caddy.context())
    marker = _fence_id(caddy.config)
    assert marker is not None and driver.holds_rollback(_step("a1"))
    outcome = await driver.rollback_step(_step("a1"), _NO_SNAPSHOT, graph, caddy.context())
    assert outcome.status == "rolled_back" and _fence_id(caddy.config) == marker
    assert caddy.deliver(caddy.held[0]).status_code == 412

    # Next successful admin_api apply strips the leftover fence marker.
    ok = await driver.apply_step(_step("a2"), graph, graph, caddy.context())
    assert ok.status == "ok" and _fence_id(caddy.config) is None

    # Interrupted admin_api rollback: held rollback load fences installed config and keeps record for retry.
    caddy.hold_writes = 1
    with pytest.raises(DriverError, match="ReadTimeout"):
        await driver.rollback_step(_step("a2"), _NO_SNAPSHOT, graph, caddy.context())
    rb_fence = _fence_id(caddy.config)
    assert driver.holds_rollback(_step("a2")) and rb_fence is not None
    assert caddy.deliver(caddy.held[-1]).status_code == 412
    retried = await driver.rollback_step(_step("a2"), _NO_SNAPSHOT, graph, caddy.context())
    assert retried.status == "rolled_back" and not driver.holds_rollback(_step("a2"))
    assert partition_caddy_config(caddy.config)[0] == {} and _fence_id(caddy.config) == rb_fence

    # Third-party edit to a managed server is refused by _rollback_admin rather than clobbered.
    await driver.apply_step(_step("a3"), graph, graph, caddy.context())
    caddy.config = {"apps": {"http": {"servers": {"homelab_fleet_https": {"listen": [":443"], "routes": []}}}}}
    with pytest.raises(DriverError, match="changed after homelab-fleet's load"):
        await driver.rollback_step(_step("a3"), _NO_SNAPSHOT, graph, caddy.context())
    assert driver.holds_rollback(_step("a3"))


async def test_admin_api_cut_off_rollback_that_landed_succeeds_and_drops_record() -> None:
    graph = _admin_graph()
    caddy = _FakeCaddyHost()
    caddy.config = {}
    driver = CaddyDriver()
    await driver.apply_step(_step("a-land"), graph, graph, caddy.context())

    def drop_after_load(request: httpx.Request) -> None:
        caddy.on_write = None
        raise httpx.ReadTimeout("answer lost", request=request)

    caddy.on_write = drop_after_load
    outcome = await driver.rollback_step(_step("a-land"), _NO_SNAPSHOT, graph, caddy.context())
    assert outcome.status == "rolled_back" and not driver.holds_rollback(_step("a-land"))
    assert caddy.config == {"apps": {"http": {"servers": {}}}}


@POSIX_ONLY
async def test_interrupted_snippet_rollback_fences_stray_and_retry_succeeds(tmp_path: Path) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)
    driver = CaddyDriver()
    await driver.apply_step(_step(), graph, graph, caddy.context())
    installed = copy.deepcopy(caddy.config)
    written = snippet.read_text()

    caddy.hold_writes = 1
    with pytest.raises(DriverError, match="ReadTimeout"):
        await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())
    assert driver.holds_rollback(_step()) and snippet.read_text() == written
    assert _same_ignoring_fence(caddy.config, installed) and _fence_id(caddy.config) is not None
    assert caddy.deliver(caddy.held[0]).status_code == 412

    retried = await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())
    assert retried.status == "rolled_back" and not driver.holds_rollback(_step())
    assert _same_ignoring_fence(caddy.config, running) and not snippet.exists()


@POSIX_ONLY
async def test_fence_load_cut_off_and_repeated_412_exhaustion_keep_record_as_recovery_error(tmp_path: Path) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    driver = CaddyDriver()

    # Both the apply POST and its recovery fence POST time out -> DriverRecoveryError, record kept with needs_fence.
    caddy.hold_writes = 2
    with pytest.raises(DriverRecoveryError, match="request held in flight"):
        await driver.apply_step(_step("f-timeout"), graph, graph, caddy.context())
    assert driver.holds_rollback(_step("f-timeout")) and not snippet.exists()

    # Repeated 412s across all settle rounds exhaust the loop cleanly.
    caddy3 = _FakeCaddyHost()
    caddy3.hold_writes = 1
    base_cfg = copy.deepcopy(caddy3.config)

    def flip_etag_on_write(request: httpx.Request) -> None:
        if caddy3.held:
            assert isinstance(caddy3.config, dict)
            caddy3.config = {**caddy3.config, "@id": "homelab-fleet-fence-race"}

    def restore_base_on_read(_request: httpx.Request) -> None:
        if caddy3.held:
            caddy3.config = copy.deepcopy(base_cfg)

    caddy3.before_write = flip_etag_on_write
    caddy3.on_read = restore_base_on_read
    with pytest.raises(DriverRecoveryError, match="kept changing"):
        await driver.apply_step(_step("f-412"), graph, graph, caddy3.context())
    assert driver.holds_rollback(_step("f-412"))


@POSIX_ONLY
async def test_stale_record_cleared_before_first_await_and_never_sent_or_refused_drops_record(
    tmp_path: Path,
) -> None:
    _snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    driver = CaddyDriver()

    # Seed a retained record from an earlier failed rollback.
    await driver.apply_step(_step(), graph, graph, caddy.context())
    caddy.write_status = 500
    with pytest.raises(DriverError):
        await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())
    assert driver.holds_rollback(_step())

    # Synchronous host-identity validation failure on a new apply of the same step_id clears the stale record.
    with pytest.raises(DriverError, match="remote host"):
        await driver.apply_step(_step(), graph, graph, caddy.context(local="other-host"))
    assert not driver.holds_rollback(_step())

    # Refused load (Caddy 500) drops the record.
    caddy.write_status = 500
    with pytest.raises(DriverError, match="HTTP 500"):
        await driver.apply_step(_step(), graph, graph, caddy.context())
    assert not driver.holds_rollback(_step())

    # Never-sent ConnectError drops the record and skips recovery GET even when Caddy is completely unreachable.
    caddy.write_status = 200
    down = False

    def drop_connect(request: httpx.Request) -> None:
        nonlocal down
        down = True
        raise httpx.ConnectError("caddy down", request=request)

    def fail_if_read(request: httpx.Request) -> None:
        if down:
            raise httpx.ConnectError("still down", request=request)

    caddy.before_write = drop_connect
    caddy.on_read = fail_if_read
    with pytest.raises(DriverError, match="ConnectError") as failed:
        await driver.apply_step(_step(), graph, graph, caddy.context())
    assert not isinstance(failed.value, DriverRecoveryError) and not driver.holds_rollback(_step())


@POSIX_ONLY
@pytest.mark.parametrize("fence_fails", [False, True], ids=["fence-ok", "fence-500"])
async def test_finish_does_not_busy_spin_under_anyio_cancel_scope_during_fence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fence_fails: bool
) -> None:
    _snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)
    fence_entered = asyncio.Event()
    fence_gate = asyncio.Event()
    wait_calls = 0
    real_wait = asyncio.wait

    async def counting_wait(*args: Any, **kwargs: Any) -> Any:
        nonlocal wait_calls
        wait_calls += 1
        return await real_wait(*args, **kwargs)

    monkeypatch.setattr(asyncio, "wait", counting_wait)

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/config/" and caddy.held:
            fence_entered.set()
            await fence_gate.wait()
            if fence_fails:
                return httpx.Response(500, json={"error": "fence failed"})
        return caddy.routed(request)

    caddy.hold_writes = 1
    ctx = caddy.context()
    transport = httpx.MockTransport(handler)
    ctx.http_client_factory = lambda timeout_s, _verify: httpx.AsyncClient(transport=transport, timeout=timeout_s)
    driver = CaddyDriver()

    async def releaser() -> None:
        await fence_entered.wait()
        for _ in range(5):
            await asyncio.sleep(0)
        fence_gate.set()

    rel = asyncio.create_task(releaser())
    raised_recovery: DriverRecoveryError | None = None
    async with anyio.create_task_group() as tg:

        async def run_apply() -> None:
            nonlocal raised_recovery
            try:
                await driver.apply_step(_step(), graph, graph, ctx)
            except DriverRecoveryError as err:
                raised_recovery = err

        tg.start_soon(run_apply)
        await fence_entered.wait()
        tg.cancel_scope.cancel()
    await rel

    assert wait_calls == 1
    if fence_fails:
        assert raised_recovery is not None and "HTTP 500" in str(raised_recovery)
    else:
        assert raised_recovery is None
        assert _fence_id(caddy.config) is not None and _same_ignoring_fence(caddy.config, running)


@POSIX_ONLY
async def test_live_planner_cancelling_caddy_apply_rolls_back_in_flight_and_prior_step_and_fences_stray(
    tmp_path: Path,
) -> None:
    """End-to-end #25 integration: planner + real CaddyDriver cancelled while POST /config/ is held."""
    snippet, caddyfile, _graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)
    post_entered = asyncio.Event()
    post_gate = asyncio.Event()
    app_rolled_back: list[str] = []

    class _AppStub:
        node_kinds: tuple[NodeKind, ...] = ("app_service",)
        supports_apply = True

        async def observe(self, node: FleetNode, _graph: TopologyGraph, _ctx: DriverContext) -> Any:
            raise DriverError("unused")

        async def snapshot(self, node: FleetNode, _graph: TopologyGraph, _ctx: DriverContext) -> ApplySnapshot:
            return ApplySnapshot(node_id=node.id, driver_kind="app_service")

        async def apply_step(
            self, step: PlanStep, _before: TopologyGraph, _after: TopologyGraph, _ctx: DriverContext
        ) -> StepOutcome:
            return StepOutcome(step_id=step.step_id, node_id=step.node_id, status="ok", detail="applied")

        async def rollback_step(
            self, step: PlanStep, snapshot: ApplySnapshot, _before: TopologyGraph, _ctx: DriverContext
        ) -> StepOutcome:
            app_rolled_back.append(snapshot.node_id)
            return StepOutcome(step_id=step.step_id, node_id=snapshot.node_id, status="rolled_back", detail="restored")

    async def holding_handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/config/" and not caddy.held:
            caddy.held.append(request)
            post_entered.set()
            await post_gate.wait()
        return caddy.routed(request)

    ctx = caddy.context()
    transport = httpx.MockTransport(holding_handler)
    ctx.http_client_factory = lambda timeout_s, _verify: httpx.AsyncClient(transport=transport, timeout=timeout_s)
    driver = CaddyDriver()
    rt = build_runtime(
        DataPaths(tmp_path / "data"),
        driver_registry=LiveDriverRegistry((_AppStub(), driver)),
        driver_context=ctx,
    )
    await rt.start()
    try:
        topo, planner, inv = rt.services["topology"], rt.services["planner"], rt.services["inventory"]
        assert isinstance(topo, TopologyService) and isinstance(planner, PlannerService)
        assert isinstance(inv, InventoryService)
        await inv.update_config(InventoryConfig(local_host_node_id="brain-1"))
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))

        await topo.create_draft(CreateDraftInput(draft_id="cancel-caddy", title="Cancel Caddy"))
        app_node = topo.committed.node_map()["forge-dashboard-app"]
        assert isinstance(app_node.config, AppServiceConfig)
        await topo.upsert_node(
            UpsertNodeInput(
                draft_id="cancel-caddy",
                node=app_node.model_copy(update={"config": app_node.config.model_copy(update={"enabled": False})}),
            )
        )
        await topo.upsert_node(
            UpsertNodeInput(
                draft_id="cancel-caddy", node=_snippet_node(_caddy_host_path(snippet), _caddy_host_path(caddyfile))
            )
        )
        await topo.upsert_edge(UpsertEdgeInput(draft_id="cancel-caddy", edge=_box_edge()))
        plan = await planner.simulate(SimulateInput(draft_id="cancel-caddy"))
        assert not plan.blocked, plan.diagnostics
        receipt = await planner.mint_approval(
            MintApprovalInput(draft_id="cancel-caddy", expected_topology_hash=plan.topology_hash)
        )
        apply_input = ApplyPlanInput(
            draft_id="cancel-caddy", expected_topology_hash=plan.topology_hash, approval_token=receipt.approval_token
        )

        task = asyncio.create_task(planner.apply(apply_input))
        await post_entered.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        caddy_step = next(s for phase in plan.phases for s in phase.steps if s.node_id == "caddy-1")
        assert app_rolled_back == ["forge-dashboard-app"]
        assert not driver.holds_rollback(caddy_step)
        assert not snippet.exists()
        assert _fence_id(caddy.config) is not None and _same_ignoring_fence(caddy.config, running)
        assert planner.state.active_run is None
        run = planner.state.recent_runs[-1]
        assert run.status == "rolled_back"
        assert [r.node_id for r in run.step_results if r.status == "rolled_back"] == ["caddy-1", "forge-dashboard-app"]
        # Delivering the held stray POST /config/ after cancellation gets 412.
        assert caddy.deliver(caddy.held[0]).status_code == 412
    finally:
        await rt.stop()


def test_fence_helpers_reject_non_object_and_preserve_existing_root_id() -> None:
    with pytest.raises(DriverError, match="expected a JSON object or null"):
        _fenced([1, 2])
    # Re-fencing a null-fenced singleton preserves the null-fence prefix with a rotated nonce.
    first_null = _fenced(None)
    second_null = _fenced(first_null)
    assert first_null["@id"] != second_null["@id"]
    assert isinstance(second_null["@id"], str) and second_null["@id"].startswith("homelab-fleet-fence-null-")
    # _carry_fence preserves operator @id, replaces old homelab-fleet fences, and distinguishes {} from None.
    assert _carry_fence({"@id": "op-root", "a": 1}, {"@id": "homelab-fleet-fence-abc"}) == {"@id": "op-root", "a": 1}
    assert _carry_fence([1], {"@id": "homelab-fleet-fence-abc"}) == [1]
    assert _carry_fence({"@id": "homelab-fleet-fence-old", "a": 1}, {"@id": "homelab-fleet-fence-new"}) == {
        "@id": "homelab-fleet-fence-new",
        "a": 1,
    }
    upgraded_null = _carry_fence(None, {"@id": "homelab-fleet-fence-abc"})
    assert isinstance(upgraded_null, dict) and _strip_fence(upgraded_null) is None
    assert str(upgraded_null["@id"]).startswith("homelab-fleet-fence-null-")
    carried_empty = _carry_fence({}, {"@id": "homelab-fleet-fence-null-aaaa1111"})
    assert isinstance(carried_empty, dict) and _strip_fence(carried_empty) == {}
    assert str(carried_empty["@id"]).startswith("homelab-fleet-fence-")
    assert not str(carried_empty["@id"]).startswith("homelab-fleet-fence-null-")


@POSIX_ONLY
async def test_cut_off_rollback_fence_racing_held_stray_keeps_record_and_retries(tmp_path: Path) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    running = copy.deepcopy(caddy.config)
    driver = CaddyDriver()

    # Apply cut off, apply fence fails -> needs_fence=True, stray held.
    caddy.hold_writes = 1
    caddy.write_status = 500
    with pytest.raises(DriverRecoveryError):
        await driver.apply_step(_step(), graph, graph, caddy.context())
    assert driver.holds_rollback(_step()) and len(caddy.held) == 1
    stray = caddy.held.pop(0)

    # Rollback tries to fence `running`, is cut off, and the held stray lands before settlement reads Caddy.
    caddy.write_status = 200
    cut = False

    def cut_rollback_and_land_stray(request: httpx.Request) -> None:
        nonlocal cut
        if not cut:
            cut = True
            assert caddy.deliver(stray).status_code == 200
            raise httpx.ReadTimeout("cut off during rollback fence", request=request)

    caddy.before_write = cut_rollback_and_land_stray
    with pytest.raises(DriverError, match="ReadTimeout") as failed:
        await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())
    assert not isinstance(failed.value, DriverRecoveryError)
    assert driver.holds_rollback(_step())
    assert snippet.exists() and "vault.box" in snippet.read_text(encoding="utf-8")

    # Retrying rollback now sees the landed apply and restores the prior config + files.
    caddy.before_write = None
    outcome = await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())
    assert outcome.status == "rolled_back" and not driver.holds_rollback(_step())
    assert not snippet.exists() and caddy.config == running


@POSIX_ONLY
async def test_snippet_rollback_412_exhaustion_fails_and_keeps_record(tmp_path: Path) -> None:
    _snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    driver = CaddyDriver()

    caddy.hold_writes = 1
    caddy.write_status = 500
    with pytest.raises(DriverRecoveryError):
        await driver.apply_step(_step(), graph, graph, caddy.context())
    assert driver.holds_rollback(_step())

    caddy.write_status = 412
    with pytest.raises(DriverError, match="kept changing"):
        await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())
    assert driver.holds_rollback(_step())


async def test_admin_api_apply_never_sent_and_rollback_fence_412_and_errors() -> None:
    graph = _admin_graph()
    driver = CaddyDriver()

    # 1. Never-sent ConnectError on admin_api apply drops the record and skips recovery GET.
    caddy = _FakeCaddyHost()
    caddy.config = {}
    down = False

    def drop_connect(request: httpx.Request) -> None:
        nonlocal down
        down = True
        raise httpx.ConnectError("caddy down", request=request)

    def fail_if_read(request: httpx.Request) -> None:
        if down:
            raise httpx.ConnectError("still down", request=request)

    caddy.before_write = drop_connect
    caddy.on_read = fail_if_read
    with pytest.raises(DriverError, match="ConnectError") as failed:
        await driver.apply_step(_step(), graph, graph, caddy.context())
    assert not isinstance(failed.value, DriverRecoveryError) and not driver.holds_rollback(_step())

    # 2. admin_api apply cut off + fence fails (needs_fence=True): rollback fences running and blocks stray.
    caddy = _FakeCaddyHost()
    caddy.config = {}
    running = copy.deepcopy(caddy.config)
    caddy.hold_writes = 1
    caddy.write_status = 500
    with pytest.raises(DriverRecoveryError):
        await driver.apply_step(_step(), graph, graph, caddy.context())
    assert driver.holds_rollback(_step()) and len(caddy.held) == 1

    caddy.write_status = 200
    outcome = await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())
    assert outcome.status == "rolled_back" and not driver.holds_rollback(_step())
    assert _fence_id(caddy.config) is not None and _same_ignoring_fence(caddy.config, running)
    assert caddy.deliver(caddy.held[0]).status_code == 412

    # 3. admin_api rollback (needs_fence=True) retries 412 when stray lands mid-rollback and fails on 412 exhaustion.
    caddy = _FakeCaddyHost()
    caddy.config = {}
    caddy.hold_writes = 1
    caddy.write_status = 500
    with pytest.raises(DriverRecoveryError):
        await driver.apply_step(_step(), graph, graph, caddy.context())
    stray = caddy.held.pop(0)

    caddy.write_status = 412
    with pytest.raises(DriverError, match="kept changing"):
        await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())
    assert driver.holds_rollback(_step())

    caddy.write_status = 200
    delivered = False

    def race_stray(request: httpx.Request) -> None:
        nonlocal delivered
        if not delivered:
            delivered = True
            assert caddy.deliver(stray).status_code == 200

    caddy.before_write = race_stray
    outcome = await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())
    assert outcome.status == "rolled_back" and not driver.holds_rollback(_step())
    assert caddy.config == {"apps": {"http": {"servers": {}}}}

    # 4. Settled admin_api rollback errors: 412 (no retry), 500 refusal, ConnectError, and cut-off recovery failure.
    caddy = _FakeCaddyHost()
    caddy.config = {}
    await driver.apply_step(_step(), graph, graph, caddy.context())

    caddy.write_status = 412
    with pytest.raises(DriverError, match="HTTP 412"):
        await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())
    assert driver.holds_rollback(_step())

    caddy.write_status = 500
    with pytest.raises(DriverError, match="HTTP 500"):
        await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())
    assert driver.holds_rollback(_step())

    caddy.write_status = 200
    caddy.before_write = lambda req: (_ for _ in ()).throw(httpx.ConnectError("down", request=req))
    with pytest.raises(DriverError, match="ConnectError") as conn_err:
        await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())
    assert not isinstance(conn_err.value, DriverRecoveryError) and driver.holds_rollback(_step())

    # Cut-off rollback whose recovery fails raises DriverRecoveryError and keeps the record.
    caddy.before_write = None
    caddy.hold_writes = 1
    caddy.write_status = 500
    with pytest.raises(DriverRecoveryError, match="could not settle Caddy rollback"):
        await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())
    assert driver.holds_rollback(_step())


@pytest.mark.parametrize("initial", [{}, None], ids=["empty-dict", "null-config"])
async def test_admin_api_repeated_cut_off_rollback_preserves_newer_fence_and_prior_fence_on_rollback(
    initial: JsonValue,
) -> None:
    graph = _admin_graph()
    driver = CaddyDriver()
    caddy = _FakeCaddyHost()
    caddy.config = copy.deepcopy(initial)

    # First cut-off fences initial config -> fence_1.
    caddy.hold_writes = 1
    with pytest.raises(DriverError, match="ReadTimeout"):
        await driver.apply_step(_step("r1"), graph, graph, caddy.context())
    fence_1 = _fence_id(caddy.config)
    assert fence_1 is not None
    stray_1 = caddy.held.pop(0)

    # Second cut-off over fence_1 rotates to fence_2; rollback_step MUST keep fence_2 so stray_2 stays blocked.
    caddy.hold_writes = 1
    with pytest.raises(DriverError, match="ReadTimeout"):
        await driver.apply_step(_step("r2"), graph, graph, caddy.context())
    fence_2 = _fence_id(caddy.config)
    assert fence_2 is not None and fence_2 != fence_1
    stray_2 = caddy.held.pop(0)

    rb2 = await driver.rollback_step(_step("r2"), _NO_SNAPSHOT, graph, caddy.context())
    assert rb2.status == "rolled_back" and not driver.holds_rollback(_step("r2"))
    assert _fence_id(caddy.config) == fence_2
    assert caddy.deliver(stray_1).status_code == 412 and caddy.deliver(stray_2).status_code == 412

    # Next successful apply strips fence_2, then rolling it back re-carries fence_2 so stray_1/stray_2 stay blocked.
    ok = await driver.apply_step(_step("r3"), graph, graph, caddy.context())
    assert ok.status == "ok" and _fence_id(caddy.config) is None
    rb3 = await driver.rollback_step(_step("r3"), _NO_SNAPSHOT, graph, caddy.context())
    assert rb3.status == "rolled_back" and not driver.holds_rollback(_step("r3"))
    assert _fence_id(caddy.config) == fence_2
    assert caddy.deliver(stray_1).status_code == 412 and caddy.deliver(stray_2).status_code == 412


async def test_admin_api_cut_off_rollback_fence_racing_held_stray_keeps_record_and_retries() -> None:
    graph = _admin_graph()
    driver = CaddyDriver()
    caddy = _FakeCaddyHost()
    caddy.config = {}

    # Apply cut off, apply fence fails -> needs_fence=True, stray held.
    caddy.hold_writes = 1
    caddy.write_status = 500
    with pytest.raises(DriverRecoveryError):
        await driver.apply_step(_step(), graph, graph, caddy.context())
    assert driver.holds_rollback(_step()) and len(caddy.held) == 1
    stray = caddy.held.pop(0)

    # Rollback tries to fence `{}`, is cut off, and held stray lands before _settle_admin_rollback reads Caddy.
    caddy.write_status = 200
    cut = False

    def cut_and_land_stray(request: httpx.Request) -> None:
        nonlocal cut
        if not cut:
            cut = True
            assert caddy.deliver(stray).status_code == 200
            raise httpx.ReadTimeout("cut off during admin rollback fence", request=request)

    caddy.before_write = cut_and_land_stray
    with pytest.raises(DriverError, match="ReadTimeout") as failed:
        await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())
    assert not isinstance(failed.value, DriverRecoveryError) and driver.holds_rollback(_step())

    # Retry now restores prior managed servers and drops the record.
    caddy.before_write = None
    outcome = await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())
    assert outcome.status == "rolled_back" and not driver.holds_rollback(_step())
    assert partition_caddy_config(caddy.config)[0] == {}


@POSIX_ONLY
async def test_snippet_cut_off_rollback_recovery_failure_raises_recovery_error_and_keeps_record(tmp_path: Path) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    caddy = _FakeCaddyHost()
    driver = CaddyDriver()
    await driver.apply_step(_step(), graph, graph, caddy.context())
    written = snippet.read_text(encoding="utf-8")

    caddy.hold_writes = 1
    caddy.write_status = 500
    with pytest.raises(DriverRecoveryError, match="could not read which config Caddy runs"):
        await driver.rollback_step(_step(), _NO_SNAPSHOT, graph, caddy.context())
    assert driver.holds_rollback(_step())
    assert snippet.read_text(encoding="utf-8") == written


@REAL_CADDY
async def test_real_caddy_root_id_fence_changes_etag_blocks_stale_if_match_and_keeps_serving(
    real_caddy: _RealCaddy, tmp_path: Path
) -> None:
    """Confirm against a real loopback Caddy binary that root `@id` changes Etag, blocks stale If-Match, and serves."""
    upstream = _LoopbackServer()
    try:
        _snippet, caddyfile, graph = _host(tmp_path / "host", real=real_caddy, upstream_port=upstream.port)
        real_caddy.start(caddyfile)
        driver = CaddyDriver()
        await driver.apply_step(_step(), default_topology(), graph, real_caddy.context())

        before_served = httpx.get(f"http://127.0.0.1:{real_caddy.http_port}/", headers={"Host": "vault.box"})
        assert before_served.status_code == 200 and before_served.text == "ok" and len(upstream.seen) == 1

        async with httpx.AsyncClient(timeout=5) as client:
            before_resp = await client.get(f"{real_caddy.base}/config/")
            before_resp.raise_for_status()
            old_etag = before_resp.headers["Etag"]
            before_doc = before_resp.json()
            assert isinstance(before_doc, dict)

            fenced = {**before_doc, "@id": "homelab-fleet-fence-realtest1"}
            fence_resp = await client.post(
                f"{real_caddy.base}/config/",
                content=json.dumps(fenced),
                headers={"Content-Type": "application/json", "If-Match": old_etag},
            )
            assert fence_resp.status_code == 200

            after_resp = await client.get(f"{real_caddy.base}/config/")
            after_resp.raise_for_status()
            assert after_resp.headers["Etag"] != old_etag
            assert after_resp.json().get("@id") == "homelab-fleet-fence-realtest1"

            stale_resp = await client.post(
                f"{real_caddy.base}/config/",
                content=json.dumps(before_doc),
                headers={"Content-Type": "application/json", "If-Match": old_etag},
            )
            assert stale_resp.status_code == 412

        after_served = httpx.get(f"http://127.0.0.1:{real_caddy.http_port}/", headers={"Host": "vault.box"})
        assert after_served.status_code == 200 and after_served.text == "ok" and len(upstream.seen) == 2
    finally:
        upstream.shutdown()
        upstream.server_close()
