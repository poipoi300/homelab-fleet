"""CaddyDriver `caddyfile_snippet` mode rewrites only its imported snippet on a Caddyfile-managed Caddy (issue #18)."""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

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
    caddy_argv,
    read_owned_snippet,
    render_caddyfile_snippet,
    route_markers,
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
    "https://old.home.arpa:443 {\n\troute {\n\t\tvars homelab_fleet_route http-old\n\t}\n}\n"
)


class _FakeCaddyCli:
    """Stands in for the `caddy` CLI: `adapt` follows the Caddyfile's `import` lines, `reload` records what it loads."""

    def __init__(self, *, adapt_rc: int = 0, reload_rcs: Iterable[int] = ()) -> None:
        self.calls: list[list[str]] = []
        self.adapt_rc = adapt_rc
        self.reload_rcs = list(reload_rcs)
        self.loaded: list[set[str]] = []

    @staticmethod
    def _markers(caddyfile: Path) -> list[str]:
        markers: list[str] = []
        for line in caddyfile.read_text().splitlines():
            imported = Path(line.removeprefix("import ").strip()) if line.startswith("import ") else None
            if imported is not None and imported.exists():
                markers += re.findall(r"vars homelab_fleet_route (\S+)", imported.read_text())
        return markers

    async def run(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        stdin_bytes: bytes | None = None,
        timeout_s: float = 30.0,
    ) -> tuple[int, str, str]:
        args = list(argv)
        self.calls.append(args)
        markers = self._markers(Path(args[args.index("--config") + 1]))
        if args[1] == "adapt":
            if self.adapt_rc:
                return self.adapt_rc, "", "Error: adapting config using caddyfile: ambiguous site definition"
            routes = [
                {
                    "handle": [
                        {"handler": "subroute", "routes": [{"handle": [{"handler": "vars", "homelab_fleet_route": m}]}]}
                    ]
                }
                for m in markers
            ]
            return 0, json.dumps({"apps": {"http": {"servers": {"srv0": {"routes": routes}}}}}), ""
        assert args[1] == "reload", args
        rc = self.reload_rcs.pop(0) if self.reload_rcs else 0
        if rc:
            return rc, "", "Error: loading new config: http app module: start: listening on :443: address in use"
        self.loaded.append(set(markers))
        return 0, "", ""

    def verbs(self) -> list[str]:
        return [call[1] for call in self.calls]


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
            "deployment": "systemd",
            "caddyfile_snippet_path": str(snippet),
            "caddyfile_path": str(caddyfile),
        }
    )
    return caddy.model_copy(update={"config": config})


def _with_node(graph: TopologyGraph, node: FleetNode, *extra_edges: TopologyEdge) -> TopologyGraph:
    nodes = [node if n.id == node.id else n for n in graph.nodes]
    return TopologyGraph(racks=graph.racks, nodes=nodes, edges=[*graph.edges, *extra_edges])


def _host(tmp_path: Path, *, imports_snippet: bool = True) -> tuple[Path, Path, TopologyGraph]:
    """A Caddy host directory: the hand-written Caddyfile, an empty `fleet.d/`, and the snippet-mode graph."""
    snippet = tmp_path / "fleet.d" / "homelab-fleet.caddy"
    snippet.parent.mkdir(parents=True)
    caddyfile = tmp_path / "Caddyfile"
    caddyfile.write_text(_HAND_WRITTEN.replace("IMPORT_LINE\n", f"import {snippet}\n" if imports_snippet else ""))
    graph = _with_node(default_topology(), _snippet_node(snippet, caddyfile), _box_edge())
    return snippet, caddyfile, graph


def _ctx(cli: _FakeCaddyCli, *, local: str | None = "brain-1", hostname: str = "brain-1") -> DriverContext:
    return DriverContext(cmd=cli, local_host_node_id=local, observed_hostname=hostname)


def test_snippet_renders_ordered_site_blocks() -> None:
    routes = [
        CaddyRoute("http-dns-ui", "dns.home.arpa", "https", "192.168.2.3:8443", True, "192.168.2.2:9091"),
        CaddyRoute("http-fleet-box", "vault.box", "lan_http", "192.168.2.2:8222", False, None),
    ]
    assert render_caddyfile_snippet("caddy-1", routes, http_port=80, https_port=443) == (
        "# Managed by homelab-fleet. Every apply rewrites this file for caddy-1; edit the topology.\n"
        "\n"
        "https://dns.home.arpa:443 {\n"
        "\troute {\n"
        "\t\tvars homelab_fleet_route http-dns-ui\n"
        "\t\trequest_header -Remote-User\n"
        "\t\trequest_header -Remote-Groups\n"
        "\t\trequest_header -Remote-Name\n"
        "\t\trequest_header -Remote-Email\n"
        "\t\tforward_auth 192.168.2.2:9091 {\n"
        "\t\t\turi /api/authz/forward-auth\n"
        "\t\t\tcopy_headers Remote-User Remote-Groups Remote-Name Remote-Email\n"
        "\t\t}\n"
        "\t\treverse_proxy https://192.168.2.3:8443\n"
        "\t}\n"
        "}\n"
        "\n"
        "http://vault.box:80 {\n"
        "\t@homelab_fleet_lan remote_ip 192.168.0.0/16 172.16.0.0/12 10.0.0.0/8 127.0.0.0/8 fd00::/8 ::1\n"
        "\troute @homelab_fleet_lan {\n"
        "\t\tvars homelab_fleet_route http-fleet-box\n"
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
        CaddyRoute("http-x\n}", "ok.example", "https", "10.0.0.1:80", False, None),
        CaddyRoute("http-x", "ok.example", "https", "10.0.0.1:80", False, "auth:9091\n\turi /"),
    ],
)
def test_snippet_refuses_tokens_that_could_add_directives(route: CaddyRoute) -> None:
    with pytest.raises(DriverError, match="unexpected characters"):
        render_caddyfile_snippet("caddy-1", [route], http_port=80, https_port=443)


def test_route_markers_and_caddy_argv() -> None:
    doc: JsonValue = {
        "apps": {
            "http": {"servers": {"a": {"routes": [{"handle": [{"handler": "vars", "homelab_fleet_route": "x"}]}]}}}
        }
    }
    assert route_markers(doc) == {"x"}
    assert route_markers({"handler": "vars", "other": "y"}) == set()
    docker = CaddyProxyConfig(
        host_node_id="brain-1", management="caddyfile_snippet", caddyfile_snippet_path="/s/f.caddy"
    )
    assert caddy_argv(docker, "reload") == [
        *("docker", "exec", "caddy", "caddy", "reload"),
        *("--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"),
    ]
    assert caddy_argv(docker.model_copy(update={"deployment": "systemd"}), "reload")[:2] == ["caddy", "reload"]


@pytest.mark.parametrize(
    ("update", "error"),
    [
        ({"management": "caddyfile_snippet"}, "needs caddyfile_snippet_path"),
        ({"caddyfile_snippet_path": "fleet.d/homelab-fleet.caddy"}, "absolute '.caddy'"),
        ({"caddyfile_snippet_path": "/srv/homelab/Caddy/Caddyfile"}, "absolute '.caddy'"),
        ({"caddyfile_snippet_path": "/srv/homelab/../etc/x.caddy"}, "absolute '.caddy'"),
        ({"caddyfile_path": "/etc/caddy/../Caddyfile"}, "caddyfile_path"),
        ({"container_name": "--privileged"}, "container_name"),
    ],
)
def test_snippet_settings_are_validated(update: dict[str, str], error: str) -> None:
    with pytest.raises(ValidationError, match=re.escape(error)):
        CaddyProxyConfig.model_validate({"host_node_id": "brain-1", **update})


@POSIX_ONLY
async def test_apply_writes_only_the_snippet_then_validates_and_reloads(tmp_path: Path) -> None:
    snippet, caddyfile, graph = _host(tmp_path)
    hand_written = caddyfile.read_bytes()
    cli = _FakeCaddyCli()
    driver = CaddyDriver()

    outcome = await driver.apply_step(_step(), default_topology(), graph, _ctx(cli))

    assert outcome.status == "ok" and outcome.changes == [f"file:{snippet}", "caddy:reload"]
    assert cli.verbs() == ["adapt", "reload"]
    assert cli.loaded == [{"http-fleet-box", "http-vault"}]
    assert caddyfile.read_bytes() == hand_written
    assert sorted(p.name for p in snippet.parent.iterdir()) == ["homelab-fleet.caddy"]
    assert read_owned_snippet(snippet) is not None and "http://vault.box:80 {" in snippet.read_text()

    again = await driver.apply_step(_step("step-again"), graph, graph, _ctx(cli))
    assert again.status == "ok" and again.changes == [] and cli.verbs() == ["adapt", "reload"]

    rolled = await driver.rollback_step(
        _step(), ApplySnapshot(node_id="caddy-1", driver_kind="caddy_proxy"), graph, _ctx(cli)
    )
    assert rolled.status == "rolled_back"
    assert not snippet.exists() and cli.loaded[-1] == set()
    assert caddyfile.read_bytes() == hand_written


@POSIX_ONLY
async def test_failed_validation_restores_the_previous_snippet_without_reloading(tmp_path: Path) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    snippet.write_text(_OLD_SNIPPET)
    cli = _FakeCaddyCli(adapt_rc=1)

    with pytest.raises(DriverError, match="ambiguous site definition") as failed:
        await CaddyDriver().apply_step(_step(), graph, graph, _ctx(cli))

    assert not isinstance(failed.value, DriverRecoveryError)
    assert snippet.read_text() == _OLD_SNIPPET
    assert cli.verbs() == ["adapt"]


@POSIX_ONLY
async def test_failed_reload_restores_and_reloads_the_previous_snippet(tmp_path: Path) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    snippet.write_text(_OLD_SNIPPET)
    cli = _FakeCaddyCli(reload_rcs=[1, 0])

    with pytest.raises(DriverError, match="address in use") as failed:
        await CaddyDriver().apply_step(_step(), graph, graph, _ctx(cli))

    assert not isinstance(failed.value, DriverRecoveryError)
    assert snippet.read_text() == _OLD_SNIPPET
    assert cli.verbs() == ["adapt", "reload", "reload"] and cli.loaded == [{"http-old"}]


@POSIX_ONLY
async def test_reload_failure_that_cannot_be_undone_is_a_recovery_error(tmp_path: Path) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    cli = _FakeCaddyCli(reload_rcs=[1, 1])

    with pytest.raises(DriverRecoveryError, match="restoring the previous Caddy snippet failed"):
        await CaddyDriver().apply_step(_step(), graph, graph, _ctx(cli))

    assert not snippet.exists()


@POSIX_ONLY
async def test_caddyfile_that_does_not_import_the_snippet_is_refused(tmp_path: Path) -> None:
    snippet, _caddyfile, graph = _host(tmp_path, imports_snippet=False)
    cli = _FakeCaddyCli()

    with pytest.raises(DriverError, match="does not import"):
        await CaddyDriver().apply_step(_step(), graph, graph, _ctx(cli))

    assert not snippet.exists() and cli.verbs() == ["adapt"]


@POSIX_ONLY
async def test_files_homelab_fleet_did_not_write_are_never_replaced(tmp_path: Path) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    snippet.write_text("vault.box {\n\treverse_proxy 10.0.0.9:80\n}\n")
    cli = _FakeCaddyCli()

    with pytest.raises(DriverError, match="did not write it"):
        await CaddyDriver().apply_step(_step(), graph, graph, _ctx(cli))
    assert snippet.read_text().startswith("vault.box {") and cli.calls == []

    target = tmp_path / "elsewhere.caddy"
    target.write_text("# Managed by homelab-fleet.\n")
    snippet.unlink()
    snippet.symlink_to(target)
    with pytest.raises(DriverError, match="not a regular file"):
        await CaddyDriver().apply_step(_step(), graph, graph, _ctx(cli))
    assert target.read_text() == "# Managed by homelab-fleet.\n" and cli.calls == []


@POSIX_ONLY
@pytest.mark.parametrize(("local", "hostname"), [(None, "brain-1"), ("pihole-host", "brain-1"), ("brain-1", "other")])
async def test_snippet_mode_applies_only_on_the_caddy_host(tmp_path: Path, local: str | None, hostname: str) -> None:
    snippet, _caddyfile, graph = _host(tmp_path)
    cli = _FakeCaddyCli()

    with pytest.raises(DriverError, match="refusing to write the Caddy snippet"):
        await CaddyDriver().apply_step(_step(), graph, graph, _ctx(cli, local=local, hostname=hostname))

    assert not snippet.exists() and cli.calls == []


@POSIX_ONLY
async def test_moving_the_snippet_removes_the_old_file_and_rollback_restores_it(tmp_path: Path) -> None:
    snippet, caddyfile, before = _host(tmp_path)
    snippet.write_text(_OLD_SNIPPET)
    moved = tmp_path / "fleet.d" / "moved.caddy"
    caddyfile.write_text(caddyfile.read_text().replace(str(snippet), str(moved)))
    after = _with_node(before, _snippet_node(moved, caddyfile))
    cli = _FakeCaddyCli()
    driver = CaddyDriver()

    outcome = await driver.apply_step(_step(), before, after, _ctx(cli))

    assert outcome.changes == [f"file:{snippet}", f"file:{moved}", "caddy:reload"]
    assert not snippet.exists() and moved.exists()
    await driver.rollback_step(_step(), ApplySnapshot(node_id="caddy-1", driver_kind="caddy_proxy"), before, _ctx(cli))
    assert snippet.read_text() == _OLD_SNIPPET and not moved.exists()


@POSIX_ONLY
async def test_live_planner_switches_to_snippet_mode_and_leaves_the_caddyfile_byte_identical(tmp_path: Path) -> None:
    """`planner.apply` in `live_driver_apply` mode: the snippet changes, every hand-written block stays as it was.

    The Admin API refuses connections, as on a Caddyfile host where it listens only inside Caddy's container, and
    switching the committed admin_api node to caddyfile_snippet must not depend on it.
    """
    snippet, caddyfile, graph = _host(tmp_path / "host")
    hand_written = caddyfile.read_bytes()
    cli = _FakeCaddyCli()

    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    driver = CaddyDriver()
    rt = build_runtime(
        DataPaths(tmp_path / "runtime"),
        driver_registry=LiveDriverRegistry((driver,)),
        driver_context=DriverContext(
            cmd=cli,
            observed_hostname="brain-1",
            http_client_factory=lambda timeout_s, _verify: httpx.AsyncClient(
                transport=httpx.MockTransport(refuse), timeout=timeout_s
            ),
        ),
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
        assert not snippet.exists() and caddyfile.read_bytes() == hand_written
        assert cli.loaded == [{"http-fleet-box", "http-vault"}, set()]

        confirmed = await planner.confirm_run(RunRef(run_id=await apply("snippet-keep")))
        assert confirmed.status == "completed"
        assert "vault.box" in snippet.read_text() and caddyfile.read_bytes() == hand_written
        assert driver._applied == {}
    finally:
        await rt.stop()
