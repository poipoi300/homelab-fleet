"""Phase 2 live hardware drivers, SecretRef resolver, dead-man rollback daemon, live probing, and blade cloning."""

from __future__ import annotations

import asyncio
import json
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import httpx
import pytest
import websockets
from fastapi.testclient import TestClient

from homelab_fleet.cli import main as cli_main
from homelab_fleet.core.paths import DataPaths
from homelab_fleet.core.service import ActionError, NoInput
from homelab_fleet.domain.planner import PlanStep, VerificationSpec
from homelab_fleet.domain.profiles import ProfileError, plan_blade_clone_graph
from homelab_fleet.domain.seed import default_topology
from homelab_fleet.domain.topology import (
    AppServiceConfig,
    AutheliaAuthConfig,
    CaddyProxyConfig,
    FleetNode,
    IpmiBmcConfig,
    PiholeDnsConfig,
    SecretRef,
    TopologyEdge,
    TopologyGraph,
    TrueNasBladeConfig,
    UniFiSwitchConfig,
    WireGuardPeerEdgeData,
    WireGuardVpnConfig,
)
from homelab_fleet.drivers.base import NodeObservation
from homelab_fleet.drivers.brain import (
    AppServiceDriver,
    AutheliaDriver,
    CaddyDriver,
    WireGuardDriver,
    render_authelia_access_control,
    render_caddy_config,
)
from homelab_fleet.drivers.catalog import driver_catalog, edge_schema_catalog
from homelab_fleet.drivers.ipmi import IpmiBmcDriver
from homelab_fleet.drivers.pihole import PiholeDriver, desired_dns_records
from homelab_fleet.drivers.protocol import (
    ApplySnapshot,
    DriverContext,
    DriverError,
    LiveDriverRegistry,
    StepOutcome,
    SubprocessCommandRunner,
)
from homelab_fleet.drivers.registry import default_live_driver_registry
from homelab_fleet.drivers.secret_resolver import (
    DictSecretResolver,
    RuntimeSecretResolver,
    SecretResolutionError,
    SecretValue,
)
from homelab_fleet.drivers.truenas import TrueNasDriver, truenas_ws_url
from homelab_fleet.drivers.unifi import UniFiSwitchDriver, desired_port_overrides
from homelab_fleet.mcp_server.server import FleetMcpServer
from homelab_fleet.server import build_app, build_runtime
from homelab_fleet.services.dashboard import DashboardService
from homelab_fleet.services.inventory import InventoryConfig, InventoryService
from homelab_fleet.services.planner import (
    ApplyPlanInput,
    MintApprovalInput,
    PlannerConfig,
    PlannerService,
    RunRef,
    SimulateInput,
)
from homelab_fleet.services.profiles import CloneBladeInput, ProfilesService
from homelab_fleet.services.topology import CreateDraftInput, TopologyService, UpsertNodeInput


class _RecordingCommandRunner:
    """In-memory CommandRunner test double capturing every argv + env without spawning host tools."""

    def __init__(self, responses: dict[str, tuple[int, str, str]] | None = None) -> None:
        self.calls: list[tuple[list[str], dict[str, str] | None]] = []
        self._responses = responses or {}

    async def run(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        stdin_bytes: bytes | None = None,
        timeout_s: float = 30.0,
    ) -> tuple[int, str, str]:
        del stdin_bytes, timeout_s
        cmd = list(argv)
        self.calls.append((cmd, dict(env) if env else None))
        key = " ".join(cmd[:2])
        if key in self._responses:
            return self._responses[key]
        if cmd[0] in self._responses:
            return self._responses[cmd[0]]
        return 0, "", ""


def _step(step_id: str, node_id: str, node_kind: Any, operation: Any = "update") -> PlanStep:
    return PlanStep(
        step_id=step_id,
        node_id=node_id,
        node_kind=node_kind,
        driver=str(node_kind),
        operation=operation,
        risk="low",
        summary=f"{operation} {node_id}",
        verification=VerificationSpec(check_kind="driver_observe", target=node_id),
    )


def _mock_client_factory(handler: Any) -> Any:
    transport = httpx.MockTransport(handler)
    return lambda timeout_s, verify_tls: httpx.AsyncClient(transport=transport, timeout=timeout_s)


@pytest.fixture
def secret_cli(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """Run provider stubs in real subprocesses using the test's Python interpreter."""
    scripts: dict[str, str] = {}
    real_spawn = asyncio.create_subprocess_exec

    async def spawn(program: str, *args: str, **kwargs: Any) -> asyncio.subprocess.Process:
        if program in {"bw", "op", "secret-tool"}:
            if program not in scripts:
                raise FileNotFoundError(program)
            return await real_spawn(sys.executable, "-c", scripts[program], *args, **kwargs)
        return await real_spawn(program, *args, **kwargs)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    return scripts


async def test_secret_value_and_resolvers_never_leak_plaintext(
    monkeypatch: pytest.MonkeyPatch, secret_cli: dict[str, str]
) -> None:
    """SecretValue masks str/repr, DictSecretResolver resolves refs, and RuntimeSecretResolver validates inputs."""
    secret = SecretValue("SuperSecretVal99")
    assert str(secret) == "[REDACTED]"
    assert repr(secret) == "[REDACTED]"
    assert secret.reveal() == "SuperSecretVal99"
    with pytest.raises(SecretResolutionError):
        SecretValue("")

    dict_res = DictSecretResolver({("bitwarden", "nas-api"): "key-1", "fallback-ref": "key-2"})
    assert (await dict_res.resolve(SecretRef(provider="bitwarden", ref="nas-api"))).reveal() == "key-1"
    assert (await dict_res.resolve(SecretRef(provider="env", ref="fallback-ref"))).reveal() == "key-2"
    with pytest.raises(SecretResolutionError):
        await dict_res.resolve(SecretRef(provider="env", ref="missing-ref"))

    # RuntimeSecretResolver env + stub secret-tool / bw / op binaries
    monkeypatch.setenv("HOMELAB_TEST_TOKEN", "env-token-value")
    rt_res = RuntimeSecretResolver(timeout_s=5.0)
    assert (await rt_res.resolve(SecretRef(provider="env", ref="HOMELAB_TEST_TOKEN"))).reveal() == "env-token-value"
    with pytest.raises(SecretResolutionError, match="invalid env"):
        await rt_res.resolve(SecretRef(provider="env", ref="bad-name-with-dash"))
    with pytest.raises(SecretResolutionError, match="unset or empty"):
        await rt_res.resolve(SecretRef(provider="env", ref="HOMELAB_DEFINITELY_UNSET_XYZ"))
    with pytest.raises(SecretResolutionError, match="invalid bitwarden"):
        await rt_res.resolve(SecretRef(provider="bitwarden", ref="--inject-flag"))

    secret_cli.update({"secret-tool": "print('keyring-val')", "bw": "print('bw-val')", "op": "print('op-val')"})
    assert (await rt_res.resolve(SecretRef(provider="keyring", ref="pihole-api"))).reveal() == "keyring-val"
    assert (await rt_res.resolve(SecretRef(provider="bitwarden", ref="truenas-key"))).reveal() == "bw-val"
    assert (await rt_res.resolve(SecretRef(provider="onepassword", ref="op://Homelab/UniFi/api"))).reveal() == "op-val"

    # SubprocessCommandRunner executes real argv cleanly and rejects empty argv
    runner = SubprocessCommandRunner()
    rc, out, _err = await runner.run([sys.executable, "-c", "print('ok')"])
    assert rc == 0 and out.strip() == "ok"
    with pytest.raises(DriverError):
        await runner.run([])


async def test_pihole_unifi_caddy_authelia_ipmi_wireguard_and_app_drivers() -> None:
    """Every Phase 2 driver observes, snapshots, applies, and rolls back cleanly over loopback mocks."""
    graph = default_topology()
    nodes = graph.node_map()
    secrets_res = DictSecretResolver(
        {
            "pihole-api-token": "pihole-secret-token",
            "unifi-api-key": "unifi-secret-key",
            "ipmi-admin-pass": "IpmiSuperSecret99",
            "truenas-r1-c1-api-key": "1-" + "A" * 48,
        }
    )

    # 1. Pi-hole driver: observe, snapshot, reconcile A/CNAME records, and rollback
    pihole_hosts = ["192.168.2.99 stale.home.arpa"]
    pihole_cnames: list[str] = []

    def pihole_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/auth":
            return httpx.Response(200, json={"session": {"sid": "sid-123"}})
        if path == "/api/stats/summary":
            return httpx.Response(200, json={"queries": {"total": 4200, "blocked": 910}})
        if path == "/api/config/dns/hosts":
            return httpx.Response(200, json={"config": {"dns": {"hosts": list(pihole_hosts)}}})
        if path == "/api/config/dns/cnameRecords":
            return httpx.Response(200, json={"config": {"dns": {"cnameRecords": list(pihole_cnames)}}})
        if path.startswith("/api/config/dns/hosts/"):
            entry = httpx.URL(str(request.url)).path.split("/api/config/dns/hosts/", 1)[1]
            from urllib.parse import unquote

            decoded = unquote(entry)
            if request.method == "PUT" and decoded not in pihole_hosts:
                pihole_hosts.append(decoded)
            elif request.method == "DELETE" and decoded in pihole_hosts:
                pihole_hosts.remove(decoded)
            return httpx.Response(200, json={"ok": True})
        if path.startswith("/api/config/dns/cnameRecords/"):
            entry = httpx.URL(str(request.url)).path.split("/api/config/dns/cnameRecords/", 1)[1]
            from urllib.parse import unquote

            decoded = unquote(entry)
            if request.method == "PUT" and decoded not in pihole_cnames:
                pihole_cnames.append(decoded)
            elif request.method == "DELETE" and decoded in pihole_cnames:
                pihole_cnames.remove(decoded)
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(404)

    pihole_node = nodes["pihole-1"].model_copy(
        update={
            "config": nodes["pihole-1"].config.model_copy(
                update={"api_secret": SecretRef(provider="bitwarden", ref="pihole-api-token")}
            )
        }
    )
    assert isinstance(pihole_node.config, PiholeDnsConfig)
    pihole_ctx = DriverContext(secrets=secrets_res, http_client_factory=_mock_client_factory(pihole_handler))
    pihole_drv = PiholeDriver()
    pihole_obs = await pihole_drv.observe(pihole_node, graph, pihole_ctx)
    assert pihole_obs.status == "online" and pihole_obs.metrics["queries_total"] == 4200
    pihole_snap = await pihole_drv.snapshot(pihole_node, graph, pihole_ctx)
    assert pihole_snap.payload["hosts"] == ["192.168.2.99 stale.home.arpa"]
    pihole_graph = TopologyGraph(
        racks=graph.racks,
        nodes=[pihole_node if n.id == "pihole-1" else n for n in graph.nodes],
        edges=graph.edges,
    )
    desired_h, _desired_c = desired_dns_records(pihole_node, pihole_graph)
    assert any("vault.home.arpa" in item for item in desired_h)
    step_ph = _step("step-pihole", "pihole-1", "pihole_dns")
    out_ph = await pihole_drv.apply_step(step_ph, pihole_graph, pihole_graph, pihole_ctx)
    # B6: Unmanaged Pi-hole records (not in before_graph U after_graph) MUST be preserved!
    assert out_ph.status == "ok" and "192.168.2.99 stale.home.arpa" in pihole_hosts
    assert any("vault.home.arpa" in entry for entry in pihole_hosts)
    rb_ph = await pihole_drv.rollback_step(step_ph, pihole_snap, pihole_graph, pihole_ctx)
    assert rb_ph.status == "rolled_back" and "192.168.2.99 stale.home.arpa" in pihole_hosts

    # 2. UniFi switch driver: observe, snapshot, PUT port_overrides, and rollback
    sw_overrides: list[dict[str, Any]] = [{"port_idx": 1, "native_vlan": 1}]

    def unifi_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("x-api-key") == "unifi-secret-key"
        if request.method == "GET" and request.url.path.endswith("/stat/device"):
            return httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "_id": "dev-sw-1",
                            "ip": "192.168.2.19",
                            "state": 1,
                            "port_table": [{"up": True, "poe_power": "4.5"}, {"up": False, "poe_power": "0"}],
                            "port_overrides": list(sw_overrides),
                        }
                    ]
                },
            )
        if request.method == "PUT" and request.url.path.endswith("/rest/device/dev-sw-1"):
            sw_overrides[:] = json.loads(request.content)["port_overrides"]
            return httpx.Response(200, json={"meta": {"rc": "ok"}})
        return httpx.Response(404)

    sw_node = nodes["unifi-sw-1"].model_copy(
        update={
            "config": nodes["unifi-sw-1"].config.model_copy(
                update={
                    "controller_flavor": "unifi_os",
                    "api_secret": SecretRef(provider="bitwarden", ref="unifi-api-key"),
                }
            )
        }
    )
    assert isinstance(sw_node.config, UniFiSwitchConfig)
    sw_graph = TopologyGraph(
        racks=graph.racks,
        nodes=[sw_node if n.id == "unifi-sw-1" else n for n in graph.nodes],
        edges=graph.edges,
    )
    unifi_ctx = DriverContext(secrets=secrets_res, http_client_factory=_mock_client_factory(unifi_handler))
    unifi_drv = UniFiSwitchDriver()
    sw_obs = await unifi_drv.observe(sw_node, sw_graph, unifi_ctx)
    assert sw_obs.status == "online" and sw_obs.metrics["ports_up"] == 1 and sw_obs.metrics["poe_watts"] == 4.5
    sw_snap = await unifi_drv.snapshot(sw_node, sw_graph, unifi_ctx)
    assert len(desired_port_overrides(sw_node, sw_graph)) >= 5
    step_sw = _step("step-sw", "unifi-sw-1", "unifi_switch")
    assert (await unifi_drv.apply_step(step_sw, sw_graph, sw_graph, unifi_ctx)).status == "ok"
    assert len(sw_overrides) >= 5
    assert (await unifi_drv.rollback_step(step_sw, sw_snap, sw_graph, unifi_ctx)).status == "rolled_back"
    assert sw_overrides == [{"port_idx": 1, "native_vlan": 1}]

    # 2b. UniFi controller_flavor='none' (observe-only) & 'standalone' (cookie login /api/s/{site}/...)
    none_sw = nodes["unifi-sw-1"]
    assert isinstance(none_sw.config, UniFiSwitchConfig) and none_sw.config.controller_flavor == "none"

    def _fail_if_called(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"controller_flavor='none' must not perform HTTP call: {request.url}")

    none_ctx = DriverContext(secrets=secrets_res, http_client_factory=_mock_client_factory(_fail_if_called))
    none_obs = await unifi_drv.observe(none_sw, graph, none_ctx)
    assert none_obs.status == "unknown" and "observe-only" in none_obs.detail
    none_snap = await unifi_drv.snapshot(none_sw, graph, none_ctx)
    assert (await unifi_drv.apply_step(step_sw, graph, graph, none_ctx)).status == "skipped"
    assert (await unifi_drv.rollback_step(step_sw, none_snap, graph, none_ctx)).status == "skipped"

    standalone_logged_in = False
    standalone_logouts = 0
    standalone_overrides: list[dict[str, Any]] = []

    def standalone_handler(request: httpx.Request) -> httpx.Response:
        nonlocal standalone_logged_in, standalone_logouts
        if request.method == "POST" and request.url.path == "/api/login":
            body = json.loads(request.content)
            assert body == {"username": "admin", "password": "pw-standalone"}
            standalone_logged_in = True
            return httpx.Response(200, json={"meta": {"rc": "ok"}}, headers={"X-Csrf-Token": "csrf-tok"})
        if request.method == "POST" and request.url.path == "/api/logout":
            standalone_logouts += 1
            return httpx.Response(200, json={"meta": {"rc": "ok"}})
        if request.method == "GET" and request.url.path == "/api/s/default/stat/device":
            assert standalone_logged_in and request.headers.get("x-csrf-token") == "csrf-tok"
            return httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "_id": "dev-sa-1",
                            "ip": "192.168.2.19",
                            "state": 1,
                            "port_table": [{"up": True, "poe_power": "2.0"}],
                            "port_overrides": [],
                        }
                    ]
                },
            )
        if request.method == "PUT" and request.url.path == "/api/s/default/rest/device/dev-sa-1":
            assert request.headers.get("x-csrf-token") == "csrf-tok"
            standalone_overrides[:] = json.loads(request.content)["port_overrides"]
            return httpx.Response(200, json={"meta": {"rc": "ok"}})
        return httpx.Response(404)

    sa_secrets = DictSecretResolver({"unifi-sa-creds": "admin:pw-standalone"})
    sa_sw = nodes["unifi-sw-1"].model_copy(
        update={
            "config": nodes["unifi-sw-1"].config.model_copy(
                update={
                    "controller_flavor": "standalone",
                    "standalone_auth_mode": "cookie_login",
                    "api_secret": SecretRef(provider="bitwarden", ref="unifi-sa-creds"),
                }
            )
        }
    )
    sa_graph = TopologyGraph(
        racks=graph.racks, nodes=[sa_sw if n.id == "unifi-sw-1" else n for n in graph.nodes], edges=graph.edges
    )
    sa_ctx = DriverContext(secrets=sa_secrets, http_client_factory=_mock_client_factory(standalone_handler))
    sa_obs = await unifi_drv.observe(sa_sw, sa_graph, sa_ctx)
    assert sa_obs.status == "online" and sa_obs.metrics["poe_watts"] == 2.0
    assert (await unifi_drv.snapshot(sa_sw, sa_graph, sa_ctx)).payload["device_id"] == "dev-sa-1"
    assert (await unifi_drv.apply_step(step_sw, sa_graph, sa_graph, sa_ctx)).status == "ok"
    assert len(standalone_overrides) >= 5
    # R5: Every cookie_login operation cleanly calls /api/logout
    assert standalone_logouts == 3

    # R1: Flavor transitions (metadata-only vs port change error vs unifi_os -> none skip)
    meta_out = await unifi_drv.apply_step(step_sw, graph, sw_graph, none_ctx)
    assert meta_out.status == "ok" and meta_out.changes == ["controller:metadata_only"]
    from homelab_fleet.domain.planner import FieldChange
    from homelab_fleet.domain.topology import EthernetEdgeData

    meta_step = step_sw.model_copy(
        update={"changes": [FieldChange(field="config.controller_flavor", before="unifi_os", after="standalone")]}
    )
    assert (await unifi_drv.rollback_step(meta_step, sw_snap, sw_graph, none_ctx)).changes == [
        "controller:metadata_only"
    ]
    sw_port_changed_edges = [
        e.model_copy(update={"data": e.data.model_copy(update={"vlan_id": 10})})
        if e.id == "eth-sw-workstation" and isinstance(e.data, EthernetEdgeData)
        else e
        for e in sw_graph.edges
    ]
    sw_changed_graph = sw_graph.model_copy(update={"edges": sw_port_changed_edges})
    with pytest.raises(DriverError, match="commit controller switchover first"):
        await unifi_drv.apply_step(step_sw, graph, sw_changed_graph, unifi_ctx)
    with pytest.raises(DriverError, match="commit controller switchover first"):
        await unifi_drv.apply_step(step_sw, sa_graph, sw_changed_graph, unifi_ctx)
    assert (await unifi_drv.apply_step(step_sw, sw_graph, graph, none_ctx)).status == "skipped"

    # 3. Caddy + Authelia drivers: verify vault.home.arpa bypass & forward_auth + live /load rollback
    from homelab_fleet.domain.topology import HttpUpstreamEdgeData

    caddy_node = nodes["caddy-1"]
    authelia_node = nodes["authelia-1"]
    assert isinstance(caddy_node.config, CaddyProxyConfig) and isinstance(authelia_node.config, AutheliaAuthConfig)
    caddy_test_graph = TopologyGraph(
        racks=graph.racks,
        nodes=graph.nodes,
        edges=[
            *graph.edges,
            TopologyEdge(
                id="http-pihole-ui",
                source_node="caddy-1",
                source_socket="upstreams",
                target_node="pihole-1",
                target_socket="http-in",
                data=HttpUpstreamEdgeData(hostname="dns.home.arpa", upstream_port=8080, auth_required=True),
            ),
        ],
    )
    caddy_doc: dict[str, Any] = render_caddy_config(caddy_node, caddy_test_graph)
    routes: list[dict[str, Any]] = caddy_doc["apps"]["http"]["servers"]["homelab_fleet_https"]["routes"]
    vault_route = next(r for r in routes if "vault.home.arpa" in r["match"][0]["host"])
    dns_route = next(r for r in routes if "dns.home.arpa" in r["match"][0]["host"])
    # explicit Vaultwarden native-client bypass: strip identity headers + reverse_proxy
    assert [h["handler"] for h in vault_route["handle"]] == ["headers", "reverse_proxy"]
    assert [h["handler"] for h in dns_route["handle"]] == ["headers", "subroute", "reverse_proxy"]

    authelia_yaml = render_authelia_access_control(authelia_node, graph)
    assert "vault.home.arpa" in authelia_yaml and "policy: bypass" in authelia_yaml

    live_caddy_cfg: dict[str, Any] = {"admin": {"listen": "0.0.0.0:2019"}}

    def caddy_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/config/" and request.method == "GET":
            return httpx.Response(200, json=live_caddy_cfg, headers={"Etag": '"/config/ 1"'})
        if request.url.path == "/config/" and request.method == "POST":
            live_caddy_cfg.clear()
            live_caddy_cfg.update(json.loads(request.content))
            return httpx.Response(200)
        if request.url.path == "/api/health":
            return httpx.Response(200, json={"status": "OK"})
        return httpx.Response(404)

    caddy_ctx = DriverContext(secrets=secrets_res, http_client_factory=_mock_client_factory(caddy_handler))
    caddy_drv = CaddyDriver()
    assert (await caddy_drv.observe(caddy_node, graph, caddy_ctx)).status == "online"
    caddy_snap = await caddy_drv.snapshot(caddy_node, graph, caddy_ctx)
    step_caddy = _step("step-caddy", "caddy-1", "caddy_proxy")
    assert (await caddy_drv.apply_step(step_caddy, graph, graph, caddy_ctx)).status == "ok"
    assert "homelab_fleet_https" in live_caddy_cfg["apps"]["http"]["servers"]
    assert live_caddy_cfg["admin"] == {"listen": "0.0.0.0:2019"}
    assert (await caddy_drv.rollback_step(step_caddy, caddy_snap, graph, caddy_ctx)).status == "rolled_back"
    assert live_caddy_cfg == {"admin": {"listen": "0.0.0.0:2019"}, "apps": {"http": {"servers": {}}}}

    auth_drv = AutheliaDriver()
    assert (await auth_drv.observe(authelia_node, graph, caddy_ctx)).status == "online"
    auth_snap = await auth_drv.snapshot(authelia_node, graph, caddy_ctx)
    step_auth = _step("step-auth", "authelia-1", "authelia_auth")
    assert (await auth_drv.apply_step(step_auth, graph, graph, caddy_ctx)).status == "ok"
    assert (await auth_drv.rollback_step(step_auth, auth_snap, graph, caddy_ctx)).status == "rolled_back"

    # 4. IPMI (env-only -E password, never on argv!) + Redfish HTTPS driver
    bmc_node = nodes["truenas-r1-c1-ipmi"].model_copy(
        update={
            "config": nodes["truenas-r1-c1-ipmi"].config.model_copy(
                update={"bmc_secret": SecretRef(provider="bitwarden", ref="ipmi-admin-pass")}
            )
        }
    )
    assert isinstance(bmc_node.config, IpmiBmcConfig)
    cmd_runner = _RecordingCommandRunner({"ipmitool": (0, "Chassis Power is on\n", "")})
    ipmi_ctx = DriverContext(secrets=secrets_res, cmd=cmd_runner)
    ipmi_drv = IpmiBmcDriver()
    ipmi_obs = await ipmi_drv.observe(bmc_node, graph, ipmi_ctx)
    assert ipmi_obs.status == "online" and ipmi_obs.metrics["power_state"] == "On"
    # Verify password was passed strictly via IPMITOOL_PASSWORD env var, NEVER on argv!
    assert "IpmiSuperSecret99" not in " ".join(cmd_runner.calls[0][0])
    assert cmd_runner.calls[0][1] == {"IPMITOOL_PASSWORD": "IpmiSuperSecret99"}
    ipmi_snap = await ipmi_drv.snapshot(bmc_node, graph, ipmi_ctx)
    bmc_graph = TopologyGraph(
        racks=graph.racks,
        nodes=[bmc_node if n.id == bmc_node.id else n for n in graph.nodes],
        edges=graph.edges,
    )
    step_bmc = _step("step-bmc", bmc_node.id, "ipmi_bmc")
    assert (await ipmi_drv.apply_step(step_bmc, bmc_graph, bmc_graph, ipmi_ctx)).status == "ok"
    assert (await ipmi_drv.rollback_step(step_bmc, ipmi_snap, bmc_graph, ipmi_ctx)).status == "rolled_back"

    redfish_patches: list[dict[str, Any]] = []

    def redfish_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/redfish/v1/Systems/1":
            return httpx.Response(200, json={"PowerState": "On"})
        if request.url.path == "/redfish/v1/Chassis/1/Thermal":
            return httpx.Response(200, json={"Temperatures": [{"ReadingCelsius": 42.5}, {"ReadingCelsius": 51.0}]})
        if request.url.path == "/redfish/v1/Chassis/1/Power":
            return httpx.Response(200, json={"PowerControl": [{"PowerConsumedWatts": 88.2}]})
        if request.method == "PATCH":
            redfish_patches.append(json.loads(request.content))
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(404)

    rf_node = bmc_node.model_copy(update={"config": bmc_node.config.model_copy(update={"protocol": "redfish"})})
    rf_ctx = DriverContext(secrets=secrets_res, http_client_factory=_mock_client_factory(redfish_handler))
    rf_obs = await ipmi_drv.observe(rf_node, graph, rf_ctx)
    assert rf_obs.status == "online" and rf_obs.metrics["max_temp_c"] == 51.0 and rf_obs.metrics["power_watts"] == 88.2
    rf_graph = TopologyGraph(
        racks=graph.racks,
        nodes=[rf_node if n.id == rf_node.id else n for n in graph.nodes],
        edges=graph.edges,
    )
    assert (await ipmi_drv.apply_step(step_bmc, rf_graph, rf_graph, rf_ctx)).status == "ok"
    assert len(redfish_patches) == 1

    # 5. WireGuard driver: strips interface private key from `wg show dump`, syncs peers, rolls back
    wg_priv = "yAnz5Rg+l3xK9mN2pQ8rS4tU6vW0xY1zA2bC3dE4fG0="
    peer_pub = "zBoz6Sh+m4yL0nO3qR9sT5uV7wX1yZ2aB3cD4eF5gH1="
    dump_out = (
        f"{wg_priv}\t{peer_pub}\t51820\toff\n{peer_pub}\t(none)\t1.2.3.4:51820\t10.8.0.2/32\t1700000\t1024\t2048\t25\n"
    )
    wg_runner = _RecordingCommandRunner({"wg show": (0, dump_out, ""), "wg set": (0, "", "")})
    wg_ctx = DriverContext(cmd=wg_runner, enrolled_wg_pubkeys={"workstation-1": peer_pub})
    wg_node = nodes["wireguard-1"]
    assert isinstance(wg_node.config, WireGuardVpnConfig)
    wg_drv = WireGuardDriver()
    wg_obs = await wg_drv.observe(wg_node, graph, wg_ctx)
    assert wg_obs.status == "online" and wg_obs.metrics["peers"] == 1
    assert wg_priv not in wg_obs.model_dump_json()
    wg_snap = await wg_drv.snapshot(wg_node, graph, wg_ctx)
    assert wg_priv not in wg_snap.model_dump_json()
    wg_edge = TopologyEdge(
        id="wg-pc",
        source_node="wireguard-1",
        source_socket="peers",
        target_node="workstation-1",
        target_socket="wg-client",
        data=WireGuardPeerEdgeData(allowed_ips=["10.8.0.2/32"], keepalive_s=25),
    )
    wg_graph = TopologyGraph(racks=graph.racks, nodes=graph.nodes, edges=[*graph.edges, wg_edge])
    step_wg = _step("step-wg", "wireguard-1", "wireguard_vpn")
    assert (await wg_drv.apply_step(step_wg, graph, wg_graph, wg_ctx)).status == "ok"
    assert (await wg_drv.rollback_step(step_wg, wg_snap, graph, wg_ctx)).status == "rolled_back"

    # 6. AppService driver: HTTP probe + local systemd/compose toggle + rollback (B4 local-host guard)
    app_runner = _RecordingCommandRunner()
    app_ctx = DriverContext(
        cmd=app_runner,
        http_client_factory=_mock_client_factory(lambda _req: httpx.Response(200, text="ok")),
        local_host_node_id="workstation-1",
        observed_hostname="workstation-1.home.arpa",
        user_bus_available=True,
    )
    st_orig = nodes["sillytavern-app"]
    assert isinstance(st_orig.config, AppServiceConfig)
    st_node = st_orig.model_copy(
        update={
            "config": st_orig.config.model_copy(
                update={
                    "host_node_id": "workstation-1",
                    "runtime": "systemd",
                    "service_contract_id": None,
                    "lifecycle_policy": "desired_state",
                    "compose_service": None,
                }
            ),
            "overrides": {"systemd_unit": "sillytavern.service"},
        }
    )
    assert isinstance(st_node.config, AppServiceConfig)
    app_drv = AppServiceDriver()
    assert (await app_drv.observe(st_node, graph, app_ctx)).status == "online"
    app_snap = await app_drv.snapshot(st_node, graph, app_ctx)
    st_edges = [
        e.model_copy(update={"source_node": "workstation-1"}) if e.id == "host-brain-sillytavern" else e
        for e in graph.edges
    ]
    st_graph = TopologyGraph(
        racks=graph.racks,
        nodes=[st_node if n.id == st_node.id else n for n in graph.nodes],
        edges=st_edges,
    )
    stopped_st = st_node.model_copy(update={"config": st_node.config.model_copy(update={"enabled": False})})
    stopped_graph = TopologyGraph(
        racks=graph.racks,
        nodes=[stopped_st if n.id == st_node.id else n for n in graph.nodes],
        edges=st_edges,
    )
    step_app = _step("step-st", st_node.id, "app_service", "stop")
    assert (await app_drv.apply_step(step_app, st_graph, stopped_graph, app_ctx)).changes == [
        "systemctl:stop:sillytavern.service"
    ]
    assert (await app_drv.rollback_step(step_app, app_snap, st_graph, app_ctx)).changes == [
        "systemctl:start:sillytavern.service"
    ]
    # Also verify docker compose runtime path on matching local host (and refusal when host != local_host_node_id)
    bw_orig = nodes["bitwarden-app"]
    assert isinstance(bw_orig.config, AppServiceConfig)
    bw_node = bw_orig.model_copy(
        update={
            "config": bw_orig.config.model_copy(update={"runtime": "docker", "enabled": False}),
            "overrides": {"compose_file": "/srv/brain/compose.yml", "compose_service": "vaultwarden"},
        }
    )
    bw_graph = TopologyGraph(
        racks=graph.racks,
        nodes=[bw_node if n.id == bw_node.id else n for n in graph.nodes],
        edges=graph.edges,
    )
    step_bw = _step("step-bw", bw_node.id, "app_service", "stop")
    with pytest.raises(DriverError, match="remote host"):
        await app_drv.apply_step(step_bw, graph, bw_graph, app_ctx)
    brain_local_ctx = DriverContext(cmd=app_runner, local_host_node_id="brain-1", observed_hostname="brain-1")
    assert (await app_drv.apply_step(step_bw, graph, bw_graph, brain_local_ctx)).changes == ["compose:stop:vaultwarden"]


async def test_truenas_websocket_jsonrpc_driver_observe_apply_and_rollback() -> None:
    """TrueNasDriver speaks real JSON-RPC 2.0 over local loopback WebSocket (no SSH/apt)."""
    assert truenas_ws_url("https://192.168.2.4") == "wss://192.168.2.4/api/current"
    net_state = {"hostname": "truenas-r1-c1", "ipv4gateway": "192.168.2.1", "nameserver1": "192.168.2.3"}
    expected_key = "1-" + "B" * 48

    async def mock_truenas(ws: Any) -> None:
        authed = False
        async for raw in ws:
            req = json.loads(raw)
            call_id = req["id"]
            method = req["method"]
            params = req.get("params", [])
            if method == "auth.login_with_api_key":
                authed = params == [expected_key]
                await ws.send(json.dumps({"jsonrpc": "2.0", "id": call_id, "result": authed}))
            elif not authed:
                await ws.send(json.dumps({"jsonrpc": "2.0", "id": call_id, "error": {"message": "Not authenticated"}}))
            elif method == "system.info":
                await ws.send(
                    json.dumps({"jsonrpc": "2.0", "id": call_id, "result": {"version": "TrueNAS-SCALE-25.04"}})
                )
            elif method == "pool.query":
                await ws.send(
                    json.dumps({"jsonrpc": "2.0", "id": call_id, "result": [{"name": "tank", "status": "ONLINE"}]})
                )
            elif method == "vm.query":
                await ws.send(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": call_id,
                            "result": [{"name": "worker-1", "status": {"state": "RUNNING"}}],
                        }
                    )
                )
            elif method == "network.configuration.config":
                await ws.send(json.dumps({"jsonrpc": "2.0", "id": call_id, "result": dict(net_state)}))
            elif method == "network.configuration.update":
                net_state.update(params[0])
                await ws.send(json.dumps({"jsonrpc": "2.0", "id": call_id, "result": dict(net_state)}))

    async with websockets.serve(mock_truenas, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        graph = default_topology()
        blade = graph.node_map()["truenas-r1-c1"]
        assert isinstance(blade.config, TrueNasBladeConfig)
        local_blade = blade.model_copy(
            update={
                "config": blade.config.model_copy(
                    update={
                        "api_url": f"http://127.0.0.1:{port}",
                        "api_secret": SecretRef(provider="bitwarden", ref="tn-key"),
                    }
                )
            }
        )
        local_graph = TopologyGraph(
            racks=graph.racks,
            nodes=[local_blade if n.id == blade.id else n for n in graph.nodes],
            edges=graph.edges,
        )
        ctx = DriverContext(secrets=DictSecretResolver({"tn-key": expected_key}))
        drv = TrueNasDriver()
        obs = await drv.observe(local_blade, local_graph, ctx)
        assert obs.status == "online" and obs.metrics["pools_online"] == 1 and obs.metrics["vms_running"] == 1
        snap = await drv.snapshot(local_blade, local_graph, ctx)
        step = _step("step-tn", blade.id, "truenas_blade")
        updated_blade = local_blade.model_copy(
            update={
                "config": local_blade.config.model_copy(update={"hostname": "truenas-custom", "custom_hostname": True})
            }
        )
        updated_graph = TopologyGraph(
            racks=graph.racks,
            nodes=[updated_blade if n.id == blade.id else n for n in graph.nodes],
            edges=graph.edges,
        )
        out = await drv.apply_step(step, local_graph, updated_graph, ctx)
        assert out.status == "ok" and net_state["hostname"] == "truenas-custom"
        rb = await drv.rollback_step(step, snap, local_graph, ctx)
        assert rb.status == "rolled_back" and net_state["hostname"] == "truenas-r1-c1"

        # Rejected API key returns offline observation cleanly without leaking secret
        bad_ctx = DriverContext(secrets=DictSecretResolver({"tn-key": "1-" + "Z" * 48}))
        bad_obs = await drv.observe(local_blade, local_graph, bad_ctx)
        assert bad_obs.status == "offline" and "ZZZZ" not in bad_obs.detail


async def test_truenas_unauthenticated_ui_reachability_fallback() -> None:
    """When api_secret is unavailable, TrueNasDriver probes the Web UI instead of falsely reporting offline."""
    import ssl

    graph = default_topology()
    blade = graph.node_map()["truenas-r1-c1"]
    assert isinstance(blade.config, TrueNasBladeConfig)
    drv = TrueNasDriver()

    # 1. Reachable TrueNAS UI (HTTP 302 -> /ui/) with unresolvable vs unconfigured secret reports online + latency_ms
    ok_ctx = DriverContext(
        secrets=DictSecretResolver({}),
        http_client_factory=_mock_client_factory(lambda _r: httpx.Response(302, headers={"Location": "/ui/"})),
    )
    ok_obs = await drv.observe(blade, graph, ok_ctx)
    assert ok_obs.status == "online"
    assert "API token unavailable" in ok_obs.detail
    assert ok_obs.listening_ports == [443]
    assert isinstance(ok_obs.metrics.get("latency_ms"), float)

    nosec_blade = blade.model_copy(update={"config": blade.config.model_copy(update={"api_secret": None})})
    nosec_obs = await drv.observe(nosec_blade, graph, ok_ctx)
    assert nosec_obs.status == "online"
    assert "API token not configured" in nosec_obs.detail

    # 2. LAN self-signed certificate falls back strictly for zero-secret UI probe on private LAN hosts
    verify_calls: list[bool] = []

    def _self_signed_factory(timeout_s: float, verify_tls: bool) -> httpx.AsyncClient:
        verify_calls.append(verify_tls)

        def _handler(req: httpx.Request) -> httpx.Response:
            assert "authorization" not in {k.lower() for k in req.headers}
            if verify_tls:
                err = httpx.ConnectError("certificate verify failed")
                err.__cause__ = ssl.SSLCertVerificationError(1, "self-signed certificate")
                raise err
            return httpx.Response(302, headers={"Location": "https://192.168.2.4/ui/"})

        return httpx.AsyncClient(transport=httpx.MockTransport(_handler), timeout=timeout_s, follow_redirects=False)

    lan_ssl_ctx = DriverContext(secrets=DictSecretResolver({}), http_client_factory=_self_signed_factory)
    lan_obs = await drv.observe(blade, graph, lan_ssl_ctx)
    assert lan_obs.status == "online"
    assert "self-signed TLS" in lan_obs.detail
    assert verify_calls == [True, False]

    # 3. Public, IPv4-mapped public IPv6, unspecified, and single-label numeric hosts NEVER bypass TLS verification
    for public_url in (
        "https://nas.example.com",
        "https://[::ffff:8.8.8.8]",
        "https://0.0.0.0",
        "https://134744072",
        "https://0x08080808",
    ):
        pub_calls: list[bool] = []

        def _pub_ssl_factory(timeout_s: float, verify_tls: bool, calls: list[bool] = pub_calls) -> httpx.AsyncClient:
            calls.append(verify_tls)

            def _handler(_req: httpx.Request) -> httpx.Response:
                err = httpx.ConnectError("certificate verify failed")
                err.__cause__ = ssl.SSLCertVerificationError(1, "bad cert")
                raise err

            return httpx.AsyncClient(transport=httpx.MockTransport(_handler), timeout=timeout_s, follow_redirects=False)

        pub_blade = blade.model_copy(update={"config": blade.config.model_copy(update={"api_url": public_url})})
        pub_ctx = DriverContext(secrets=DictSecretResolver({}), http_client_factory=_pub_ssl_factory)
        pub_obs = await drv.observe(pub_blade, graph, pub_ctx)
        assert pub_obs.status == "offline"
        assert pub_calls == [True]

    # 4. Unreachable TrueNAS UI and non-verification TLS errors (SSLEOFError) stay offline without verify_tls=False
    for err_factory in (
        lambda: httpx.ConnectError("refused"),
        lambda: httpx.ConnectError("eof", request=None),
    ):
        down_calls: list[bool] = []

        def _err_factory(
            timeout_s: float, verify_tls: bool, calls: list[bool] = down_calls, make_err: Any = err_factory
        ) -> httpx.AsyncClient:
            calls.append(verify_tls)

            def _raise(_r: httpx.Request) -> httpx.Response:
                exc = make_err()
                if "eof" in str(exc):
                    exc.__cause__ = ssl.SSLEOFError("unexpected eof")
                raise exc

            return httpx.AsyncClient(transport=httpx.MockTransport(_raise), timeout=timeout_s, follow_redirects=False)

        down_ctx = DriverContext(secrets=DictSecretResolver({}), http_client_factory=_err_factory)
        down_obs = await drv.observe(blade, graph, down_ctx)
        assert down_obs.status == "offline"
        assert down_calls == [True]


class _StubLiveDriver:
    """Controllable in-memory driver for exercising PlannerService live execution & dead-man rollback."""

    def __init__(self, kinds: tuple[Any, ...], *, fail_on_node: str | None = None) -> None:
        self.node_kinds = kinds
        self.supports_apply = True
        self.fail_on_node = fail_on_node
        self.applied: list[str] = []
        self.rolled_back: list[str] = []

    async def observe(self, node: FleetNode, _graph: TopologyGraph, _ctx: DriverContext) -> Any:
        from homelab_fleet.drivers.base import NodeObservation

        return NodeObservation(node_id=node.id, status="online", observed_at=1.0, detail="stub online")

    async def snapshot(self, node: FleetNode, _graph: TopologyGraph, _ctx: DriverContext) -> ApplySnapshot:
        return ApplySnapshot(node_id=node.id, driver_kind=node.kind, payload={"marker": node.id})

    async def apply_step(
        self,
        step: PlanStep,
        _before_graph: TopologyGraph,
        _after_graph: TopologyGraph,
        _ctx: DriverContext,
    ) -> StepOutcome:
        if self.fail_on_node and step.node_id == self.fail_on_node:
            raise DriverError(f"injected failure on {step.node_id}")
        self.applied.append(step.node_id)
        return StepOutcome(step_id=step.step_id, node_id=step.node_id, status="ok", detail="stub applied")

    async def rollback_step(
        self,
        step: PlanStep,
        snapshot: ApplySnapshot,
        _before_graph: TopologyGraph,
        _ctx: DriverContext,
    ) -> StepOutcome:
        self.rolled_back.append(snapshot.node_id)
        return StepOutcome(
            step_id=step.step_id, node_id=snapshot.node_id, status="rolled_back", detail="stub rolled back"
        )


async def test_live_apply_mid_run_rollback_and_dead_man_watchdog_confirm_or_auto_rollback(tmp_path: Path) -> None:
    """PlannerService live_driver_apply rolls back on failure, arms dead-man timer, and confirms or auto-reverts."""
    stub_app = _StubLiveDriver(("app_service",))
    stub_crit = _StubLiveDriver(("caddy_proxy", "pihole_dns", "linux_host", "truenas_blade"))
    registry = LiveDriverRegistry((stub_app, stub_crit))
    rt = build_runtime(DataPaths(tmp_path / "live-exec"), driver_registry=registry)
    await rt.start()
    try:
        topo = rt.services["topology"]
        planner = rt.services["planner"]
        inv = rt.services["inventory"]
        dash = rt.services["dashboard"]
        assert isinstance(topo, TopologyService)
        assert isinstance(planner, PlannerService)
        assert isinstance(inv, InventoryService)
        assert isinstance(dash, DashboardService)

        # 0. Opt-in live fleet probe flips Dashboard cards to observed online
        probed = await inv.probe_fleet(NoInput())
        assert "truenas-r1-c1" in probed.node_observations
        tn_card = next(c for c in dash.state.cards if c.node_id == "truenas-r1-c1")
        assert tn_card.status == "online" and tn_card.status_source == "observed"

        # Enable live_driver_apply with short 1s dead-man grace for fast deterministic test
        await planner.update_config(
            PlannerConfig(approval_ttl_s=900, execution_mode="live_driver_apply", dead_man_grace_s=1)
        )

        # 1. Low-risk live apply executes driver and commits immediately
        await topo.create_draft(CreateDraftInput(draft_id="live-stop-st", title="Stop ST"))
        st = topo.committed.node_map()["sillytavern-app"]
        assert isinstance(st.config, AppServiceConfig)
        await topo.upsert_node(
            UpsertNodeInput(
                draft_id="live-stop-st",
                node=st.model_copy(update={"config": st.config.model_copy(update={"enabled": False})}),
            )
        )
        p1 = await planner.simulate(SimulateInput(draft_id="live-stop-st"))
        r1 = await planner.apply(ApplyPlanInput(draft_id="live-stop-st", expected_topology_hash=p1.topology_hash))
        assert r1.execution_mode == "live_driver_apply" and r1.status == "completed" and r1.run_id is not None
        assert stub_app.applied == ["sillytavern-app"]
        assert topo.committed.revision == 2

        # 2. Mid-run driver failure rolls back prior step and leaves committed revision unchanged
        stub_crit.fail_on_node = "pihole-1"
        await topo.create_draft(CreateDraftInput(draft_id="live-fail-rb", title="Fail mid-run"))
        forge_app = topo.committed.node_map()["forge-dashboard-app"]
        assert isinstance(forge_app.config, AppServiceConfig)
        ph = topo.committed.node_map()["pihole-1"]
        assert isinstance(ph.config, PiholeDnsConfig)
        await topo.upsert_node(
            UpsertNodeInput(
                draft_id="live-fail-rb",
                node=forge_app.model_copy(update={"config": forge_app.config.model_copy(update={"enabled": False})}),
            )
        )
        await topo.upsert_node(
            UpsertNodeInput(
                draft_id="live-fail-rb",
                node=ph.model_copy(update={"config": ph.config.model_copy(update={"web_port": 8088})}),
            )
        )
        p_fail = await planner.simulate(SimulateInput(draft_id="live-fail-rb"))
        apr_fail = await planner.mint_approval(
            MintApprovalInput(draft_id="live-fail-rb", expected_topology_hash=p_fail.topology_hash)
        )
        with pytest.raises(ActionError) as fail_err:
            await planner.apply(
                ApplyPlanInput(
                    draft_id="live-fail-rb",
                    expected_topology_hash=p_fail.topology_hash,
                    approval_token=apr_fail.approval_token,
                )
            )
        assert fail_err.value.status == 502
        assert topo.committed.revision == 2  # NOT committed on failure!
        assert planner.state.recent_runs[-1].status == "rolled_back"
        stub_crit.fail_on_node = None

        # 3. control_plane_critical live apply arms dead-man timer -> auto-rollback when unconfirmed!
        p_dm = await planner.simulate(SimulateInput(draft_id="live-fail-rb"))
        apr_dm = await planner.mint_approval(
            MintApprovalInput(draft_id="live-fail-rb", expected_topology_hash=p_dm.topology_hash)
        )
        stub_crit.rolled_back.clear()
        res_armed = await planner.apply(
            ApplyPlanInput(
                draft_id="live-fail-rb",
                expected_topology_hash=p_dm.topology_hash,
                approval_token=apr_dm.approval_token,
            )
        )
        assert res_armed.status == "awaiting_dead_man_confirm" and res_armed.run_id is not None
        assert res_armed.dead_man_deadline is not None
        assert topo.committed.revision == 2

        # MCP is blocked from calling interactive_only confirm-run / rollback-run
        mcp = FleetMcpServer(rt, tier="full_operator", actor="agent")
        with pytest.raises(ActionError) as mcp_err:
            await mcp.call_tool("planner__confirm_run", {"run_id": res_armed.run_id})
        assert mcp_err.value.status == 403

        # Wait past 1s dead-man grace -> watchdog automatically rolls back pihole-1!
        await asyncio.sleep(1.3)
        assert planner.state.active_run is None
        assert planner.state.recent_runs[-1].status == "rolled_back"
        assert "pihole-1" in stub_crit.rolled_back
        assert topo.committed.revision == 2

        # 4. Replaying the burned approval token from step 3 is strictly rejected (403); fresh token succeeds & commits!
        await planner.update_config(
            PlannerConfig(approval_ttl_s=900, execution_mode="live_driver_apply", dead_man_grace_s=30)
        )
        with pytest.raises(ActionError) as replay_err:
            await planner.apply(
                ApplyPlanInput(
                    draft_id="live-fail-rb",
                    expected_topology_hash=p_dm.topology_hash,
                    approval_token=apr_dm.approval_token,
                )
            )
        assert replay_err.value.status == 403

        apr_dm2 = await planner.mint_approval(
            MintApprovalInput(draft_id="live-fail-rb", expected_topology_hash=p_dm.topology_hash)
        )
        res_armed2 = await planner.apply(
            ApplyPlanInput(
                draft_id="live-fail-rb",
                expected_topology_hash=p_dm.topology_hash,
                approval_token=apr_dm2.approval_token,
            )
        )
        assert res_armed2.status == "awaiting_dead_man_confirm" and res_armed2.run_id is not None
        # Starting a second apply while a dead-man run is armed fails with 409
        with pytest.raises(ActionError) as busy_err:
            await planner.apply(ApplyPlanInput(draft_id="live-fail-rb", expected_topology_hash=p_dm.topology_hash))
        assert busy_err.value.status == 409
        with pytest.raises(ActionError) as bad_confirm:
            await planner.confirm_run(RunRef(run_id="run-doesnotexist"))
        assert bad_confirm.value.status == 404
        with pytest.raises(ActionError) as bad_rb:
            await planner.rollback_run(RunRef(run_id="run-doesnotexist"))
        assert bad_rb.value.status == 404

        confirmed = await planner.confirm_run(RunRef(run_id=res_armed2.run_id))
        assert confirmed.status == "completed" and confirmed.new_revision == 3
        assert topo.committed.revision == 3

        # 5. Manual rollback_run disarms timer and rolls back immediately
        await topo.create_draft(CreateDraftInput(draft_id="manual-rb", title="Manual rollback"))
        ph2 = topo.committed.node_map()["pihole-1"]
        assert isinstance(ph2.config, PiholeDnsConfig)
        await topo.upsert_node(
            UpsertNodeInput(
                draft_id="manual-rb",
                node=ph2.model_copy(update={"config": ph2.config.model_copy(update={"web_port": 8081})}),
            )
        )
        p_man = await planner.simulate(SimulateInput(draft_id="manual-rb"))
        apr_man = await planner.mint_approval(
            MintApprovalInput(draft_id="manual-rb", expected_topology_hash=p_man.topology_hash)
        )
        armed3 = await planner.apply(
            ApplyPlanInput(
                draft_id="manual-rb",
                expected_topology_hash=p_man.topology_hash,
                approval_token=apr_man.approval_token,
            )
        )
        assert armed3.run_id is not None
        stub_crit.rolled_back.clear()
        rolled = await planner.rollback_run(RunRef(run_id=armed3.run_id))
        assert rolled.status == "rolled_back" and "pihole-1" in stub_crit.rolled_back
        assert topo.committed.revision == 3
    finally:
        await rt.stop()


async def test_truenas_blade_cloning_and_driver_edge_schema_catalog(tmp_path: Path) -> None:
    """Real blade cloning copies source ZFS/mixins/hardware into planned bays & empty bays and exports edge schemas."""
    # Verify driver_catalog supports_apply + edge_schema_catalog exports all 8 edge kinds
    catalog = {drv.node_kind: drv for drv in driver_catalog()}
    for live_kind in default_live_driver_registry().supported_apply_kinds():
        assert catalog[live_kind].supports_apply is True
    edge_schemas = edge_schema_catalog()
    assert set(edge_schemas) == {
        "ethernet",
        "manages_bmc",
        "dns_record",
        "http_upstream",
        "auth_policy",
        "wireguard_peer",
        "hosts_workload",
        "depends_on",
        "cloudflare_route",
    }

    # Pure domain blade clone: clones custom ZFS pool + overrides from truenas-r1-c1 into r1-c2, r2-c1, r2-c2
    base = default_topology()
    src = base.node_map()["truenas-r1-c1"]
    assert isinstance(src.config, TrueNasBladeConfig)
    custom_src = src.model_copy(
        update={
            "overrides": {"hardware": {"fan_policy": "balanced"}},
            "config": src.config.model_copy(update={"zfs_pools": ["tank", "nvme-fast", "scratch"]}),
        }
    )
    expanded_racks = [base.racks[0].model_copy(update={"blade_cols": 3})]
    base_3col = TopologyGraph(
        racks=expanded_racks,
        nodes=[custom_src if n.id == "truenas-r1-c1" else n for n in base.nodes],
        edges=base.edges,
    )
    cloned_graph, cloned_ids = plan_blade_clone_graph(base_3col, source_node_id="truenas-r1-c1")
    assert set(cloned_ids) == {
        "truenas-r1-c2",
        "truenas-r1-c3",
        "truenas-r2-c1",
        "truenas-r2-c2",
        "truenas-r2-c3",
    }
    r1c2 = cloned_graph.node_map()["truenas-r1-c2"]
    assert isinstance(r1c2.config, TrueNasBladeConfig)
    assert r1c2.config.zfs_pools == ["tank", "nvme-fast", "scratch"]
    assert r1c2.overrides["hardware"] == {"fan_policy": "balanced"}
    # Fresh unoccupied bay (1, 3) created blade + paired BMC + switch ethernet ports!
    r1c3 = cloned_graph.node_map()["truenas-r1-c3"]
    assert r1c3.lifecycle == "planned" and "truenas-r1-c3-ipmi" in cloned_graph.node_map()
    assert any(e.target_node == "truenas-r1-c3" and e.data.kind == "ethernet" for e in cloned_graph.edges)

    with pytest.raises(ProfileError, match="own bay"):
        plan_blade_clone_graph(base, source_node_id="truenas-r1-c1", target_bays=[(1, 1)])

    # End-to-end service clone-blade creates a reviewable draft that simulates cleanly
    data_dir = tmp_path / "clone-svc"
    rt = build_runtime(DataPaths(data_dir))
    await rt.start()
    try:
        profiles = rt.services["profiles"]
        planner = rt.services["planner"]
        assert isinstance(profiles, ProfilesService) and isinstance(planner, PlannerService)
        res = await profiles.clone_blade(CloneBladeInput(draft_id="clone-all-bays", source_node_id="truenas-r1-c1"))
        assert res.cloned_node_ids == ["truenas-r1-c2", "truenas-r2-c1", "truenas-r2-c2"]
        sim = await planner.simulate(SimulateInput(draft_id="clone-all-bays"))
        assert sim.blocked is False
    finally:
        await rt.stop()


def test_cli_clone_blade_and_http_driver_edge_schemas(tmp_path: Path) -> None:
    """CLI `clone-blade` and HTTP `/api/services/drivers/state` + inventory config work end-to-end."""
    data_dir = tmp_path / "clone-cli"
    assert cli_main(["--data-dir", str(data_dir), "clone-blade", "--draft-id", "clone-via-cli"]) == 0
    app = build_app(paths=DataPaths(data_dir), static_dir=Path("/nonexistent"))
    with TestClient(app, base_url="http://127.0.0.1:8780", client=("127.0.0.1", 50000)) as client:
        drv_state = client.get("/api/services/drivers/state").json()["state"]
        assert "ethernet" in drv_state["edge_schemas"]
        assert "http_upstream" in drv_state["edge_schemas"]
        inv_cfg = client.put(
            "/api/services/inventory/config",
            json={"local_host_node_id": "workstation-1", "forge_scan_roots": [], "enable_remote_probes": False},
        )
        assert inv_cfg.status_code == 200
        assert InventoryConfig.model_validate(inv_cfg.json()).enable_remote_probes is False
    # Unknown clone source returns non-zero exit code cleanly
    assert cli_main(["--data-dir", str(data_dir), "clone-blade", "--draft-id", "bad", "--source", "missing-node"]) == 1


async def test_phase2_driver_error_paths_and_edge_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, secret_cli: dict[str, str]
) -> None:
    """Exercise HTTP errors, network failures, CNAMEs, timeouts, wrong node kinds, and clone validation errors."""
    from homelab_fleet.domain.topology import DnsRecordEdgeData

    graph = default_topology()
    nodes = graph.node_map()
    wrong_node = nodes["gateway-1"]

    def _err_500(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"error": "boom"})

    def _connect_fail(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    err_ctx = DriverContext(http_client_factory=_mock_client_factory(_err_500))
    net_ctx = DriverContext(http_client_factory=_mock_client_factory(_connect_fail))
    fail_cmd = _RecordingCommandRunner(
        {"ipmitool": (1, "", "err"), "wg": (1, "", "err"), "systemctl": (1, "", "err"), "docker": (1, "", "err")}
    )
    fail_cmd_ctx = DriverContext(cmd=fail_cmd, secrets=DictSecretResolver({"ipmi-k": "secret123"}))

    # 1. RuntimeSecretResolver missing binary, non-zero exit, empty output, and timeout
    secret_cli.update(
        {"bw": "import sys; sys.exit('failed')", "op": "pass", "secret-tool": "import time; time.sleep(30)"}
    )
    rt_res = RuntimeSecretResolver()
    with pytest.raises(SecretResolutionError, match="failed"):
        await rt_res.resolve(SecretRef(provider="bitwarden", ref="k1"))
    with pytest.raises(SecretResolutionError, match="empty"):
        await rt_res.resolve(SecretRef(provider="onepassword", ref="item-name"))
    with pytest.raises(SecretResolutionError, match="timed out"):
        await RuntimeSecretResolver(timeout_s=0.15).resolve(SecretRef(provider="keyring", ref="k1"))
    del secret_cli["bw"]
    with pytest.raises(SecretResolutionError, match="unavailable"):
        await rt_res.resolve(SecretRef(provider="bitwarden", ref="k1"))

    # SubprocessCommandRunner timeout and missing binary
    sub = SubprocessCommandRunner()
    with pytest.raises(DriverError, match="failed to start"):
        await sub.run(["definitely-not-a-real-binary-xyz"])
    with pytest.raises(DriverError, match="timed out"):
        await sub.run([sys.executable, "-c", "import time; time.sleep(2)"], timeout_s=0.1)

    # 2. Pi-hole: CNAME add/delete, auth error, 500s, connect errors, wrong kind, custom api_url
    ph_drv = PiholeDriver()
    ph_raw = nodes["pihole-1"]
    assert isinstance(ph_raw.config, PiholeDnsConfig)
    # Missing secret during observe returns clean offline observation instead of raising
    assert (await ph_drv.observe(ph_raw, graph, err_ctx)).status == "offline"
    ph_node = ph_raw.model_copy(
        update={
            "config": ph_raw.config.model_copy(update={"api_secret": None}),
            "overrides": {"api_url": "http://127.0.0.1:8080"},
        }
    )
    assert isinstance(ph_node.config, PiholeDnsConfig)
    with pytest.raises(DriverError):
        await ph_drv.observe(wrong_node, graph, err_ctx)
    with pytest.raises(DriverError):
        await ph_drv.snapshot(wrong_node, graph, err_ctx)
    assert (await ph_drv.observe(ph_node, graph, err_ctx)).status == "degraded"
    assert (await ph_drv.observe(ph_node, graph, net_ctx)).status == "offline"
    with pytest.raises(DriverError):
        await ph_drv.snapshot(ph_node, graph, err_ctx)
    with pytest.raises(DriverError):
        await ph_drv.snapshot(ph_node, graph, net_ctx)
    assert (await ph_drv.apply_step(_step("s", "gateway-1", "pihole_dns"), graph, graph, err_ctx)).status == "skipped"
    assert (
        await ph_drv.rollback_step(
            _step("s", "gateway-1", "pihole_dns"),
            ApplySnapshot(node_id="gateway-1", driver_kind="pihole_dns"),
            graph,
            err_ctx,
        )
    ).status == "skipped"

    cnames_live = ["old.home.arpa,brain-1"]

    def ph_cname_handler(request: httpx.Request) -> httpx.Response:
        p = request.url.path
        if p == "/api/config/dns/hosts":
            return httpx.Response(200, json={"config": {"dns": {"hosts": []}}})
        if p == "/api/config/dns/cnameRecords":
            return httpx.Response(200, json={"config": {"dns": {"cnameRecords": list(cnames_live)}}})
        if p.startswith(("/api/config/dns/cnameRecords/", "/api/config/dns/hosts/")):
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(500)

    old_cname_edge = TopologyEdge(
        id="dns-cname-old",
        source_node="pihole-1",
        source_socket="records",
        target_node="brain-1",
        target_socket="dns-target",
        data=DnsRecordEdgeData(fqdn="old.home.arpa", record_type="CNAME"),
    )
    cname_edge = TopologyEdge(
        id="dns-cname-1",
        source_node="pihole-1",
        source_socket="records",
        target_node="caddy-1",
        target_socket="dns-target",
        data=DnsRecordEdgeData(fqdn="alias.home.arpa", record_type="CNAME"),
    )
    before_cname_graph = TopologyGraph(
        racks=graph.racks,
        nodes=[ph_node if n.id == "pihole-1" else n for n in graph.nodes],
        edges=[*graph.edges, old_cname_edge],
    )
    cname_graph = TopologyGraph(
        racks=graph.racks,
        nodes=[ph_node if n.id == "pihole-1" else n for n in graph.nodes],
        edges=[*graph.edges, cname_edge],
    )
    ph_cname_ctx = DriverContext(http_client_factory=_mock_client_factory(ph_cname_handler))
    out_cn = await ph_drv.apply_step(
        _step("cn", "pihole-1", "pihole_dns"), before_cname_graph, cname_graph, ph_cname_ctx
    )
    assert any("+CNAME" in c for c in out_cn.changes) and any("-CNAME" in c for c in out_cn.changes)

    # Pi-hole auth failure + missing sid + connect failure on apply
    ph_sec_node = ph_node.model_copy(
        update={"config": ph_node.config.model_copy(update={"api_secret": SecretRef(provider="env", ref="k")})}
    )
    ph_sec_graph = TopologyGraph(
        racks=graph.racks,
        nodes=[ph_sec_node if n.id == "pihole-1" else n for n in graph.nodes],
        edges=graph.edges,
    )
    bad_auth_ctx = DriverContext(
        secrets=DictSecretResolver({"k": "pw"}),
        http_client_factory=_mock_client_factory(lambda _r: httpx.Response(401, json={})),
    )
    with pytest.raises(DriverError, match="auth failed"):
        await ph_drv.snapshot(ph_sec_node, ph_sec_graph, bad_auth_ctx)
    no_sid_ctx = DriverContext(
        secrets=DictSecretResolver({"k": "pw"}),
        http_client_factory=_mock_client_factory(lambda _r: httpx.Response(200, json={"session": {}})),
    )
    with pytest.raises(DriverError, match="missing session sid"):
        await ph_drv.snapshot(ph_sec_node, ph_sec_graph, no_sid_ctx)
    with pytest.raises(DriverError):
        await ph_drv.apply_step(_step("s", "pihole-1", "pihole_dns"), cname_graph, cname_graph, net_ctx)

    # 3. UniFi error paths
    sw_drv = UniFiSwitchDriver()
    sw_raw = nodes["unifi-sw-1"]
    assert isinstance(sw_raw.config, UniFiSwitchConfig)
    sw_node = sw_raw.model_copy(
        update={"config": sw_raw.config.model_copy(update={"controller_flavor": "unifi_os", "api_secret": None})}
    )
    sw_nosec_graph = TopologyGraph(
        racks=graph.racks,
        nodes=[sw_node if n.id == "unifi-sw-1" else n for n in graph.nodes],
        edges=graph.edges,
    )
    with pytest.raises(DriverError):
        await sw_drv.observe(wrong_node, graph, err_ctx)
    with pytest.raises(DriverError):
        await sw_drv.snapshot(wrong_node, graph, err_ctx)
    assert (await sw_drv.observe(sw_node, graph, err_ctx)).status == "offline"
    empty_sw_ctx = DriverContext(
        http_client_factory=_mock_client_factory(lambda _r: httpx.Response(200, json={"data": []}))
    )
    assert (await sw_drv.observe(sw_node, graph, empty_sw_ctx)).status == "offline"
    sa_bad_login = sw_raw.model_copy(
        update={
            "config": sw_raw.config.model_copy(
                update={
                    "controller_flavor": "standalone",
                    "standalone_auth_mode": "cookie_login",
                    "api_secret": SecretRef(provider="bitwarden", ref="sa-bad"),
                }
            )
        }
    )
    sa_bad_ctx = DriverContext(
        secrets=DictSecretResolver({"sa-bad": "admin:wrong"}),
        http_client_factory=_mock_client_factory(lambda _r: httpx.Response(401, json={})),
    )
    assert (await sw_drv.observe(sa_bad_login, graph, sa_bad_ctx)).status == "offline"
    sa_malformed_ctx = DriverContext(
        secrets=DictSecretResolver({"sa-bad": "no-colon-secret"}),
        http_client_factory=_mock_client_factory(lambda _r: httpx.Response(200, json={})),
    )
    bad_fmt_obs = await sw_drv.observe(sa_bad_login, graph, sa_malformed_ctx)
    assert bad_fmt_obs.status == "offline" and "username:password" in bad_fmt_obs.detail
    with pytest.raises(DriverError):
        await sw_drv.snapshot(sw_node, graph, net_ctx)
    with pytest.raises(DriverError):
        await sw_drv.apply_step(_step("s", "unifi-sw-1", "unifi_switch"), sw_nosec_graph, sw_nosec_graph, net_ctx)
    assert (await sw_drv.apply_step(_step("s", "gateway-1", "unifi_switch"), graph, graph, err_ctx)).status == "skipped"
    assert (
        await sw_drv.rollback_step(
            _step("s", "gateway-1", "unifi_switch"),
            ApplySnapshot(node_id="gateway-1", driver_kind="unifi_switch"),
            graph,
            err_ctx,
        )
    ).status == "skipped"

    # 4. IPMI / Redfish error paths
    ipmi_drv = IpmiBmcDriver()
    bmc_raw = nodes["truenas-r1-c1-ipmi"]
    assert isinstance(bmc_raw.config, IpmiBmcConfig)
    # Seeded bmc_secret with missing key returns offline cleanly
    assert (await ipmi_drv.observe(bmc_raw, graph, fail_cmd_ctx)).status == "offline"
    bmc_no_sec = bmc_raw.model_copy(update={"config": bmc_raw.config.model_copy(update={"bmc_secret": None})})
    bmc_nosec_graph = TopologyGraph(
        racks=graph.racks,
        nodes=[bmc_no_sec if n.id == bmc_no_sec.id else n for n in graph.nodes],
        edges=graph.edges,
    )
    with pytest.raises(DriverError):
        await ipmi_drv.observe(wrong_node, graph, err_ctx)
    with pytest.raises(DriverError):
        await ipmi_drv.snapshot(wrong_node, graph, err_ctx)
    assert (await ipmi_drv.observe(bmc_no_sec, graph, fail_cmd_ctx)).status == "unknown"
    bmc_with_sec = bmc_no_sec.model_copy(
        update={"config": bmc_no_sec.config.model_copy(update={"bmc_secret": SecretRef(provider="env", ref="ipmi-k")})}
    )
    assert (await ipmi_drv.observe(bmc_with_sec, graph, fail_cmd_ctx)).status == "offline"
    with pytest.raises(DriverError, match="missing bmc_secret"):
        await ipmi_drv.apply_step(_step("s", bmc_no_sec.id, "ipmi_bmc"), bmc_nosec_graph, bmc_nosec_graph, fail_cmd_ctx)
    bmc_fail_graph = TopologyGraph(
        racks=graph.racks,
        nodes=[bmc_with_sec if n.id == bmc_with_sec.id else n for n in graph.nodes],
        edges=graph.edges,
    )
    with pytest.raises(DriverError, match="exited 1"):
        await ipmi_drv.apply_step(_step("s", bmc_with_sec.id, "ipmi_bmc"), bmc_fail_graph, bmc_fail_graph, fail_cmd_ctx)
    rf_no_sec = bmc_no_sec.model_copy(update={"config": bmc_no_sec.config.model_copy(update={"protocol": "redfish"})})
    assert (await ipmi_drv.observe(rf_no_sec, graph, err_ctx)).status == "degraded"
    assert (await ipmi_drv.observe(rf_no_sec, graph, net_ctx)).status == "offline"
    rf_fail_graph = TopologyGraph(
        racks=graph.racks,
        nodes=[rf_no_sec if n.id == rf_no_sec.id else n for n in graph.nodes],
        edges=graph.edges,
    )
    with pytest.raises(DriverError, match="HTTP 500"):
        await ipmi_drv.apply_step(_step("s", rf_no_sec.id, "ipmi_bmc"), rf_fail_graph, rf_fail_graph, err_ctx)
    assert (
        await ipmi_drv.apply_step(_step("s", "truenas-r1-c2-ipmi", "ipmi_bmc"), graph, graph, err_ctx)
    ).status == "skipped"
    assert (
        await ipmi_drv.rollback_step(
            _step("s", "gateway-1", "ipmi_bmc"),
            ApplySnapshot(node_id="gateway-1", driver_kind="ipmi_bmc"),
            graph,
            err_ctx,
        )
    ).status == "skipped"

    # 5. Brain drivers (Caddy, Authelia, WireGuard, AppService) error paths
    caddy_drv = CaddyDriver()
    caddy_node = nodes["caddy-1"].model_copy(update={"overrides": {"admin_url": "http://127.0.0.1:2019"}})
    assert (await caddy_drv.observe(caddy_node, graph, err_ctx)).status == "degraded"
    assert (await caddy_drv.observe(caddy_node, graph, net_ctx)).status == "offline"
    with pytest.raises(DriverError):
        await caddy_drv.observe(wrong_node, graph, err_ctx)
    with pytest.raises(DriverError):
        await caddy_drv.snapshot(wrong_node, graph, err_ctx)
    # An unreachable Admin API is recorded rather than fatal; a rollback with no apply record then refuses.
    for unreachable_ctx in (err_ctx, net_ctx):
        unavailable = await caddy_drv.snapshot(caddy_node, graph, unreachable_ctx)
        assert "admin_api_unavailable" in unavailable.payload
        with pytest.raises(DriverError, match="nothing to restore"):
            await caddy_drv.rollback_step(_step("s", "caddy-1", "caddy_proxy"), unavailable, graph, unreachable_ctx)
    with pytest.raises(DriverError):
        await caddy_drv.apply_step(_step("s", "caddy-1", "caddy_proxy"), graph, graph, err_ctx)
    with pytest.raises(DriverError):
        await caddy_drv.apply_step(_step("s", "caddy-1", "caddy_proxy"), graph, graph, net_ctx)
    assert (
        await caddy_drv.apply_step(_step("s", "gateway-1", "caddy_proxy"), graph, graph, err_ctx)
    ).status == "skipped"
    assert (
        await caddy_drv.rollback_step(
            _step("s", "gateway-1", "caddy_proxy"),
            ApplySnapshot(node_id="gateway-1", driver_kind="caddy_proxy"),
            graph,
            err_ctx,
        )
    ).status == "skipped"

    auth_drv = AutheliaDriver()
    auth_node = nodes["authelia-1"]
    assert (await auth_drv.observe(auth_node, graph, err_ctx)).status == "degraded"
    assert (await auth_drv.observe(auth_node, graph, net_ctx)).status == "offline"
    with pytest.raises(DriverError):
        await auth_drv.observe(wrong_node, graph, err_ctx)
    with pytest.raises(DriverError):
        await auth_drv.snapshot(wrong_node, graph, err_ctx)
    assert (
        await auth_drv.apply_step(_step("s", "gateway-1", "authelia_auth"), graph, graph, err_ctx)
    ).status == "skipped"
    assert (
        await auth_drv.rollback_step(
            _step("s", "gateway-1", "authelia_auth"),
            ApplySnapshot(node_id="gateway-1", driver_kind="authelia_auth"),
            graph,
            err_ctx,
        )
    ).status == "rolled_back"

    wg_drv = WireGuardDriver()
    wg_node = nodes["wireguard-1"]
    assert (await wg_drv.observe(wg_node, graph, fail_cmd_ctx)).status == "offline"
    with pytest.raises(DriverError):
        await wg_drv.observe(wrong_node, graph, fail_cmd_ctx)
    with pytest.raises(DriverError):
        await wg_drv.snapshot(wrong_node, graph, fail_cmd_ctx)
    with pytest.raises(DriverError, match="wg show"):
        await wg_drv.snapshot(wg_node, graph, fail_cmd_ctx)
    assert (
        await wg_drv.apply_step(_step("s", "gateway-1", "wireguard_vpn"), graph, graph, fail_cmd_ctx)
    ).status == "skipped"
    assert (
        await wg_drv.rollback_step(
            _step("s", "gateway-1", "wireguard_vpn"),
            ApplySnapshot(node_id="gateway-1", driver_kind="wireguard_vpn"),
            graph,
            fail_cmd_ctx,
        )
    ).status == "skipped"

    app_drv = AppServiceDriver()
    st_node = nodes["sillytavern-app"]
    assert isinstance(st_node.config, AppServiceConfig)
    assert (await app_drv.observe(st_node, graph, err_ctx)).status == "degraded"
    assert (await app_drv.observe(st_node, graph, net_ctx)).status == "offline"
    stopped_app = st_node.model_copy(update={"config": st_node.config.model_copy(update={"enabled": False})})
    # Disabled apps are still probed to surface real running/degraded drift instead of masking live state
    assert (await app_drv.observe(stopped_app, graph, err_ctx)).status == "degraded"
    assert (await app_drv.observe(stopped_app, graph, net_ctx)).status == "offline"
    with pytest.raises(DriverError):
        await app_drv.observe(wrong_node, graph, err_ctx)
    with pytest.raises(DriverError):
        await app_drv.snapshot(wrong_node, graph, err_ctx)
    assert (await app_drv.apply_step(_step("s", "gateway-1", "app_service"), graph, graph, err_ctx)).status == "skipped"
    assert (
        await app_drv.rollback_step(
            _step("s", "gateway-1", "app_service"),
            ApplySnapshot(node_id="gateway-1", driver_kind="app_service"),
            graph,
            err_ctx,
        )
    ).status == "skipped"
    sys_node = st_node.model_copy(
        update={
            "config": st_node.config.model_copy(
                update={
                    "host_node_id": "workstation-1",
                    "runtime": "systemd",
                    "service_contract_id": None,
                    "lifecycle_policy": "desired_state",
                    "compose_service": None,
                }
            ),
            "overrides": {"systemd_unit": "bad.service"},
        }
    )
    sys_edges = [
        e.model_copy(update={"source_node": "workstation-1"}) if e.id == "host-brain-sillytavern" else e
        for e in graph.edges
    ]
    sys_graph = TopologyGraph(
        racks=graph.racks,
        nodes=[sys_node if n.id == sys_node.id else n for n in graph.nodes],
        edges=sys_edges,
    )
    local_fail_cmd_ctx = DriverContext(
        cmd=fail_cmd_ctx.cmd,
        local_host_node_id="workstation-1",
        observed_hostname="workstation-1.home.arpa",
        user_bus_available=True,
    )
    with pytest.raises(DriverError, match="exited 1"):
        await app_drv.apply_step(
            _step("s", sys_node.id, "app_service", "start"), sys_graph, sys_graph, local_fail_cmd_ctx
        )

    # 6. TrueNAS error paths (missing secret UI fallback, wrong kind, wss SSL context, planned skip)
    tn_drv = TrueNasDriver()
    tn_node = nodes["truenas-r1-c1"]
    assert isinstance(tn_node.config, TrueNasBladeConfig)
    assert (await tn_drv.observe(tn_node, graph, err_ctx)).status == "degraded"
    assert (await tn_drv.observe(tn_node, graph, net_ctx)).status == "offline"
    tn_nosec = tn_node.model_copy(update={"config": tn_node.config.model_copy(update={"api_secret": None})})
    assert (await tn_drv.observe(tn_nosec, graph, net_ctx)).status == "offline"
    with pytest.raises(DriverError):
        await tn_drv.observe(wrong_node, graph, err_ctx)
    with pytest.raises(DriverError):
        await tn_drv.snapshot(wrong_node, graph, err_ctx)
    assert tn_drv._ssl_context("wss://192.168.2.4/api/current", DriverContext(verify_tls=True)) is not None
    assert tn_drv._ssl_context("wss://192.168.2.4/api/current", DriverContext(verify_tls=False)) is not None
    assert (
        await tn_drv.apply_step(_step("s", "truenas-r1-c2", "truenas_blade"), graph, graph, err_ctx)
    ).status == "skipped"
    assert (
        await tn_drv.rollback_step(
            _step("s", "gateway-1", "truenas_blade"),
            ApplySnapshot(node_id="gateway-1", driver_kind="truenas_blade"),
            graph,
            err_ctx,
        )
    ).status == "skipped"

    # 7. Blade clone validation errors in domain/profiles.py
    with pytest.raises(ProfileError, match="existing truenas_blade"):
        plan_blade_clone_graph(graph, source_node_id="gateway-1")
    unplaced_blade = tn_node.model_copy(update={"rack_placement": None})
    g_unplaced = TopologyGraph(
        racks=graph.racks,
        nodes=[unplaced_blade if n.id == tn_node.id else n for n in graph.nodes],
        edges=graph.edges,
    )
    with pytest.raises(ProfileError, match="blade_bay placement"):
        plan_blade_clone_graph(g_unplaced, source_node_id="truenas-r1-c1")
    with pytest.raises(ProfileError, match="out of bounds"):
        plan_blade_clone_graph(graph, source_node_id="truenas-r1-c1", target_bays=[(9, 9)])
    _, deduped_ids = plan_blade_clone_graph(graph, source_node_id="truenas-r1-c1", target_bays=[(1, 2), (1, 2)])
    assert deduped_ids == ["truenas-r1-c2"]


async def test_live_apply_commit_conflict_rollback_and_mcp_approval_burn(tmp_path: Path) -> None:
    """Live apply burns approval atomically, rolls back on SQLite commit conflict, and cancels armed timer on stop()."""
    from homelab_fleet.core.db import ApprovalConsumedError
    from homelab_fleet.drivers.base import NodeObservation

    class _ConflictRollingDriver(_StubLiveDriver):
        def __init__(self, kinds: tuple[Any, ...], *, on_apply: Any = None, fail_rollback: bool = False) -> None:
            super().__init__(kinds)
            self._on_apply = on_apply
            self._fail_rollback = fail_rollback

        async def apply_step(
            self, step: PlanStep, before_graph: TopologyGraph, after_graph: TopologyGraph, ctx: DriverContext
        ) -> StepOutcome:
            res = await super().apply_step(step, before_graph, after_graph, ctx)
            if self._on_apply is not None:
                await self._on_apply(step)
            return res

        async def rollback_step(
            self, step: PlanStep, snapshot: ApplySnapshot, before_graph: TopologyGraph, ctx: DriverContext
        ) -> StepOutcome:
            if self._fail_rollback:
                raise DriverError("simulated rollback failure")
            return await super().rollback_step(step, snapshot, before_graph, ctx)

    # 1. Direct offline app observation surfaces degraded/observed on Dashboard + enrolled WG pubkey loaded into ctx
    rt = build_runtime(DataPaths(tmp_path / "conflict-exec"), driver_registry=LiveDriverRegistry(()))
    await rt.start()
    try:
        dash = rt.services["dashboard"]
        planner = rt.services["planner"]
        topo = rt.services["topology"]
        assert isinstance(dash, DashboardService) and isinstance(planner, PlannerService)
        assert isinstance(topo, TopologyService)
        # Use an on_demand app so offline maps to neutral 'stopped', while desired_state maps to 'offline'
        st_cur = topo.committed.node_map()["sillytavern-app"]
        assert isinstance(st_cur.config, AppServiceConfig)
        await topo.commit_direct(
            expected_revision=topo.committed.revision,
            next_graph=topo.committed.model_copy(
                update={
                    "nodes": [
                        st_cur.model_copy(
                            update={"config": st_cur.config.model_copy(update={"lifecycle_policy": "on_demand"})}
                        )
                        if n.id == "sillytavern-app"
                        else n
                        for n in topo.committed.nodes
                    ]
                }
            ),
            label="setup-ondemand-obs",
        )
        dash._on_observation(
            NodeObservation(node_id="sillytavern-app", status="offline", observed_at=1.0, detail="down")
        )
        st_card = next(c for c in dash.state.cards if c.node_id == "sillytavern-app")
        assert st_card.status == "stopped" and st_card.status_source == "observed"
        dash._on_observation(
            NodeObservation(node_id="forge-dashboard-app", status="offline", observed_at=1.0, detail="down")
        )
        fd_card = next(c for c in dash.state.cards if c.node_id == "forge-dashboard-app")
        assert fd_card.status == "offline" and fd_card.status_source == "observed"

        # Seed an enrolled node WG pubkey to verify _build_driver_context loads it
        await rt.db.kv_put(
            "enrolled_nodes",
            "workstation-1",
            {"wireguard_public_key": "zBoz6Sh+m4yL0nO3qR9sT5uV7wX1yZ2aB3cD4eF5gH1="},
        )
        dctx = await planner._build_driver_context()
        assert dctx.enrolled_wg_pubkeys["workstation-1"] == "zBoz6Sh+m4yL0nO3qR9sT5uV7wX1yZ2aB3cD4eF5gH1="

        # Direct consume_approval_atomic rejects unknown/forbid_actor/replayed tokens
        with pytest.raises(ApprovalConsumedError):
            await rt.db.consume_approval_atomic(
                approval_token_hash="0" * 64,
                approval_plan_id="p",
                approval_topology_hash="h",
                forbid_actor_norm="agent",
                now=1.0,
            )

        # Unbacked driver step in live_driver_apply skips cleanly & commits desired state
        await planner.update_config(
            PlannerConfig(approval_ttl_s=900, execution_mode="live_driver_apply", dead_man_grace_s=30)
        )
        await topo.create_draft(CreateDraftInput(draft_id="skip-unbacked", title="Skip unbacked"))
        st = topo.committed.node_map()["sillytavern-app"]
        assert isinstance(st.config, AppServiceConfig)
        await topo.upsert_node(
            UpsertNodeInput(
                draft_id="skip-unbacked",
                node=st.model_copy(update={"config": st.config.model_copy(update={"enabled": False})}),
            )
        )
        p_skip = await planner.simulate(SimulateInput(draft_id="skip-unbacked"))
        r_skip = await planner.apply(
            ApplyPlanInput(draft_id="skip-unbacked", expected_topology_hash=p_skip.topology_hash)
        )
        assert r_skip.status == "completed" and planner.state.recent_runs[-1].step_results[0].status == "skipped"
    finally:
        await rt.stop()

    # 2. Immediate live apply rolls back hardware when SQLite revision bumps concurrently mid-apply!
    rt2_holder: list[Any] = []

    async def _bump_revision_mid_apply(_step: PlanStep) -> None:
        topo_svc: TopologyService = rt2_holder[0].services["topology"]
        # Simulate external writer advancing committed revision before SQLite commit
        bumped = topo_svc.committed.model_copy(update={"revision": topo_svc.committed.revision + 1})
        await rt2_holder[0].db.kv_put("topology", "committed", bumped.model_dump(mode="json"))

    drv_conflict = _ConflictRollingDriver(("app_service",), on_apply=_bump_revision_mid_apply)
    drv_crit = _ConflictRollingDriver(("pihole_dns",))
    rt2 = build_runtime(
        DataPaths(tmp_path / "conflict-exec-2"),
        driver_registry=LiveDriverRegistry((drv_conflict, drv_crit)),
    )
    rt2_holder.append(rt2)
    await rt2.start()
    try:
        topo2 = rt2.services["topology"]
        planner2 = rt2.services["planner"]
        assert isinstance(topo2, TopologyService) and isinstance(planner2, PlannerService)
        await planner2.update_config(
            PlannerConfig(approval_ttl_s=900, execution_mode="live_driver_apply", dead_man_grace_s=30)
        )
        await topo2.create_draft(CreateDraftInput(draft_id="race-app", title="Race app"))
        st2 = topo2.committed.node_map()["sillytavern-app"]
        assert isinstance(st2.config, AppServiceConfig)
        await topo2.upsert_node(
            UpsertNodeInput(
                draft_id="race-app",
                node=st2.model_copy(update={"config": st2.config.model_copy(update={"enabled": False})}),
            )
        )
        p_race = await planner2.simulate(SimulateInput(draft_id="race-app"))
        with pytest.raises(ActionError) as conf_err:
            await planner2.apply(ApplyPlanInput(draft_id="race-app", expected_topology_hash=p_race.topology_hash))
        assert conf_err.value.status == 409
        assert "sillytavern-app" in drv_conflict.rolled_back
        assert planner2.state.recent_runs[-1].status == "rolled_back"

        # 3. confirm_run also rolls back hardware if SQLite revision changed while awaiting confirmation!
        await topo2.reload_from_db()
        await topo2.create_draft(CreateDraftInput(draft_id="race-dm", title="Race dead-man"))
        ph2 = topo2.committed.node_map()["pihole-1"]
        assert isinstance(ph2.config, PiholeDnsConfig)
        await topo2.upsert_node(
            UpsertNodeInput(
                draft_id="race-dm",
                node=ph2.model_copy(update={"config": ph2.config.model_copy(update={"web_port": 8089})}),
            )
        )
        p_dm = await planner2.simulate(SimulateInput(draft_id="race-dm"))
        apr = await planner2.mint_approval(
            MintApprovalInput(draft_id="race-dm", expected_topology_hash=p_dm.topology_hash)
        )
        armed = await planner2.apply(
            ApplyPlanInput(
                draft_id="race-dm",
                expected_topology_hash=p_dm.topology_hash,
                approval_token=apr.approval_token,
            )
        )
        assert armed.status == "awaiting_dead_man_confirm" and armed.run_id is not None
        # Concurrent revision bump before operator clicks Confirm -> confirm_run rolls back pihole-1!
        bumped2 = topo2.committed.model_copy(update={"revision": topo2.committed.revision + 1})
        await rt2.db.kv_put("topology", "committed", bumped2.model_dump(mode="json"))
        drv_crit.rolled_back.clear()
        with pytest.raises(ActionError) as dm_conf_err:
            await planner2.confirm_run(RunRef(run_id=armed.run_id))
        assert dm_conf_err.value.status == 409
        assert "pihole-1" in drv_crit.rolled_back

        # 4. Armed dead-man timer cancels cleanly during runtime.stop()
        await topo2.reload_from_db()
        await topo2.create_draft(CreateDraftInput(draft_id="stop-armed", title="Stop while armed"))
        ph3 = topo2.committed.node_map()["pihole-1"]
        assert isinstance(ph3.config, PiholeDnsConfig)
        await topo2.upsert_node(
            UpsertNodeInput(
                draft_id="stop-armed",
                node=ph3.model_copy(update={"config": ph3.config.model_copy(update={"web_port": 8090})}),
            )
        )
        p_stop = await planner2.simulate(SimulateInput(draft_id="stop-armed"))
        apr_stop = await planner2.mint_approval(
            MintApprovalInput(draft_id="stop-armed", expected_topology_hash=p_stop.topology_hash)
        )
        armed_stop = await planner2.apply(
            ApplyPlanInput(
                draft_id="stop-armed",
                expected_topology_hash=p_stop.topology_hash,
                approval_token=apr_stop.approval_token,
            )
        )
        assert armed_stop.status == "awaiting_dead_man_confirm"
    finally:
        await rt2.stop()
    assert planner2.state.active_run is None


async def test_phase2_review_regressions_r1_to_r13(tmp_path: Path) -> None:
    """Regression suite covering review findings R1-R4, R6-R7, R11-R13 across backend & drivers."""
    from homelab_fleet.domain.topology import AuthPolicyEdgeData, HttpUpstreamEdgeData

    # R1: Live apply of clone-blade draft skips planned TrueNAS blades without calling snapshot on them
    rt_clone = build_runtime(
        DataPaths(tmp_path / "clone-live-r1"),
        driver_registry=default_live_driver_registry(),
    )
    await rt_clone.start()
    try:
        profiles = rt_clone.services["profiles"]
        planner = rt_clone.services["planner"]
        topo = rt_clone.services["topology"]
        assert isinstance(profiles, ProfilesService)
        assert isinstance(planner, PlannerService)
        assert isinstance(topo, TopologyService)
        await planner.update_config(
            PlannerConfig(approval_ttl_s=900, execution_mode="live_driver_apply", dead_man_grace_s=30)
        )
        await profiles.clone_blade(CloneBladeInput(draft_id="clone-live-r1", source_node_id="truenas-r1-c1"))
        sim = await planner.simulate(SimulateInput(draft_id="clone-live-r1"))
        token: str | None = None
        if sim.highest_risk in {"high", "control_plane_critical"}:
            apr = await planner.mint_approval(
                MintApprovalInput(draft_id="clone-live-r1", expected_topology_hash=sim.topology_hash)
            )
            token = apr.approval_token
        applied = await planner.apply(
            ApplyPlanInput(
                draft_id="clone-live-r1",
                expected_topology_hash=sim.topology_hash,
                approval_token=token,
            )
        )
        assert applied.status == "completed"
        assert topo.committed.revision == 2
        assert all(step.status == "skipped" for step in planner.state.recent_runs[-1].step_results)
    finally:
        await rt_clone.stop()

    # R2: Caddy & Authelia match *.sub.home.arpa bypass ahead of broader *.home.arpa two_factor
    base_graph = default_topology()
    r2_edges = [
        *base_graph.edges,
        TopologyEdge(
            id="http-sub-app",
            source_node="caddy-1",
            source_socket="upstreams",
            target_node="sillytavern-app",
            target_socket="http-in",
            data=HttpUpstreamEdgeData(hostname="app.sub.home.arpa", upstream_port=8000),
        ),
        TopologyEdge(
            id="auth-sub-bypass",
            source_node="authelia-1",
            source_socket="policies",
            target_node="caddy-1",
            target_socket="auth",
            data=AuthPolicyEdgeData(
                domain_pattern="*.sub.home.arpa",
                policy="bypass",
                justification="Subdomain native client auth",
            ),
        ),
    ]
    r2_graph = TopologyGraph(racks=base_graph.racks, nodes=base_graph.nodes, edges=r2_edges)
    r2_nodes = r2_graph.node_map()
    authelia_yaml = render_authelia_access_control(r2_nodes["authelia-1"], r2_graph)
    assert authelia_yaml.index("*.sub.home.arpa") < authelia_yaml.index("*.home.arpa")
    caddy_doc: dict[str, Any] = render_caddy_config(r2_nodes["caddy-1"], r2_graph)
    sub_route = next(
        r
        for r in caddy_doc["apps"]["http"]["servers"]["homelab_fleet_https"]["routes"]
        if "app.sub.home.arpa" in r["match"][0]["host"]
    )
    assert [h["handler"] for h in sub_route["handle"]] == ["headers", "reverse_proxy"]  # bypass skips forward_auth

    # R3: Redfish transport errors wrap in DriverError; unexpected ValueError in apply/rollback rolls back cleanly
    bmc = base_graph.node_map()["truenas-r1-c1-ipmi"]
    assert isinstance(bmc.config, IpmiBmcConfig)
    rf_bmc = bmc.model_copy(
        update={"config": bmc.config.model_copy(update={"protocol": "redfish", "bmc_secret": None})}
    )
    rf_graph = TopologyGraph(
        racks=base_graph.racks,
        nodes=[rf_bmc if n.id == rf_bmc.id else n for n in base_graph.nodes],
        edges=base_graph.edges,
    )

    def _connect_err(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("redfish unreachable")

    with pytest.raises(DriverError, match="Redfish fan policy request failed"):
        await IpmiBmcDriver().apply_step(
            _step("rf-net", rf_bmc.id, "ipmi_bmc"),
            rf_graph,
            rf_graph,
            DriverContext(http_client_factory=_mock_client_factory(_connect_err)),
        )

    class _ExplodingDriver(_StubLiveDriver):
        async def apply_step(
            self, step: PlanStep, before_graph: TopologyGraph, after_graph: TopologyGraph, ctx: DriverContext
        ) -> StepOutcome:
            if step.node_id == "pihole-1":
                raise ValueError("unexpected decode error")
            return await super().apply_step(step, before_graph, after_graph, ctx)

        async def rollback_step(
            self, step: PlanStep, snapshot: ApplySnapshot, before_graph: TopologyGraph, ctx: DriverContext
        ) -> StepOutcome:
            raise ValueError("unexpected rollback boom")

    explode_app = _StubLiveDriver(("app_service",))
    explode_crit = _ExplodingDriver(("pihole_dns",))
    rt_exp = build_runtime(
        DataPaths(tmp_path / "explode-r3"),
        driver_registry=LiveDriverRegistry((explode_app, explode_crit)),
    )
    await rt_exp.start()
    try:
        topo_e = rt_exp.services["topology"]
        plan_e = rt_exp.services["planner"]
        inv_e = rt_exp.services["inventory"]
        assert isinstance(topo_e, TopologyService)
        assert isinstance(plan_e, PlannerService)
        assert isinstance(inv_e, InventoryService)
        await plan_e.update_config(
            PlannerConfig(approval_ttl_s=900, execution_mode="live_driver_apply", dead_man_grace_s=30)
        )
        await topo_e.create_draft(CreateDraftInput(draft_id="explode-draft", title="Explode"))
        st_e = topo_e.committed.node_map()["sillytavern-app"]
        ph_e = topo_e.committed.node_map()["pihole-1"]
        assert isinstance(st_e.config, AppServiceConfig) and isinstance(ph_e.config, PiholeDnsConfig)
        await topo_e.upsert_node(
            UpsertNodeInput(
                draft_id="explode-draft",
                node=st_e.model_copy(update={"config": st_e.config.model_copy(update={"enabled": False})}),
            )
        )
        await topo_e.upsert_node(
            UpsertNodeInput(
                draft_id="explode-draft",
                node=ph_e.model_copy(update={"config": ph_e.config.model_copy(update={"web_port": 8082})}),
            )
        )
        pe = await plan_e.simulate(SimulateInput(draft_id="explode-draft"))
        apre = await plan_e.mint_approval(
            MintApprovalInput(draft_id="explode-draft", expected_topology_hash=pe.topology_hash)
        )
        with pytest.raises(ActionError) as exp_err:
            await plan_e.apply(
                ApplyPlanInput(
                    draft_id="explode-draft",
                    expected_topology_hash=pe.topology_hash,
                    approval_token=apre.approval_token,
                )
            )
        assert exp_err.value.status == 502
        assert plan_e.state.active_run is None
        assert plan_e.state.recent_runs[-1].status == "rolled_back"
        # Also verify rollback ValueError is captured into a failed StepOutcome instead of escaping
        rb_fail = await plan_e._rollback_executed_steps(
            [(_step("s-rb", "pihole-1", "pihole_dns"), ApplySnapshot(node_id="pihole-1", driver_kind="pihole_dns"))],
            topo_e.committed,
            DriverContext(),
        )
        assert rb_fail[0].status == "failed" and "unexpected rollback boom" in rb_fail[0].detail

        # R13: probe_fleet captures driver probe exceptions cleanly in scan_warnings
        class _RaisingProbeDriver(_StubLiveDriver):
            async def observe(self, node: FleetNode, _graph: TopologyGraph, _ctx: DriverContext) -> Any:
                raise RuntimeError("socket timeout")

        inv_e._drivers = LiveDriverRegistry((_RaisingProbeDriver(("pihole_dns",)),))
        probed_err = await inv_e.probe_fleet(NoInput())
        assert any("pihole-1" in w and "RuntimeError" in w for w in probed_err.scan_warnings)
    finally:
        await rt_exp.stop()

    # R4: WireGuardDriver removes stale peers on apply and newly added peers + restores keepalive on rollback
    stale_pub = "sTaLe1Sh+m4yL0nO3qR9sT5uV7wX1yZ2aB3cD4eF5gH1="
    added_pub = "aDdEd2Sh+m4yL0nO3qR9sT5uV7wX1yZ2aB3cD4eF5gH2="
    wg_priv = "yAnz5Rg+l3xK9mN2pQ8rS4tU6vW0xY1zA2bC3dE4fG0="
    wg_dump = (
        f"{wg_priv}\t{stale_pub}\t51820\toff\n{stale_pub}\t(none)\t1.2.3.4:51820\t10.8.0.9/32\t1700000\t0\t0\t30\n"
    )
    wg_cmd = _RecordingCommandRunner({"wg show": (0, wg_dump, ""), "wg set": (0, "", "")})
    wg_ctx = DriverContext(cmd=wg_cmd, enrolled_wg_pubkeys={"workstation-1": stale_pub, "pihole-host": added_pub})
    wg_drv = WireGuardDriver()
    wg_node = base_graph.node_map()["wireguard-1"]
    wg_snap = await wg_drv.snapshot(wg_node, base_graph, wg_ctx)
    wg_after = TopologyGraph(
        racks=base_graph.racks,
        nodes=base_graph.nodes,
        edges=[
            *[e for e in base_graph.edges if e.id != "wg-peer-pc"],
            TopologyEdge(
                id="wg-new-pihole",
                source_node="wireguard-1",
                source_socket="peers",
                target_node="pihole-host",
                target_socket="wg-client",
                data=WireGuardPeerEdgeData(allowed_ips=["10.8.0.50/32"], keepalive_s=25),
            ),
        ],
    )
    wg_step = _step("wg-r4", "wireguard-1", "wireguard_vpn")
    wg_apply_out = await wg_drv.apply_step(wg_step, base_graph, wg_after, wg_ctx)
    assert "-peer:workstation-1" in wg_apply_out.changes and "+peer:pihole-host" in wg_apply_out.changes
    assert any(argv[-1] == "remove" and stale_pub in argv for argv, _ in wg_cmd.calls)
    # Simulate added peer now present in live dump during rollback -> rollback removes it & restores keepalive=30
    wg_cmd._responses["wg show"] = (
        0,
        f"{wg_priv}\t{stale_pub}\t51820\toff\n{added_pub}\t(none)\t1.2.3.4:51820\t10.8.0.50/32\t1700000\t0\t0\t25\n",
        "",
    )
    wg_cmd.calls.clear()
    wg_rb = await wg_drv.rollback_step(wg_step, wg_snap, base_graph, wg_ctx)
    assert wg_rb.status == "rolled_back"
    assert any(argv[-1] == "remove" and added_pub in argv for argv, _ in wg_cmd.calls)
    assert any("persistent-keepalive" in argv and "30" in argv and stale_pub in argv for argv, _ in wg_cmd.calls)

    # R7: plan_blade_clone_graph rejects non-blade occupant & decommissioned blade, and creates missing BMC
    non_blade_in_bay = base_graph.node_map()["brain-1"].model_copy(
        update={"rack_placement": base_graph.node_map()["truenas-r1-c2"].rack_placement}
    )
    removed_r1c2 = {"truenas-r1-c2", "truenas-r1-c2-ipmi"}
    g_non_blade = TopologyGraph(
        racks=base_graph.racks,
        nodes=[non_blade_in_bay if n.id == "brain-1" else n for n in base_graph.nodes if n.id not in removed_r1c2],
        edges=[e for e in base_graph.edges if e.source_node not in removed_r1c2 and e.target_node not in removed_r1c2],
    )
    with pytest.raises(ProfileError, match="non-blade"):
        plan_blade_clone_graph(g_non_blade, source_node_id="truenas-r1-c1", target_bays=[(1, 2)])

    decomm_blade = base_graph.node_map()["truenas-r1-c2"].model_copy(update={"lifecycle": "decommissioned"})
    g_decomm = TopologyGraph(
        racks=base_graph.racks,
        nodes=[decomm_blade if n.id == "truenas-r1-c2" else n for n in base_graph.nodes],
        edges=base_graph.edges,
    )
    with pytest.raises(ProfileError, match="decommissioned"):
        plan_blade_clone_graph(g_decomm, source_node_id="truenas-r1-c1", target_bays=[(1, 2)])

    r1c2_no_bmc_raw = base_graph.node_map()["truenas-r1-c2"]
    assert isinstance(r1c2_no_bmc_raw.config, TrueNasBladeConfig)
    r1c2_no_bmc = r1c2_no_bmc_raw.model_copy(
        update={"config": r1c2_no_bmc_raw.config.model_copy(update={"bmc_node_id": None})}
    )
    g_no_bmc = TopologyGraph(
        racks=base_graph.racks,
        nodes=[r1c2_no_bmc if n.id == "truenas-r1-c2" else n for n in base_graph.nodes if n.id != "truenas-r1-c2-ipmi"],
        edges=[
            e
            for e in base_graph.edges
            if e.source_node != "truenas-r1-c2-ipmi" and e.target_node != "truenas-r1-c2-ipmi"
        ],
    )
    repaired_graph, _ = plan_blade_clone_graph(g_no_bmc, source_node_id="truenas-r1-c1", target_bays=[(1, 2)])
    repaired_nodes = repaired_graph.node_map()
    assert "truenas-r1-c2-ipmi" in repaired_nodes
    repaired_bmc_edge = next(
        e for e in repaired_graph.edges if e.data.kind == "manages_bmc" and e.target_node == "truenas-r1-c2"
    )
    assert repaired_bmc_edge.source_socket == "manages" and repaired_bmc_edge.target_socket == "bmc"

    # R11: TrueNasDriver skips interleaved notification frames and handles null fields cleanly
    tn_key = "1-" + "C" * 48

    async def mock_tn_notify(ws: Any) -> None:
        async for raw in ws:
            req = json.loads(raw)
            cid = req["id"]
            method = req["method"]
            if method == "auth.login_with_api_key":
                await ws.send(json.dumps({"jsonrpc": "2.0", "method": "core.event", "params": {"type": "noise"}}))
                await ws.send(json.dumps({"jsonrpc": "2.0", "id": cid, "result": True}))
            elif method == "system.info":
                await ws.send(json.dumps({"jsonrpc": "2.0", "id": cid, "result": {"version": None}}))
            elif method == "pool.query":
                await ws.send(json.dumps({"jsonrpc": "2.0", "id": cid, "result": None}))
            elif method == "vm.query":
                await ws.send(json.dumps({"jsonrpc": "2.0", "id": cid, "result": [{"status": None}]}))

    async with websockets.serve(mock_tn_notify, "127.0.0.1", 0) as tn_srv:
        port = tn_srv.sockets[0].getsockname()[1]
        blade = base_graph.node_map()["truenas-r1-c1"]
        assert isinstance(blade.config, TrueNasBladeConfig)
        tn_n = blade.model_copy(
            update={
                "config": blade.config.model_copy(
                    update={"api_url": f"http://127.0.0.1:{port}", "api_secret": SecretRef(provider="env", ref="tnk")}
                )
            }
        )
        obs_tn = await TrueNasDriver().observe(
            tn_n, base_graph, DriverContext(secrets=DictSecretResolver({"tnk": tn_key}))
        )
        assert obs_tn.status == "online" and obs_tn.metrics["pools_online"] == 0 and obs_tn.metrics["vms_running"] == 0

    # R12: PiholeDriver handles {"config": null} and closes session via DELETE /api/auth
    ph_calls: list[tuple[str, str, str | None]] = []

    def ph_r12_handler(request: httpx.Request) -> httpx.Response:
        ph_calls.append((request.method, request.url.path, request.headers.get("X-FTL-SID")))
        if request.url.path == "/api/auth" and request.method == "POST":
            return httpx.Response(200, json={"session": {"sid": "sid-r12"}})
        if request.url.path == "/api/auth" and request.method == "DELETE":
            return httpx.Response(204)
        if request.url.path in {"/api/config/dns/hosts", "/api/config/dns/cnameRecords"}:
            return httpx.Response(200, json={"config": None})
        return httpx.Response(200, json={"queries": None})

    ph_n = base_graph.node_map()["pihole-1"]
    assert isinstance(ph_n.config, PiholeDnsConfig)
    ph_r12_node = ph_n.model_copy(
        update={"config": ph_n.config.model_copy(update={"api_secret": SecretRef(provider="env", ref="phk")})}
    )
    ph_r12_ctx = DriverContext(
        secrets=DictSecretResolver({"phk": "ph-pass"}),
        http_client_factory=_mock_client_factory(ph_r12_handler),
    )
    ph_r12_drv = PiholeDriver()
    ph_r12_obs = await ph_r12_drv.observe(ph_r12_node, base_graph, ph_r12_ctx)
    assert ph_r12_obs.status == "online" and ph_r12_obs.metrics["queries_total"] == 0
    # Second observe reuses cached SID without churning POST /api/auth
    ph_r12_obs2 = await ph_r12_drv.observe(ph_r12_node, base_graph, ph_r12_ctx)
    assert ph_r12_obs2.status == "online"
    assert ph_calls.count(("POST", "/api/auth", None)) == 1
    ph_r12_snap = await ph_r12_drv.snapshot(ph_r12_node, base_graph, ph_r12_ctx)
    assert ph_r12_snap.payload["hosts"] == [] and ph_r12_snap.payload["cnameRecords"] == []
    assert ph_calls.count(("DELETE", "/api/auth", "sid-r12")) == 1


async def test_milestone_24_step1_honest_status_pihole_dns_seed_corrections_and_preflight(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, secret_cli: dict[str, str]
) -> None:
    """Step 1: honest offline/drift statuses, Pi-hole UDP :53 probe, TTL secret cache, preflight, and seed diff."""
    from homelab_fleet.domain.planner import build_plan
    from homelab_fleet.domain.seed import build_seed_corrections_graph
    from homelab_fleet.domain.topology import Draft, GatewayConfig, HttpUpstreamEdgeData
    from homelab_fleet.drivers.base import NodeObservation
    from homelab_fleet.drivers.protocol import _encode_dns_query
    from homelab_fleet.services.dashboard import ToggleServiceInput
    from homelab_fleet.services.topology import StageSeedCorrectionsInput

    # 1. RuntimeSecretResolver TTL cache avoids repeated CLI calls
    call_log = tmp_path / "bw-calls.txt"
    secret_cli["bw"] = (
        f"from pathlib import Path\nwith Path({str(call_log)!r}).open('a', encoding='utf-8') as log:\n"
        "    log.write('hit\\n')\nprint('cached-secret')"
    )
    cached_res = RuntimeSecretResolver(timeout_s=5.0, cache_ttl_s=60.0)
    ref = SecretRef(provider="bitwarden", ref="pihole-key")
    assert (await cached_res.resolve(ref)).reveal() == "cached-secret"
    assert (await cached_res.resolve(ref)).reveal() == "cached-secret"
    assert len(call_log.read_text(encoding="utf-8").splitlines()) == 1
    cached_res.clear_cache()
    assert (await cached_res.resolve(ref)).reveal() == "cached-secret"
    assert len(call_log.read_text(encoding="utf-8").splitlines()) == 2

    # 2. Pi-hole UDP :53 probe: live without API token -> online, SERVFAIL -> degraded, timeout -> offline, 401 refresh
    assert len(_encode_dns_query(0x1234, "pi.hole")) > 12
    graph = default_topology()
    ph_node = graph.node_map()["pihole-1"]
    assert isinstance(ph_node.config, PiholeDnsConfig) and ph_node.config.web_port == 8080
    ph_drv = PiholeDriver()

    async def _dns_ok(_h: str, _p: int, _q: str, _t: float) -> tuple[int, float]:
        return 0, 2.4

    async def _dns_servfail(_h: str, _p: int, _q: str, _t: float) -> tuple[int, float]:
        return 2, 3.1

    async def _dns_timeout(_h: str, _p: int, _q: str, _t: float) -> tuple[int, float]:
        raise TimeoutError("dns timeout")

    # Missing secret + live :53 -> online (not offline/unknown!); wrong API key 401 + live :53 -> degraded
    ctx_no_key = DriverContext(
        secrets=DictSecretResolver({}),
        dns_probe=_dns_ok,
        http_client_factory=_mock_client_factory(lambda _r: httpx.Response(401, json={})),
    )
    obs_no_key = await ph_drv.observe(ph_node, graph, ctx_no_key)
    assert obs_no_key.status == "online" and obs_no_key.metrics["dns_latency_ms"] == 2.4
    ctx_bad_auth = DriverContext(
        secrets=DictSecretResolver({"bw://homelab/pihole/api-token": "wrong-pw"}),
        dns_probe=_dns_ok,
        http_client_factory=_mock_client_factory(lambda _r: httpx.Response(401, json={})),
    )
    assert (await ph_drv.observe(ph_node, graph, ctx_bad_auth)).status == "degraded"
    assert (await ph_drv.observe(ph_node, graph, DriverContext(dns_probe=_dns_servfail))).status == "degraded"
    assert (await ph_drv.observe(ph_node, graph, DriverContext(dns_probe=_dns_timeout))).status == "offline"

    # Expired cached SID triggers single 401 re-auth transparently and clears RuntimeSecretResolver cache
    auth_count = 0
    stats_calls = 0

    def _sid_expire_handler(request: httpx.Request) -> httpx.Response:
        nonlocal auth_count, stats_calls
        if request.url.path == "/api/auth":
            auth_count += 1
            return httpx.Response(200, json={"session": {"sid": f"sid-{auth_count}"}})
        stats_calls += 1
        if request.headers.get("X-FTL-SID") == "sid-1" and stats_calls >= 2:
            return httpx.Response(401, json={})
        return httpx.Response(200, json={"queries": {"total": 100, "blocked": 20}})

    cli_lookups = 0

    class _FakeCliResolver(RuntimeSecretResolver):
        async def _exec_secret_cli(self, argv: list[str], *, label: str) -> str:
            nonlocal cli_lookups
            del argv, label
            cli_lookups += 1
            return "secret-pw"

    rot_resolver = _FakeCliResolver(cache_ttl_s=300.0)
    ctx_sid = DriverContext(
        secrets=rot_resolver,
        dns_probe=_dns_ok,
        http_client_factory=_mock_client_factory(_sid_expire_handler),
    )
    obs_s1 = await ph_drv.observe(ph_node, graph, ctx_sid)
    obs_s2 = await ph_drv.observe(ph_node, graph, ctx_sid)
    assert obs_s1.status == "online" and obs_s2.status == "online" and auth_count == 2
    assert cli_lookups == 2

    # 3. DashboardService: local psutil precedence, offline vs degraded, disabled-but-running drift, Pi-hole lookup
    rt = build_runtime(DataPaths(tmp_path / "step1-dash"))
    await rt.start()
    try:
        dash = rt.services["dashboard"]
        topo = rt.services["topology"]
        assert isinstance(dash, DashboardService) and isinstance(topo, TopologyService)
        # Pi-hole observation keyed by pihole-1 updates Pi-hole card to online!
        dash._on_observation(NodeObservation(node_id="pihole-1", status="online", observed_at=1.0, detail="live"))
        by_id = {c.node_id: c for c in dash.state.cards}
        assert by_id["pihole-1"].status == "online" and by_id["pihole-1"].status_source == "observed"
        assert by_id["bitwarden-app"].title == "Vaultwarden"
        assert by_id["forge-dashboard-app"].title == "Forge Dashboard"
        assert by_id["comfyui-app"].status == "planned"
        # Local host observation: on-demand port 8000 NOT listening -> stopped; desired_state 8760 listening -> online
        od_ws = FleetNode(
            id="ws-ondemand-app",
            label="Workstation On-Demand",
            config=AppServiceConfig(
                host_node_id="workstation-1",
                category="AI & Creative",
                runtime="systemd",
                bind_host="127.0.0.1",
                port=8000,
                launch_url="http://127.0.0.1:8000",
                lifecycle_policy="on_demand",
                controllable=True,
            ),
        )
        from homelab_fleet.domain.topology import HostsWorkloadEdgeData as _HostsData

        await topo.commit_direct(
            expected_revision=topo.committed.revision,
            next_graph=topo.committed.model_copy(
                update={
                    "nodes": [*topo.committed.nodes, od_ws],
                    "edges": [
                        *topo.committed.edges,
                        TopologyEdge(
                            id="host-pc-ws-ondemand",
                            source_node="workstation-1",
                            source_socket="workloads",
                            target_node="ws-ondemand-app",
                            target_socket="hosted-on",
                            data=_HostsData(isolation="native"),
                        ),
                    ],
                }
            ),
            label="setup-ws-ondemand",
        )
        dash._on_observation(
            NodeObservation(node_id="workstation-1", status="online", observed_at=2.0, listening_ports=[8760])
        )
        by_id2 = {c.node_id: c for c in dash.state.cards}
        assert by_id2["ws-ondemand-app"].status == "stopped" and by_id2["ws-ondemand-app"].drift is False
        assert by_id2["forge-dashboard-app"].status == "online" and by_id2["forge-dashboard-app"].drift is False
        # Disabled service whose port IS listening -> online + drift=True!
        await dash.toggle_service(ToggleServiceInput(node_id="forge-dashboard-app", enabled=False))
        by_id3 = {c.node_id: c for c in dash.state.cards}
        assert by_id3["forge-dashboard-app"].status == "online" and by_id3["forge-dashboard-app"].drift is True

        # Additional DashboardService status branches (local/direct/infra states)
        dash._on_observation(
            NodeObservation(node_id="workstation-1", status="online", observed_at=3.0, listening_ports=[])
        )
        dash._on_observation(NodeObservation(node_id="ws-ondemand-app", status="degraded", observed_at=3.0))
        assert {c.node_id: c for c in dash.state.cards}["ws-ondemand-app"].status == "degraded"
        dash._on_observation(NodeObservation(node_id="ws-ondemand-app", status="offline", observed_at=3.1))
        assert {c.node_id: c for c in dash.state.cards}["ws-ondemand-app"].status == "stopped"
        dash._on_observation(NodeObservation(node_id="workstation-1", status="degraded", observed_at=3.2))
        assert {c.node_id: c for c in dash.state.cards}["ws-ondemand-app"].status == "degraded"
        dash._on_observation(NodeObservation(node_id="brain-1", status="degraded", observed_at=3.2))
        assert {c.node_id: c for c in dash.state.cards}["bitwarden-app"].status == "degraded"
        dash._on_observation(NodeObservation(node_id="bitwarden-app", status="offline", observed_at=3.3))
        assert {c.node_id: c for c in dash.state.cards}["bitwarden-app"].status == "offline"
        dash._on_observation(NodeObservation(node_id="pihole-1", status="offline", observed_at=3.3))
        assert {c.node_id: c for c in dash.state.cards}["pihole-1"].status == "offline"
        dash._on_observation(NodeObservation(node_id="pihole-1", status="degraded", observed_at=3.4))
        assert {c.node_id: c for c in dash.state.cards}["pihole-1"].status == "degraded"
        dash._on_observation(NodeObservation(node_id="pihole-1", status="unknown", observed_at=3.5))
        assert {c.node_id: c for c in dash.state.cards}["pihole-1"].status == "unknown"
    finally:
        await rt.stop()

    # 3b. Real loopback UDP DNS probe (valid reply, mismatched txid, timeout) + uncached Pi-hole 401 path
    import struct

    from homelab_fleet.drivers.protocol import udp_dns_probe

    loop = asyncio.get_running_loop()
    mismatched_mode = False

    class _FakeDnsServer(asyncio.DatagramProtocol):
        def connection_made(self, transport: asyncio.BaseTransport) -> None:
            self.transport = transport

        def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
            txid = struct.unpack("!H", data[:2])[0]
            resp_txid = (txid ^ 0xFFFF) if mismatched_mode else txid
            reply = struct.pack("!HHHHHH", resp_txid, 0x8180, 1, 0, 0, 0)
            assert isinstance(self.transport, asyncio.DatagramTransport)
            self.transport.sendto(reply, addr)

    dns_transport, _ = await loop.create_datagram_endpoint(_FakeDnsServer, local_addr=("127.0.0.1", 0))
    try:
        dns_port = int(dns_transport.get_extra_info("sockname")[1])
        rcode, latency_ms = await udp_dns_probe("127.0.0.1", dns_port, "pi.hole", 1.0)
        assert rcode == 0 and latency_ms >= 0.0
        mismatched_mode = True
        with pytest.raises(OSError, match="malformed or mismatched"):
            await udp_dns_probe("127.0.0.1", dns_port, "pi.hole", 1.0)
    finally:
        dns_transport.close()

    # Pi-hole observe with sid_ttl_s=0.0 and 401 stats (no api_secret) while DNS :53 is live -> online
    ph_no_secret = ph_node.model_copy(update={"config": ph_node.config.model_copy(update={"api_secret": None})})
    ph_drv_nocache = PiholeDriver(sid_ttl_s=0.0)
    ctx_401_live = DriverContext(
        dns_probe=_dns_ok,
        http_client_factory=_mock_client_factory(lambda _r: httpx.Response(401, json={})),
    )
    obs_401_live = await ph_drv_nocache.observe(ph_no_secret, graph, ctx_401_live)
    assert obs_401_live.status == "online" and "API auth HTTP 401" in obs_401_live.detail

    # 3c. DHCP-aware IP allocator edge cases (no gateway fallback + exhausted static pool error)
    no_gw_graph = TopologyGraph(
        racks=graph.racks,
        nodes=[n for n in graph.nodes if n.id not in {"gateway-1", "truenas-r2-c2", "truenas-r2-c2-ipmi"}],
        edges=[
            e
            for e in graph.edges
            if e.source_node not in {"gateway-1", "truenas-r2-c2", "truenas-r2-c2-ipmi"}
            and e.target_node not in {"gateway-1", "truenas-r2-c2", "truenas-r2-c2-ipmi"}
        ],
    )
    no_gw_cloned, no_gw_ids = plan_blade_clone_graph(no_gw_graph, source_node_id="truenas-r1-c1", target_bays=[(2, 2)])
    assert no_gw_ids == ["truenas-r2-c2"]
    assert no_gw_cloned.node_map()["truenas-r2-c2"] is not None

    full_dhcp_nodes = [
        n.model_copy(
            update={
                "config": n.config.model_copy(
                    update={
                        "lan_cidr": "192.168.2.0/29",
                        "dhcp_range_start": "192.168.2.1",
                        "dhcp_range_end": "192.168.2.6",
                    }
                )
            }
        )
        if n.id == "gateway-1" and isinstance(n.config, GatewayConfig)
        else n
        for n in graph.nodes
        if n.id not in {"truenas-r2-c2", "truenas-r2-c2-ipmi"}
    ]
    with pytest.raises(ProfileError, match="no free static IP"):
        plan_blade_clone_graph(
            TopologyGraph(
                racks=graph.racks,
                nodes=full_dhcp_nodes,
                edges=[
                    e
                    for e in graph.edges
                    if e.source_node not in {"truenas-r2-c2", "truenas-r2-c2-ipmi"}
                    and e.target_node not in {"truenas-r2-c2", "truenas-r2-c2-ipmi"}
                ],
            ),
            source_node_id="truenas-r1-c1",
            target_bays=[(2, 2)],
        )

    # Fresh seed itself must have ZERO IP_INSIDE_DHCP_POOL warnings!
    clean_plan = build_plan(
        graph,
        Draft(draft_id="clean-seed", title="Clean seed", base_revision=1, created_at=1.0, graph=graph),
    )
    assert not any(d.code == "IP_INSIDE_DHCP_POOL" for d in clean_plan.diagnostics)

    # 4. Preflight: UPSTREAM_LOOPBACK_BIND (error) and IP_INSIDE_DHCP_POOL (warning)
    bad_loopback_edge = TopologyEdge(
        id="http-loopback-bad",
        source_node="caddy-1",
        source_socket="upstreams",
        target_node="forge-dashboard-app",
        target_socket="http-in",
        data=HttpUpstreamEdgeData(hostname="forge.home.arpa", upstream_port=8760, auth_required=True),
    )
    dhcp_overlap_nodes = [
        n.model_copy(update={"config": n.config.model_copy(update={"management_ip": "192.168.2.50"})})
        if n.id == "unifi-sw-1" and isinstance(n.config, UniFiSwitchConfig)
        else n
        for n in graph.nodes
    ]
    lb_plan = build_plan(
        graph,
        Draft(
            draft_id="lb-err",
            title="Loopback upstream",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=graph.racks, nodes=dhcp_overlap_nodes, edges=[*graph.edges, bad_loopback_edge]),
        ),
    )
    assert lb_plan.blocked is True
    assert any(d.code == "UPSTREAM_LOOPBACK_BIND" and d.severity == "error" for d in lb_plan.diagnostics)
    # unifi-sw-1 placed at .50 inside .20..254 emits IP_INSIDE_DHCP_POOL warning (non-blocking)
    assert any(d.code == "IP_INSIDE_DHCP_POOL" and d.severity == "warning" for d in lb_plan.diagnostics)

    # 5. stage-seed-corrections updates a full legacy pre-2.4 committed DB cleanly while preserving custom nodes
    from homelab_fleet.domain.topology import AuthPolicyEdgeData, DnsRecordEdgeData, DockerStackConfig, LinuxHostConfig

    legacy_nodes: list[FleetNode] = []
    for n in graph.nodes:
        if n.id == "gateway-1" and isinstance(n.config, GatewayConfig):
            legacy_nodes.append(
                n.model_copy(
                    update={
                        "label": "Gateway (.1)",
                        "config": n.config.model_copy(
                            update={"dhcp_range_start": "192.168.2.100", "dhcp_range_end": "192.168.2.220"}
                        ),
                    }
                )
            )
        elif n.id == "unifi-sw-1" and isinstance(n.config, UniFiSwitchConfig):
            legacy_nodes.append(
                n.model_copy(update={"config": n.config.model_copy(update={"management_ip": "192.168.2.20"})})
            )
        elif n.id == "bitwarden-app":
            legacy_nodes.append(n.model_copy(update={"label": "Bitwarden / Vaultwarden"}))
        elif n.id == "pihole-1" and isinstance(n.config, PiholeDnsConfig):
            legacy_nodes.append(
                n.model_copy(
                    update={"config": n.config.model_copy(update={"web_port": 80, "local_domain": "home.arpa"})}
                )
            )
        elif n.id == "brain-docker" and isinstance(n.config, DockerStackConfig):
            legacy_nodes.append(
                n.model_copy(
                    update={"config": n.config.model_copy(update={"compose_path": "/opt/homelab/docker-compose.yml"})}
                )
            )
        elif n.id == "truenas-r2-c2" and isinstance(n.config, TrueNasBladeConfig):
            legacy_nodes.append(
                n.model_copy(
                    update={
                        "params": {**n.params, "mgmt_ip": "192.168.2.10"},
                        "config": n.config.model_copy(
                            update={"management_ip": "192.168.2.10", "api_url": "https://192.168.2.10"}
                        ),
                    }
                )
            )
        elif n.id == "truenas-r2-c2-ipmi" and isinstance(n.config, IpmiBmcConfig):
            legacy_nodes.append(
                n.model_copy(update={"config": n.config.model_copy(update={"management_ip": "192.168.2.11"})})
            )
        elif n.id == "workstation-1" and isinstance(n.config, LinuxHostConfig):
            legacy_nodes.append(
                n.model_copy(
                    update={
                        "label": "workstation-1.home.arpa (Workstation)",
                        "config": n.config.model_copy(update={"management_ip": "192.168.2.50"}),
                    }
                )
            )
        elif n.id == "sillytavern-app" and isinstance(n.config, AppServiceConfig):
            legacy_nodes.append(
                n.model_copy(
                    update={
                        "tags": ["ai", "workstation"],
                        "config": n.config.model_copy(
                            update={
                                "host_node_id": "workstation-1",
                                "runtime": "external",
                                "bind_host": "0.0.0.0",
                                "launch_url": "http://192.168.2.50:8000",
                                "compose_service": None,
                            }
                        ),
                    }
                )
            )
        elif n.id == "comfyui-app" and isinstance(n.config, AppServiceConfig):
            legacy_nodes.append(
                n.model_copy(
                    update={
                        "lifecycle": "live",
                        "tags": ["ai", "local-gpu", "custom-user-tag"],
                        "config": n.config.model_copy(
                            update={
                                "bind_host": "0.0.0.0",
                                "launch_url": "http://192.168.2.50:8188",
                                "controllable": True,
                                "enabled": True,
                            }
                        ),
                    }
                )
            )
        elif n.id == "forge-dashboard-app" and isinstance(n.config, AppServiceConfig):
            legacy_nodes.append(
                n.model_copy(
                    update={
                        "label": "forge dashboard",
                        "config": n.config.model_copy(
                            update={"bind_host": "0.0.0.0", "launch_url": "http://192.168.2.50:8760"}
                        ),
                    }
                )
            )
        else:
            legacy_nodes.append(n)
    # Include a user-added non-seed node to prove it is preserved verbatim
    legacy_nodes.append(
        FleetNode(
            id="custom-user-app",
            label="Custom App",
            lifecycle="live",
            config=AppServiceConfig(
                host_node_id="workstation-1",
                category="Custom",
                port=9999,
                launch_url="http://127.0.0.1:9999",
            ),
        )
    )
    from homelab_fleet.domain.topology import HostsWorkloadEdgeData as _LegacyHostsData

    legacy_drop_ids = {"host-brain-sillytavern", "http-sillytavern", "dns-sillytavern", "dns-tavern", "dns-fleet"}
    legacy_edges = [
        e.model_copy(
            update={
                "data": e.data.model_copy(update={"justification": "Bitwarden/Vaultwarden handles its own native 2FA."})
            }
        )
        if e.id == "auth-vault-bypass" and isinstance(e.data, AuthPolicyEdgeData)
        else e
        for e in graph.edges
        if e.id not in legacy_drop_ids
    ] + [
        TopologyEdge(
            id="host-pc-sillytavern",
            source_node="workstation-1",
            source_socket="workloads",
            target_node="sillytavern-app",
            target_socket="hosted-on",
            data=_LegacyHostsData(isolation="native"),
        ),
        TopologyEdge(
            id="http-sillytavern",
            source_node="caddy-1",
            source_socket="upstreams",
            target_node="sillytavern-app",
            target_socket="http-in",
            data=HttpUpstreamEdgeData(hostname="tavern.home.arpa", upstream_port=8000, auth_required=True),
        ),
        TopologyEdge(
            id="dns-tavern",
            source_node="pihole-1",
            source_socket="records",
            target_node="caddy-1",
            target_socket="dns-target",
            data=DnsRecordEdgeData(fqdn="tavern.home.arpa", record_type="A", target_ip="192.168.2.2"),
        ),
    ]
    legacy_graph = TopologyGraph(racks=graph.racks, nodes=legacy_nodes, edges=legacy_edges)
    corrected, changes = build_seed_corrections_graph(legacy_graph)
    assert len(changes) >= 12
    assert "custom-user-app" in corrected.node_map()
    assert corrected.node_map()["bitwarden-app"].label == "Vaultwarden"
    assert corrected.node_map()["forge-dashboard-app"].label == "Forge Dashboard"
    assert corrected.node_map()["comfyui-app"].lifecycle == "planned"
    assert "custom-user-tag" in corrected.node_map()["comfyui-app"].tags
    assert "planned" in corrected.node_map()["comfyui-app"].tags
    sw_corr = corrected.node_map()["unifi-sw-1"].config
    assert isinstance(sw_corr, UniFiSwitchConfig) and sw_corr.management_ip == "192.168.2.19"
    http_st_corr = corrected.edge_map()["http-sillytavern"]
    assert isinstance(http_st_corr.data, HttpUpstreamEdgeData) and http_st_corr.data.hostname == "sillytavern.internal"
    dns_tavern_corr = corrected.edge_map()["dns-tavern"]
    assert isinstance(dns_tavern_corr.data, DnsRecordEdgeData) and dns_tavern_corr.data.fqdn == "tavern.internal"
    ph_corr = corrected.node_map()["pihole-1"].config
    assert isinstance(ph_corr, PiholeDnsConfig) and ph_corr.web_port == 8080 and ph_corr.local_domain == "box"

    # End-to-end service + CLI stage-seed-corrections
    seed_dir = tmp_path / "seed-corr"
    rt_corr = build_runtime(DataPaths(seed_dir))
    await rt_corr.start()
    try:
        topo_c = rt_corr.services["topology"]
        assert isinstance(topo_c, TopologyService)
        await rt_corr.db.kv_put("topology", "committed", legacy_graph.model_dump(mode="json"))
        staged = await topo_c.stage_seed_corrections(StageSeedCorrectionsInput(draft_id="fix-seed"))
        assert staged.draft_id == "fix-seed"
        assert staged.graph.node_map()["bitwarden-app"].label == "Vaultwarden"
    finally:
        await rt_corr.stop()


def test_cli_stage_seed_corrections(tmp_path: Path) -> None:
    """CLI `stage-seed-corrections` returns 1 when up-to-date and 0 when legacy seed defaults are staged."""
    seed_dir = tmp_path / "seed-corr-cli"
    # Fresh seeded DB already matches current seed -> exit 1 cleanly
    assert cli_main(["--data-dir", str(seed_dir), "stage-seed-corrections", "--draft-id", "noop-seed"]) == 1

    # Inject legacy seed node labels/values via Database kv_put -> CLI stages a reviewable correction draft (exit 0)
    graph = default_topology()
    legacy_nodes = [
        n.model_copy(update={"label": "Bitwarden / Vaultwarden"}) if n.id == "bitwarden-app" else n for n in graph.nodes
    ]
    legacy = TopologyGraph(racks=graph.racks, nodes=legacy_nodes, edges=graph.edges)

    async def _seed_legacy() -> None:
        rt = build_runtime(DataPaths(seed_dir))
        await rt.start()
        try:
            await rt.db.kv_put("topology", "committed", legacy.model_dump(mode="json"))
        finally:
            await rt.stop()

    asyncio.run(_seed_legacy())
    assert cli_main(["--data-dir", str(seed_dir), "stage-seed-corrections", "--draft-id", "fix-seed-cli"]) == 0


async def test_milestone_24_step2_execution_hardening_b3_b4_b6_s5(tmp_path: Path) -> None:
    """Verify M2.4 Step 2 hardening: B3 risk floors, B4 local-host guard, B6 Pi-hole scoping, S5 single lock."""
    from homelab_fleet.domain.planner import _EXECUTION_CONFIG_FIELDS, FieldChange, build_plan
    from homelab_fleet.domain.topology import DnsRecordEdgeData, Draft
    from homelab_fleet.drivers.pihole import owned_dns_fqdns
    from homelab_fleet.services.dashboard import ToggleServiceInput

    # R4: Every field in _EXECUTION_CONFIG_FIELDS must be a real AppServiceConfig field
    assert set(AppServiceConfig.model_fields) >= _EXECUTION_CONFIG_FIELDS

    graph = default_topology()
    nodes = graph.node_map()
    st_node = nodes["sillytavern-app"]
    assert isinstance(st_node.config, AppServiceConfig)

    # 1. B3: Pure enabled toggle stays low risk, whereas execution-binding mutations elevate to high risk!
    toggle_graph = TopologyGraph(
        racks=graph.racks,
        nodes=[
            st_node.model_copy(update={"config": st_node.config.model_copy(update={"enabled": False})})
            if n.id == st_node.id
            else n
            for n in graph.nodes
        ],
        edges=graph.edges,
    )
    toggle_plan = build_plan(
        graph, Draft(draft_id="pure-toggle", title="Toggle", base_revision=1, created_at=1.0, graph=toggle_graph)
    )
    assert toggle_plan.highest_risk == "low"

    b3_mutations = [
        ("runtime", st_node.model_copy(update={"config": st_node.config.model_copy(update={"runtime": "systemd"})})),
        (
            "host",
            st_node.model_copy(update={"config": st_node.config.model_copy(update={"host_node_id": "workstation-1"})}),
        ),
        (
            "forge-id",
            st_node.model_copy(update={"config": st_node.config.model_copy(update={"forge_project_id": "evil"})}),
        ),
        (
            "compose-service",
            st_node.model_copy(update={"config": st_node.config.model_copy(update={"compose_service": "evil-svc"})}),
        ),
        (
            "contract-id",
            st_node.model_copy(update={"config": st_node.config.model_copy(update={"service_contract_id": "evil"})}),
        ),
        (
            "descriptor-sha",
            st_node.model_copy(update={"config": st_node.config.model_copy(update={"descriptor_sha256": "a" * 64})}),
        ),
        (
            "policy",
            st_node.model_copy(update={"config": st_node.config.model_copy(update={"lifecycle_policy": "on_demand"})}),
        ),
        ("systemd-unit", st_node.model_copy(update={"overrides": {"systemd_unit": "evil.service"}})),
        ("compose-file", st_node.model_copy(update={"overrides": {"compose_file": "/tmp/evil.yml"}})),
        ("manifest-hash", st_node.model_copy(update={"overrides": {"manifest_sha256": "0" * 64}})),
        ("descriptor-hash", st_node.model_copy(update={"overrides": {"descriptor_sha256": "1" * 64}})),
        ("supervisor", st_node.model_copy(update={"overrides": {"supervisor": {"kind": "systemd-user"}}})),
    ]
    for slug, mutated in b3_mutations:
        mut_edges = [
            e.model_copy(update={"source_node": "workstation-1"})
            if slug == "host" and e.id == "host-brain-sillytavern"
            else e
            for e in graph.edges
        ]
        mut_graph = TopologyGraph(
            racks=graph.racks,
            nodes=[mutated if n.id == st_node.id else n for n in graph.nodes],
            edges=mut_edges,
        )
        mut_plan = build_plan(
            graph, Draft(draft_id=f"b3-{slug}", title=slug, base_revision=1, created_at=1.0, graph=mut_graph)
        )
        assert mut_plan.highest_risk in {"high", "control_plane_critical"}, (
            f"expected high+ risk for {slug}, got {mut_plan.highest_risk}"
        )

    # Flipping controllable False -> True and creating a new systemd app_service also require high-risk approval
    comfy = nodes["comfyui-app"]
    assert isinstance(comfy.config, AppServiceConfig)
    comfy_ctrl = comfy.model_copy(update={"config": comfy.config.model_copy(update={"controllable": True})})
    comfy_plan = build_plan(
        graph,
        Draft(
            draft_id="b3-ctrl",
            title="Enable control",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(
                racks=graph.racks,
                nodes=[comfy_ctrl if n.id == comfy.id else n for n in graph.nodes],
                edges=graph.edges,
            ),
        ),
    )
    assert comfy_plan.highest_risk == "high"

    new_sys_app = FleetNode(
        id="new-sys-app",
        label="New Systemd App",
        config=AppServiceConfig(
            host_node_id="workstation-1",
            runtime="systemd",
            port=9111,
            launch_url="http://127.0.0.1:9111",
            controllable=True,
        ),
        overrides={"systemd_unit": "new.service"},
    )
    new_app_plan = build_plan(
        graph,
        Draft(
            draft_id="b3-create",
            title="Create systemd app",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=graph.racks, nodes=[*graph.nodes, new_sys_app], edges=graph.edges),
        ),
    )
    assert new_app_plan.highest_risk == "high"
    # R5: Creating any non-external app_service (including truenas_app) requires high-risk approval
    new_tn_app = FleetNode(
        id="new-tn-app",
        label="New TrueNAS App",
        config=AppServiceConfig(
            host_node_id="truenas-r1-c1",
            runtime="truenas_app",
            port=9112,
            launch_url="http://192.168.2.4:9112",
            controllable=True,
        ),
    )
    new_tn_plan = build_plan(
        graph,
        Draft(
            draft_id="b3-create-tn",
            title="Create TrueNAS app",
            base_revision=1,
            created_at=1.0,
            graph=TopologyGraph(racks=graph.racks, nodes=[*graph.nodes, new_tn_app], edges=graph.edges),
        ),
    )
    assert new_tn_plan.highest_risk == "high"

    # 2. B4 + R1 + R8: AppServiceDriver verifies both local_host_node_id AND observed_hostname; allows metadata updates
    runner = _RecordingCommandRunner()
    app_drv = AppServiceDriver()
    remote_sys_node = nodes["bitwarden-app"].model_copy(
        update={
            "config": nodes["bitwarden-app"].config.model_copy(update={"runtime": "systemd", "controllable": True}),
            "overrides": {"systemd_unit": "vaultwarden.service"},
        }
    )
    remote_sys_graph = TopologyGraph(
        racks=graph.racks,
        nodes=[remote_sys_node if n.id == "bitwarden-app" else n for n in graph.nodes],
        edges=graph.edges,
    )
    with pytest.raises(DriverError, match="remote host"):
        await app_drv.apply_step(
            _step("step-rem", "bitwarden-app", "app_service", "stop"),
            remote_sys_graph,
            remote_sys_graph,
            DriverContext(cmd=runner, local_host_node_id=None, observed_hostname="workstation-1.home.arpa"),
        )
    with pytest.raises(DriverError, match="remote host"):
        await app_drv.apply_step(
            _step("step-rem2", "bitwarden-app", "app_service", "stop"),
            remote_sys_graph,
            remote_sys_graph,
            DriverContext(cmd=runner, local_host_node_id="workstation-1", observed_hostname="workstation-1.home.arpa"),
        )
    # R1: Wrong machine hostname fails closed even if local_host_node_id matches!
    with pytest.raises(DriverError, match="does not match"):
        await app_drv.apply_step(
            _step("step-wrong-box", "bitwarden-app", "app_service", "stop"),
            remote_sys_graph,
            remote_sys_graph,
            DriverContext(cmd=runner, local_host_node_id="brain-1", observed_hostname="some-other-host"),
        )
    assert runner.calls == []
    # R8: Pure descriptive metadata update on a remote systemd app does not invoke local commands
    meta_step = PlanStep(
        step_id="update-bitwarden-app",
        node_id="bitwarden-app",
        node_kind="app_service",
        driver="app_service",
        operation="update",
        risk="medium",
        summary="Rename Vaultwarden",
        changes=[FieldChange(field="label", before="Vaultwarden", after="Vaultwarden Prod")],
        verification=VerificationSpec(check_kind="driver_observe", target="bitwarden-app"),
    )
    ext_outcome = await app_drv.apply_step(
        meta_step,
        remote_sys_graph,
        remote_sys_graph,
        DriverContext(cmd=runner, local_host_node_id="workstation-1", observed_hostname="workstation-1.home.arpa"),
    )
    assert ext_outcome.status == "ok" and ext_outcome.changes == ["desired_state:metadata_only"] and runner.calls == []
    ext_rb = await app_drv.rollback_step(
        meta_step,
        ApplySnapshot(node_id="bitwarden-app", driver_kind="app_service", payload={"enabled": True}),
        remote_sys_graph,
        DriverContext(cmd=runner, local_host_node_id="workstation-1", observed_hostname="workstation-1.home.arpa"),
    )
    assert ext_rb.status == "rolled_back" and runner.calls == []

    # 3. B6 + R6: Ownership-scoped Pi-hole DNS reconcile preserves unmanaged & multi-name mixed lines!
    live_hosts = [
        "192.168.2.99 manual-unmanaged.home.arpa",
        "192.168.2.88 old-managed.home.arpa",
        "192.168.2.88 old-managed.home.arpa unmanaged-extra-alias.home.arpa",
        "192.168.2.2 vault.home.arpa",
    ]
    live_cnames = [
        "manual-alias.home.arpa,router.home.arpa",
        "old-alias.home.arpa,brain-1",
    ]

    def b6_pihole_handler(request: httpx.Request) -> httpx.Response:
        from urllib.parse import unquote

        path = request.url.path
        if path == "/api/auth":
            return httpx.Response(200, json={"session": {"sid": "sid-b6"}})
        if path == "/api/config/dns/hosts":
            return httpx.Response(200, json={"config": {"dns": {"hosts": list(live_hosts)}}})
        if path == "/api/config/dns/cnameRecords":
            return httpx.Response(200, json={"config": {"dns": {"cnameRecords": list(live_cnames)}}})
        if path.startswith("/api/config/dns/hosts/"):
            decoded = unquote(httpx.URL(str(request.url)).path.split("/api/config/dns/hosts/", 1)[1])
            if request.method == "PUT" and decoded not in live_hosts:
                live_hosts.append(decoded)
            elif request.method == "DELETE" and decoded in live_hosts:
                live_hosts.remove(decoded)
            return httpx.Response(200, json={"ok": True})
        if path.startswith("/api/config/dns/cnameRecords/"):
            decoded = unquote(httpx.URL(str(request.url)).path.split("/api/config/dns/cnameRecords/", 1)[1])
            if request.method == "PUT" and decoded not in live_cnames:
                live_cnames.append(decoded)
            elif request.method == "DELETE" and decoded in live_cnames:
                live_cnames.remove(decoded)
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(404)

    ph_node = nodes["pihole-1"].model_copy(
        update={
            "config": nodes["pihole-1"].config.model_copy(
                update={"api_secret": SecretRef(provider="bitwarden", ref="ph-b6")}
            )
        }
    )
    old_a_edge = TopologyEdge(
        id="dns-old-managed",
        source_node="pihole-1",
        source_socket="records",
        target_node="brain-1",
        target_socket="dns-target",
        data=DnsRecordEdgeData(fqdn="old-managed.home.arpa", record_type="A", target_ip="192.168.2.88"),
    )
    old_cname_edge = TopologyEdge(
        id="dns-old-alias",
        source_node="pihole-1",
        source_socket="records",
        target_node="brain-1",
        target_socket="dns-target",
        data=DnsRecordEdgeData(fqdn="old-alias.home.arpa", record_type="CNAME"),
    )
    new_a_edge = TopologyEdge(
        id="dns-new-managed",
        source_node="pihole-1",
        source_socket="records",
        target_node="brain-1",
        target_socket="dns-target",
        data=DnsRecordEdgeData(fqdn="new-managed.home.arpa", record_type="A", target_ip="192.168.2.2"),
    )
    new_cname_edge = TopologyEdge(
        id="dns-new-alias",
        source_node="pihole-1",
        source_socket="records",
        target_node="brain-1",
        target_socket="dns-target",
        data=DnsRecordEdgeData(fqdn="new-alias.home.arpa", record_type="CNAME"),
    )
    ph_before = TopologyGraph(
        racks=graph.racks,
        nodes=[ph_node if n.id == "pihole-1" else n for n in graph.nodes],
        edges=[*graph.edges, old_a_edge, old_cname_edge],
    )
    ph_after = TopologyGraph(
        racks=graph.racks,
        nodes=ph_before.nodes,
        edges=[*graph.edges, new_a_edge, new_cname_edge],
    )
    owned_h, owned_c = owned_dns_fqdns("pihole-1", ph_before, ph_after)
    assert "old-managed.home.arpa" in owned_h and "new-managed.home.arpa" in owned_h
    assert "manual-unmanaged.home.arpa" not in owned_h
    assert "old-alias.home.arpa" in owned_c and "new-alias.home.arpa" in owned_c
    assert "manual-alias.home.arpa" not in owned_c

    ph_ctx = DriverContext(
        secrets=DictSecretResolver({"ph-b6": "pw"}),
        http_client_factory=_mock_client_factory(b6_pihole_handler),
    )
    ph_drv = PiholeDriver()
    ph_snap = await ph_drv.snapshot(ph_node, ph_before, ph_ctx)
    ph_step = PlanStep(
        step_id="update-pihole-1",
        node_id="pihole-1",
        node_kind="pihole_dns",
        driver="pihole_dns",
        operation="update",
        risk="control_plane_critical",
        summary="Update Pi-hole DNS",
        changes=[
            FieldChange(field="edge:dns-old-managed", before=old_a_edge.model_dump(mode="json"), after=None),
            FieldChange(field="edge:dns-new-managed", before=None, after=new_a_edge.model_dump(mode="json")),
            FieldChange(field="edge:dns-old-alias", before=old_cname_edge.model_dump(mode="json"), after=None),
            FieldChange(field="edge:dns-new-alias", before=None, after=new_cname_edge.model_dump(mode="json")),
        ],
        verification=VerificationSpec(check_kind="dns_resolve", target="pihole-1"),
    )
    ph_out = await ph_drv.apply_step(ph_step, ph_before, ph_after, ph_ctx)
    assert ph_out.status == "ok"
    assert "192.168.2.99 manual-unmanaged.home.arpa" in live_hosts
    assert "192.168.2.88 old-managed.home.arpa unmanaged-extra-alias.home.arpa" in live_hosts
    assert "manual-alias.home.arpa,router.home.arpa" in live_cnames
    assert "192.168.2.88 old-managed.home.arpa" not in live_hosts
    assert "192.168.2.2 new-managed.home.arpa" in live_hosts
    assert "old-alias.home.arpa,brain-1" not in live_cnames
    assert "new-alias.home.arpa,brain-1" in live_cnames

    # Externally added record during grace window also survives rollback untouched!
    live_hosts.append("192.168.2.77 added-during-grace.home.arpa")
    ph_rb = await ph_drv.rollback_step(ph_step, ph_snap, ph_before, ph_ctx)
    assert ph_rb.status == "rolled_back"
    assert "192.168.2.99 manual-unmanaged.home.arpa" in live_hosts
    assert "192.168.2.88 old-managed.home.arpa unmanaged-extra-alias.home.arpa" in live_hosts
    assert "192.168.2.77 added-during-grace.home.arpa" in live_hosts
    assert "manual-alias.home.arpa,router.home.arpa" in live_cnames
    assert "192.168.2.88 old-managed.home.arpa" in live_hosts
    assert "192.168.2.2 new-managed.home.arpa" not in live_hosts
    assert "old-alias.home.arpa,brain-1" in live_cnames
    assert "new-alias.home.arpa,brain-1" not in live_cnames

    # 4. S5 + B4 + R1/R2/R3/R9 end-to-end: DashboardService.toggle_service runs through PlannerService._apply_lock
    live_runner = _RecordingCommandRunner()
    rt = build_runtime(
        DataPaths(tmp_path / "step2-s5"),
        driver_context=DriverContext(
            cmd=live_runner, observed_hostname="workstation-1.home.arpa", user_bus_available=True
        ),
    )
    await rt.start()
    try:
        topo = rt.services["topology"]
        dash = rt.services["dashboard"]
        planner = rt.services["planner"]
        inv = rt.services["inventory"]
        assert isinstance(topo, TopologyService)
        assert isinstance(dash, DashboardService)
        assert isinstance(planner, PlannerService)
        assert isinstance(inv, InventoryService)

        # Configure sillytavern-app with local systemd unit and add a remote controllable app on brain-1
        remote_app = FleetNode(
            id="remote-brain-app",
            label="Remote Brain App",
            lifecycle="live",
            config=AppServiceConfig(
                host_node_id="brain-1",
                runtime="external",
                port=9222,
                launch_url="http://192.168.2.2:9222",
                controllable=True,
                enabled=True,
            ),
        )
        base_g = topo.committed
        wired_nodes = [
            n.model_copy(
                update={
                    "config": n.config.model_copy(
                        update={
                            "host_node_id": "workstation-1",
                            "runtime": "systemd",
                            "service_contract_id": None,
                            "lifecycle_policy": "desired_state",
                            "compose_service": None,
                        }
                    ),
                    "overrides": {"systemd_unit": "sillytavern.service"},
                }
            )
            if n.id == "sillytavern-app" and isinstance(n.config, AppServiceConfig)
            else n
            for n in base_g.nodes
        ] + [remote_app]
        from homelab_fleet.domain.topology import HostsWorkloadEdgeData

        remote_edge = TopologyEdge(
            id="host-brain-remote",
            source_node="brain-1",
            source_socket="workloads",
            target_node="remote-brain-app",
            target_socket="hosted-on",
            data=HostsWorkloadEdgeData(isolation="native"),
        )
        wired_edges = [
            e.model_copy(update={"source_node": "workstation-1"}) if e.id == "host-brain-sillytavern" else e
            for e in base_g.edges
        ] + [remote_edge]
        await topo.commit_direct(
            expected_revision=base_g.revision,
            next_graph=TopologyGraph(racks=base_g.racks, nodes=wired_nodes, edges=wired_edges),
            label="setup-s5",
        )
        # B4 on DashboardService: remote-brain-app is NOT controllable on workstation-1, and toggle_service rejects 403!
        cards_by_id = {c.node_id: c for c in dash.state.cards}
        assert cards_by_id["remote-brain-app"].controllable is False
        assert cards_by_id["sillytavern-app"].controllable is True
        with pytest.raises(ActionError) as remote_err:
            await dash.toggle_service(ToggleServiceInput(node_id="remote-brain-app", enabled=False))
        assert remote_err.value.status == 403

        # R9: Switch Inventory local_host_node_id -> brain-1 drops stale workstation-1 observation and updates cards
        await inv.update_config(InventoryConfig(local_host_node_id="brain-1"))
        assert "workstation-1" not in inv.state.node_observations
        assert {c.node_id: c for c in dash.state.cards}["remote-brain-app"].controllable is True
        assert {c.node_id: c for c in dash.state.cards}["sillytavern-app"].controllable is False
        await inv.update_config(InventoryConfig(local_host_node_id="workstation-1"))
        assert "brain-1" not in inv.state.node_observations

        # Enable live_driver_apply mode: Dashboard toggle executes systemctl --user stop sillytavern.service!
        await planner.update_config(PlannerConfig(execution_mode="live_driver_apply", dead_man_grace_s=30))
        # R1: Wrong observed hostname in live_driver_apply mode rejects 403 and flips card controllable=False!
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(planner._base_driver_ctx, "observed_hostname", "wrong-machine")
            with pytest.raises(ActionError) as host_err:
                await dash.toggle_service(ToggleServiceInput(node_id="sillytavern-app", enabled=False))
            assert host_err.value.status == 403
        toggled_card = await dash.toggle_service(ToggleServiceInput(node_id="sillytavern-app", enabled=False))
        assert toggled_card.enabled is False
        assert any(argv == ["systemctl", "--user", "stop", "sillytavern.service"] for argv, _ in live_runner.calls)
        assert planner.state.recent_runs and planner.state.recent_runs[-1].status == "completed"

        # Armed dead-man run blocks Dashboard toggle with HTTP 409!
        await topo.create_draft(CreateDraftInput(draft_id="arm-dm", title="Arm dead-man"))
        pihole_n = topo.committed.node_map()["pihole-1"]
        await topo.upsert_node(
            UpsertNodeInput(draft_id="arm-dm", node=pihole_n.model_copy(update={"label": "Pi-hole DNS Armed"}))
        )
        # Use a fast mock Pi-hole driver context or directly test armed _pending_dead_man guard
        dm_plan = await planner.simulate(SimulateInput(draft_id="arm-dm"))
        from homelab_fleet.services.planner import ExecutionRun, _PendingDeadManRun

        planner._pending_dead_man = _PendingDeadManRun(
            run=ExecutionRun(
                run_id="run-armed-1",
                plan_id=dm_plan.plan_id,
                draft_id="arm-dm",
                execution_mode="live_driver_apply",
                status="awaiting_dead_man_confirm",
                started_at=1.0,
                dead_man_deadline=9999999999.0,
            ),
            draft=topo.drafts_map()["arm-dm"],
            plan=dm_plan,
            before_graph=topo.committed,
            commit_graph=topo.drafts_map()["arm-dm"].graph,
            profile_version=None,
            token_hash=None,
            forbid_actor_norm=None,
            executed_pairs=[],
            driver_ctx=DriverContext(),
        )
        with pytest.raises(ActionError) as dm_err:
            await dash.toggle_service(ToggleServiceInput(node_id="sillytavern-app", enabled=True))
        assert dm_err.value.status == 409
        planner._pending_dead_man = None

        # Driver failure records failed run and raises 502 without committing desired state!
        live_runner._responses["systemctl"] = (1, "", "unit failed")
        rev_before_fail = topo.committed.revision
        with pytest.raises(ActionError) as drv_err:
            await dash.toggle_service(ToggleServiceInput(node_id="sillytavern-app", enabled=True))
        assert drv_err.value.status == 502
        assert topo.committed.revision == rev_before_fail
        last_status: str = planner.state.recent_runs[-1].status
        assert last_status == "failed"

        # Commit conflict after live driver start triggers compensating rollback_step (systemctl stop)!
        live_runner._responses.clear()

        async def _conflict_once(**_kwargs: Any) -> TopologyGraph:
            raise ActionError("simulated concurrent revision conflict", status=409)

        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(topo, "commit_direct", _conflict_once)
            with pytest.raises(ActionError) as conflict_err:
                await dash.toggle_service(ToggleServiceInput(node_id="sillytavern-app", enabled=True))
            assert conflict_err.value.status == 409
        rolled_status: str = planner.state.recent_runs[-1].status
        assert rolled_status == "rolled_back"
        # Start ran, then compensating stop rolled it back!
        last_two = [argv for argv, _ in live_runner.calls[-2:]]
        assert last_two == [
            ["systemctl", "--user", "start", "sillytavern.service"],
            ["systemctl", "--user", "stop", "sillytavern.service"],
        ]
        assert planner.state.active_run is None

        # R2: Non-ActionError (e.g. DB RuntimeError) & CancelledError during commit STILL trigger rollback & clear run
        async def _db_boom(**_kwargs: Any) -> TopologyGraph:
            raise RuntimeError("sqlite disk I/O error")

        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(topo, "commit_direct", _db_boom)
            with pytest.raises(RuntimeError, match="sqlite disk I/O error"):
                await dash.toggle_service(ToggleServiceInput(node_id="sillytavern-app", enabled=True))
        assert planner.state.active_run is None
        db_boom_status: str = planner.state.recent_runs[-1].status
        assert db_boom_status == "rolled_back"
        assert [argv for argv, _ in live_runner.calls[-2:]] == [
            ["systemctl", "--user", "start", "sillytavern.service"],
            ["systemctl", "--user", "stop", "sillytavern.service"],
        ]

        async def _cancel_commit(**_kwargs: Any) -> TopologyGraph:
            raise asyncio.CancelledError

        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(topo, "commit_direct", _cancel_commit)
            with pytest.raises(asyncio.CancelledError):
                await dash.toggle_service(ToggleServiceInput(node_id="sillytavern-app", enabled=True))
        assert planner.state.active_run is None
        cancel_status: str = planner.state.recent_runs[-1].status
        assert cancel_status == "rolled_back"

        # R3: When compensating rollback itself fails, run records status='failed' and raises explicit error!
        async def _conflict_and_fail_rollback(**_kwargs: Any) -> TopologyGraph:
            live_runner._responses["systemctl"] = (1, "", "stop failed")
            raise ActionError("conflict before broken rollback", status=409)

        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(topo, "commit_direct", _conflict_and_fail_rollback)
            with pytest.raises(ActionError, match=r"compensating rollback FAILED for sillytavern-app$"):
                await dash.toggle_service(ToggleServiceInput(node_id="sillytavern-app", enabled=True))
        live_runner._responses.clear()
        assert planner.state.active_run is None
        rb_fail_status: str = planner.state.recent_runs[-1].status
        assert rb_fail_status == "failed"
        assert planner.state.recent_runs[-1].rollback_reason is not None
        assert planner.state.recent_runs[-1].rollback_reason.endswith(
            "; compensating rollback FAILED for sillytavern-app"
        )
    finally:
        await rt.stop()


@pytest.mark.asyncio
async def test_dashboard_docker_direct_probe_precedes_local_host_ports(tmp_path: Path) -> None:
    """When homelab-fleet runs inside Docker on brain-1, HTTP probes must beat its own container listening_ports."""
    rt = build_runtime(DataPaths(tmp_path / "docker-local-obs"))
    await rt.start()
    try:
        inv = rt.services["inventory"]
        dash = rt.services["dashboard"]
        assert isinstance(inv, InventoryService) and isinstance(dash, DashboardService)

        await inv.update_config(inv.config.model_copy(update={"local_host_node_id": "brain-1"}))
        # Simulate homelab-fleet container on brain-1 seeing only its own listening port [8780].
        dash._on_observation(
            NodeObservation(node_id="brain-1", status="online", observed_at=10.0, listening_ports=[8780])
        )
        dash._on_observation(
            NodeObservation(
                node_id="bitwarden-app",
                status="online",
                observed_at=10.1,
                detail="HTTP probe returned 200",
                listening_ports=[8222],
            )
        )
        dash._on_observation(
            NodeObservation(
                node_id="authelia-1",
                status="online",
                observed_at=10.2,
                detail="Authelia health HTTP 200",
                listening_ports=[9091],
            )
        )

        by_id = {c.node_id: c for c in dash.state.cards}
        assert by_id["bitwarden-app"].status == "online"
        assert by_id["bitwarden-app"].status_source == "observed"
        assert by_id["bitwarden-app"].drift is False
        assert by_id["authelia-1"].status == "online"
        assert by_id["authelia-1"].status_source == "observed"

        # Degraded and offline direct probes also propagate accurately.
        dash._on_observation(
            NodeObservation(node_id="bitwarden-app", status="degraded", observed_at=10.3, detail="HTTP 502")
        )
        assert {c.node_id: c for c in dash.state.cards}["bitwarden-app"].status == "degraded"
        dash._on_observation(
            NodeObservation(node_id="bitwarden-app", status="offline", observed_at=10.4, detail="ConnectError")
        )
        assert {c.node_id: c for c in dash.state.cards}["bitwarden-app"].status == "offline"

        # Disabled Docker workload still reports drift when direct HTTP probe observes it online.
        topo = rt.services["topology"]
        assert isinstance(topo, TopologyService)
        disabled_graph = topo.committed.model_copy(
            update={
                "nodes": [
                    n.model_copy(update={"config": n.config.model_copy(update={"enabled": False})})
                    if n.id == "bitwarden-app" and isinstance(n.config, AppServiceConfig)
                    else n
                    for n in topo.committed.nodes
                ]
            }
        )
        dash._observations["bitwarden-app"] = NodeObservation(
            node_id="bitwarden-app", status="online", observed_at=10.5, detail="HTTP probe 200"
        )
        dash._rebuild(disabled_graph)
        disabled_card = {c.node_id: c for c in dash.state.cards}["bitwarden-app"]
        assert disabled_card.status == "online" and disabled_card.drift is True
    finally:
        await rt.stop()
