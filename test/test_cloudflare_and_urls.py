"""Milestone 2.4 Step 5 tests: Dual Local + Public URLs and Read-Only Cloudflare Observation/Drift."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from homelab_fleet.core.paths import DataPaths
from homelab_fleet.domain.planner import PlanStep, VerificationSpec, build_plan
from homelab_fleet.domain.seed import build_seed_corrections_graph, default_topology
from homelab_fleet.domain.topology import (
    AppServiceConfig,
    AutheliaAuthConfig,
    CloudflareEdgeConfig,
    CloudflareRouteEdgeData,
    Draft,
    FleetNode,
    SecretRef,
    TopologyEdge,
    TopologyGraph,
    TrueNasBladeConfig,
)
from homelab_fleet.drivers.cloudflare import CloudflareDriver
from homelab_fleet.drivers.protocol import DriverContext, DriverError
from homelab_fleet.drivers.secret_resolver import DictSecretResolver
from homelab_fleet.server import build_runtime
from homelab_fleet.services.dashboard import DashboardService


def _mock_client_factory(
    handler: Callable[[httpx.Request], httpx.Response],
    seen_verify: list[bool] | None = None,
) -> Callable[[float, bool], httpx.AsyncClient]:
    def _factory(_timeout: float, verify: bool) -> httpx.AsyncClient:
        if seen_verify is not None:
            seen_verify.append(verify)
        return httpx.AsyncClient(transport=httpx.MockTransport(handler))

    return _factory


def test_cloudflare_schema_preflight_and_seed_public_urls() -> None:
    """Validate CloudflareEdgeConfig, CloudflareRouteEdgeData, preflight blocks, and seed public_urls."""
    base = default_topology()
    nodes = base.node_map()
    bw = nodes["bitwarden-app"]
    auth = nodes["authelia-1"]
    nas = nodes["truenas-r1-c1"]
    assert isinstance(bw.config, AppServiceConfig) and bw.config.public_url == "https://vault.homelab.example"
    assert isinstance(auth.config, AutheliaAuthConfig) and auth.config.public_url == "https://auth.homelab.example"

    # R10: Empty/whitespace public_url normalizes to None cleanly across all three models
    assert AppServiceConfig.model_validate({**bw.config.model_dump(), "public_url": "   "}).public_url is None
    assert AutheliaAuthConfig.model_validate({**auth.config.model_dump(), "public_url": ""}).public_url is None
    assert isinstance(nas.config, TrueNasBladeConfig)
    assert TrueNasBladeConfig.model_validate({**nas.config.model_dump(), "public_url": ""}).public_url is None

    # Reject XSS/invalid schemes/non-strings on public_url and invalid target types on CloudflareRouteEdgeData
    with pytest.raises(ValidationError):
        AppServiceConfig.model_validate({**bw.config.model_dump(), "public_url": "javascript:alert(1)"})
    with pytest.raises(ValidationError):
        AppServiceConfig.model_validate({**bw.config.model_dump(), "public_url": 123})
    with pytest.raises(ValidationError):
        CloudflareRouteEdgeData(hostname="vault.homelab.example", record_type="A", target="2001:db8::1")
    with pytest.raises(ValidationError):
        CloudflareRouteEdgeData(hostname="vault.homelab.example", record_type="AAAA", target="203.0.113.5")
    with pytest.raises(ValidationError):
        CloudflareEdgeConfig(zone_name="homelab.example", zone_id="not-32-hex")

    # Seed corrections backfill missing public_url on bitwarden-app and authelia-1
    legacy_nodes = [
        n.model_copy(update={"config": n.config.model_copy(update={"public_url": None})})
        if n.id in {"bitwarden-app", "authelia-1"} and isinstance(n.config, (AppServiceConfig, AutheliaAuthConfig))
        else n
        for n in base.nodes
    ]
    migrated, changes = build_seed_corrections_graph(base.model_copy(update={"nodes": legacy_nodes}))
    assert any("bitwarden-app.public_url" in c for c in changes)
    assert any("authelia-1.public_url" in c for c in changes)
    assert migrated.node_map()["bitwarden-app"].config.public_url == "https://vault.homelab.example"  # type: ignore[union-attr]

    # Add a live cloudflare_edge node with dual-stack A + AAAA (must NOT fail CONTROL_PLANE_STRANDED or duplicate!)
    cf_node = FleetNode(
        id="cf-edge",
        label="Cloudflare (homelab.example)",
        lifecycle="live",
        config=CloudflareEdgeConfig(
            zone_name="homelab.example",
            observer_api_secret=SecretRef(provider="bitwarden", ref="cf-readonly-token"),
        ),
    )
    ok_route = TopologyEdge(
        id="cf-vault",
        source_node="cf-edge",
        source_socket="routes",
        target_node="bitwarden-app",
        target_socket="cloudflare-in",
        data=CloudflareRouteEdgeData(
            hostname="vault.homelab.example",
            record_type="A",
            target="93.184.216.34",
            proxied=True,
        ),
    )
    ok_route_v6 = TopologyEdge(
        id="cf-vault-v6",
        source_node="cf-edge",
        source_socket="routes",
        target_node="bitwarden-app",
        target_socket="cloudflare-in",
        data=CloudflareRouteEdgeData(
            hostname="vault.homelab.example",
            record_type="AAAA",
            target="2606:2800:220:1:248:1893:25c8:1946",
            proxied=True,
        ),
    )
    ok_wg_route = TopologyEdge(
        id="cf-vpn",
        source_node="cf-edge",
        source_socket="routes",
        target_node="wireguard-1",
        target_socket="cloudflare-in",
        data=CloudflareRouteEdgeData(
            hostname="vpn.homelab.example",
            record_type="A",
            target="93.184.216.34",
            proxied=False,
        ),
    )
    ok_graph = TopologyGraph(
        racks=base.racks,
        nodes=[*base.nodes, cf_node],
        edges=[*base.edges, ok_route, ok_route_v6, ok_wg_route],
    )
    ok_plan = build_plan(
        base,
        Draft(draft_id="add-cf", title="Add Cloudflare observer", base_revision=1, created_at=1.0, graph=ok_graph),
    )
    assert ok_plan.blocked is False
    assert not any(d.code == "CONTROL_PLANE_STRANDED" for d in ok_plan.diagnostics)
    assert next(s for s in ok_plan.all_steps() if s.node_id == "cf-edge").risk in {"high", "control_plane_critical"}

    # R1: Preflight error CLOUDFLARE_PRIVATE_TARGET (RFC1918, CGNAT, loopback, single-label, reserved TLDs, numeric/hex)
    for bad_idx, bad_data in enumerate(
        (
            CloudflareRouteEdgeData(hostname="bad1.homelab.example", record_type="A", target="192.168.2.2"),
            CloudflareRouteEdgeData(hostname="bad2.homelab.example", record_type="A", target="100.64.1.1"),
            CloudflareRouteEdgeData(hostname="bad3.homelab.example", record_type="AAAA", target="::1"),
            CloudflareRouteEdgeData(hostname="bad4.homelab.example", record_type="CNAME", target="vault.home.arpa"),
            CloudflareRouteEdgeData(hostname="bad5.homelab.example", record_type="CNAME", target="nas"),
            CloudflareRouteEdgeData(hostname="bad6.homelab.example", record_type="CNAME", target="foo.localhost"),
            CloudflareRouteEdgeData(hostname="bad7.homelab.example", record_type="CNAME", target="app.test"),
            CloudflareRouteEdgeData(hostname="bad8.homelab.example", record_type="CNAME", target="app.example"),
            CloudflareRouteEdgeData(hostname="bad9.homelab.example", record_type="CNAME", target="app.invalid"),
            CloudflareRouteEdgeData(hostname="bad10.homelab.example", record_type="CNAME", target="hidden.onion"),
            CloudflareRouteEdgeData(hostname="bad11.homelab.example", record_type="CNAME", target="2130706433"),
            CloudflareRouteEdgeData(hostname="bad12.homelab.example", record_type="CNAME", target="0x7f000001"),
            CloudflareRouteEdgeData(hostname="bad13.homelab.example", record_type="CNAME", target="192.168.0x01"),
        ),
        start=1,
    ):
        bad_edge = TopologyEdge(
            id=f"cf-bad-{bad_idx}",
            source_node="cf-edge",
            source_socket="routes",
            target_node="bitwarden-app",
            target_socket="cloudflare-in",
            data=bad_data,
        )
        bad_graph = ok_graph.model_copy(update={"edges": [*ok_graph.edges, bad_edge]})
        plan = build_plan(
            ok_graph, Draft(draft_id=f"bad-{bad_idx}", title="Bad CF", base_revision=1, created_at=1.0, graph=bad_graph)
        )
        assert plan.blocked is True, f"expected private target {bad_data.target!r} to block"
        assert any(d.code == "CLOUDFLARE_PRIVATE_TARGET" for d in plan.diagnostics)

    # Preflight error: CLOUDFLARE_UDP_PROXIED (proxied=True on WireGuard or UDP app)
    proxied_wg = ok_wg_route.model_copy(update={"data": ok_wg_route.data.model_copy(update={"proxied": True})})
    wg_plan = build_plan(
        ok_graph,
        Draft(
            draft_id="bad-wg-proxy",
            title="Proxied WG",
            base_revision=1,
            created_at=1.0,
            graph=ok_graph.model_copy(update={"edges": [*base.edges, ok_route, proxied_wg]}),
        ),
    )
    assert wg_plan.blocked is True
    assert any(d.code == "CLOUDFLARE_UDP_PROXIED" for d in wg_plan.diagnostics)

    # R5: Preflight errors CLOUDFLARE_ZONE_MISMATCH + DUPLICATE_CLOUDFLARE_HOSTNAME (same type, CNAME+A, cross-edge)
    wrong_zone_edge = TopologyEdge(
        id="cf-wrong-zone",
        source_node="cf-edge",
        source_socket="routes",
        target_node="bitwarden-app",
        target_socket="cloudflare-in",
        data=CloudflareRouteEdgeData(hostname="vault.other.example", record_type="A", target="93.184.216.34"),
    )
    dup_edge = ok_route.model_copy(update={"id": "cf-vault-dup"})
    cname_conflict_edge = TopologyEdge(
        id="cf-vault-cname",
        source_node="cf-edge",
        source_socket="routes",
        target_node="bitwarden-app",
        target_socket="cloudflare-in",
        data=CloudflareRouteEdgeData(
            hostname="vault.homelab.example", record_type="CNAME", target="home.homelab.example"
        ),
    )
    cf_node_2 = cf_node.model_copy(update={"id": "cf-edge-2"})
    cross_edge_dup = TopologyEdge(
        id="cf-vpn-cross",
        source_node="cf-edge-2",
        source_socket="routes",
        target_node="wireguard-1",
        target_socket="cloudflare-in",
        data=CloudflareRouteEdgeData(
            hostname="vpn.homelab.example", record_type="A", target="93.184.216.34", proxied=False
        ),
    )
    err_plan = build_plan(
        ok_graph,
        Draft(
            draft_id="bad-zone-dup",
            title="Zone & dup",
            base_revision=1,
            created_at=1.0,
            graph=ok_graph.model_copy(
                update={
                    "nodes": [*ok_graph.nodes, cf_node_2],
                    "edges": [*ok_graph.edges, wrong_zone_edge, dup_edge, cname_conflict_edge, cross_edge_dup],
                }
            ),
        ),
    )
    err_codes = {d.code for d in err_plan.diagnostics if d.severity == "error"}
    assert {"CLOUDFLARE_ZONE_MISMATCH", "DUPLICATE_CLOUDFLARE_HOSTNAME"} <= err_codes
    dup_diags = [d for d in err_plan.diagnostics if d.code == "DUPLICATE_CLOUDFLARE_HOSTNAME"]
    assert any("CNAME alongside" in d.message for d in dup_diags)
    assert any({"cf-edge", "cf-edge-2"} <= set(d.node_ids) for d in dup_diags)


async def test_cloudflare_driver_readonly_observation_drift_and_dashboard_public_urls(tmp_path: Path) -> None:
    """CloudflareDriver is strictly read-only, verifies zone_id, canonicalizes AAAA, flags truncation & drift."""
    drv = CloudflareDriver()
    assert drv.supports_apply is False

    base = default_topology()
    zone_hex = "0" * 32
    cf_node = FleetNode(
        id="cf-edge",
        label="Cloudflare (homelab.example)",
        lifecycle="live",
        config=CloudflareEdgeConfig(
            zone_name="homelab.example",
            observer_api_secret=SecretRef(provider="bitwarden", ref="cf-readonly-token"),
        ),
    )
    route_vault = TopologyEdge(
        id="cf-vault",
        source_node="cf-edge",
        source_socket="routes",
        target_node="bitwarden-app",
        target_socket="cloudflare-in",
        data=CloudflareRouteEdgeData(
            hostname="vault.homelab.example",
            record_type="A",
            target="93.184.216.34",
            proxied=True,
        ),
    )
    route_vault_v6 = TopologyEdge(
        id="cf-vault-v6",
        source_node="cf-edge",
        source_socket="routes",
        target_node="bitwarden-app",
        target_socket="cloudflare-in",
        data=CloudflareRouteEdgeData(
            hostname="vault.homelab.example",
            record_type="AAAA",
            target="2606:2800:220:1:248:1893:25c8:1946",
            proxied=True,
        ),
    )
    route_grey = TopologyEdge(
        id="cf-vpn",
        source_node="cf-edge",
        source_socket="routes",
        target_node="wireguard-1",
        target_socket="cloudflare-in",
        data=CloudflareRouteEdgeData(
            hostname="vpn.homelab.example",
            record_type="A",
            target="93.184.216.34",
            proxied=None,
        ),
    )
    route_blade_grey = TopologyEdge(
        id="cf-nas-grey",
        source_node="cf-edge",
        source_socket="routes",
        target_node="truenas-r1-c1",
        target_socket="cloudflare-in",
        data=CloudflareRouteEdgeData(
            hostname="nas-grey.homelab.example",
            record_type="CNAME",
            target="home.homelab.example",
            proxied=None,
        ),
    )
    # R8: planned target route must NOT cause missing: drift on live Cloudflare edge
    route_planned_target = TopologyEdge(
        id="cf-comfy-planned",
        source_node="cf-edge",
        source_socket="routes",
        target_node="comfyui-app",
        target_socket="cloudflare-in",
        data=CloudflareRouteEdgeData(
            hostname="comfy.homelab.example",
            record_type="A",
            target="93.184.216.34",
            proxied=True,
        ),
    )
    graph = TopologyGraph(
        racks=base.racks,
        nodes=[*base.nodes, cf_node],
        edges=[*base.edges, route_vault, route_vault_v6, route_grey, route_blade_grey, route_planned_target],
    )

    # 1. Missing observer token returns status='unknown' with ZERO HTTP requests
    no_tok_node = cf_node.model_copy(update={"config": cf_node.config.model_copy(update={"observer_api_secret": None})})

    def _forbid_http(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"unexpected HTTP call: {request.url}")

    obs_no_tok = await drv.observe(
        no_tok_node, graph, DriverContext(http_client_factory=_mock_client_factory(_forbid_http))
    )
    assert obs_no_tok.status == "unknown"

    # 2. Live read-only observation (paginated): canonical AAAA match (R3), verify_tls=True (R7), planned ignored (R8)
    live_records_p1: list[dict[str, Any]] = [
        {"name": "vault.homelab.example", "type": "A", "content": "93.184.216.34", "proxied": True},
        {
            "name": "vault.homelab.example",
            "type": "AAAA",
            "content": "2606:2800:0220:0001:0248:1893:25c8:1946",
            "proxied": True,
        },
        {"name": "vpn.homelab.example", "type": "A", "content": "93.184.216.34", "proxied": False},
    ]
    live_records_p2: list[dict[str, Any]] = [
        {"name": "nas-grey.homelab.example", "type": "CNAME", "content": "home.homelab.example.", "proxied": False},
    ]
    cf_token = "cf_readonly_super_secret_token_xyz"
    methods_seen: list[str] = []
    verify_flags: list[bool] = []

    def cf_handler(request: httpx.Request) -> httpx.Response:
        methods_seen.append(request.method)
        assert request.method == "GET"
        assert request.headers.get("authorization") == f"Bearer {cf_token}"
        if request.url.path == "/client/v4/zones":
            return httpx.Response(200, json={"success": True, "result": [{"id": zone_hex, "name": "homelab.example"}]})
        if request.url.path == f"/client/v4/zones/{zone_hex}":
            return httpx.Response(200, json={"success": True, "result": {"id": zone_hex, "name": "homelab.example"}})
        if request.url.path == f"/client/v4/zones/{zone_hex}/dns_records":
            page = request.url.params.get("page", "1")
            if page == "1":
                return httpx.Response(
                    200,
                    json={"success": True, "result": live_records_p1, "result_info": {"page": 1, "total_pages": 2}},
                )
            return httpx.Response(
                200,
                json={"success": True, "result": live_records_p2, "result_info": {"page": 2, "total_pages": 2}},
            )
        return httpx.Response(404)

    ctx = DriverContext(
        secrets=DictSecretResolver({"cf-readonly-token": cf_token}),
        http_client_factory=_mock_client_factory(cf_handler, verify_flags),
        verify_tls=False,
    )
    obs_ok = await drv.observe(cf_node, graph, ctx)
    assert obs_ok.status == "online"
    assert obs_ok.metrics == {"records_observed": 4, "routes_modeled": 4, "drift_count": 0}
    assert all(m == "GET" for m in methods_seen)
    assert verify_flags == [True]
    assert cf_token not in obs_ok.model_dump_json()

    # R2: Explicit zone_id verifies GET /zones/{id} against zone_name (match -> online, mismatch -> offline)
    cf_with_id = cf_node.model_copy(update={"config": cf_node.config.model_copy(update={"zone_id": zone_hex})})
    obs_id_ok = await drv.observe(cf_with_id, graph, ctx)
    assert obs_id_ok.status == "online"

    def mismatch_zone_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == f"/client/v4/zones/{zone_hex}":
            return httpx.Response(200, json={"success": True, "result": {"id": zone_hex, "name": "other.example"}})
        raise AssertionError(f"must not list records after zone mismatch: {request.url}")

    obs_id_mismatch = await drv.observe(
        cf_with_id,
        graph,
        DriverContext(
            secrets=DictSecretResolver({"cf-readonly-token": cf_token}),
            http_client_factory=_mock_client_factory(mismatch_zone_handler),
        ),
    )
    assert obs_id_mismatch.status == "offline"
    assert "zone_id/zone_name mismatch" in obs_id_mismatch.detail

    # R4: Pagination cap (>10 pages) reports degraded with truncation warning instead of silent in-sync
    pages_fetched: list[str] = []

    def truncated_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == f"/client/v4/zones/{zone_hex}":
            return httpx.Response(200, json={"success": True, "result": {"id": zone_hex, "name": "homelab.example"}})
        if request.url.path == f"/client/v4/zones/{zone_hex}/dns_records":
            page = request.url.params.get("page", "1")
            pages_fetched.append(page)
            items = live_records_p1 if page == "1" else live_records_p2 if page == "2" else []
            return httpx.Response(
                200,
                json={"success": True, "result": items, "result_info": {"page": int(page), "total_pages": 15}},
            )
        return httpx.Response(404)

    obs_trunc = await drv.observe(
        cf_with_id,
        graph,
        DriverContext(
            secrets=DictSecretResolver({"cf-readonly-token": cf_token}),
            http_client_factory=_mock_client_factory(truncated_handler),
        ),
    )
    assert len(pages_fetched) == 10
    assert obs_trunc.status == "degraded"
    assert "records truncated" in obs_trunc.detail

    # 3. Drift detection: target mismatch + proxied mismatch + missing record -> status='degraded'
    live_records_p1[0]["proxied"] = False
    live_records_p1[2]["content"] = "93.184.216.99"
    live_records_p2.clear()
    obs_drift = await drv.observe(cf_node, graph, ctx)
    assert obs_drift.status == "degraded"
    assert obs_drift.metrics["drift_count"] == 3
    assert "proxied_mismatch:A:vault.homelab.example" in obs_drift.detail
    assert "target_mismatch:A:vpn.homelab.example" in obs_drift.detail
    assert "missing:CNAME:nas-grey.homelab.example" in obs_drift.detail

    # 4. API 403 / missing zone fails cleanly as offline without leaking bearer token
    err_ctx = DriverContext(
        secrets=DictSecretResolver({"cf-readonly-token": cf_token}),
        http_client_factory=_mock_client_factory(lambda _r: httpx.Response(403, json={"success": False})),
    )
    obs_err = await drv.observe(cf_node, graph, err_ctx)
    assert obs_err.status == "offline" and cf_token not in obs_err.detail
    with pytest.raises(DriverError):
        await drv.observe(base.node_map()["gateway-1"], graph, ctx)

    # 5. Strictly read-only: apply_step and rollback_step always skip without HTTP calls
    step = PlanStep(
        step_id="update-cf-edge",
        node_id="cf-edge",
        node_kind="cloudflare_edge",
        driver="cloudflare_edge",
        operation="update",
        risk="high",
        summary="Update CF",
        verification=VerificationSpec(check_kind="driver_observe", target="cf-edge"),
    )
    snap = await drv.snapshot(cf_node, graph, DriverContext(http_client_factory=_mock_client_factory(_forbid_http)))
    assert (
        await drv.apply_step(step, graph, graph, DriverContext(http_client_factory=_mock_client_factory(_forbid_http)))
    ).status == "skipped"
    assert (
        await drv.rollback_step(
            step, snap, graph, DriverContext(http_client_factory=_mock_client_factory(_forbid_http))
        )
    ).status == "skipped"

    # 6. R6: DashboardService never guesses URLs for grey-cloud routes, and picks deterministically among proxied routes
    route_blade_cname_proxied = TopologyEdge(
        id="cf-nas-z-cname",
        source_node="cf-edge",
        source_socket="routes",
        target_node="truenas-r1-c1",
        target_socket="cloudflare-in",
        data=CloudflareRouteEdgeData(
            hostname="storage-long.homelab.example",
            record_type="CNAME",
            target="home.homelab.example",
            proxied=True,
        ),
    )
    route_blade_a_proxied = TopologyEdge(
        id="cf-nas-a",
        source_node="cf-edge",
        source_socket="routes",
        target_node="truenas-r1-c1",
        target_socket="cloudflare-in",
        data=CloudflareRouteEdgeData(
            hostname="nas.homelab.example",
            record_type="A",
            target="93.184.216.34",
            proxied=True,
        ),
    )
    rt = build_runtime(DataPaths(tmp_path / "cf-dash"))
    await rt.start()
    try:
        dash = rt.services["dashboard"]
        assert isinstance(dash, DashboardService)
        # With only grey-cloud route on truenas-r1-c1, public_url stays None (never guessed!)
        dash._rebuild(graph)
        cards_grey = {c.node_id: c for c in dash.state.cards}
        assert cards_grey["bitwarden-app"].public_url == "https://vault.homelab.example"
        assert cards_grey["authelia-1"].public_url == "https://auth.homelab.example"
        assert cards_grey["truenas-r1-c1"].public_url is None
        assert cards_grey["sillytavern-app"].public_url is None

        # With proxied routes (CNAME + A), deterministic selection picks A / shortest hostname
        proxied_graph = graph.model_copy(
            update={"edges": [*graph.edges, route_blade_cname_proxied, route_blade_a_proxied]}
        )
        dash._rebuild(proxied_graph)
        cards_proxied = {c.node_id: c for c in dash.state.cards}
        assert cards_proxied["truenas-r1-c1"].public_url == "https://nas.homelab.example"
    finally:
        await rt.stop()
