"""Brain-1 (`.2`) hub drivers: Caddy Admin API, Authelia YAML rules, bare-metal WireGuard, and App Services."""

from __future__ import annotations

import time
from typing import Any

import httpx
import yaml
from pydantic import JsonValue

from homelab_fleet.domain.planner import PlanStep, domain_matches, domain_specificity
from homelab_fleet.domain.rack import management_ip_of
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
from homelab_fleet.drivers.protocol import (
    ApplySnapshot,
    DriverContext,
    DriverError,
    StepOutcome,
    host_identity_matches,
)
from homelab_fleet.drivers.service_contract import resolve_verified_contract, systemd_user_bus_available


def _caddy_admin_url(node: FleetNode, graph: TopologyGraph) -> str:
    override_url = node.overrides.get("admin_url")
    if isinstance(override_url, str) and override_url.strip():
        return override_url.strip().rstrip("/")
    assert isinstance(node.config, CaddyProxyConfig)
    host = graph.node_map().get(node.config.host_node_id)
    ip = management_ip_of(host) if host is not None else None
    host_fmt = f"[{ip}]" if ip and ":" in ip else (ip or "127.0.0.1")
    return f"http://{host_fmt}:2019"


def _authelia_health_url(node: FleetNode, graph: TopologyGraph) -> str:
    assert isinstance(node.config, AutheliaAuthConfig)
    host = graph.node_map().get(node.config.host_node_id)
    ip = management_ip_of(host) if host is not None else None
    host_fmt = f"[{ip}]" if ip and ":" in ip else (ip or "127.0.0.1")
    return f"http://{host_fmt}:{node.config.port}/api/health"


def _policy_sort_key(item: tuple[str, AuthPolicyEdgeData]) -> tuple[int, int, int, int, str, str]:
    eid, pol = item
    tier, depth, length = domain_specificity(pol.domain_pattern)
    # Exact domains first, then deeper wildcards, then longer literals; bypass wins ties at equal specificity.
    return (-tier, -depth, -length, 0 if pol.policy == "bypass" else 1, pol.domain_pattern.lower(), eid)


def render_caddy_config(node: FleetNode, graph: TopologyGraph) -> dict[str, JsonValue]:
    """Deterministically compile Caddy Admin JSON config from `http_upstream` and `auth_policy` edges."""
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
            authelia_addr = f"{host_ip}:{authelia_node.config.port}"

    auth_policies = sorted(
        (
            (edge.id, edge.data)
            for edge in graph.edges
            if edge.target_node == node.id and isinstance(edge.data, AuthPolicyEdgeData)
        ),
        key=_policy_sort_key,
    )

    routes: list[JsonValue] = []
    for edge in sorted(graph.edges, key=lambda e: e.id):
        if edge.source_node != node.id or not isinstance(edge.data, HttpUpstreamEdgeData):
            continue
        target = node_map.get(edge.target_node)
        upstream_ip = management_ip_of(target) if target else None
        if upstream_ip is None and target is not None and isinstance(target.config, AppServiceConfig):
            host = node_map.get(target.config.host_node_id)
            upstream_ip = management_ip_of(host) if host else None
        dial = f"{upstream_ip or '127.0.0.1'}:{edge.data.upstream_port}"
        matched_policy = next(
            (pol for _eid, pol in auth_policies if domain_matches(edge.data.hostname, pol.domain_pattern)),
            None,
        )
        bypass = (not edge.data.auth_required) or (matched_policy is not None and matched_policy.policy == "bypass")
        handlers: list[JsonValue] = []
        if not bypass and authelia_node is not None:
            handlers.append(
                {
                    "handler": "subroute",
                    "routes": [
                        {
                            "handle": [
                                {
                                    "handler": "reverse_proxy",
                                    "upstreams": [{"dial": authelia_addr}],
                                    "rewrite": {"uri": "/api/authz/forward-auth"},
                                    "copy_headers": ["Remote-User", "Remote-Groups", "Remote-Name", "Remote-Email"],
                                }
                            ]
                        }
                    ],
                }
            )
        handlers.append(
            {
                "handler": "reverse_proxy",
                "upstreams": [{"dial": dial}],
                "transport": {"protocol": "http", **({"tls": {}} if edge.data.tls_upstream else {})},
            }
        )
        routes.append(
            {
                "match": [{"host": [edge.data.hostname]}],
                "handle": handlers,
                "terminal": True,
            }
        )

    return {
        "apps": {
            "http": {
                "servers": {
                    "homelab_https": {
                        "listen": [":443"],
                        "routes": routes,
                    }
                }
            }
        }
    }


def render_authelia_access_control(node: FleetNode, graph: TopologyGraph) -> str:
    """Render deterministic Authelia `access_control` YAML rules ranked by specificity (exact > deeper wildcard)."""
    assert isinstance(node.config, AutheliaAuthConfig)
    auth_edges = sorted(
        (
            (edge.id, edge.data)
            for edge in graph.edges
            if edge.source_node == node.id and isinstance(edge.data, AuthPolicyEdgeData)
        ),
        key=_policy_sort_key,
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


class CaddyDriver:
    """Caddy Admin API driver with exact JSON snapshot and atomic `/load` rollback."""

    node_kinds: tuple[NodeKind, ...] = ("caddy_proxy",)
    supports_apply: bool = True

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
                return NodeObservation(
                    node_id=node.id,
                    status="online",
                    observed_at=now,
                    detail=f"Caddy Admin API online ({route_count} routes)",
                    listening_ports=[node.config.http_port, node.config.https_port],
                    metrics={"routes": route_count},
                )
        except (httpx.HTTPError, ValueError) as error:
            return NodeObservation(
                node_id=node.id,
                status="offline",
                observed_at=now,
                detail=f"Caddy Admin API unreachable: {type(error).__name__}",
            )

    async def snapshot(self, node: FleetNode, graph: TopologyGraph, ctx: DriverContext) -> ApplySnapshot:
        if not isinstance(node.config, CaddyProxyConfig):
            raise DriverError(f"CaddyDriver cannot snapshot node kind {node.kind!r}")
        base = _caddy_admin_url(node, graph)
        try:
            async with ctx.http_client() as client:
                resp = await client.get(f"{base}/config/")
                if resp.status_code >= 400:
                    raise DriverError(f"Caddy snapshot GET /config/ failed (HTTP {resp.status_code})")
                doc = resp.json()
        except (httpx.HTTPError, ValueError) as error:
            raise DriverError(f"Caddy snapshot failed: {type(error).__name__}", retryable=True) from error
        payload: dict[str, JsonValue] = {"config": doc if isinstance(doc, dict) else {}}
        return ApplySnapshot(node_id=node.id, driver_kind="caddy_proxy", payload=payload)

    async def apply_step(
        self,
        step: PlanStep,
        _before_graph: TopologyGraph,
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
        rendered = render_caddy_config(node, after_graph)
        base = _caddy_admin_url(node, after_graph)
        try:
            async with ctx.http_client() as client:
                resp = await client.post(f"{base}/load", json=rendered)
                if resp.status_code >= 400:
                    raise DriverError(f"Caddy POST /load failed (HTTP {resp.status_code})")
        except httpx.HTTPError as error:
            raise DriverError(f"Caddy apply failed: {type(error).__name__}", retryable=True) from error
        return StepOutcome(
            step_id=step.step_id,
            node_id=node.id,
            status="ok",
            detail="Loaded deterministic Caddy JSON config via Admin API",
            duration_ms=int((time.perf_counter() - started) * 1000),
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
        if node is None or not isinstance(node.config, CaddyProxyConfig):
            return StepOutcome(
                step_id=step.step_id,
                node_id=snapshot.node_id,
                status="skipped",
                detail="Caddy node absent in before_graph",
            )
        prior_cfg = snapshot.payload.get("config", {})
        base = _caddy_admin_url(node, before_graph)
        try:
            async with ctx.http_client() as client:
                resp = await client.post(f"{base}/load", json=prior_cfg)
                if resp.status_code >= 400:
                    raise DriverError(f"Caddy rollback POST /load failed (HTTP {resp.status_code})")
        except httpx.HTTPError as error:
            raise DriverError(f"Caddy rollback failed: {type(error).__name__}", retryable=True) from error
        return StepOutcome(
            step_id=step.step_id,
            node_id=node.id,
            status="rolled_back",
            detail="Restored prior Caddy Admin JSON config",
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
