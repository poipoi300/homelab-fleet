"""TrueNAS SCALE WebSocket JSON-RPC 2.0 driver (strictly immutable appliance API, never host apt)."""

from __future__ import annotations

import ipaddress
import json
import ssl
import time
from typing import Any
from urllib.parse import urlsplit

import httpx
import websockets
from pydantic import JsonValue

from homelab_fleet.domain.planner import PlanStep
from homelab_fleet.domain.topology import (
    FleetNode,
    GatewayConfig,
    NodeKind,
    PiholeDnsConfig,
    TopologyGraph,
    TrueNasBladeConfig,
)
from homelab_fleet.drivers.base import NodeObservation
from homelab_fleet.drivers.protocol import ApplySnapshot, DriverContext, DriverError, StepOutcome
from homelab_fleet.drivers.secret_resolver import SecretResolutionError


def truenas_ws_url(api_url: str) -> str:
    """Convert an HTTP(S) TrueNAS SCALE `api_url` to its WebSocket JSON-RPC 2.0 endpoint."""
    parts = urlsplit(api_url.rstrip("/"))
    scheme = "wss" if parts.scheme == "https" else "ws"
    path = parts.path if parts.path and parts.path != "/" else "/api/current"
    return f"{scheme}://{parts.netloc}{path}"


def _is_private_lan_host(host: str | None) -> bool:
    """Return True only for private/loopback/link-local LAN IPs or local DNS names."""
    if not host:
        return False
    cleaned = host.strip().strip("[]").rstrip(".").lower()
    if not cleaned:
        return False
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        if "." not in cleaned:
            return not cleaned.isdigit() and not cleaned.startswith(("0x", "0o"))
        return cleaned.endswith((".home.arpa", ".local", ".lan", ".internal"))
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_unspecified or ip.is_multicast:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def _is_tls_verification_error(error: BaseException) -> bool:
    """Walk the exception chain to detect TLS certificate verification failures only."""
    seen: set[int] = set()
    cur: BaseException | None = error
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, ssl.SSLCertVerificationError):
            return True
        cur = cur.__cause__ if cur.__cause__ is not None else cur.__context__
    return False


async def _rpc_call(ws: Any, call_id: int, method: str, params: list[Any]) -> Any:
    await ws.send(json.dumps({"jsonrpc": "2.0", "id": call_id, "method": method, "params": params}))
    for _ in range(64):
        raw = await ws.recv()
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise DriverError(f"TrueNAS JSON-RPC {method} returned non-object response")
        # Ignore interleaved server push notifications without a matching request id.
        if payload.get("id") != call_id:
            continue
        if "error" in payload and payload["error"] is not None:
            err = payload["error"]
            msg = err.get("message", str(err)) if isinstance(err, dict) else str(err)
            raise DriverError(f"TrueNAS JSON-RPC {method} failed: {msg}")
        return payload.get("result")
    raise DriverError(f"TrueNAS JSON-RPC {method} received no response matching id {call_id}")


class _MissingApiSecretError(DriverError):
    """Raised internally when a TrueNAS blade has no configured `api_secret` SecretRef."""


class TrueNasDriver:
    """Immutable TrueNAS SCALE appliance driver via WebSocket JSON-RPC 2.0 (zero host OS mutation)."""

    node_kinds: tuple[NodeKind, ...] = ("truenas_blade",)
    supports_apply: bool = True

    def _ssl_context(self, ws_url: str, ctx: DriverContext) -> ssl.SSLContext | None:
        if not ws_url.startswith("wss://"):
            return None
        if ctx.verify_tls:
            return ssl.create_default_context()
        unverified = ssl.create_default_context()
        unverified.check_hostname = False
        unverified.verify_mode = ssl.CERT_NONE
        return unverified

    async def _run_session(
        self,
        cfg: TrueNasBladeConfig,
        ctx: DriverContext,
        calls: list[tuple[str, list[Any]]],
    ) -> list[Any]:
        if cfg.api_secret is None:
            raise _MissingApiSecretError(f"TrueNAS node {cfg.hostname!r} missing api_secret SecretRef")
        secret = await ctx.secrets.resolve(cfg.api_secret)
        ws_url = truenas_ws_url(cfg.api_url)
        ssl_ctx = self._ssl_context(ws_url, ctx)
        try:
            async with websockets.connect(
                ws_url,
                ssl=ssl_ctx,
                open_timeout=ctx.timeout_s,
                close_timeout=ctx.timeout_s,
            ) as ws:
                auth_ok = await _rpc_call(ws, 1, "auth.login_with_api_key", [secret.reveal()])
                if auth_ok is not True:
                    raise DriverError(f"TrueNAS API key authentication rejected for {cfg.hostname!r}")
                results: list[Any] = []
                for idx, (method, params) in enumerate(calls, start=2):
                    results.append(await _rpc_call(ws, idx, method, params))
                return results
        except DriverError:
            raise
        except (OSError, TimeoutError, ValueError, websockets.WebSocketException) as error:
            raise DriverError(
                f"TrueNAS WebSocket session failed for {cfg.hostname!r}: {type(error).__name__}",
                retryable=True,
            ) from error

    async def _probe_web_ui(
        self,
        node: FleetNode,
        cfg: TrueNasBladeConfig,
        ctx: DriverContext,
        *,
        now: float,
        token_reason: str,
    ) -> NodeObservation:
        """Zero-secret HTTP(S) reachability probe used when `api_secret` is missing or unresolvable."""
        parts = urlsplit(cfg.api_url)
        port = parts.port or (443 if parts.scheme == "https" else 80)
        started = time.perf_counter()
        self_signed = False
        try:
            try:
                async with ctx.http_client() as client:
                    resp = await client.get(cfg.api_url)
            except (httpx.ConnectError, ssl.SSLCertVerificationError) as err:
                if (
                    parts.scheme == "https"
                    and ctx.verify_tls
                    and _is_tls_verification_error(err)
                    and _is_private_lan_host(parts.hostname)
                ):
                    self_signed = True
                    async with ctx.http_client(verify_tls=False) as client:
                        resp = await client.get(cfg.api_url)
                else:
                    raise
        except (httpx.HTTPError, OSError) as err:
            return NodeObservation(
                node_id=node.id,
                status="offline",
                observed_at=now,
                detail=f"TrueNAS unreachable: {type(err).__name__} ({token_reason})",
            )
        latency_ms = round((time.perf_counter() - started) * 1000.0, 1)
        tls_note = "self-signed TLS, " if self_signed else ""
        metrics: dict[str, JsonValue] = {
            "latency_ms": latency_ms,
            "spec_unavailable": ["version", "zfs_pools", "vms"],
        }
        if 200 <= resp.status_code < 400 or resp.status_code in {401, 403}:
            return NodeObservation(
                node_id=node.id,
                status="online",
                observed_at=now,
                detail=f"TrueNAS UI reachable ({tls_note}{token_reason})",
                listening_ports=[port],
                metrics=metrics,
            )
        return NodeObservation(
            node_id=node.id,
            status="degraded",
            observed_at=now,
            detail=f"TrueNAS UI returned HTTP {resp.status_code} ({tls_note}{token_reason})",
            listening_ports=[port],
            metrics=metrics,
        )

    async def observe(self, node: FleetNode, _graph: TopologyGraph, ctx: DriverContext) -> NodeObservation:
        if not isinstance(node.config, TrueNasBladeConfig):
            raise DriverError(f"TrueNasDriver cannot observe node kind {node.kind!r}")
        now = time.time()
        try:
            info, pools, vms = await self._run_session(
                node.config,
                ctx,
                [("system.info", []), ("pool.query", []), ("vm.query", [])],
            )
        except _MissingApiSecretError:
            return await self._probe_web_ui(node, node.config, ctx, now=now, token_reason="API token not configured")
        except SecretResolutionError:
            return await self._probe_web_ui(node, node.config, ctx, now=now, token_reason="API token unavailable")
        except DriverError as error:
            return NodeObservation(
                node_id=node.id,
                status="offline",
                observed_at=now,
                detail=error.message,
            )
        unavailable: list[JsonValue] = []
        raw_version = info.get("version") if isinstance(info, dict) else None
        version = str(raw_version).strip() if isinstance(raw_version, str) and raw_version.strip() else None
        if version is None:
            unavailable.append("version")
        has_pools = isinstance(pools, list)
        has_vms = isinstance(vms, list)
        pool_list = pools if has_pools else []
        vm_list = vms if has_vms else []
        if not has_pools:
            unavailable.append("zfs_pools")
        if not has_vms:
            unavailable.append("vms")
        healthy_pools = sum(1 for p in pool_list if isinstance(p, dict) and p.get("status") == "ONLINE")
        running_vms = sum(
            1
            for v in vm_list
            if isinstance(v, dict) and isinstance(v.get("status"), dict) and v["status"].get("state") == "RUNNING"
        )
        degraded = has_pools and len(pool_list) > 0 and healthy_pools < len(pool_list)
        metrics: dict[str, JsonValue] = {
            "pools_online": healthy_pools,
            "vms_running": running_vms,
        }
        if version is not None:
            metrics["version"] = version
        if has_pools:
            metrics["pools_total"] = len(pool_list)
        if has_vms:
            metrics["vms_total"] = len(vm_list)
        if unavailable:
            metrics["spec_unavailable"] = unavailable
        display_version = version or "unknown"
        return NodeObservation(
            node_id=node.id,
            status="degraded" if degraded else "online",
            observed_at=now,
            detail=(
                f"TrueNAS SCALE {display_version} "
                f"({healthy_pools}/{len(pool_list)} pools online, {running_vms} VMs running)"
            ),
            listening_ports=[443],
            metrics=metrics,
        )

    async def snapshot(self, node: FleetNode, _graph: TopologyGraph, ctx: DriverContext) -> ApplySnapshot:
        if not isinstance(node.config, TrueNasBladeConfig):
            raise DriverError(f"TrueNasDriver cannot snapshot node kind {node.kind!r}")
        (net_cfg,) = await self._run_session(node.config, ctx, [("network.configuration.config", [])])
        net_dict = net_cfg if isinstance(net_cfg, dict) else {}
        payload: dict[str, JsonValue] = {
            "hostname": str(net_dict.get("hostname") or node.config.hostname),
            "ipv4gateway": str(net_dict.get("ipv4gateway") or ""),
            "nameserver1": str(net_dict.get("nameserver1") or ""),
        }
        return ApplySnapshot(node_id=node.id, driver_kind="truenas_blade", payload=payload)

    def _network_payload(self, node: FleetNode, graph: TopologyGraph) -> dict[str, str]:
        assert isinstance(node.config, TrueNasBladeConfig)
        gw_ip = next(
            (
                n.config.management_ip
                for n in graph.nodes
                if isinstance(n.config, GatewayConfig) and n.lifecycle == "live"
            ),
            "192.168.2.1",
        )
        dns_ip = next(
            (
                n.config.management_ip
                for n in graph.nodes
                if isinstance(n.config, PiholeDnsConfig) and n.lifecycle == "live"
            ),
            "192.168.2.3",
        )
        return {"hostname": node.config.hostname, "ipv4gateway": gw_ip, "nameserver1": dns_ip}

    async def apply_step(
        self,
        step: PlanStep,
        _before_graph: TopologyGraph,
        after_graph: TopologyGraph,
        ctx: DriverContext,
    ) -> StepOutcome:
        started = time.perf_counter()
        node = after_graph.node_map().get(step.node_id)
        if node is None or not isinstance(node.config, TrueNasBladeConfig):
            return StepOutcome(
                step_id=step.step_id,
                node_id=step.node_id,
                status="skipped",
                detail="TrueNAS blade removed or non-blade step",
            )
        if node.lifecycle == "planned":
            return StepOutcome(
                step_id=step.step_id,
                node_id=node.id,
                status="skipped",
                detail=f"Planned blade {node.id} provisions via post-install USB seed bundle",
            )
        net_payload = self._network_payload(node, after_graph)
        await self._run_session(node.config, ctx, [("network.configuration.update", [net_payload])])
        duration_ms = int((time.perf_counter() - started) * 1000)
        return StepOutcome(
            step_id=step.step_id,
            node_id=node.id,
            status="ok",
            detail=f"Updated TrueNAS network configuration on {node.config.hostname} via WebSocket JSON-RPC",
            duration_ms=duration_ms,
            changes=[
                f"hostname={net_payload['hostname']}",
                f"ipv4gateway={net_payload['ipv4gateway']}",
                f"nameserver1={net_payload['nameserver1']}",
            ],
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
        if node is None or not isinstance(node.config, TrueNasBladeConfig):
            return StepOutcome(
                step_id=step.step_id,
                node_id=snapshot.node_id,
                status="skipped",
                detail="TrueNAS blade absent in before_graph",
            )
        restore_payload = {
            "hostname": str(snapshot.payload.get("hostname") or node.config.hostname),
            "ipv4gateway": str(snapshot.payload.get("ipv4gateway") or ""),
            "nameserver1": str(snapshot.payload.get("nameserver1") or ""),
        }
        await self._run_session(node.config, ctx, [("network.configuration.update", [restore_payload])])
        duration_ms = int((time.perf_counter() - started) * 1000)
        return StepOutcome(
            step_id=step.step_id,
            node_id=node.id,
            status="rolled_back",
            detail=f"Restored TrueNAS network configuration on {restore_payload['hostname']}",
            duration_ms=duration_ms,
            changes=[f"hostname={restore_payload['hostname']}"],
        )
