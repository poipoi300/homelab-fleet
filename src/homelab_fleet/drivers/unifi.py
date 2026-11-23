"""UniFi Network Controller HTTPS API driver (`.20` unifi-sw-1): port telemetry and VLAN/PoE sync."""

from __future__ import annotations

import time
from typing import Any

import httpx
from pydantic import JsonValue

from homelab_fleet.domain.planner import PlanStep
from homelab_fleet.domain.topology import (
    EthernetEdgeData,
    FleetNode,
    NodeKind,
    TopologyGraph,
    UniFiSwitchConfig,
)
from homelab_fleet.drivers.base import NodeObservation
from homelab_fleet.drivers.protocol import ApplySnapshot, DriverContext, DriverError, StepOutcome
from homelab_fleet.drivers.secret_resolver import SecretResolutionError


def desired_port_overrides(node: FleetNode, graph: TopologyGraph) -> list[dict[str, JsonValue]]:
    """Project `ethernet` edges sourced from `node` into deterministic UniFi `port_overrides` payloads."""
    overrides: list[dict[str, JsonValue]] = []
    for edge in sorted(graph.edges, key=lambda e: e.id):
        if edge.source_node != node.id or not isinstance(edge.data, EthernetEdgeData):
            continue
        overrides.append(
            {
                "port_idx": edge.data.switch_port,
                "name": edge.target_node,
                "native_vlan": edge.data.vlan_id,
                "tagged_vlans": list(edge.data.trunk_vlans),
                "poe_mode": "auto" if edge.data.poe else "off",
                "speed": edge.data.speed_mbps,
            }
        )
    overrides.sort(key=lambda item: int(item["port_idx"]) if isinstance(item["port_idx"], int) else 0)
    return overrides


class UniFiSwitchDriver:
    """UniFi Network Controller API driver for managed switch observation and safe port updates."""

    node_kinds: tuple[NodeKind, ...] = ("unifi_switch",)
    supports_apply: bool = True

    async def _headers(self, cfg: UniFiSwitchConfig, ctx: DriverContext) -> dict[str, str]:
        if cfg.api_secret is None:
            return {}
        secret = await ctx.secrets.resolve(cfg.api_secret)
        return {"X-API-KEY": secret.reveal()}

    async def _find_device(
        self,
        cfg: UniFiSwitchConfig,
        client: httpx.AsyncClient,
        headers: dict[str, str],
    ) -> dict[str, Any]:
        base = cfg.controller_url.rstrip("/")
        resp = await client.get(f"{base}/proxy/network/api/s/{cfg.site}/stat/device", headers=headers)
        if resp.status_code >= 400:
            raise DriverError(f"UniFi controller stat/device returned HTTP {resp.status_code}")
        doc = resp.json()
        devices = doc.get("data", []) if isinstance(doc, dict) else []
        for dev in devices:
            if isinstance(dev, dict) and dev.get("ip") == cfg.management_ip:
                return dev
        raise DriverError(f"UniFi switch at {cfg.management_ip} not found in site {cfg.site!r}")

    async def observe(self, node: FleetNode, _graph: TopologyGraph, ctx: DriverContext) -> NodeObservation:
        if not isinstance(node.config, UniFiSwitchConfig):
            raise DriverError(f"UniFiSwitchDriver cannot observe node kind {node.kind!r}")
        now = time.time()
        try:
            async with ctx.http_client() as client:
                headers = await self._headers(node.config, ctx)
                dev = await self._find_device(node.config, client, headers)
        except (DriverError, SecretResolutionError, httpx.HTTPError, ValueError) as error:
            detail = (
                error.message
                if isinstance(error, DriverError)
                else str(error)
                if isinstance(error, SecretResolutionError)
                else f"UniFi unreachable: {type(error).__name__}"
            )
            return NodeObservation(node_id=node.id, status="offline", observed_at=now, detail=detail)
        ports = dev.get("port_table", [])
        port_list = ports if isinstance(ports, list) else []
        up_ports = sum(1 for p in port_list if isinstance(p, dict) and p.get("up") is True)
        poe_watts = round(
            sum(
                float(p.get("poe_power", 0.0))
                for p in port_list
                if isinstance(p, dict)
                and isinstance(p.get("poe_power"), (int, float, str))
                and str(p.get("poe_power")).replace(".", "", 1).isdigit()
            ),
            1,
        )
        return NodeObservation(
            node_id=node.id,
            status="online" if dev.get("state", 1) == 1 else "degraded",
            observed_at=now,
            detail=f"UniFi switch online ({up_ports}/{len(port_list) or node.config.port_count} ports up)",
            listening_ports=[443],
            metrics={"ports_up": up_ports, "ports_total": len(port_list), "poe_watts": poe_watts},
        )

    async def snapshot(self, node: FleetNode, _graph: TopologyGraph, ctx: DriverContext) -> ApplySnapshot:
        if not isinstance(node.config, UniFiSwitchConfig):
            raise DriverError(f"UniFiSwitchDriver cannot snapshot node kind {node.kind!r}")
        try:
            async with ctx.http_client() as client:
                headers = await self._headers(node.config, ctx)
                dev = await self._find_device(node.config, client, headers)
        except (httpx.HTTPError, ValueError) as error:
            raise DriverError(f"UniFi snapshot failed: {type(error).__name__}", retryable=True) from error
        device_id = str(dev.get("_id", ""))
        overrides = dev.get("port_overrides", [])
        safe_overrides: list[JsonValue] = overrides if isinstance(overrides, list) else []
        return ApplySnapshot(
            node_id=node.id,
            driver_kind="unifi_switch",
            payload={"device_id": device_id, "port_overrides": safe_overrides},
        )

    async def _push_overrides(
        self,
        cfg: UniFiSwitchConfig,
        device_id: str,
        overrides: list[JsonValue] | list[dict[str, JsonValue]],
        ctx: DriverContext,
    ) -> None:
        base = cfg.controller_url.rstrip("/")
        async with ctx.http_client() as client:
            headers = await self._headers(cfg, ctx)
            if not device_id:
                dev = await self._find_device(cfg, client, headers)
                device_id = str(dev.get("_id", ""))
            if not device_id:
                raise DriverError("UniFi device missing _id for port_overrides update")
            resp = await client.put(
                f"{base}/proxy/network/api/s/{cfg.site}/rest/device/{device_id}",
                headers=headers,
                json={"port_overrides": overrides},
            )
            if resp.status_code >= 400:
                raise DriverError(f"UniFi PUT port_overrides failed (HTTP {resp.status_code})")

    async def apply_step(
        self,
        step: PlanStep,
        _before_graph: TopologyGraph,
        after_graph: TopologyGraph,
        ctx: DriverContext,
    ) -> StepOutcome:
        started = time.perf_counter()
        node = after_graph.node_map().get(step.node_id)
        if node is None or not isinstance(node.config, UniFiSwitchConfig):
            return StepOutcome(
                step_id=step.step_id,
                node_id=step.node_id,
                status="skipped",
                detail="UniFi switch node absent in after_graph",
            )
        overrides = desired_port_overrides(node, after_graph)
        try:
            await self._push_overrides(node.config, "", overrides, ctx)
        except httpx.HTTPError as error:
            raise DriverError(f"UniFi apply failed: {type(error).__name__}", retryable=True) from error
        return StepOutcome(
            step_id=step.step_id,
            node_id=node.id,
            status="ok",
            detail=f"Synced {len(overrides)} switch port overrides on {node.id}",
            duration_ms=int((time.perf_counter() - started) * 1000),
            changes=[f"P{item['port_idx']}:V{item['native_vlan']}" for item in overrides],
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
        if node is None or not isinstance(node.config, UniFiSwitchConfig):
            return StepOutcome(
                step_id=step.step_id,
                node_id=snapshot.node_id,
                status="skipped",
                detail="UniFi switch absent in before_graph",
            )
        device_id = str(snapshot.payload.get("device_id") or "")
        raw_overrides = snapshot.payload.get("port_overrides", [])
        overrides: list[JsonValue] = raw_overrides if isinstance(raw_overrides, list) else []
        try:
            await self._push_overrides(node.config, device_id, overrides, ctx)
        except (httpx.HTTPError, ValueError) as error:
            raise DriverError(f"UniFi rollback failed: {type(error).__name__}", retryable=True) from error
        return StepOutcome(
            step_id=step.step_id,
            node_id=node.id,
            status="rolled_back",
            detail=f"Restored {len(overrides)} prior switch port overrides on {node.id}",
            duration_ms=int((time.perf_counter() - started) * 1000),
        )
