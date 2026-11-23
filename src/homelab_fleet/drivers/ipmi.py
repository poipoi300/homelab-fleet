"""IPMI / Redfish BMC driver (`.5`, `.7`, `.9`, `.11`): power, thermal, fan telemetry, and safe controls."""

from __future__ import annotations

import time

import httpx
from pydantic import JsonValue

from homelab_fleet.domain.planner import PlanStep
from homelab_fleet.domain.topology import FleetNode, IpmiBmcConfig, NodeKind, TopologyGraph
from homelab_fleet.drivers.base import NodeObservation
from homelab_fleet.drivers.protocol import ApplySnapshot, DriverContext, DriverError, StepOutcome
from homelab_fleet.drivers.secret_resolver import SecretResolutionError


async def _redfish_request(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    auth: httpx.Auth | None = None,
    json_body: dict[str, JsonValue] | None = None,
) -> httpx.Response:
    if auth is not None and json_body is not None:
        return await client.request(method, url, auth=auth, json=json_body)
    if auth is not None:
        return await client.request(method, url, auth=auth)
    if json_body is not None:
        return await client.request(method, url, json=json_body)
    return await client.request(method, url)


def _bmc_username(node: FleetNode) -> str:
    raw = node.overrides.get("bmc_username")
    return raw.strip() if isinstance(raw, str) and raw.strip() else "ADMIN"


class IpmiBmcDriver:
    """Out-of-band BMC driver supporting Redfish HTTPS and argv-only `ipmitool -E` (no CLI password args)."""

    node_kinds: tuple[NodeKind, ...] = ("ipmi_bmc",)
    supports_apply: bool = True

    async def _observe_redfish(self, node: FleetNode, cfg: IpmiBmcConfig, ctx: DriverContext) -> NodeObservation:
        now = time.time()
        username = _bmc_username(node)
        auth: httpx.Auth | None = None
        base = f"https://{cfg.management_ip}"
        try:
            if cfg.bmc_secret is not None:
                secret = await ctx.secrets.resolve(cfg.bmc_secret)
                auth = httpx.BasicAuth(username, secret.reveal())
            async with ctx.http_client() as client:
                sys_resp = await _redfish_request(client, "GET", f"{base}/redfish/v1/Systems/1", auth=auth)
                if sys_resp.status_code >= 400:
                    return NodeObservation(
                        node_id=node.id,
                        status="degraded",
                        observed_at=now,
                        detail=f"Redfish Systems endpoint returned HTTP {sys_resp.status_code}",
                    )
                sys_doc = sys_resp.json()
                power_state = str(sys_doc.get("PowerState", "Unknown")) if isinstance(sys_doc, dict) else "Unknown"
                metrics: dict[str, JsonValue] = {"power_state": power_state}
                thermal_resp = await _redfish_request(client, "GET", f"{base}/redfish/v1/Chassis/1/Thermal", auth=auth)
                if thermal_resp.status_code == 200:
                    thermal_doc = thermal_resp.json()
                    temps = [
                        float(t["ReadingCelsius"])
                        for t in thermal_doc.get("Temperatures", [])
                        if isinstance(t, dict) and isinstance(t.get("ReadingCelsius"), (int, float))
                    ]
                    if temps:
                        metrics["max_temp_c"] = round(max(temps), 1)
                power_resp = await _redfish_request(client, "GET", f"{base}/redfish/v1/Chassis/1/Power", auth=auth)
                if power_resp.status_code == 200:
                    power_doc = power_resp.json()
                    controls = power_doc.get("PowerControl", [])
                    if isinstance(controls, list) and controls and isinstance(controls[0], dict):
                        watts = controls[0].get("PowerConsumedWatts")
                        if isinstance(watts, (int, float)):
                            metrics["power_watts"] = round(float(watts), 1)
                return NodeObservation(
                    node_id=node.id,
                    status="online",
                    observed_at=now,
                    detail=f"Redfish BMC online (power={power_state})",
                    listening_ports=[443],
                    metrics=metrics,
                )
        except (SecretResolutionError, httpx.HTTPError, ValueError) as error:
            detail = (
                str(error)
                if isinstance(error, SecretResolutionError)
                else f"Redfish BMC unreachable: {type(error).__name__}"
            )
            return NodeObservation(
                node_id=node.id,
                status="offline",
                observed_at=now,
                detail=detail,
            )

    async def _observe_ipmi(self, node: FleetNode, cfg: IpmiBmcConfig, ctx: DriverContext) -> NodeObservation:
        now = time.time()
        if cfg.bmc_secret is None:
            return NodeObservation(
                node_id=node.id,
                status="unknown",
                observed_at=now,
                detail="IPMI bmc_secret SecretRef is not configured",
            )
        try:
            secret = await ctx.secrets.resolve(cfg.bmc_secret)
        except SecretResolutionError as error:
            return NodeObservation(node_id=node.id, status="offline", observed_at=now, detail=str(error))
        # Pass IPMI password strictly via IPMITOOL_PASSWORD env var (`-E`), never on argv!
        rc, stdout, _stderr = await ctx.cmd.run(
            [
                "ipmitool",
                "-I",
                "lanplus",
                "-H",
                cfg.management_ip,
                "-U",
                _bmc_username(node),
                "-E",
                "chassis",
                "power",
                "status",
            ],
            env={"IPMITOOL_PASSWORD": secret.reveal()},
            timeout_s=ctx.timeout_s,
        )
        if rc != 0:
            return NodeObservation(
                node_id=node.id,
                status="offline",
                observed_at=now,
                detail=f"ipmitool chassis power status exited {rc}",
            )
        power_line = stdout.strip() or "unknown"
        power_state = "On" if "is on" in power_line.lower() else "Off" if "is off" in power_line.lower() else power_line
        return NodeObservation(
            node_id=node.id,
            status="online",
            observed_at=now,
            detail=f"IPMI BMC online (power={power_state})",
            listening_ports=[623],
            metrics={"power_state": power_state},
        )

    async def observe(self, node: FleetNode, _graph: TopologyGraph, ctx: DriverContext) -> NodeObservation:
        if not isinstance(node.config, IpmiBmcConfig):
            raise DriverError(f"IpmiBmcDriver cannot observe node kind {node.kind!r}")
        if node.config.protocol == "redfish":
            return await self._observe_redfish(node, node.config, ctx)
        return await self._observe_ipmi(node, node.config, ctx)

    async def snapshot(self, node: FleetNode, _graph: TopologyGraph, _ctx: DriverContext) -> ApplySnapshot:
        if not isinstance(node.config, IpmiBmcConfig):
            raise DriverError(f"IpmiBmcDriver cannot snapshot node kind {node.kind!r}")
        return ApplySnapshot(
            node_id=node.id,
            driver_kind="ipmi_bmc",
            payload={
                "fan_policy": node.config.fan_policy,
                "max_temp_c": node.config.max_temp_c,
                "protocol": node.config.protocol,
            },
        )

    async def _apply_fan_policy(self, node: FleetNode, cfg: IpmiBmcConfig, fan_policy: str, ctx: DriverContext) -> str:
        username = _bmc_username(node)
        if cfg.protocol == "redfish":
            auth: httpx.Auth | None = None
            if cfg.bmc_secret is not None:
                secret = await ctx.secrets.resolve(cfg.bmc_secret)
                auth = httpx.BasicAuth(username, secret.reveal())
            try:
                async with ctx.http_client() as client:
                    resp = await _redfish_request(
                        client,
                        "PATCH",
                        f"https://{cfg.management_ip}/redfish/v1/Chassis/1/ThermalSubsystem",
                        auth=auth,
                        json_body={"Oem": {"HomelabFleet": {"FanPolicy": fan_policy, "MaxTempC": cfg.max_temp_c}}},
                    )
                    if resp.status_code >= 400:
                        raise DriverError(f"Redfish fan policy update failed (HTTP {resp.status_code})")
            except httpx.HTTPError as error:
                raise DriverError(
                    f"Redfish fan policy request failed: {type(error).__name__}", retryable=True
                ) from error
            return f"redfish fan_policy={fan_policy}"
        if cfg.bmc_secret is None:
            raise DriverError(f"IPMI node {cfg.management_ip} missing bmc_secret SecretRef")
        secret = await ctx.secrets.resolve(cfg.bmc_secret)
        # Standard Supermicro/BMC fan mode byte: 0x02 optimal/quiet, 0x00 standard/balanced, 0x01 full/performance
        mode_hex = {"quiet": "0x02", "balanced": "0x00", "performance": "0x01"}.get(fan_policy, "0x02")
        rc, _stdout, _stderr = await ctx.cmd.run(
            [
                "ipmitool",
                "-I",
                "lanplus",
                "-H",
                cfg.management_ip,
                "-U",
                username,
                "-E",
                "raw",
                "0x30",
                "0x45",
                "0x01",
                mode_hex,
            ],
            env={"IPMITOOL_PASSWORD": secret.reveal()},
            timeout_s=ctx.timeout_s,
        )
        if rc != 0:
            raise DriverError(f"ipmitool fan policy update exited {rc}")
        return f"ipmi fan_policy={fan_policy} (mode={mode_hex})"

    async def apply_step(
        self,
        step: PlanStep,
        _before_graph: TopologyGraph,
        after_graph: TopologyGraph,
        ctx: DriverContext,
    ) -> StepOutcome:
        started = time.perf_counter()
        node = after_graph.node_map().get(step.node_id)
        if node is None or not isinstance(node.config, IpmiBmcConfig) or node.lifecycle == "planned":
            return StepOutcome(
                step_id=step.step_id,
                node_id=step.node_id,
                status="skipped",
                detail="BMC node is planned or removed",
            )
        change = await self._apply_fan_policy(node, node.config, node.config.fan_policy, ctx)
        return StepOutcome(
            step_id=step.step_id,
            node_id=node.id,
            status="ok",
            detail=f"Applied BMC thermal/fan policy on {node.config.management_ip}",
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
        if node is None or not isinstance(node.config, IpmiBmcConfig):
            return StepOutcome(
                step_id=step.step_id,
                node_id=snapshot.node_id,
                status="skipped",
                detail="BMC node absent in before_graph",
            )
        prior_policy = str(snapshot.payload.get("fan_policy", node.config.fan_policy))
        change = await self._apply_fan_policy(node, node.config, prior_policy, ctx)
        return StepOutcome(
            step_id=step.step_id,
            node_id=node.id,
            status="rolled_back",
            detail=f"Restored BMC fan policy on {node.config.management_ip}",
            duration_ms=int((time.perf_counter() - started) * 1000),
            changes=[change],
        )
