"""Pi-hole REST API driver (`.3` pihole-1): live DNS observation, record sync, and rollback."""

from __future__ import annotations

import contextlib
import time
from urllib.parse import quote

import httpx
from pydantic import JsonValue

from homelab_fleet.domain.planner import PlanStep
from homelab_fleet.domain.rack import management_ip_of
from homelab_fleet.domain.topology import (
    DnsRecordEdgeData,
    FleetNode,
    NodeKind,
    PiholeDnsConfig,
    TopologyGraph,
)
from homelab_fleet.drivers.base import NodeObservation
from homelab_fleet.drivers.protocol import ApplySnapshot, DriverContext, DriverError, StepOutcome
from homelab_fleet.drivers.secret_resolver import SecretResolutionError


def _pihole_base_url(node: FleetNode, cfg: PiholeDnsConfig) -> str:
    override_url = node.overrides.get("api_url")
    if isinstance(override_url, str) and override_url.strip():
        return override_url.strip().rstrip("/")
    host = f"[{cfg.management_ip}]" if ":" in cfg.management_ip else cfg.management_ip
    return f"http://{host}:{cfg.web_port}"


def desired_dns_records(node: FleetNode, graph: TopologyGraph) -> tuple[list[str], list[str]]:
    """Project `dns_record` edges from `node` into Pi-hole v6 `hosts` (`IP FQDN`) and `cnameRecords` (`FQDN,TARGET`)."""
    node_map = graph.node_map()
    hosts: list[str] = []
    cnames: list[str] = []
    for edge in sorted(graph.edges, key=lambda e: e.id):
        if edge.source_node != node.id or not isinstance(edge.data, DnsRecordEdgeData):
            continue
        target_node = node_map.get(edge.target_node)
        target_ip = edge.data.target_ip or (management_ip_of(target_node) if target_node else None)
        if edge.data.record_type in {"A", "AAAA"}:
            if target_ip:
                entry = f"{target_ip} {edge.data.fqdn}"
                if entry not in hosts:
                    hosts.append(entry)
        elif edge.data.record_type == "CNAME":
            cname_target = edge.data.target_ip or (
                getattr(target_node.config, "hostname", edge.target_node) if target_node else edge.target_node
            )
            entry = f"{edge.data.fqdn},{cname_target}"
            if entry not in cnames:
                cnames.append(entry)
    return hosts, cnames


def _extract_dns_list(payload: object, key: str) -> list[str]:
    if not isinstance(payload, dict):
        return []
    cfg_obj = payload.get("config")
    dns_obj = cfg_obj.get("dns") if isinstance(cfg_obj, dict) else None
    raw = dns_obj.get(key) if isinstance(dns_obj, dict) else None
    return [str(item) for item in raw] if isinstance(raw, list) else []


class PiholeDriver:
    """Live Pi-hole v6 REST API driver managing local `home.arpa` DNS records with atomic rollback."""

    node_kinds: tuple[NodeKind, ...] = ("pihole_dns",)
    supports_apply: bool = True

    async def _auth_headers(
        self, node: FleetNode, cfg: PiholeDnsConfig, client: httpx.AsyncClient, ctx: DriverContext
    ) -> dict[str, str]:
        if cfg.api_secret is None:
            return {}
        secret = await ctx.secrets.resolve(cfg.api_secret)
        base = _pihole_base_url(node, cfg)
        resp = await client.post(f"{base}/api/auth", json={"password": secret.reveal()})
        if resp.status_code >= 400:
            raise DriverError(f"Pi-hole auth failed (HTTP {resp.status_code})")
        body = resp.json()
        session_obj = body.get("session") if isinstance(body, dict) else None
        sid = session_obj.get("sid") if isinstance(session_obj, dict) else None
        if not isinstance(sid, str) or not sid:
            raise DriverError("Pi-hole auth response missing session sid")
        return {"X-FTL-SID": sid}

    async def _close_session(self, base: str, headers: dict[str, str], client: httpx.AsyncClient) -> None:
        if "X-FTL-SID" not in headers:
            return
        with contextlib.suppress(httpx.HTTPError):
            await client.delete(f"{base}/api/auth", headers=headers)

    async def observe(self, node: FleetNode, _graph: TopologyGraph, ctx: DriverContext) -> NodeObservation:
        if not isinstance(node.config, PiholeDnsConfig):
            raise DriverError(f"PiholeDriver cannot observe node kind {node.kind!r}")
        base = _pihole_base_url(node, node.config)
        now = time.time()
        try:
            async with ctx.http_client() as client:
                headers = await self._auth_headers(node, node.config, client, ctx)
                try:
                    resp = await client.get(f"{base}/api/stats/summary", headers=headers)
                    if resp.status_code >= 400:
                        return NodeObservation(
                            node_id=node.id,
                            status="degraded",
                            observed_at=now,
                            detail=f"Pi-hole API returned HTTP {resp.status_code}",
                        )
                    payload = resp.json()
                    queries = payload.get("queries") if isinstance(payload, dict) else None
                    total = int(queries.get("total", 0)) if isinstance(queries, dict) else 0
                    blocked = int(queries.get("blocked", 0)) if isinstance(queries, dict) else 0
                    return NodeObservation(
                        node_id=node.id,
                        status="online",
                        observed_at=now,
                        detail=f"Pi-hole DNS online ({node.config.local_domain})",
                        listening_ports=[53],
                        metrics={"queries_total": total, "queries_blocked": blocked},
                    )
                finally:
                    await self._close_session(base, headers, client)
        except (DriverError, SecretResolutionError, httpx.HTTPError, ValueError) as error:
            detail = (
                error.message
                if isinstance(error, DriverError)
                else str(error)
                if isinstance(error, SecretResolutionError)
                else f"Pi-hole unreachable: {type(error).__name__}"
            )
            return NodeObservation(
                node_id=node.id,
                status="offline",
                observed_at=now,
                detail=detail,
            )

    async def snapshot(self, node: FleetNode, _graph: TopologyGraph, ctx: DriverContext) -> ApplySnapshot:
        if not isinstance(node.config, PiholeDnsConfig):
            raise DriverError(f"PiholeDriver cannot snapshot node kind {node.kind!r}")
        base = _pihole_base_url(node, node.config)
        try:
            async with ctx.http_client() as client:
                headers = await self._auth_headers(node, node.config, client, ctx)
                try:
                    hosts_resp = await client.get(f"{base}/api/config/dns/hosts", headers=headers)
                    cname_resp = await client.get(f"{base}/api/config/dns/cnameRecords", headers=headers)
                    if hosts_resp.status_code >= 400 or cname_resp.status_code >= 400:
                        raise DriverError(
                            f"Pi-hole snapshot failed (hosts={hosts_resp.status_code}, cname={cname_resp.status_code})"
                        )
                    hosts_list: list[JsonValue] = list(_extract_dns_list(hosts_resp.json(), "hosts"))
                    cnames_list: list[JsonValue] = list(_extract_dns_list(cname_resp.json(), "cnameRecords"))
                finally:
                    await self._close_session(base, headers, client)
        except (httpx.HTTPError, ValueError) as error:
            raise DriverError(f"Pi-hole snapshot HTTP failure: {type(error).__name__}", retryable=True) from error
        return ApplySnapshot(
            node_id=node.id,
            driver_kind="pihole_dns",
            payload={"hosts": hosts_list, "cnameRecords": cnames_list},
        )

    async def _reconcile_records(
        self,
        node: FleetNode,
        cfg: PiholeDnsConfig,
        desired_hosts: list[str],
        desired_cnames: list[str],
        ctx: DriverContext,
    ) -> list[str]:
        base = _pihole_base_url(node, cfg)
        changes: list[str] = []
        try:
            async with ctx.http_client() as client:
                headers = await self._auth_headers(node, cfg, client, ctx)
                try:
                    cur_hosts_resp = await client.get(f"{base}/api/config/dns/hosts", headers=headers)
                    cur_cnames_resp = await client.get(f"{base}/api/config/dns/cnameRecords", headers=headers)
                    if cur_hosts_resp.status_code >= 400 or cur_cnames_resp.status_code >= 400:
                        raise DriverError("Pi-hole failed to read current DNS records before reconcile")
                    cur_hosts = set(_extract_dns_list(cur_hosts_resp.json(), "hosts"))
                    cur_cnames = set(_extract_dns_list(cur_cnames_resp.json(), "cnameRecords"))
                    for entry in sorted(set(desired_hosts) - cur_hosts):
                        resp = await client.put(f"{base}/api/config/dns/hosts/{quote(entry, safe='')}", headers=headers)
                        if resp.status_code >= 400:
                            raise DriverError(f"Pi-hole PUT host failed (HTTP {resp.status_code})")
                        changes.append(f"+A {entry}")
                    for entry in sorted(cur_hosts - set(desired_hosts)):
                        resp = await client.delete(
                            f"{base}/api/config/dns/hosts/{quote(entry, safe='')}", headers=headers
                        )
                        if resp.status_code >= 400:
                            raise DriverError(f"Pi-hole DELETE host failed (HTTP {resp.status_code})")
                        changes.append(f"-A {entry}")
                    for entry in sorted(set(desired_cnames) - cur_cnames):
                        resp = await client.put(
                            f"{base}/api/config/dns/cnameRecords/{quote(entry, safe='')}", headers=headers
                        )
                        if resp.status_code >= 400:
                            raise DriverError(f"Pi-hole PUT CNAME failed (HTTP {resp.status_code})")
                        changes.append(f"+CNAME {entry}")
                    for entry in sorted(cur_cnames - set(desired_cnames)):
                        resp = await client.delete(
                            f"{base}/api/config/dns/cnameRecords/{quote(entry, safe='')}", headers=headers
                        )
                        if resp.status_code >= 400:
                            raise DriverError(f"Pi-hole DELETE CNAME failed (HTTP {resp.status_code})")
                        changes.append(f"-CNAME {entry}")
                finally:
                    await self._close_session(base, headers, client)
        except (httpx.HTTPError, ValueError) as error:
            raise DriverError(f"Pi-hole DNS reconcile failed: {type(error).__name__}", retryable=True) from error
        return changes

    async def apply_step(
        self,
        step: PlanStep,
        _before_graph: TopologyGraph,
        after_graph: TopologyGraph,
        ctx: DriverContext,
    ) -> StepOutcome:
        started = time.perf_counter()
        node = after_graph.node_map().get(step.node_id)
        if node is None or not isinstance(node.config, PiholeDnsConfig):
            return StepOutcome(
                step_id=step.step_id,
                node_id=step.node_id,
                status="skipped",
                detail="Pi-hole node removed or non-Pi-hole target",
            )
        hosts, cnames = desired_dns_records(node, after_graph)
        try:
            changes = await self._reconcile_records(node, node.config, hosts, cnames, ctx)
        except httpx.HTTPError as error:
            raise DriverError(f"Pi-hole apply failed: {type(error).__name__}", retryable=True) from error
        duration_ms = int((time.perf_counter() - started) * 1000)
        return StepOutcome(
            step_id=step.step_id,
            node_id=node.id,
            status="ok",
            detail=f"Reconciled {len(hosts)} A/AAAA and {len(cnames)} CNAME records on Pi-hole",
            duration_ms=duration_ms,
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
        if node is None or not isinstance(node.config, PiholeDnsConfig):
            return StepOutcome(
                step_id=step.step_id,
                node_id=snapshot.node_id,
                status="skipped",
                detail="Pi-hole node absent in before_graph",
            )
        raw_hosts = snapshot.payload.get("hosts", [])
        raw_cnames = snapshot.payload.get("cnameRecords", [])
        hosts = [str(item) for item in raw_hosts] if isinstance(raw_hosts, list) else []
        cnames = [str(item) for item in raw_cnames] if isinstance(raw_cnames, list) else []
        changes = await self._reconcile_records(node, node.config, hosts, cnames, ctx)
        duration_ms = int((time.perf_counter() - started) * 1000)
        return StepOutcome(
            step_id=step.step_id,
            node_id=node.id,
            status="rolled_back",
            detail=f"Restored {len(hosts)} A/AAAA and {len(cnames)} CNAME records on Pi-hole",
            duration_ms=duration_ms,
            changes=changes,
        )
