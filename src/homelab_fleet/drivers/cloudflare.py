"""Read-only Cloudflare DNS & zone drift observer (`Zone:Read` + `DNS:Read` token only; never mutates)."""

from __future__ import annotations

import ipaddress
import time
from typing import Any
from urllib.parse import quote

import httpx

from homelab_fleet.domain.planner import PlanStep
from homelab_fleet.domain.topology import (
    CloudflareEdgeConfig,
    CloudflareRouteEdgeData,
    FleetNode,
    NodeKind,
    TopologyGraph,
)
from homelab_fleet.drivers.base import NodeObservation
from homelab_fleet.drivers.protocol import ApplySnapshot, DriverContext, DriverError, StepOutcome
from homelab_fleet.drivers.secret_resolver import SecretResolutionError

CLOUDFLARE_API_BASE = "https://api.cloudflare.com/client/v4"
_MAX_DNS_PAGES = 10


def _normalize_target(record_type: str, raw: str) -> str:
    cleaned = raw.strip().lower()
    if record_type == "CNAME":
        return cleaned.rstrip(".")
    if record_type in {"A", "AAAA"}:
        try:
            return str(ipaddress.ip_address(cleaned))
        except ValueError:
            return cleaned
    return cleaned


class CloudflareDriver:
    """Strictly read-only Cloudflare observer reporting DNS/proxy drift vs modeled `cloudflare_route` edges."""

    node_kinds: tuple[NodeKind, ...] = ("cloudflare_edge",)
    supports_apply: bool = False

    async def _resolve_zone_id(
        self,
        cfg: CloudflareEdgeConfig,
        client: httpx.AsyncClient,
        headers: dict[str, str],
    ) -> str:
        if cfg.zone_id is not None:
            encoded_id = quote(cfg.zone_id, safe="")
            resp = await client.get(f"{CLOUDFLARE_API_BASE}/zones/{encoded_id}", headers=headers)
            if resp.status_code >= 400:
                raise DriverError(f"Cloudflare zone lookup returned HTTP {resp.status_code}")
            doc = resp.json()
            if not isinstance(doc, dict) or doc.get("success") is False:
                raise DriverError("Cloudflare zone lookup reported API failure")
            result = doc.get("result")
            remote_name = result.get("name") if isinstance(result, dict) else None
            if not isinstance(remote_name, str) or remote_name.strip().lower() != cfg.zone_name.lower():
                raise DriverError(f"Cloudflare zone_id/zone_name mismatch for {cfg.zone_name!r}")
            return cfg.zone_id
        encoded = quote(cfg.zone_name, safe="")
        resp = await client.get(f"{CLOUDFLARE_API_BASE}/zones?name={encoded}&per_page=5", headers=headers)
        if resp.status_code >= 400:
            raise DriverError(f"Cloudflare zones lookup returned HTTP {resp.status_code}")
        doc = resp.json()
        if not isinstance(doc, dict) or doc.get("success") is False:
            raise DriverError("Cloudflare zones lookup reported API failure")
        results = doc.get("result", [])
        matches = [
            item
            for item in (results if isinstance(results, list) else [])
            if isinstance(item, dict)
            and isinstance(item.get("name"), str)
            and item["name"].strip().lower() == cfg.zone_name.lower()
            and isinstance(item.get("id"), str)
            and item["id"].strip()
        ]
        if not matches:
            raise DriverError(f"Cloudflare zone {cfg.zone_name!r} not found")
        if len(matches) > 1:
            raise DriverError(f"Cloudflare zone lookup for {cfg.zone_name!r} was ambiguous")
        return str(matches[0]["id"]).strip()

    async def _list_dns_records(
        self,
        zone_id: str,
        client: httpx.AsyncClient,
        headers: dict[str, str],
    ) -> tuple[list[dict[str, Any]], bool]:
        records: list[dict[str, Any]] = []
        truncated = False
        encoded_zone = quote(zone_id, safe="")
        for page in range(1, _MAX_DNS_PAGES + 1):
            resp = await client.get(
                f"{CLOUDFLARE_API_BASE}/zones/{encoded_zone}/dns_records?per_page=100&page={page}",
                headers=headers,
            )
            if resp.status_code >= 400:
                raise DriverError(f"Cloudflare dns_records returned HTTP {resp.status_code}")
            doc = resp.json()
            if not isinstance(doc, dict) or doc.get("success") is False:
                raise DriverError("Cloudflare dns_records reported API failure")
            page_items = doc.get("result", [])
            valid_items = (
                [item for item in page_items if isinstance(item, dict)] if isinstance(page_items, list) else []
            )
            records.extend(valid_items)
            info = doc.get("result_info")
            raw_total = info.get("total_pages") if isinstance(info, dict) else None
            if raw_total is None:
                if len(valid_items) >= 100:
                    truncated = True
                break
            if isinstance(raw_total, bool) or not isinstance(raw_total, int) or raw_total < 1:
                truncated = True
                break
            if page >= raw_total:
                break
            if page == _MAX_DNS_PAGES:
                truncated = True
        return records, truncated

    async def observe(self, node: FleetNode, graph: TopologyGraph, ctx: DriverContext) -> NodeObservation:
        if not isinstance(node.config, CloudflareEdgeConfig):
            raise DriverError(f"CloudflareDriver cannot observe node kind {node.kind!r}")
        now = time.time()
        if node.config.observer_api_secret is None:
            return NodeObservation(
                node_id=node.id,
                status="unknown",
                observed_at=now,
                detail="No Cloudflare read-only observer token configured",
            )
        try:
            secret = await ctx.secrets.resolve(node.config.observer_api_secret)
            headers = {"Authorization": f"Bearer {secret.reveal()}"}
            async with ctx.http_client(verify_tls=True) as client:
                zone_id = await self._resolve_zone_id(node.config, client, headers)
                records, truncated = await self._list_dns_records(zone_id, client, headers)
        except (DriverError, SecretResolutionError, httpx.HTTPError, ValueError) as error:
            detail = (
                error.message
                if isinstance(error, DriverError)
                else str(error)
                if isinstance(error, SecretResolutionError)
                else f"Cloudflare unreachable: {type(error).__name__}"
            )
            return NodeObservation(node_id=node.id, status="offline", observed_at=now, detail=detail)

        observed_by_key: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for rec in records:
            rec_name = rec.get("name")
            rec_type = rec.get("type")
            if isinstance(rec_name, str) and isinstance(rec_type, str):
                observed_by_key.setdefault((rec_name.strip().rstrip(".").lower(), rec_type.upper()), []).append(rec)

        nodes = graph.node_map()
        modeled = [
            edge.data
            for edge in sorted(graph.edges, key=lambda e: e.id)
            if edge.source_node == node.id
            and isinstance(edge.data, CloudflareRouteEdgeData)
            and (target_node := nodes.get(edge.target_node)) is not None
            and target_node.lifecycle == "live"
        ]
        drift_items: list[str] = []
        for route in modeled:
            matches = observed_by_key.get((route.hostname.lower(), route.record_type), [])
            if not matches:
                drift_items.append(f"missing:{route.record_type}:{route.hostname}")
                continue
            expected_target = _normalize_target(route.record_type, route.target)
            target_matches = [
                rec
                for rec in matches
                if isinstance(rec.get("content"), str)
                and _normalize_target(route.record_type, rec["content"]) == expected_target
            ]
            if not target_matches:
                drift_items.append(f"target_mismatch:{route.record_type}:{route.hostname}")
                continue
            if route.proxied is not None and not any(rec.get("proxied") is route.proxied for rec in target_matches):
                drift_items.append(f"proxied_mismatch:{route.record_type}:{route.hostname}")

        if drift_items or truncated:
            parts: list[str] = []
            if truncated:
                parts.append(f"records truncated at {_MAX_DNS_PAGES} pages")
            if drift_items:
                preview = ", ".join(drift_items[:5])
                suffix = f" (+{len(drift_items) - 5} more)" if len(drift_items) > 5 else ""
                parts.append(f"drift: {preview}{suffix}")
            return NodeObservation(
                node_id=node.id,
                status="degraded",
                observed_at=now,
                detail=f"Cloudflare zone {node.config.zone_name} {'; '.join(parts)}",
                metrics={
                    "records_observed": len(records),
                    "routes_modeled": len(modeled),
                    "drift_count": len(drift_items),
                },
            )
        return NodeObservation(
            node_id=node.id,
            status="online",
            observed_at=now,
            detail=(
                f"Cloudflare zone {node.config.zone_name} in sync "
                f"({len(modeled)} route(s), {len(records)} DNS record(s))"
            ),
            metrics={
                "records_observed": len(records),
                "routes_modeled": len(modeled),
                "drift_count": 0,
            },
        )

    async def snapshot(self, node: FleetNode, _graph: TopologyGraph, _ctx: DriverContext) -> ApplySnapshot:
        return ApplySnapshot(node_id=node.id, driver_kind="cloudflare_edge", payload={})

    async def apply_step(
        self,
        step: PlanStep,
        _before_graph: TopologyGraph,
        _after_graph: TopologyGraph,
        _ctx: DriverContext,
    ) -> StepOutcome:
        return StepOutcome(
            step_id=step.step_id,
            node_id=step.node_id,
            status="skipped",
            detail="Cloudflare driver is read-only (observe-only); apply skipped",
        )

    async def rollback_step(
        self,
        step: PlanStep,
        _snapshot: ApplySnapshot,
        _before_graph: TopologyGraph,
        _ctx: DriverContext,
    ) -> StepOutcome:
        return StepOutcome(
            step_id=step.step_id,
            node_id=step.node_id,
            status="skipped",
            detail="Cloudflare driver is read-only (observe-only); nothing to roll back",
        )
