"""Milestone 2.4 Step 6 tests: metrics.sqlite, background sampler, query-metrics, and Prometheus /metrics."""

from __future__ import annotations

import asyncio
import math
import os
import sqlite3
import stat
import time
from pathlib import Path
from typing import NamedTuple
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from homelab_fleet.api.app import create_app
from homelab_fleet.core.metrics_db import (
    LatestSample,
    MetricsDatabase,
    MetricsQueryInput,
    MetricsQueryResult,
    describe_metric,
    extract_numeric_metrics,
    format_prometheus_text,
)
from homelab_fleet.core.paths import DataPaths
from homelab_fleet.core.service import NoInput
from homelab_fleet.domain.topology import FleetNode, NodeKind, TopologyGraph
from homelab_fleet.drivers.base import NodeObservation
from homelab_fleet.drivers.catalog import _compute_cpu_percent, observe_local_host
from homelab_fleet.drivers.protocol import ApplySnapshot, DriverContext, LiveDriverRegistry, StepOutcome
from homelab_fleet.server import build_runtime
from homelab_fleet.services.inventory import InventoryConfig, InventoryService


class _CountingObserverDriver:
    """Fake live driver counting observe calls per node_id with zero real network I/O."""

    def __init__(self, kinds: tuple[NodeKind, ...]) -> None:
        self.node_kinds = kinds
        self.supports_apply = False
        self.calls: dict[str, int] = {}

    async def observe(self, node: FleetNode, _graph: TopologyGraph, _ctx: DriverContext) -> NodeObservation:
        self.calls[node.id] = self.calls.get(node.id, 0) + 1
        return NodeObservation(
            node_id=node.id,
            status="online",
            observed_at=time.time(),
            detail=f"ok-{self.calls[node.id]}",
            metrics={
                "dns_latency_ms": 4.5,
                "queries_total": 1200 + self.calls[node.id],
                "is_bool_ignored": True,
                "version": "v6.0",
            },
        )

    async def snapshot(self, node: FleetNode, _graph: TopologyGraph, _ctx: DriverContext) -> ApplySnapshot:
        return ApplySnapshot(node_id=node.id, driver_kind=node.kind, payload={})

    async def apply_step(
        self, _step: object, _before: TopologyGraph, _after: TopologyGraph, _ctx: DriverContext
    ) -> StepOutcome:
        return StepOutcome(step_id="s", node_id="n", status="skipped", detail="noop")

    async def rollback_step(
        self, _step: object, _snap: ApplySnapshot, _before: TopologyGraph, _ctx: DriverContext
    ) -> StepOutcome:
        return StepOutcome(step_id="s", node_id="n", status="skipped", detail="noop")


async def test_metrics_db_extraction_downsampling_pruning_and_prometheus(tmp_path: Path) -> None:
    """Verify strict numeric extraction, SQL bucket downsampling, bounded pruning, 0600 perms, and Prometheus output."""
    extracted = extract_numeric_metrics(
        {
            "cpu_percent": 42.5,
            "flag": True,
            "false_flag": False,
            "hostname": "workstation-1",
            "bad key!": 10,
            "api_token": 123,
            "nan_val": float("nan"),
            "inf_val": float("inf"),
        },
        status="online",
    )
    assert ("cpu_percent", 42.5) in extracted
    assert ("up", 1.0) in extracted
    keys = {k for k, _ in extracted}
    assert not (keys & {"flag", "false_flag", "hostname", "bad key!", "api_token", "nan_val", "inf_val"})

    assert describe_metric("queries_total").kind == "gauge"
    assert describe_metric("custom_sensor").kind == "gauge"
    assert describe_metric("custom_sensor").label == "Custom Sensor"

    assert MetricsQueryInput(node_id="  ", metric="").node_id is None
    with pytest.raises(ValidationError):
        MetricsQueryInput(node_id="BAD NODE!")
    with pytest.raises(ValidationError):
        MetricsQueryInput(metric="bad metric!")
    with pytest.raises(ValidationError):
        MetricsQueryInput.model_validate({"node_id": 123})
    with pytest.raises(ValidationError):
        MetricsQueryInput.model_validate({"metric": 123})

    db_path = tmp_path / "metrics.sqlite"
    mdb = await MetricsDatabase.open(db_path)
    try:
        if os.name == "posix":
            mode = stat.S_IMODE(db_path.stat().st_mode)
            assert mode == 0o600

        base_ts = 1_800_000_000.0
        # Write 120 samples across 1 hour (every 30s) + old expired samples + rejected bool/NaN
        batch: list[tuple[str, str, float, float]] = [
            ("workstation-1", "cpu_percent", base_ts - 90_000.0, 99.0),  # older than 24h retention
            ("workstation-1", "cpu_percent", base_ts, math.nan),
            ("workstation-1", "cpu_percent", base_ts, True),
        ]
        for idx in range(60):
            ts = base_ts - (59 - idx) * 60.0
            batch.append(("workstation-1", "cpu_percent", ts, 10.0 + idx))
            batch.append(("pihole-1", "dns_latency_ms", ts, 2.0 + (idx % 5)))
        written = await mdb.record_batch(batch)
        assert written == 121
        assert await mdb.record_batch([]) == 0

        # Downsample 1h into 20 buckets -> at most ~21 points, exact last/min/max preserved
        res = await mdb.query_series(
            MetricsQueryInput(window="1h", node_id="workstation-1", metric="cpu_percent", max_points=20),
            now=base_ts,
        )
        assert res.available_nodes == ["pihole-1", "workstation-1"]
        assert res.available_metrics == ["cpu_percent", "dns_latency_ms"]
        assert len(res.series) == 1
        cpu = res.series[0]
        assert cpu.kind == "gauge" and cpu.unit == "%"
        assert cpu.last == 69.0
        assert cpu.min == 10.0
        assert cpu.max == 69.0
        assert cpu.sample_count == 60
        assert 10 <= len(cpu.points) <= 22

        # Prune removes expired >24h sample and enforces max_rows cap in bounded chunks
        removed_expired = await mdb.prune(now=base_ts, retention_s=86400.0, max_rows=300_000, chunk_size=10)
        assert removed_expired == 1
        removed_cap = await mdb.prune(now=base_ts, retention_s=86400.0, max_rows=50, chunk_size=25)
        assert removed_cap == 70

        latest = await mdb.latest_samples(max_age_s=600.0, now=base_ts)
        assert len(latest) == 2
        # R2 + R3 + R10: full integer precision, millisecond timestamps, queries_24h name, no a.b/a_b drop
        extra_prom = format_prometheus_text(
            [
                *latest,
                LatestSample("workstation-1", "ram_used_bytes", base_ts, 17179869184.0),
                LatestSample("pihole-1", "queries_total", base_ts, 1234567.0),
                LatestSample("n1", "a.b", base_ts, 1.5),
                LatestSample("n1", "a_b", base_ts, 2.5),
            ]
        )
        ts_ms = round(base_ts * 1000)
        assert "# TYPE homelab_fleet_cpu_percent gauge" in extra_prom
        assert f'homelab_fleet_cpu_percent{{node_id="workstation-1"}} 69 {ts_ms}' in extra_prom
        assert f'homelab_fleet_ram_used_bytes{{node_id="workstation-1"}} 17179869184 {ts_ms}' in extra_prom
        assert f'homelab_fleet_queries_24h{{node_id="pihole-1"}} 1234567 {ts_ms}' in extra_prom
        # N3: Clean name a_b stays homelab_fleet_a_b with or without a.b; sanitized a.b deterministically suffixes
        assert f'homelab_fleet_a_b{{node_id="n1"}} 2.5 {ts_ms}' in extra_prom
        assert f" 1.5 {ts_ms}" in extra_prom
        assert format_prometheus_text([LatestSample("n1", "a_b", base_ts, 2.5)]) == (
            "# HELP homelab_fleet_a_b Observed fleet gauge metric a_b\n"
            "# TYPE homelab_fleet_a_b gauge\n"
            f'homelab_fleet_a_b{{node_id="n1"}} 2.5 {ts_ms}\n'
        )

        # N4: guest and guest_nice are subtracted from Linux total so KVM guests aren't double-counted
        class _CpuTimes(NamedTuple):
            user: float
            nice: float
            system: float
            idle: float
            iowait: float
            guest: float
            guest_nice: float

        t0 = _CpuTimes(user=10.0, nice=0.0, system=0.0, idle=10.0, iowait=0.0, guest=5.0, guest_nice=0.0)
        t1 = _CpuTimes(user=20.0, nice=0.0, system=0.0, idle=20.0, iowait=0.0, guest=10.0, guest_nice=0.0)
        assert _compute_cpu_percent(t0, t1) == 50.0
        assert format_prometheus_text([]) == "# No homelab-fleet metrics recorded yet\n"
        assert format_prometheus_text([LatestSample("n", "x", base_ts, math.nan)]).startswith("# No homelab-fleet")
    finally:
        await mdb.close()


async def test_background_sampler_isolation_tiered_intervals_and_zero_audit_spam(tmp_path: Path) -> None:
    """Sampler only runs when enabled (serve-only), respects tiered intervals, avoids audit spam."""
    # R1: Concurrent asyncio.to_thread calls share one cpu_times baseline (never fake 0.0 across worker threads)
    obs_list = await asyncio.gather(*(asyncio.to_thread(observe_local_host, "workstation-1") for _ in range(4)))
    cpu_vals = [float(val) for o in obs_list if isinstance((val := o.metrics.get("cpu_percent")), (int, float))]
    assert len(cpu_vals) == 4 and all(0.0 <= v <= 100.0 for v in cpu_vals)

    fake_drv = _CountingObserverDriver(("pihole_dns", "truenas_blade", "ipmi_bmc", "unifi_switch", "cloudflare_edge"))
    reg = LiveDriverRegistry()
    reg.register(fake_drv)

    # 1. Default build_runtime (CLI/MCP/OpenAPI) does NOT start background sampler OR write metrics on startup
    rt_cli = build_runtime(DataPaths(tmp_path / "cli-mode"), driver_registry=reg)
    await rt_cli.start()
    try:
        inv_cli = rt_cli.services["inventory"]
        assert isinstance(inv_cli, InventoryService)
        assert inv_cli._sampler_task is None
        res_empty = await rt_cli.invoke("inventory", "query-metrics", {"window": "15m"}, tier="read_only")
        assert isinstance(res_empty, MetricsQueryResult)
        assert res_empty.series == []
        # Explicit scan() persists local metrics cleanly without storing series in InventoryState
        await inv_cli.scan(NoInput())
        res = await rt_cli.invoke("inventory", "query-metrics", {"window": "15m"}, tier="read_only")
        assert isinstance(res, MetricsQueryResult)
        assert any(s.node_id == "workstation-1" and s.metric == "ram_percent" for s in res.series)
        assert "series" not in inv_cli.state.model_dump()
    finally:
        await rt_cli.stop()

    # 2. Serve-mode starts sampler, respects tiered intervals, emits ZERO audit rows & ZERO fleet.sqlite churn
    rt_srv = build_runtime(DataPaths(tmp_path / "serve-mode"), driver_registry=reg, enable_background_sampler=True)
    await rt_srv.start()
    try:
        inv = rt_srv.services["inventory"]
        assert isinstance(inv, InventoryService)
        assert inv._sampler_task is not None
        assert inv._interval_for_kind("pihole_dns") == 30.0
        assert inv._interval_for_kind("truenas_blade") == 60.0
        assert inv._interval_for_kind("cloudflare_edge") == 300.0

        await inv.update_config(
            InventoryConfig(enable_remote_probes=True, enable_background_polling=True, poll_interval_s=30)
        )
        audit_before = len(await rt_srv.db.list_audit(limit=100))
        dv_before = await rt_srv.db.data_version()

        # First tick probes pihole-1 (30s) and truenas-r1-c1 (60s)
        await inv._sample_once()
        assert fake_drv.calls.get("pihole-1") == 1
        assert fake_drv.calls.get("truenas-r1-c1") == 1

        # Second immediate tick skips remote nodes whose tiered intervals haven't elapsed yet
        await inv._sample_once()
        assert fake_drv.calls.get("pihole-1") == 1
        assert fake_drv.calls.get("truenas-r1-c1") == 1

        # Backdate monotonic poll timestamps: pihole-1 by 35s (>30s), truenas-r1-c1 by 35s (<60s)
        mono = time.monotonic()
        inv._last_node_poll["pihole-1"] = mono - 35.0
        inv._last_node_poll["truenas-r1-c1"] = mono - 35.0
        inv._last_prune_at = mono - 700.0  # trigger periodic chunk prune path inside _sample_once
        await inv._sample_once()
        assert fake_drv.calls.get("pihole-1") == 2
        assert fake_drv.calls.get("truenas-r1-c1") == 1
        assert inv._last_prune_at >= mono

        # Zero audit spam and zero fleet.sqlite PRAGMA data_version bumps from metrics writes!
        assert len(await rt_srv.db.list_audit(limit=100)) == audit_before
        assert await rt_srv.db.data_version() == dv_before

        # R4: Metrics DB write failure logs and NEVER breaks scan()/start()
        orig_record = rt_srv.metrics_db.record_batch
        rt_srv.metrics_db.record_batch = AsyncMock(side_effect=sqlite3.OperationalError("disk full"))  # type: ignore[method-assign]
        try:
            scanned = await inv.scan(NoInput())
            assert "pihole-1" in scanned.node_observations
        finally:
            rt_srv.metrics_db.record_batch = orig_record  # type: ignore[method-assign]

        # Disabling background polling via config stops the task cleanly
        await inv.update_config(
            InventoryConfig(enable_remote_probes=True, enable_background_polling=False, poll_interval_s=30)
        )
        assert inv._sampler_task is None
    finally:
        await rt_srv.stop()

    # 3. Runtime guards: accessing metrics_db before open raises; failed MetricsDatabase.open closes fleet.sqlite
    unopened = build_runtime(DataPaths(tmp_path / "unopened"))
    with pytest.raises(RuntimeError, match="metrics database"):
        _ = unopened.metrics_db

    # Create a directory at metrics.sqlite path so MetricsDatabase.open fails -> fleet.sqlite is cleaned up
    bad_paths = DataPaths(tmp_path / "bad-metrics")
    bad_paths.ensure()
    bad_paths.metrics_database.mkdir()
    bad_rt = build_runtime(bad_paths)
    with pytest.raises(sqlite3.OperationalError):
        await bad_rt.open()
    assert bad_rt._db is None


def test_prometheus_metrics_endpoint_auth_and_query_action(tmp_path: Path) -> None:
    """GET /metrics enforces fail-closed HTTP auth and serves Prometheus 0.0.4 text with Cache-Control: no-store."""
    rt = build_runtime(DataPaths(tmp_path / "prom-auth"), enable_background_sampler=True)
    app = create_app(rt, trusted_proxies=("127.0.0.1",), allow_local_operator=False)
    with TestClient(app, base_url="http://127.0.0.1:8780", client=("127.0.0.1", 50000)) as client:
        # Unauthenticated proxied request fails closed (401)
        denied = client.get("/metrics")
        assert denied.status_code == 401

        # Authenticated read_only user succeeds on /metrics and inventory.query-metrics
        headers = {"Remote-User": "viewer", "Remote-Groups": "readers"}
        ok = client.get("/metrics", headers=headers)
        assert ok.status_code == 200
        assert "text/plain" in ok.headers["content-type"]
        assert ok.headers["cache-control"] == "no-store"
        assert "# TYPE homelab_fleet_ram_percent gauge" in ok.text
        assert 'node_id="workstation-1"' in ok.text

        # N2: Slower poll_interval_s extends /metrics max_age_s so low-cadence series never flap between polls
        inv = rt.services["inventory"]
        assert isinstance(inv, InventoryService)
        cfg_resp = client.put(
            "/api/services/inventory/config",
            json={**inv.config.model_dump(mode="json"), "poll_interval_s": 120},
            headers={"Remote-User": "operator", "Remote-Groups": "admins"},
        )
        assert cfg_resp.status_code == 200
        old_ts = time.time() - 1000.0
        asyncio.run(rt.metrics_db.record_batch([("cf-edge", "records_observed", old_ts, 7.0)]))
        slow_ok = client.get("/metrics", headers=headers)
        assert slow_ok.status_code == 200
        assert 'homelab_fleet_records_observed{node_id="cf-edge"} 7 ' in slow_ok.text

        query_resp = client.post(
            "/api/services/inventory/actions/query-metrics",
            json={"window": "1h"},
            headers=headers,
        )
        assert query_resp.status_code == 200
        body = query_resp.json()
        assert body["window"] == "1h"
        assert "workstation-1" in body["available_nodes"]
        assert any(s["metric"] == "ram_percent" for s in body["series"])
