"""Milestone 2.4 Step 6 tests: metrics.sqlite, background sampler, query-metrics, and Prometheus /metrics."""

from __future__ import annotations

import asyncio
import math
import os
import shutil
import sqlite3
import stat
import subprocess
import time
from collections.abc import Awaitable, Callable, Iterable
from pathlib import Path
from typing import NamedTuple
from unittest.mock import AsyncMock

import psutil
import pytest
from fastapi.testclient import TestClient
from pydantic import JsonValue, ValidationError

from homelab_fleet.api.app import create_app
from homelab_fleet.core.metrics_db import (
    LatestSample,
    LiveSpecSnapshot,
    MetricsDatabase,
    MetricsQueryInput,
    MetricsQueryResult,
    describe_metric,
    extract_live_spec_summary,
    extract_node_specs,
    extract_node_specs_bundle,
    extract_numeric_metrics,
    format_prometheus_text,
)
from homelab_fleet.core.paths import DataPaths
from homelab_fleet.core.service import NoInput
from homelab_fleet.domain.topology import FleetNode, NodeKind, TopologyGraph, TrueNasBladeConfig, UniFiSwitchConfig
from homelab_fleet.drivers import catalog as catalog_mod
from homelab_fleet.drivers.base import NodeObservation
from homelab_fleet.drivers.catalog import _compute_cpu_percent, _parse_lspci_gpus, _read_gpu_summary, observe_local_host
from homelab_fleet.drivers.protocol import ApplySnapshot, DriverContext, LiveDriverRegistry, StepOutcome
from homelab_fleet.drivers.truenas import TrueNasDriver
from homelab_fleet.drivers.unifi import UniFiSwitchDriver
from homelab_fleet.server import build_runtime
from homelab_fleet.services import inventory as inventory_mod
from homelab_fleet.services.inventory import InventoryConfig, InventoryService


def _on_app_loop[T](client: TestClient, func: Callable[..., Awaitable[T]], *args: object) -> T:
    """Run `func(*args)` on the event loop serving `client`, the loop that also owns the runtime's asyncio locks.

    `asyncio.run` from the test thread would wait on those locks from a second loop, and a release on the app's
    thread never wakes that loop.
    """
    portal = client.portal
    assert portal is not None, "call this inside `with TestClient(...)`"
    return portal.call(func, *args)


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
        # R4: Static capacity gauges stay exported on /metrics from live observations while excluded from chart rows
        assert "# TYPE homelab_fleet_cpu_count gauge" in ok.text
        assert "# TYPE homelab_fleet_ram_total_bytes gauge" in ok.text
        assert "# TYPE homelab_fleet_disk_total_bytes gauge" in ok.text

        # R4: Transient disk failure keeps previous valid disk_total_bytes on /metrics until max_age_s expires
        inv_ref = rt.services["inventory"]
        assert isinstance(inv_ref, InventoryService)
        cur_obs = inv_ref.state.node_observations["workstation-1"]
        no_disk_metrics = {k: v for k, v in cur_obs.metrics.items() if k != "disk_total_bytes"}
        no_disk_obs = cur_obs.model_copy(update={"observed_at": time.time(), "metrics": no_disk_metrics})
        inv_ref.set_state(inv_ref.state.model_copy(update={"node_observations": {"workstation-1": no_disk_obs}}))
        after_transient = client.get("/metrics", headers=headers)
        assert after_transient.status_code == 200
        assert "homelab_fleet_disk_total_bytes{" in after_transient.text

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
        _on_app_loop(client, rt.metrics_db.record_batch, [("cf-edge", "records_observed", old_ts, 7.0)])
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
        # Static capacity metrics like cpu_count/ram_total_bytes never appear as time-series charts
        assert all(s["metric"] not in {"cpu_count", "ram_total_bytes", "disk_total_bytes"} for s in body["series"])
        # Versioned neofetch-style specs card is returned with live readouts and revision history
        spec_cards = {c["node_id"]: c for c in body["node_specs"]}
        assert "workstation-1" in spec_cards
        pc_card = spec_cards["workstation-1"]
        assert pc_card["revision"] == 1
        assert "os" in pc_card["specs"] and "cpu" in pc_card["specs"] and "memory" in pc_card["specs"]
        assert len(pc_card["history"]) == 1


async def test_versioned_node_specs_history_and_static_metric_exclusion(tmp_path: Path) -> None:
    """Static specs stay out of metric_samples and record dated versioned diffs ONLY when hardware/OS changes."""
    # GPU parser handles NVIDIA + AMD lspci -mm lines deterministically regardless of PCI bus order (R6)
    lspci_sample = (
        '01:00.0 "VGA compatible controller" "NVIDIA Corporation" "GB202 [GeForce RTX 5090]" -ra1\n'
        '71:00.0 "VGA compatible controller" "Advanced Micro Devices, Inc. [AMD/ATI]" "Granite Ridge [Radeon 610M]"\n'
        '02:00.0 "Network controller" "Intel Corporation" "Wi-Fi 7"\n'
    )
    lspci_reversed = (
        '71:00.0 "VGA compatible controller" "Advanced Micro Devices, Inc. [AMD/ATI]" "Granite Ridge [Radeon 610M]"\n'
        '01:00.0 "VGA compatible controller" "NVIDIA Corporation" "GB202 [GeForce RTX 5090]" -ra1\n'
    )
    assert _parse_lspci_gpus(lspci_sample) == "AMD Radeon 610M; NVIDIA GeForce RTX 5090"
    assert _parse_lspci_gpus(lspci_reversed) == "AMD Radeon 610M; NVIDIA GeForce RTX 5090"

    raw_obs: dict[str, JsonValue] = {
        "os_pretty": "Arch Linux",
        "kernel": "Linux 7.3.4-zen2-2-zen",
        "hostname": "workstation-1.home.arpa",
        "arch": "x86_64",
        "cpu_model": "AMD Ryzen 9 workstation-cpu",
        "cpu_physical_cores": 16,
        "cpu_count": 32,
        "gpu": "NVIDIA GeForce RTX 4090",
        "ram_total_bytes": 64 * 1024**3,
        "ram_used_bytes": 24 * 1024**3,
        "ram_percent": 37.5,
        "disk_total_bytes": 300 * 1024**3,
        "disk_used_bytes": 150 * 1024**3,
        "disk_percent": 50.0,
        "uptime_s": 90_060,
        "load_1m": 1.25,
    }
    # Static spec metrics are excluded from time-series extraction
    series_keys = {k for k, _ in extract_numeric_metrics(raw_obs, status="online")}
    assert "cpu_count" not in series_keys
    assert "cpu_physical_cores" not in series_keys
    assert "ram_total_bytes" not in series_keys
    assert "disk_total_bytes" not in series_keys
    assert "uptime_s" not in series_keys
    assert {"ram_percent", "disk_percent", "load_1m", "up"} <= series_keys

    specs_v1 = extract_node_specs(raw_obs)
    assert specs_v1["os"] == "Arch Linux"
    assert specs_v1["cpu"] == "AMD Ryzen 9 workstation-cpu (16C / 32T)"
    assert specs_v1["memory"] == "64.0 GiB"
    assert specs_v1["disk"] == "300.0 GiB (/)"
    live = extract_live_spec_summary(raw_obs)
    assert live["uptime"] == "1d 1h 1m"
    assert live["memory_used"] == "24.0 GiB / 64.0 GiB (37.5%)"
    assert live["disk_used"] == "150.0 GiB / 300.0 GiB (50.0%)"
    assert live["load"] == "1.25"

    # Remote appliance specs (TrueNAS + UniFi)
    nas_specs = extract_node_specs({"version": "TrueNAS-SCALE-24.10", "pools_total": 2, "vms_total": 3})
    assert nas_specs == {"version": "TrueNAS-SCALE-24.10", "zfs_pools": "2 pools", "vms": "3 VMs"}
    sw_specs = extract_node_specs({"ports_total": 24})
    assert sw_specs == {"switch_ports": "24 ports"}

    mdb = await MetricsDatabase.open(tmp_path / "specs.sqlite")
    try:
        t1 = 1_795_000_000.0
        t2 = 1_795_100_000.0
        t3 = 1_795_200_000.0
        # 1. Baseline snapshot -> revision 1, empty diff list
        r1 = await mdb.record_spec_snapshot("workstation-1", specs_v1, recorded_at=t1)
        assert r1 is not None and r1.revision == 1 and r1.changes == []

        # 2. Identical snapshot (even with volatile telemetry changing) -> NO-OP (None)
        assert await mdb.record_spec_snapshot("workstation-1", specs_v1, recorded_at=t2) is None

        # 3. Hardware upgrade (GPU + RAM) -> revision 2 with exact before/after diffs
        specs_v2 = {**specs_v1, "gpu": "NVIDIA GeForce RTX 5090", "memory": "91.9 GiB"}
        r2 = await mdb.record_spec_snapshot("workstation-1", specs_v2, recorded_at=t3)
        assert r2 is not None and r2.revision == 2
        diff_map = {c.field: (c.before, c.after) for c in r2.changes}
        assert diff_map == {
            "gpu": ("NVIDIA GeForce RTX 4090", "NVIDIA GeForce RTX 5090"),
            "memory": ("64.0 GiB", "91.9 GiB"),
        }

        # 4. Pruning metric_samples preserves versioned spec history, and legacy cpu_count rows stay hidden from charts
        await mdb.record_batch([("workstation-1", "cpu_count", t3, 32.0), ("workstation-1", "cpu_percent", t3, 12.5)])
        await mdb.prune(now=t3 + 200_000.0)
        cards = await mdb.list_node_specs(node_id="workstation-1", live_by_node={"workstation-1": live})
        assert len(cards) == 1
        assert cards[0].revision == 2
        assert [h.revision for h in cards[0].history] == [2, 1]
        assert cards[0].live == live

        # Legacy cpu_count row is excluded from default query_series
        await mdb.record_batch([("workstation-1", "cpu_count", t3, 32.0), ("workstation-1", "cpu_percent", t3, 15.0)])
        qres = await mdb.query_series(MetricsQueryInput(window="1h"), now=t3)
        assert [s.metric for s in qres.series] == ["cpu_percent"]
        assert "cpu_count" not in qres.available_metrics
        assert len(qres.node_specs) == 1 and qres.node_specs[0].revision == 2
    finally:
        await mdb.close()


async def test_specs_reliability_cancellation_monotonic_exact_capacity_and_safe_collectors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression suite for R1-R6: canceled BEGIN, monotonic watermarks, exact resize, unavailable & GPU TTL."""
    # R6: Identical GPUs preserve device count in deterministic order and TTL cache refreshes after expiry
    dual_gpu = (
        '01:00.0 "VGA compatible controller" "NVIDIA Corporation" "GB202 [GeForce RTX 5090]"\n'
        '02:00.0 "VGA compatible controller" "NVIDIA Corporation" "GB202 [GeForce RTX 5090]"\n'
        '71:00.0 "VGA compatible controller" "Advanced Micro Devices, Inc. [AMD/ATI]" "Granite Ridge [Radeon 610M]"\n'
    )
    assert _parse_lspci_gpus(dual_gpu) == "AMD Radeon 610M; 2x NVIDIA GeForce RTX 5090"

    calls = 0

    def _fake_lspci(
        cmd: list[str], *, check: bool, capture_output: bool, timeout: float
    ) -> subprocess.CompletedProcess[bytes]:
        nonlocal calls
        calls += 1
        out = (
            b'01:00.0 "VGA compatible controller" "NVIDIA Corporation" "GB202 [GeForce RTX 5090]\xff\xfe"\n'
            if calls == 1
            else b'01:00.0 "VGA compatible controller" "NVIDIA Corporation" "GB202 [GeForce RTX 5090]"\n'
            b'02:00.0 "VGA compatible controller" "NVIDIA Corporation" "GB202 [GeForce RTX 5090]"\n'
        )
        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr=b"")

    monkeypatch.setattr(catalog_mod, "_GPU_CACHE_AT", float("-inf"))
    monkeypatch.setattr(shutil, "which", lambda _name: "/usr/bin/lspci")
    monkeypatch.setattr(subprocess, "run", _fake_lspci)
    # R5: Non-UTF-8 bytes from lspci decode safely without aborting startup
    g1, ok1 = _read_gpu_summary(now_mono=1000.0)
    assert ok1 is True and g1 is not None and "NVIDIA GeForce RTX 5090" in g1
    # Within TTL returns cached value
    g1_cached, _ = _read_gpu_summary(now_mono=1100.0)
    assert g1_cached == g1 and calls == 1
    # After TTL expiry re-probes and detects added second identical GPU
    g2, ok2 = _read_gpu_summary(now_mono=1400.0)
    assert ok2 is True and g2 == "2x NVIDIA GeForce RTX 5090" and calls == 2

    # R5: Secret-like OS label, GPU error states, and disk_usage OSError never abort observe_local_host()
    assert catalog_mod._safe_spec_text(None) is None
    assert catalog_mod._safe_spec_text("token=ghp_1234567890abcdef1234567890abcdef1234") is None
    assert catalog_mod._safe_spec_text("Arch\x00Linux") == "Arch Linux"
    assert _parse_lspci_gpus("malformed\n") is None
    assert catalog_mod._format_gpu_entry("NVIDIA Corporation", "NVIDIA RTX 5090") == "NVIDIA RTX 5090"

    # R6/R5: Missing lspci, zero-GPU host, non-zero exit, timeout, and OSError branches
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    assert _read_gpu_summary(now_mono=2000.0) == (None, False)
    monkeypatch.setattr(shutil, "which", lambda _name: "/usr/bin/lspci")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 0, stdout=b'02:00.0 "Network controller" "Intel" "WiFi"\n'),
    )
    assert _read_gpu_summary(now_mono=2400.0) == (None, True)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 1, stdout=b""),
    )
    assert _read_gpu_summary(now_mono=2800.0) == (None, False)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **_kw: (_ for _ in ()).throw(subprocess.TimeoutExpired(cmd, 2.0)),
    )
    assert _read_gpu_summary(now_mono=3200.0) == (None, False)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda _cmd, **_kw: (_ for _ in ()).throw(OSError("exec failed")),
    )
    assert _read_gpu_summary(now_mono=3600.0) == (None, False)

    monkeypatch.setattr(catalog_mod, "_read_os_pretty_name", lambda: (None, False))
    monkeypatch.setattr(catalog_mod, "_read_cpu_model", lambda: (None, False))
    monkeypatch.setattr(psutil, "disk_usage", lambda _p: (_ for _ in ()).throw(OSError("busy")))
    # R2: observe_local_host stamps observed_at at collection start, not completion
    t_before = time.time()
    obs_resilient = observe_local_host("workstation-1")
    t_after = time.time()
    assert obs_resilient.status == "online"
    assert t_before - 0.01 <= obs_resilient.observed_at <= t_after
    assert "os" not in obs_resilient.metrics
    unavail = obs_resilient.metrics.get("spec_unavailable")
    assert isinstance(unavail, list)
    assert {"disk", "os", "cpu", "gpu"} <= set(unavail)

    # R10: Legacy node_specs_history schema without canonical_json migrates cleanly and backfills exact baseline
    legacy_path = tmp_path / "legacy-specs.sqlite"
    lconn = sqlite3.connect(legacy_path)
    lconn.execute(
        """
        CREATE TABLE node_specs_history (
            node_id TEXT NOT NULL,
            revision INTEGER NOT NULL,
            spec_hash TEXT NOT NULL,
            recorded_at REAL NOT NULL,
            specs_json TEXT NOT NULL,
            changes_json TEXT NOT NULL,
            PRIMARY KEY (node_id, revision)
        ) WITHOUT ROWID
        """
    )
    lconn.execute(
        "INSERT INTO node_specs_history VALUES ("
        "'workstation-1', 1, 'deadbeef', 100.0, "
        '\'{"disk":"300.0 GiB (/)","memory":"64.0 GiB","os":"Arch Linux"}\', \'[]\')'
    )
    lconn.commit()
    lconn.close()
    legacy_mdb = await MetricsDatabase.open(legacy_path)
    try:
        legacy_cards = await legacy_mdb.list_node_specs(node_id="workstation-1")
        assert len(legacy_cards) == 1 and legacy_cards[0].specs["os"] == "Arch Linux"
        # R10: Partial first post-migration probe (disk unavailable) backfills memory ONLY, then disk recovery backfills
        # exact disk bytes WITHOUT creating a false resize revision!
        b_leg_partial = extract_node_specs_bundle(
            {"os_pretty": "Arch Linux", "ram_total_bytes": 64 * 1024**3, "spec_unavailable": ["disk"]}
        )
        assert (
            await legacy_mdb.record_spec_snapshot(
                "workstation-1",
                b_leg_partial.display,
                canonical_specs=b_leg_partial.canonical,
                unavailable_fields=b_leg_partial.unavailable,
                recorded_at=200.0,
            )
            is None
        )
        b_leg_recover = extract_node_specs_bundle(
            {"os_pretty": "Arch Linux", "ram_total_bytes": 64 * 1024**3, "disk_total_bytes": 300 * 1024**3}
        )
        assert (
            await legacy_mdb.record_spec_snapshot(
                "workstation-1",
                b_leg_recover.display,
                canonical_specs=b_leg_recover.canonical,
                recorded_at=250.0,
            )
            is None
        )
        post_cards = await legacy_mdb.list_node_specs(node_id="workstation-1")
        assert len(post_cards) == 1 and post_cards[0].revision == 1
        # Subsequent 32 MiB resize IS detected against the backfilled exact byte baseline
        b_leg2 = extract_node_specs_bundle(
            {
                "os_pretty": "Arch Linux",
                "ram_total_bytes": 64 * 1024**3 + 32 * 1024**2,
                "disk_total_bytes": 300 * 1024**3,
            }
        )
        leg_rev2 = await legacy_mdb.record_spec_snapshot(
            "workstation-1",
            b_leg2.display,
            canonical_specs=b_leg2.canonical,
            recorded_at=300.0,
        )
        assert leg_rev2 is not None and leg_rev2.revision == 2 and leg_rev2.changes[0].field == "memory"
    finally:
        await legacy_mdb.close()

    # R1, R2, R3 against SQLite
    db_path = tmp_path / "resilient.sqlite"
    mdb = await MetricsDatabase.open(db_path)
    try:
        # R1: Cancel a spec write while blocked on an external SQLite write lock -> subsequent writes still succeed!
        locker = sqlite3.connect(db_path, isolation_level=None)
        locker.execute("BEGIN IMMEDIATE")
        blocked = asyncio.create_task(
            mdb.record_spec_snapshot("workstation-1", {"os": "Arch Linux"}, recorded_at=1000.0)
        )
        await asyncio.sleep(0.05)
        blocked.cancel()
        with pytest.raises(asyncio.CancelledError):
            await blocked
        locker.execute("ROLLBACK")
        locker.close()

        # Subsequent write MUST succeed (no 'cannot start a transaction within a transaction')
        raw_base: dict[str, JsonValue] = {
            "os_pretty": "Arch Linux",
            "ram_total_bytes": 64 * 1024**3,
            "disk_total_bytes": 300 * 1024**3,
            "gpu": "NVIDIA GeForce RTX 5090",
        }
        b_base = extract_node_specs_bundle(raw_base)
        rev1 = await mdb.record_spec_snapshot(
            "workstation-1",
            b_base.display,
            canonical_specs=b_base.canonical,
            recorded_at=2000.0,
        )
        assert rev1 is not None and rev1.revision == 1
        assert await mdb.record_batch([("workstation-1", "cpu_percent", 2000.0, 11.0)]) == 1

        # R2: Delayed probe (ts=1900 < 2000) is ignored; spec-less offline probe (ts=2550) advances watermark
        rev_stale = await mdb.record_spec_snapshot("workstation-1", {"os": "Ubuntu"}, recorded_at=1900.0)
        assert rev_stale is None
        rev_noop = await mdb.record_spec_snapshot(
            "workstation-1",
            b_base.display,
            canonical_specs=b_base.canonical,
            recorded_at=2500.0,
        )
        assert rev_noop is None
        assert await mdb.record_spec_snapshot("workstation-1", {}, recorded_at=2550.0) is None
        assert await mdb.record_spec_snapshot("workstation-1", {"os": "Debian"}, recorded_at=2520.0) is None

        # R3: Transient disk & CPU-model failures preserve prior model/disk even when core-count fallback is present
        raw_cpu_base: dict[str, JsonValue] = {
            **raw_base,
            "cpu_model": "AMD Ryzen 9 workstation-cpu",
            "cpu_physical_cores": 16,
            "cpu_count": 32,
        }
        b_cpu_base = extract_node_specs_bundle(raw_cpu_base)
        rev_cpu = await mdb.record_spec_snapshot(
            "workstation-1",
            b_cpu_base.display,
            canonical_specs=b_cpu_base.canonical,
            recorded_at=2580.0,
        )
        assert rev_cpu is not None and rev_cpu.revision == 2
        raw_cpu_err: dict[str, JsonValue] = {
            "os_pretty": "Arch Linux",
            "ram_total_bytes": 64 * 1024**3,
            "gpu": "NVIDIA GeForce RTX 5090",
            "cpu_physical_cores": 16,
            "cpu_count": 32,
            "spec_unavailable": ["disk", "cpu"],
        }
        b_err = extract_node_specs_bundle(raw_cpu_err)
        assert b_err.display["cpu"] == "16C / 32T"
        assert (
            await mdb.record_spec_snapshot(
                "workstation-1",
                b_err.display,
                canonical_specs=b_err.canonical,
                unavailable_fields=b_err.unavailable,
                recorded_at=2600.0,
            )
            is None
        )

        # R3: Fine-grained 32 MiB resize of a 300 GiB filesystem produces a new revision with exact byte diff!
        raw_resized: dict[str, JsonValue] = {
            **raw_cpu_base,
            "disk_total_bytes": 300 * 1024**3 + 32 * 1024**2,
        }
        b_res = extract_node_specs_bundle(raw_resized)
        rev3 = await mdb.record_spec_snapshot(
            "workstation-1",
            b_res.display,
            canonical_specs=b_res.canonical,
            recorded_at=2700.0,
        )
        assert rev3 is not None and rev3.revision == 3
        assert len(rev3.changes) == 1 and rev3.changes[0].field == "disk"
        assert rev3.changes[0].before != rev3.changes[0].after
        assert "322,156,101,632 B" in (rev3.changes[0].after or "")

        # R2: Live readouts whose hardware signature mismatches latest revision (64 GiB vs 96 GiB) are withheld
        raw_96: dict[str, JsonValue] = {**raw_resized, "ram_total_bytes": 96 * 1024**3}
        b_96 = extract_node_specs_bundle(raw_96)
        rev4 = await mdb.record_spec_snapshot(
            "workstation-1",
            b_96.display,
            canonical_specs=b_96.canonical,
            recorded_at=2800.0,
        )
        assert rev4 is not None and rev4.revision == 4
        stale_live = LiveSpecSnapshot(
            observed_at=2850.0,
            canonical=b_base.canonical,
            values={"memory_used": "20.0 GiB / 64.0 GiB (31.2%)"},
        )
        cards_mismatch = await mdb.list_node_specs(node_id="workstation-1", live_by_node={"workstation-1": stale_live})
        assert cards_mismatch[0].live == {}
        matched_live = LiveSpecSnapshot(
            observed_at=2850.0,
            canonical=b_96.canonical,
            values={"memory_used": "24.0 GiB / 96.0 GiB (25.0%)"},
        )
        cards_matched = await mdb.list_node_specs(node_id="workstation-1", live_by_node={"workstation-1": matched_live})
        assert cards_matched[0].live == {"memory_used": "24.0 GiB / 96.0 GiB (25.0%)"}

        # R9: Explicit zero counts (vms_total=0, ports_total=0) update specs even on degraded/preserve_missing probes
        b_nas1 = extract_node_specs_bundle({"version": "TrueNAS-SCALE-24.10", "vms_total": 1, "pools_total": 2})
        nas_r1 = await mdb.record_spec_snapshot(
            "truenas-r1-c1", b_nas1.display, canonical_specs=b_nas1.canonical, recorded_at=3000.0
        )
        assert nas_r1 is not None and nas_r1.specs["vms"] == "1 VMs"
        b_nas0 = extract_node_specs_bundle({"version": "TrueNAS-SCALE-24.10", "vms_total": 0})
        nas_r2 = await mdb.record_spec_snapshot(
            "truenas-r1-c1",
            b_nas0.display,
            canonical_specs=b_nas0.canonical,
            preserve_missing=True,
            recorded_at=3100.0,
        )
        assert nas_r2 is not None and nas_r2.specs["vms"] == "0 VMs" and nas_r2.specs["zfs_pools"] == "2 pools"
        b_sw1 = extract_node_specs_bundle({"ports_total": 12})
        await mdb.record_spec_snapshot("unifi-sw-1", b_sw1.display, canonical_specs=b_sw1.canonical, recorded_at=3000.0)
        b_sw0 = extract_node_specs_bundle({"ports_total": 0})
        sw_r2 = await mdb.record_spec_snapshot(
            "unifi-sw-1", b_sw0.display, canonical_specs=b_sw0.canonical, recorded_at=3100.0
        )
        assert sw_r2 is not None and sw_r2.specs["switch_ports"] == "0 ports"

        # R9: TrueNAS null query results and UniFi missing port_table omit unavailable counts instead of emitting 0
        nas_node = FleetNode(
            id="truenas-r1-c1",
            label="TrueNAS",
            config=TrueNasBladeConfig(
                hostname="truenas-r1-c1",
                management_ip="192.168.2.4",
                api_url="https://192.168.2.4/api/v2.0",
            ),
        )
        nas_driver = TrueNasDriver()
        monkeypatch.setattr(
            nas_driver,
            "_run_session",
            AsyncMock(return_value=({"version": "TrueNAS-SCALE-24.10"}, None, None)),
        )
        nas_obs = await nas_driver.observe(nas_node, TopologyGraph(nodes=[nas_node]), DriverContext())
        assert "pools_total" not in nas_obs.metrics and "vms_total" not in nas_obs.metrics
        nas_unavail = nas_obs.metrics.get("spec_unavailable")
        assert isinstance(nas_unavail, list) and set(nas_unavail) == {"zfs_pools", "vms"}

        sw_node = FleetNode(
            id="unifi-sw-1",
            label="UniFi Switch",
            config=UniFiSwitchConfig(
                management_ip="192.168.2.19",
                controller_url="https://192.168.2.19",
                controller_flavor="unifi_os",
                port_count=24,
            ),
        )
        sw_driver = UniFiSwitchDriver()
        monkeypatch.setattr(sw_driver, "_authenticate", AsyncMock(return_value=({}, False)))
        monkeypatch.setattr(sw_driver, "_find_device", AsyncMock(return_value={"ip": "192.168.2.19", "state": 1}))
        sw_obs = await sw_driver.observe(sw_node, TopologyGraph(nodes=[sw_node]), DriverContext())
        assert "ports_total" not in sw_obs.metrics
        assert sw_obs.metrics.get("spec_unavailable") == ["switch_ports"]
    finally:
        await mdb.close()


def test_static_prometheus_gauges_survive_restart_and_prune_on_empty_topology(tmp_path: Path) -> None:
    """R4 + R11: static gauges persist across restarts even after an offline probe, and prune when topology empties."""
    paths = DataPaths(tmp_path / "restart-static")
    now = time.time()

    class _StubNasDriver:
        def __init__(self, *, offline: bool) -> None:
            self.node_kinds: tuple[NodeKind, ...] = ("truenas_blade",)
            self.supports_apply = False
            self.offline = offline

        async def observe(self, node: FleetNode, _graph: TopologyGraph, _ctx: DriverContext) -> NodeObservation:
            if self.offline:
                return NodeObservation(node_id=node.id, status="offline", observed_at=time.time(), detail="down")
            return NodeObservation(
                node_id=node.id,
                status="online",
                observed_at=now,
                detail="online",
                metrics={"vms_total": 2, "vms_running": 1, "pools_total": 1, "pools_online": 1},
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

    headers = {"Remote-User": "viewer", "Remote-Groups": "readers"}
    # Process 1: observe online TrueNAS (records vms_running in metric_samples + vms_total in latest_static_gauges)
    reg1 = LiveDriverRegistry()
    reg1.register(_StubNasDriver(offline=False))
    rt1 = build_runtime(paths, driver_registry=reg1)
    app1 = create_app(rt1, trusted_proxies=("127.0.0.1",), allow_local_operator=False)
    with TestClient(app1, base_url="http://127.0.0.1:8780", client=("127.0.0.1", 50000)) as c1:
        inv1 = rt1.services["inventory"]
        assert isinstance(inv1, InventoryService)
        _on_app_loop(c1, inv1.probe_fleet, NoInput())

    # Process 2 (after restart): offline probe STILL keeps persisted vms_total alongside vms_running on /metrics
    reg2 = LiveDriverRegistry()
    reg2.register(_StubNasDriver(offline=True))
    rt2 = build_runtime(paths, driver_registry=reg2)
    app2 = create_app(rt2, trusted_proxies=("127.0.0.1",), allow_local_operator=False)
    with TestClient(app2, base_url="http://127.0.0.1:8780", client=("127.0.0.1", 50000)) as c2:
        inv2 = rt2.services["inventory"]
        assert isinstance(inv2, InventoryService)
        _on_app_loop(c2, inv2.probe_fleet, NoInput())
        prom = c2.get("/metrics", headers=headers)
        assert prom.status_code == 200
        assert 'homelab_fleet_vms_running{node_id="truenas-r1-c1"} 1 ' in prom.text
        assert 'homelab_fleet_vms_total{node_id="truenas-r1-c1"} 2 ' in prom.text

        # R4: Even with a pre-upgrade legacy metric_samples vms_total row, emptying topology removes it from /metrics!
        _on_app_loop(c2, rt2.metrics_db.record_batch, [("truenas-r1-c1", "vms_total", time.time(), 2.0)])
        empty_graph = TopologyGraph(schema_version=1, revision=99, racks=[], nodes=[], edges=[])
        _on_app_loop(c2, rt2.db.kv_put, "topology", "committed", empty_graph.model_dump(mode="json"))
        _on_app_loop(c2, inv2.probe_fleet, NoInput())
        prom_empty = c2.get("/metrics", headers=headers)
        assert prom_empty.status_code == 200
        assert 'homelab_fleet_vms_total{node_id="truenas-r1-c1"}' not in prom_empty.text


async def test_concurrent_slow_probe_cannot_resurrect_removed_node(tmp_path: Path) -> None:
    """R12: a probe started before a node is removed never restores it after a newer prune completes."""
    started = asyncio.Event()
    release = asyncio.Event()

    class _PausedNasDriver:
        def __init__(self) -> None:
            self.node_kinds: tuple[NodeKind, ...] = ("truenas_blade",)
            self.supports_apply = False

        async def observe(self, node: FleetNode, _graph: TopologyGraph, _ctx: DriverContext) -> NodeObservation:
            started.set()
            await release.wait()
            return NodeObservation(
                node_id=node.id,
                status="online",
                observed_at=time.time(),
                detail="late-probe",
                metrics={"vms_total": 5, "vms_running": 2},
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

    reg = LiveDriverRegistry()
    reg.register(_PausedNasDriver())
    rt = build_runtime(DataPaths(tmp_path / "r12-race"), driver_registry=reg)
    await rt.start()
    try:
        inv = rt.services["inventory"]
        assert isinstance(inv, InventoryService)
        # Start Probe A while truenas-r1-c1 exists, wait until driver is mid-flight
        probe_a = asyncio.create_task(inv.probe_fleet(NoInput()))
        await asyncio.wait_for(started.wait(), timeout=2.0)

        # Remove all nodes and run Probe B to completion (prunes truenas-r1-c1)
        empty_graph = TopologyGraph(schema_version=1, revision=99, racks=[], nodes=[], edges=[])
        await rt.db.kv_put("topology", "committed", empty_graph.model_dump(mode="json"))
        await inv.probe_fleet(NoInput())

        # Release paused Probe A -> MUST NOT restore truenas-r1-c1 into inventory or SQLite static gauges!
        release.set()
        await probe_a
        assert "truenas-r1-c1" not in inv.state.node_observations
        assert all(s.node_id != "truenas-r1-c1" for s in inv.fresh_static_prometheus_samples(max_age_s=600.0))
        assert all(s.node_id != "truenas-r1-c1" for s in await rt.metrics_db.latest_static_gauges(max_age_s=600.0))
    finally:
        await rt.stop()


async def test_cross_runtime_stale_probe_cannot_restore_removed_or_delete_replacement_gauge(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R12 (two-runtime): paused MCP runtime resuming after API replaces node never clobbers metrics.sqlite."""
    paths = DataPaths(tmp_path / "two-runtime-r12")
    mcp_paused = asyncio.Event()
    mcp_resume = asyncio.Event()

    class _NamedNasDriver:
        def __init__(self, vms_by_node: dict[str, int]) -> None:
            self.node_kinds: tuple[NodeKind, ...] = ("truenas_blade",)
            self.supports_apply = False
            self._vms = vms_by_node

        async def observe(self, node: FleetNode, _graph: TopologyGraph, _ctx: DriverContext) -> NodeObservation:
            return NodeObservation(
                node_id=node.id,
                status="online",
                observed_at=time.time(),
                detail="ok",
                metrics={"vms_total": self._vms.get(node.id, 1), "vms_running": 1},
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

    reg_mcp = LiveDriverRegistry()
    reg_mcp.register(_NamedNasDriver({"truenas-r1-c1": 3}))
    reg_api = LiveDriverRegistry()
    reg_api.register(_NamedNasDriver({"truenas-r1-c2": 7}))

    rt_mcp = build_runtime(paths, driver_registry=reg_mcp)
    rt_api = build_runtime(paths, driver_registry=reg_api)
    await rt_mcp.start()
    await rt_api.start()
    try:
        inv_mcp = rt_mcp.services["inventory"]
        inv_api = rt_api.services["inventory"]
        assert isinstance(inv_mcp, InventoryService) and isinstance(inv_api, InventoryService)

        # Pause MCP runtime AFTER it reloads topology rev=1 inside _commit_probe_results, BEFORE sync_static_gauges!
        orig_record = inv_mcp._record_observations
        paused_once = False

        async def _pausing_record(
            observations: Iterable[NodeObservation],
            *,
            valid_ids: set[str] | None = None,
            topology_revision: int | None = None,
            target_fingerprints: object = None,
        ) -> bool:
            nonlocal paused_once
            if not paused_once and topology_revision == 1:
                paused_once = True
                mcp_paused.set()
                await mcp_resume.wait()
            return await orig_record(
                observations,
                valid_ids=valid_ids,
                topology_revision=topology_revision,
                target_fingerprints=target_fingerprints if isinstance(target_fingerprints, dict) else None,
            )

        monkeypatch.setattr(inv_mcp, "_record_observations", _pausing_record)
        mcp_task = asyncio.create_task(inv_mcp.probe_fleet(NoInput()))
        await asyncio.wait_for(mcp_paused.wait(), timeout=2.0)

        # API runtime replaces truenas-r1-c1 with live truenas-r1-c2 at revision 2, records its gauge, and prunes old
        replacement = FleetNode(
            id="truenas-r1-c2",
            label="TrueNAS R1C2",
            lifecycle="live",
            config=TrueNasBladeConfig(
                hostname="truenas-r1-c2",
                management_ip="192.168.2.6",
                api_url="https://192.168.2.6/api/v2.0",
            ),
        )
        rev2_graph = TopologyGraph(schema_version=1, revision=2, racks=[], nodes=[replacement], edges=[])
        await rt_api.db.kv_put("topology", "committed", rev2_graph.model_dump(mode="json"))
        await inv_api.probe_fleet(NoInput())

        # Resume paused MCP probe -> MUST NOT restore truenas-r1-c1 OR write its series/specs OR delete truenas-r1-c2!
        mcp_resume.set()
        await mcp_task

        gauges = {(s.node_id, s.metric): s.value for s in await rt_api.metrics_db.latest_static_gauges(max_age_s=600.0)}
        assert ("truenas-r1-c1", "vms_total") not in gauges
        assert gauges.get(("truenas-r1-c2", "vms_total")) == 7.0
        assert "truenas-r1-c1" not in inv_mcp.state.node_observations
        qres = await rt_api.metrics_db.query_series(MetricsQueryInput(window="1h"))
        assert all(s.node_id != "truenas-r1-c1" for s in qres.series)
        assert all(c.node_id != "truenas-r1-c1" for c in qres.node_specs)

        # R13: Endpoint change keeping the same node_id (`truenas-r1-c2`) drops a paused probe from the old endpoint!
        ep_paused = asyncio.Event()
        ep_resume = asyncio.Event()

        class _EndpointAwareDriver:
            def __init__(self) -> None:
                self.node_kinds: tuple[NodeKind, ...] = ("truenas_blade",)
                self.supports_apply = False

            async def observe(self, node: FleetNode, _graph: TopologyGraph, _ctx: DriverContext) -> NodeObservation:
                assert isinstance(node.config, TrueNasBladeConfig)
                if node.config.api_url == "https://192.168.2.6/api/v2.0":
                    ep_paused.set()
                    await ep_resume.wait()
                    return NodeObservation(
                        node_id=node.id,
                        status="online",
                        observed_at=time.time(),
                        detail="old-endpoint",
                        metrics={"vms_total": 3, "vms_running": 1},
                    )
                return NodeObservation(
                    node_id=node.id,
                    status="online",
                    observed_at=time.time(),
                    detail="new-endpoint-no-vms",
                    metrics={"pools_total": 1, "pools_online": 1},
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

        ep_reg = LiveDriverRegistry()
        ep_reg.register(_EndpointAwareDriver())
        inv_mcp._drivers = ep_reg
        inv_api._drivers = ep_reg
        monkeypatch.setattr(inv_mcp, "_record_observations", orig_record)

        old_ep_task = asyncio.create_task(inv_mcp.probe_fleet(NoInput()))
        await asyncio.wait_for(ep_paused.wait(), timeout=2.0)

        # Revision 3 updates truenas-r1-c2 api_url while keeping node_id, then API probes new endpoint (no vms_total)
        retargeted = replacement.model_copy(
            update={"config": replacement.config.model_copy(update={"api_url": "https://192.168.2.99/api/v2.0"})}
        )
        rev3_graph = TopologyGraph(schema_version=1, revision=3, racks=[], nodes=[retargeted], edges=[])
        await rt_api.db.kv_put("topology", "committed", rev3_graph.model_dump(mode="json"))
        await inv_api.probe_fleet(NoInput())

        ep_resume.set()
        await old_ep_task
        gauges_r3 = {
            (s.node_id, s.metric): s.value for s in await rt_api.metrics_db.latest_static_gauges(max_age_s=600.0)
        }
        assert ("truenas-r1-c2", "vms_total") not in gauges_r3
        assert gauges_r3.get(("truenas-r1-c2", "pools_total")) == 1.0
    finally:
        await rt_api.stop()
        await rt_mcp.stop()


def _brain_host_observation(node_id: str, *, observed_at: float | None = None) -> NodeObservation:
    """Synthetic local-host observation mirroring a brain server (`brain-1`)."""
    return NodeObservation(
        node_id=node_id,
        status="online",
        observed_at=time.time() if observed_at is None else observed_at,
        detail="brain-1 (2.6% RAM)",
        listening_ports=[8780],
        metrics={
            "cpu_count": 16,
            "cpu_physical_cores": 8,
            "cpu_model": "Intel(R) Xeon(R) CPU X5570 @ 2.93GHz",
            "cpu_percent": 1.2,
            "ram_used_bytes": 2_875_625_472,
            "ram_total_bytes": 109_762_912_256,
            "ram_percent": 2.6,
            "disk_total_bytes": 76_307_902_464,
            "disk_used_bytes": 59_190_124_544,
            "disk_percent": 81.8,
            "hostname": "brain-1",
            "os": "Linux",
            "os_pretty": "Debian GNU/Linux 12 (bookworm)",
            "kernel": "Linux 5.4.0-216-generic",
            "arch": "x86_64",
            "uptime_s": 5_000_000,
            "load_1m": 0.05,
        },
    )


async def test_changing_local_host_node_id_reassigns_misattributed_specs_and_metrics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reassigning local_host_node_id moves the old node's misattributed local specs, series, and gauges."""
    monkeypatch.setattr(inventory_mod, "observe_local_host", lambda nid: _brain_host_observation(nid))
    paths = DataPaths(tmp_path / "rebind-local-host")
    rt = build_runtime(paths, driver_registry=LiveDriverRegistry(), enable_background_sampler=True)
    await rt.start()
    try:
        inv = rt.services["inventory"]
        assert isinstance(inv, InventoryService)

        before = await inv.query_metrics(MetricsQueryInput(window="1h"))
        assert [c.node_id for c in before.node_specs] == ["workstation-1"]
        assert "workstation-1" in before.available_nodes

        # Reassign local_host_node_id from default workstation-1 to brain-1.
        await inv.update_config(
            InventoryConfig(
                local_host_node_id="brain-1",
                enable_remote_probes=False,
                enable_background_polling=False,
            )
        )

        after = await inv.query_metrics(MetricsQueryInput(window="1h"))
        assert [c.node_id for c in after.node_specs] == ["brain-1"]
        assert after.node_specs[0].specs["hostname"] == "brain-1"
        assert after.node_specs[0].live["load"] == "0.05"
        assert "workstation-1" not in after.available_nodes
        assert all(s.node_id != "workstation-1" for s in after.series)
        assert all(s.node_id != "workstation-1" for s in await rt.metrics_db.latest_static_gauges(max_age_s=600.0))
    finally:
        await rt.stop()


async def test_startup_reconciles_existing_misattributed_local_host_specs_without_dropping_legitimate_history(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Startup cleans up prior duplicate local-host specs while preserving real history on other nodes."""
    monkeypatch.setattr(inventory_mod, "observe_local_host", lambda nid: _brain_host_observation(nid))
    paths = DataPaths(tmp_path / "startup-reconcile")

    # Seed an already-affected database matching a server that booted as workstation-1 then switched to brain-1.
    rt_seed = build_runtime(paths, driver_registry=LiveDriverRegistry(), enable_background_sampler=False)
    await rt_seed.start()
    try:
        inv_seed = rt_seed.services["inventory"]
        assert isinstance(inv_seed, InventoryService)
        await inv_seed.update_config(
            InventoryConfig(
                local_host_node_id="brain-1",
                enable_remote_probes=False,
                enable_background_polling=False,
            )
        )
        t0 = time.time() - 3600.0
        brain_bundle = extract_node_specs_bundle(_brain_host_observation("brain-1").metrics)
        # 1. Exact duplicate under workstation-1 (recorded 15s before brain-1).
        await rt_seed.metrics_db.record_spec_snapshot(
            "workstation-1",
            brain_bundle.display,
            canonical_specs=brain_bundle.canonical,
            recorded_at=t0,
        )
        await rt_seed.metrics_db.record_spec_snapshot(
            "brain-1",
            brain_bundle.display,
            canonical_specs=brain_bundle.canonical,
            recorded_at=t0 + 15.0,
        )
        # 2. Remote appliance history + accidental local-host revision + upgrade on truenas-r1-c1,
        #    plus mixed remote and local-host metrics/gauges (remote preserved, local dropped).
        nas_bundle_v1 = extract_node_specs_bundle({"version": "TrueNAS-SCALE-24.10", "pools_total": 2, "vms_total": 3})
        nas_bundle_v2 = extract_node_specs_bundle({"version": "TrueNAS-SCALE-24.10", "pools_total": 2, "vms_total": 4})
        await rt_seed.metrics_db.record_spec_snapshot(
            "truenas-r1-c1",
            nas_bundle_v1.display,
            canonical_specs=nas_bundle_v1.canonical,
            recorded_at=t0 - 100.0,
        )
        await rt_seed.metrics_db.record_spec_snapshot(
            "truenas-r1-c1",
            brain_bundle.display,
            canonical_specs=brain_bundle.canonical,
            recorded_at=t0 - 50.0,
        )
        # Re-recorded v1 after the accidental local-host row (should collapse cleanly back into v1) then real v2.
        await rt_seed.metrics_db.record_spec_snapshot(
            "truenas-r1-c1",
            nas_bundle_v1.display,
            canonical_specs=nas_bundle_v1.canonical,
            recorded_at=t0 - 25.0,
        )
        await rt_seed.metrics_db.record_spec_snapshot(
            "truenas-r1-c1",
            nas_bundle_v2.display,
            canonical_specs=nas_bundle_v2.canonical,
            recorded_at=t0 - 10.0,
        )
        await rt_seed.metrics_db.record_batch(
            [
                ("truenas-r1-c1", "vms_running", t0, 2.0),
                ("truenas-r1-c1", "cpu_percent", t0, 1.2),
            ]
        )
        await rt_seed.metrics_db.commit_observation_batch(
            metric_rows=[],
            static_samples=[
                LatestSample(node_id="truenas-r1-c1", metric="pools_total", ts=t0, value=2.0),
                LatestSample(node_id="truenas-r1-c1", metric="ram_total_bytes", ts=t0, value=109_762_912_256.0),
            ],
            spec_snapshots=[],
            now=t0,
        )
        # 3. Legitimate distinct Linux host history on pihole-host (must remain untouched).
        pihole_bundle = extract_node_specs_bundle(
            {
                "hostname": "pihole-1",
                "os_pretty": "Debian GNU/Linux 12 (bookworm)",
                "kernel": "Linux 6.1.0-18-amd64",
                "arch": "x86_64",
                "cpu_model": "Intel N100",
                "cpu_physical_cores": 4,
                "cpu_count": 4,
                "ram_total_bytes": 16 * 1024**3,
                "disk_total_bytes": 128 * 1024**3,
            }
        )
        await rt_seed.metrics_db.record_spec_snapshot(
            "pihole-host",
            pihole_bundle.display,
            canonical_specs=pihole_bundle.canonical,
            recorded_at=t0 - 200.0,
        )
    finally:
        await rt_seed.stop()

    # Boot fresh serving runtime with background sampler enabled -> startup self-heals metrics.sqlite.
    rt = build_runtime(paths, enable_background_sampler=True)
    await rt.start()
    try:
        inv = rt.services["inventory"]
        assert isinstance(inv, InventoryService)
        res = await inv.query_metrics(MetricsQueryInput(window="1h"))
        cards = {c.node_id: c for c in res.node_specs}
        assert "workstation-1" not in cards
        assert "workstation-1" not in res.available_nodes
        assert "brain-1" in cards and cards["brain-1"].specs["hostname"] == "brain-1"
        assert "pihole-host" in cards and cards["pihole-host"].specs["hostname"] == "pihole-1"
        assert "truenas-r1-c1" in cards
        assert cards["truenas-r1-c1"].revision == 2
        assert cards["truenas-r1-c1"].specs["version"] == "TrueNAS-SCALE-24.10"
        assert cards["truenas-r1-c1"].specs["vms"] == "4 VMs"
        assert "hostname" not in cards["truenas-r1-c1"].specs
        # Re-chained diff reflects 3 VMs -> 4 VMs (not a diff against the deleted local-host snapshot).
        assert [(c.field, c.before, c.after) for c in cards["truenas-r1-c1"].history[0].changes] == [
            ("vms", "3 VMs", "4 VMs")
        ]
        # Remote static/dynamic metrics stay intact while local-host-only metrics are removed.
        gauges = {(s.node_id, s.metric) for s in await rt.metrics_db.latest_static_gauges(max_age_s=7200.0)}
        assert ("truenas-r1-c1", "pools_total") in gauges
        assert ("truenas-r1-c1", "ram_total_bytes") not in gauges
        nas_q = await rt.metrics_db.query_series(MetricsQueryInput(window="6h", node_id="truenas-r1-c1"))
        assert [s.metric for s in nas_q.series] == ["vms_running"]

        # Generic 'localhost' hostname never triggers hostname-only reassignment of another node with distinct specs.
        other_localhost = extract_node_specs_bundle({"hostname": "localhost", "os_pretty": "Alpine Linux"})
        await rt.metrics_db.record_spec_snapshot(
            "other-localhost",
            other_localhost.display,
            canonical_specs=other_localhost.canonical,
            recorded_at=time.time(),
        )
        moved_generic = await rt.metrics_db.reassign_misattributed_local_host_data(
            local_node_id="brain-1",
            local_hostname="localhost",
            local_spec_hash="0" * 64,
        )
        assert moved_generic == 0
        assert await rt.metrics_db.list_node_specs(node_id="other-localhost")

        # DB failure during reassignment logs and never breaks update_config().
        orig_reassign = rt.metrics_db.reassign_misattributed_local_host_data
        rt.metrics_db.reassign_misattributed_local_host_data = AsyncMock(  # type: ignore[method-assign]
            side_effect=sqlite3.OperationalError("readonly")
        )
        try:
            await inv.update_config(
                InventoryConfig(
                    local_host_node_id="pihole-host",
                    enable_remote_probes=False,
                    enable_background_polling=False,
                )
            )
            assert inv.config.local_host_node_id == "pihole-host"
        finally:
            rt.metrics_db.reassign_misattributed_local_host_data = orig_reassign  # type: ignore[method-assign]
    finally:
        await rt.stop()


async def test_stale_default_boot_preserves_real_node_and_config_flip_is_reversible(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fallback default boot keeps real node history, mistaken config flip is lossless, watermark stays monotonic."""
    current_kernel = "Linux 5.4.0-216-generic"

    def _obs_factory(nid: str, *, observed_at: float | None = None) -> NodeObservation:
        obs = _brain_host_observation(nid, observed_at=observed_at)
        return obs.model_copy(update={"metrics": {**obs.metrics, "kernel": current_kernel}})

    monkeypatch.setattr(inventory_mod, "observe_local_host", _obs_factory)

    # 1. Startup case: brain-1 has 2 revisions and stored inventory config is invalid -> default workstation-1 boot
    #    must NOT erase or move brain-1's history!
    stale_paths = DataPaths(tmp_path / "stale-default-boot")
    rt_init = build_runtime(stale_paths, driver_registry=LiveDriverRegistry(), enable_background_sampler=False)
    await rt_init.start()
    try:
        t0 = time.time() - 1000.0
        b1 = extract_node_specs_bundle(_obs_factory("brain-1", observed_at=t0).metrics)
        current_kernel = "Linux 6.1.0-28-amd64"
        b2 = extract_node_specs_bundle(_obs_factory("brain-1", observed_at=t0 + 60.0).metrics)
        await rt_init.metrics_db.record_spec_snapshot(
            "brain-1", b1.display, canonical_specs=b1.canonical, recorded_at=t0
        )
        await rt_init.metrics_db.record_spec_snapshot(
            "brain-1", b2.display, canonical_specs=b2.canonical, recorded_at=t0 + 60.0
        )
        # Even when workstation-1 already has an old row, invalid persisted config keeps brain-1 intact.
        await rt_init.metrics_db.record_spec_snapshot(
            "workstation-1", b1.display, canonical_specs=b1.canonical, recorded_at=t0 - 15.0
        )
        await rt_init.db.kv_put("config", "inventory", {"local_host_node_id": "invalid slug!"})
    finally:
        await rt_init.stop()

    rt_boot = build_runtime(stale_paths, driver_registry=LiveDriverRegistry(), enable_background_sampler=True)
    await rt_boot.start()
    try:
        brain_cards = await rt_boot.metrics_db.list_node_specs(node_id="brain-1")
        assert len(brain_cards) == 1
        assert brain_cards[0].revision == 2
        assert brain_cards[0].specs["kernel"] == "Linux 6.1.0-28-amd64"
        await rt_boot.db.kv_delete("config", "inventory")
        inv_boot = rt_boot.services["inventory"]
        assert isinstance(inv_boot, InventoryService)
        assert await inv_boot._has_valid_persisted_config() is False
    finally:
        await rt_boot.stop()

    # 2. R1 reversible config flip: brain-1 (2 revisions + metrics) -> mistakenly workstation-1 -> back to brain-1.
    flip_paths = DataPaths(tmp_path / "reversible-flip")
    rt_flip = build_runtime(flip_paths, driver_registry=LiveDriverRegistry(), enable_background_sampler=True)
    await rt_flip.start()
    try:
        inv = rt_flip.services["inventory"]
        assert isinstance(inv, InventoryService)
        await inv.update_config(
            InventoryConfig(local_host_node_id="brain-1", enable_remote_probes=False, enable_background_polling=False)
        )
        # Record a second revision on brain-1 (kernel upgrade).
        current_kernel = "Linux 6.6.0-1-amd64"
        await inv._sample_once()
        before = await inv.query_metrics(MetricsQueryInput(window="1h"))
        assert [c.node_id for c in before.node_specs] == ["brain-1"]
        assert before.node_specs[0].revision == 2

        # Mistakenly flip brain-1 -> workstation-1, then immediately flip back workstation-1 -> brain-1.
        await inv.update_config(
            InventoryConfig(
                local_host_node_id="workstation-1", enable_remote_probes=False, enable_background_polling=False
            )
        )
        await inv.update_config(
            InventoryConfig(local_host_node_id="brain-1", enable_remote_probes=False, enable_background_polling=False)
        )
        restored = await inv.query_metrics(MetricsQueryInput(window="1h"))
        assert [c.node_id for c in restored.node_specs] == ["brain-1"]
        assert restored.node_specs[0].revision == 2
        assert [(c.field, c.before, c.after) for c in restored.node_specs[0].history[0].changes] == [
            ("kernel", "Linux 6.1.0-28-amd64", "Linux 6.6.0-1-amd64")
        ]
        assert any(s.node_id == "brain-1" and s.metric == "cpu_percent" for s in restored.series)
        assert "workstation-1" not in restored.available_nodes
    finally:
        await rt_flip.stop()

    # 3. R2 monotonic watermark: removing a newer misattributed revision from a node with surviving revisions
    #    never moves its watermark backwards, so a delayed stale probe between rev 1 and the old watermark is rejected.
    wm_db = await MetricsDatabase.open(tmp_path / "monotonic-wm.sqlite")
    try:
        nas_v1 = extract_node_specs_bundle({"version": "TrueNAS-SCALE-24.10", "pools_total": 2})
        brain_v = extract_node_specs_bundle(_obs_factory("brain-1").metrics)
        await wm_db.record_spec_snapshot(
            "truenas-r1-c1", nas_v1.display, canonical_specs=nas_v1.canonical, recorded_at=100.0
        )
        await wm_db.record_spec_snapshot(
            "truenas-r1-c1", brain_v.display, canonical_specs=brain_v.canonical, recorded_at=200.0
        )
        moved = await wm_db.reassign_misattributed_local_host_data(
            local_node_id="brain-1",
            local_hostname="brain-1",
            remote_driver_node_ids=("truenas-r1-c1",),
        )
        assert moved == 1
        # Delayed probe at t=150 (> surviving rev 1 at 100, < prior watermark 200) MUST still be rejected!
        delayed = extract_node_specs_bundle({"version": "TrueNAS-SCALE-23.10", "pools_total": 1})
        assert (
            await wm_db.record_spec_snapshot(
                "truenas-r1-c1", delayed.display, canonical_specs=delayed.canonical, recorded_at=150.0
            )
            is None
        )
        nas_cards = await wm_db.list_node_specs(node_id="truenas-r1-c1")
        assert len(nas_cards) == 1 and nas_cards[0].revision == 1
        assert nas_cards[0].specs["version"] == "TrueNAS-SCALE-24.10"
    finally:
        await wm_db.close()


async def test_inflight_scan_cannot_resurrect_previous_local_host_node_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A scan started before local_host_node_id changes never writes the old local_host_node_id back."""
    monkeypatch.setattr(inventory_mod, "observe_local_host", lambda nid: _brain_host_observation(nid))
    started = asyncio.Event()
    release = asyncio.Event()

    class _SlowNasDriver:
        node_kinds: tuple[NodeKind, ...] = ("truenas_blade",)
        supports_apply = False

        async def observe(self, node: FleetNode, _graph: TopologyGraph, _ctx: DriverContext) -> NodeObservation:
            started.set()
            await release.wait()
            return NodeObservation(
                node_id=node.id,
                status="online",
                observed_at=time.time(),
                detail="ok",
                metrics={"pools_total": 1, "pools_online": 1},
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

    reg = LiveDriverRegistry()
    reg.register(_SlowNasDriver())
    rt = build_runtime(DataPaths(tmp_path / "inflight-rebind"), driver_registry=reg, enable_background_sampler=True)
    await rt.start()
    try:
        inv = rt.services["inventory"]
        assert isinstance(inv, InventoryService)
        await inv.update_config(
            InventoryConfig(
                local_host_node_id="workstation-1",
                enable_remote_probes=True,
                enable_background_polling=False,
            )
        )
        scan_task = asyncio.create_task(inv.scan(NoInput()))
        await asyncio.wait_for(started.wait(), timeout=2.0)

        await inv.update_config(
            InventoryConfig(
                local_host_node_id="brain-1",
                enable_remote_probes=True,
                enable_background_polling=False,
            )
        )
        release.set()
        await scan_task

        res = await inv.query_metrics(MetricsQueryInput(window="1h"))
        assert "workstation-1" not in {c.node_id for c in res.node_specs}
        assert "workstation-1" not in inv.state.node_observations
        assert "brain-1" in {c.node_id for c in res.node_specs}
        assert "truenas-r1-c1" in inv.state.node_observations
    finally:
        await rt.stop()
