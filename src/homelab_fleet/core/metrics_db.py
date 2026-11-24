"""Dedicated SQLite WAL time-series store (`metrics.sqlite`) with downsampling and Prometheus export."""

from __future__ import annotations

import asyncio
import hashlib
import math
import re
import sqlite3
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import aiosqlite
from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator

from homelab_fleet.domain.secrets import find_secret_violation, is_sensitive_key, scrub_secrets_in_text
from homelab_fleet.domain.topology import validate_slug
from homelab_fleet.domain.ui import ui

MetricWindow = Literal["15m", "1h", "6h", "24h"]
MetricKind = Literal["gauge", "counter"]

WINDOW_SECONDS: dict[MetricWindow, float] = {
    "15m": 900.0,
    "1h": 3600.0,
    "6h": 21600.0,
    "24h": 86400.0,
}

DEFAULT_RETENTION_S = 86400.0
DEFAULT_MAX_ROWS = 300_000
DEFAULT_PRUNE_CHUNK = 5_000
DEFAULT_PRUNE_MAX_CHUNKS = 20

METRIC_NAME_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_.-]{0,63}$")
_PROM_SANITIZE_RE = re.compile(r"[^a-zA-Z0-9_]")

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS metric_samples (
    node_id TEXT NOT NULL,
    metric TEXT NOT NULL,
    ts REAL NOT NULL,
    value REAL NOT NULL,
    PRIMARY KEY (node_id, metric, ts)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS metric_samples_ts ON metric_samples (ts);
"""


@dataclass(frozen=True)
class MetricMeta:
    """Explicit type and presentation metadata for a recorded fleet metric."""

    kind: MetricKind
    unit: str
    label: str
    description: str
    prom_name: str | None = None


METRIC_METADATA: dict[str, MetricMeta] = {
    "up": MetricMeta("gauge", "status", "Availability", "Node probe status (1=online, 0=degraded or offline)"),
    "cpu_percent": MetricMeta("gauge", "%", "CPU Usage", "Host CPU utilization percent"),
    "ram_percent": MetricMeta("gauge", "%", "Memory Usage", "Host memory utilization percent"),
    "ram_used_bytes": MetricMeta("gauge", "bytes", "Memory Used", "Host memory used in bytes"),
    "ram_total_bytes": MetricMeta("gauge", "bytes", "Memory Total", "Host total memory in bytes"),
    "disk_percent": MetricMeta("gauge", "%", "Disk Usage", "Root filesystem utilization percent"),
    "load_1m": MetricMeta("gauge", "load", "Load (1m)", "1-minute system load average"),
    "cpu_count": MetricMeta("gauge", "cores", "CPU Cores", "Logical CPU core count"),
    "dns_latency_ms": MetricMeta("gauge", "ms", "DNS Latency", "Pi-hole UDP :53 query latency in milliseconds"),
    "queries_total": MetricMeta(
        "gauge",
        "queries",
        "DNS Queries (24h)",
        "Pi-hole rolling 24h DNS query count",
        prom_name="queries_24h",
    ),
    "queries_blocked": MetricMeta(
        "gauge",
        "queries",
        "Blocked Queries (24h)",
        "Pi-hole rolling 24h blocked queries",
        prom_name="queries_blocked_24h",
    ),
    "percent_blocked": MetricMeta("gauge", "%", "DNS Blocked %", "Pi-hole rolling 24h blocked query percent"),
    "domains_being_blocked": MetricMeta("gauge", "domains", "Blocklist Domains", "Pi-hole gravity blocklist size"),
    "latency_ms": MetricMeta("gauge", "ms", "Probe Latency", "Service probe latency in milliseconds"),
    "pools_total": MetricMeta("gauge", "pools", "ZFS Pools Total", "Configured TrueNAS ZFS pool count"),
    "pools_online": MetricMeta("gauge", "pools", "ZFS Pools Online", "Healthy TrueNAS ZFS pool count"),
    "vms_total": MetricMeta("gauge", "vms", "VMs Total", "Configured TrueNAS VM count"),
    "vms_running": MetricMeta("gauge", "vms", "VMs Running", "Running TrueNAS VM count"),
    "ports_up": MetricMeta("gauge", "ports", "Switch Ports Up", "Active UniFi switch ports"),
    "ports_total": MetricMeta("gauge", "ports", "Switch Ports Total", "Total UniFi switch ports"),
    "poe_watts": MetricMeta("gauge", "W", "PoE Power", "UniFi switch PoE power draw in watts"),
    "max_temp_c": MetricMeta("gauge", "°C", "Max Temperature", "Highest observed BMC thermal sensor in Celsius"),
    "temp_c": MetricMeta("gauge", "°C", "Temperature", "Observed temperature in Celsius"),
    "power_watts": MetricMeta("gauge", "W", "Power Draw", "Observed chassis power consumption in watts"),
    "fan_rpm": MetricMeta("gauge", "RPM", "Fan Speed", "Observed fan speed in RPM"),
    "records_observed": MetricMeta("gauge", "records", "Cloudflare Records", "Observed Cloudflare DNS record count"),
    "routes_modeled": MetricMeta("gauge", "routes", "Cloudflare Routes", "Modeled live Cloudflare route count"),
    "drift_count": MetricMeta("gauge", "drift", "Cloudflare Drift", "Detected Cloudflare DNS/proxy drift count"),
}


def describe_metric(name: str) -> MetricMeta:
    """Return explicit kind/unit metadata for a metric name, defaulting safely to an untyped gauge."""
    found = METRIC_METADATA.get(name)
    if found is not None:
        return found
    return MetricMeta(
        kind="gauge",
        unit="",
        label=name.replace("_", " ").replace("-", " ").title(),
        description=f"Observed fleet gauge metric {name}",
    )


def extract_numeric_metrics(
    metrics: Mapping[str, JsonValue],
    *,
    status: str | None = None,
) -> list[tuple[str, float]]:
    """Extract strictly finite non-boolean numeric samples from an observation payload."""
    extracted: list[tuple[str, float]] = []
    seen_up = False
    for key, value in metrics.items():
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            continue
        if not METRIC_NAME_RE.fullmatch(key) or is_sensitive_key(key) or find_secret_violation(key) is not None:
            continue
        numeric = float(value)
        if not math.isfinite(numeric):
            continue
        if key == "up":
            seen_up = True
        extracted.append((key, numeric))
    if not seen_up and status in {"online", "degraded", "offline"}:
        extracted.append(("up", 1.0 if status == "online" else 0.0))
    return extracted


class MetricPoint(BaseModel):
    """One time-bucketed sample point returned to telemetry charts."""

    model_config = ConfigDict(extra="forbid")

    ts: float
    value: float
    min_value: float
    max_value: float


class MetricSeries(BaseModel):
    """Downsampled time-series with summary statistics and explicit gauge/counter metadata."""

    model_config = ConfigDict(extra="forbid")

    node_id: str = Field(json_schema_extra=ui(format="code"))
    metric: str = Field(json_schema_extra=ui(format="code"))
    label: str
    kind: MetricKind
    unit: str
    last: float
    avg: float
    min: float
    max: float
    sample_count: int
    points: list[MetricPoint] = Field(default_factory=list)


class MetricsQueryInput(BaseModel):
    """Query parameters for `inventory.query-metrics`."""

    model_config = ConfigDict(extra="forbid")

    window: MetricWindow = Field(default="1h", json_schema_extra=ui(widget="select"))
    node_id: str | None = Field(default=None, json_schema_extra=ui(format="code"))
    metric: str | None = Field(default=None, json_schema_extra=ui(format="code"))
    max_points: int = Field(default=120, ge=10, le=360)

    @field_validator("node_id", mode="before")
    @classmethod
    def _check_node_id(cls, value: object) -> str | None:
        if value is None:
            return None
        if isinstance(value, str):
            stripped = value.strip()
            return None if not stripped else validate_slug(stripped, "node_id")
        raise ValueError("node_id must be a string")

    @field_validator("metric", mode="before")
    @classmethod
    def _check_metric(cls, value: object) -> str | None:
        if value is None:
            return None
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                return None
            if not METRIC_NAME_RE.fullmatch(stripped):
                raise ValueError("metric must be a valid metric identifier")
            return stripped
        raise ValueError("metric must be a string")


class MetricsQueryResult(BaseModel):
    """Downsampled metrics payload returned by `inventory.query-metrics` (never stored in WS Service.State)."""

    model_config = ConfigDict(extra="forbid")

    window: MetricWindow
    generated_at: float
    bucket_seconds: float
    available_nodes: list[str] = Field(default_factory=list)
    available_metrics: list[str] = Field(default_factory=list)
    series: list[MetricSeries] = Field(default_factory=list)


@dataclass(frozen=True)
class LatestSample:
    """Most recent finite sample for one `(node_id, metric)` pair."""

    node_id: str
    metric: str
    ts: float
    value: float


def _prometheus_metric_name(metric: str, meta: MetricMeta) -> str:
    raw = meta.prom_name if meta.prom_name is not None else metric
    sanitized = _PROM_SANITIZE_RE.sub("_", raw).strip("_")
    if not sanitized or sanitized[0].isdigit():
        sanitized = f"m_{sanitized}"
    if sanitized != raw:
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:6]
        return f"homelab_fleet_{sanitized}_{digest}"
    return f"homelab_fleet_{sanitized}"


def _format_prom_value(val: float) -> str:
    """Format full-precision Prometheus float without 6-digit scientific truncation."""
    if val.is_integer() and abs(val) < 1e16:
        return str(int(val))
    return format(val, ".17g")


def _escape_prom_label(value: str) -> str:
    safe = scrub_secrets_in_text(value)
    return safe.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _escape_prom_help(value: str) -> str:
    safe = scrub_secrets_in_text(value)
    return safe.replace("\\", "\\\\").replace("\n", "\\n")


def format_prometheus_text(samples: Sequence[LatestSample]) -> str:
    """Render latest fleet metrics in Prometheus 0.0.4 text exposition format with millisecond timestamps."""
    if not samples:
        return "# No homelab-fleet metrics recorded yet\n"
    grouped: dict[str, tuple[MetricMeta, list[tuple[str, float, float]]]] = {}
    for sample in samples:
        if isinstance(sample.value, bool) or not math.isfinite(sample.value):
            continue
        meta = describe_metric(sample.metric)
        prom_name = _prometheus_metric_name(sample.metric, meta)
        entry = grouped.setdefault(prom_name, (meta, []))
        entry[1].append((sample.node_id, sample.value, sample.ts))

    lines: list[str] = []
    for prom_name in sorted(grouped):
        meta, rows = grouped[prom_name]
        lines.append(f"# HELP {prom_name} {_escape_prom_help(meta.description)}")
        lines.append(f"# TYPE {prom_name} {meta.kind}")
        seen_nodes: set[str] = set()
        for node_id, val, ts in sorted(rows, key=lambda item: item[0]):
            if node_id in seen_nodes:
                continue
            seen_nodes.add(node_id)
            ts_suffix = f" {round(ts * 1000)}" if math.isfinite(ts) and ts > 0 else ""
            lines.append(f'{prom_name}{{node_id="{_escape_prom_label(node_id)}"}} {_format_prom_value(val)}{ts_suffix}')
    return "\n".join(lines) + "\n" if lines else "# No homelab-fleet metrics recorded yet\n"


class MetricsDatabase:
    """Dedicated SQLite WAL time-series store isolated from `fleet.sqlite`."""

    def __init__(self, writer: aiosqlite.Connection, reader: aiosqlite.Connection, path: Path) -> None:
        self._writer = writer
        self._reader = reader
        self.path = path
        self._writing = asyncio.Lock()
        self._reading = asyncio.Lock()

    @classmethod
    async def open(cls, path: Path) -> MetricsDatabase:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.parent.chmod(0o700)
        writer = await aiosqlite.connect(path, isolation_level=None)
        writer.row_factory = sqlite3.Row
        reader: aiosqlite.Connection | None = None
        try:
            await writer.execute("PRAGMA journal_mode=WAL")
            await writer.execute("PRAGMA synchronous=NORMAL")
            await writer.execute("PRAGMA busy_timeout=5000")
            await writer.executescript(f"BEGIN;\n{_SCHEMA_SQL}\nCOMMIT;")
            reader = await aiosqlite.connect(path, isolation_level=None)
            reader.row_factory = sqlite3.Row
            await reader.execute("PRAGMA query_only=ON")
            await reader.execute("PRAGMA busy_timeout=5000")
            for db_file in (path, Path(f"{path}-wal"), Path(f"{path}-shm")):
                if db_file.exists():
                    db_file.chmod(0o600)
        except BaseException:
            if reader is not None:
                await reader.close()
            await writer.close()
            raise
        return cls(writer, reader, path)

    async def close(self) -> None:
        try:
            await self._reader.close()
        finally:
            await self._writer.close()

    async def record_batch(self, samples: Sequence[tuple[str, str, float, float]]) -> int:
        """Persist one tick's `(node_id, metric, ts, value)` rows in a single atomic transaction."""
        clean: list[tuple[str, str, float, float]] = []
        for node_id, metric, ts, value in samples:
            if isinstance(value, bool) or isinstance(ts, bool):
                continue
            if not (math.isfinite(ts) and math.isfinite(value)):
                continue
            if not METRIC_NAME_RE.fullmatch(metric):
                continue
            clean.append((node_id, metric, float(ts), float(value)))
        if not clean:
            return 0
        async with self._writing:
            await self._writer.execute("BEGIN IMMEDIATE")
            try:
                await self._writer.executemany(
                    "INSERT OR REPLACE INTO metric_samples (node_id, metric, ts, value) VALUES (?, ?, ?, ?)",
                    clean,
                )
                await self._writer.execute("COMMIT")
            except BaseException:
                await self._writer.execute("ROLLBACK")
                raise
        return len(clean)

    async def prune(
        self,
        now: float | None = None,
        *,
        retention_s: float = DEFAULT_RETENTION_S,
        max_rows: int = DEFAULT_MAX_ROWS,
        chunk_size: int = DEFAULT_PRUNE_CHUNK,
        max_chunks: int = DEFAULT_PRUNE_MAX_CHUNKS,
    ) -> int:
        """Delete expired or excess rows in bounded chunks so writes never stall the DB."""
        cutoff = (time.time() if now is None else now) - max(60.0, retention_s)
        total_deleted = 0
        for _ in range(max_chunks):
            async with self._writing:
                await self._writer.execute("BEGIN IMMEDIATE")
                try:
                    cur = await self._writer.execute(
                        """
                        DELETE FROM metric_samples
                        WHERE (node_id, metric, ts) IN (
                            SELECT node_id, metric, ts
                            FROM metric_samples
                            WHERE ts < ?
                            ORDER BY ts ASC
                            LIMIT ?
                        )
                        """,
                        (cutoff, chunk_size),
                    )
                    deleted = cur.rowcount if cur.rowcount > 0 else 0
                    await self._writer.execute("COMMIT")
                except BaseException:
                    await self._writer.execute("ROLLBACK")
                    raise
            total_deleted += deleted
            if deleted < chunk_size:
                break

        for _ in range(max_chunks):
            async with self._writing:
                await self._writer.execute("BEGIN IMMEDIATE")
                try:
                    async with self._writer.execute("SELECT COUNT(*) FROM metric_samples") as cnt_cur:
                        row = await cnt_cur.fetchone()
                    row_count = int(row[0]) if row is not None else 0
                    excess = row_count - max_rows
                    if excess <= 0:
                        await self._writer.execute("COMMIT")
                        break
                    limit = min(excess, chunk_size)
                    cur = await self._writer.execute(
                        """
                        DELETE FROM metric_samples
                        WHERE (node_id, metric, ts) IN (
                            SELECT node_id, metric, ts
                            FROM metric_samples
                            ORDER BY ts ASC
                            LIMIT ?
                        )
                        """,
                        (limit,),
                    )
                    deleted = cur.rowcount if cur.rowcount > 0 else 0
                    await self._writer.execute("COMMIT")
                except BaseException:
                    await self._writer.execute("ROLLBACK")
                    raise
            total_deleted += deleted
            if deleted < chunk_size:
                break
        return total_deleted

    async def latest_samples(
        self,
        *,
        max_age_s: float = 600.0,
        now: float | None = None,
    ) -> list[LatestSample]:
        """Return the newest sample per `(node_id, metric)` recorded within `max_age_s`."""
        since = (time.time() if now is None else now) - max_age_s
        sql = """
            SELECT node_id, metric, ts, value
            FROM (
                SELECT node_id, metric, ts, value,
                       ROW_NUMBER() OVER (PARTITION BY node_id, metric ORDER BY ts DESC) AS rn
                FROM metric_samples
                WHERE ts >= ?
            )
            WHERE rn = 1
            ORDER BY metric ASC, node_id ASC
        """
        async with self._reading, self._reader.execute(sql, (since,)) as cur:
            rows = await cur.fetchall()
        return [
            LatestSample(
                node_id=str(row["node_id"]),
                metric=str(row["metric"]),
                ts=float(row["ts"]),
                value=float(row["value"]),
            )
            for row in rows
        ]

    async def query_series(
        self,
        query: MetricsQueryInput,
        *,
        now: float | None = None,
    ) -> MetricsQueryResult:
        """Downsample recorded metrics over the requested time window using SQL time buckets."""
        end_ts = time.time() if now is None else now
        window_s = WINDOW_SECONDS[query.window]
        since = end_ts - window_s
        bucket_s = max(1.0, window_s / query.max_points)

        clauses = ["ts >= ?"]
        params: list[object] = [since]
        if query.node_id is not None:
            clauses.append("node_id = ?")
            params.append(query.node_id)
        if query.metric is not None:
            clauses.append("metric = ?")
            params.append(query.metric)
        where_sql = " AND ".join(clauses)

        bucket_sql = f"""
            SELECT node_id,
                   metric,
                   CAST(ts / ? AS INTEGER) AS bucket,
                   MAX(ts) AS bucket_ts,
                   AVG(value) AS avg_val,
                   MIN(value) AS min_val,
                   MAX(value) AS max_val,
                   COUNT(*) AS sample_cnt
            FROM metric_samples
            WHERE {where_sql}
            GROUP BY node_id, metric, bucket
            ORDER BY node_id ASC, metric ASC, bucket ASC
        """
        latest_sql = f"""
            SELECT node_id, metric, value
            FROM (
                SELECT node_id, metric, value,
                       ROW_NUMBER() OVER (PARTITION BY node_id, metric ORDER BY ts DESC) AS rn
                FROM metric_samples
                WHERE {where_sql}
            )
            WHERE rn = 1
        """
        async with self._reading:
            async with self._reader.execute(
                "SELECT DISTINCT node_id FROM metric_samples WHERE ts >= ? ORDER BY node_id ASC",
                (since,),
            ) as cur:
                available_nodes = [str(r[0]) for r in await cur.fetchall()]
            async with self._reader.execute(
                "SELECT DISTINCT metric FROM metric_samples WHERE ts >= ? ORDER BY metric ASC",
                (since,),
            ) as cur:
                available_metrics = [str(r[0]) for r in await cur.fetchall()]
            async with self._reader.execute(bucket_sql, (bucket_s, *params)) as cur:
                bucket_rows = await cur.fetchall()
            async with self._reader.execute(latest_sql, params) as cur:
                latest_map = {(str(r["node_id"]), str(r["metric"])): float(r["value"]) for r in await cur.fetchall()}

        grouped_points: dict[tuple[str, str], list[tuple[MetricPoint, int]]] = {}
        for row in bucket_rows:
            key = (str(row["node_id"]), str(row["metric"]))
            grouped_points.setdefault(key, []).append(
                (
                    MetricPoint(
                        ts=round(float(row["bucket_ts"]), 3),
                        value=round(float(row["avg_val"]), 4),
                        min_value=round(float(row["min_val"]), 4),
                        max_value=round(float(row["max_val"]), 4),
                    ),
                    int(row["sample_cnt"]),
                )
            )

        series_list: list[MetricSeries] = []
        for (node_id, metric), items in sorted(grouped_points.items()):
            points = [pt for pt, _ in items]
            total_count = sum(cnt for _, cnt in items)
            weighted_sum = sum(pt.value * cnt for pt, cnt in items)
            meta = describe_metric(metric)
            last_val = latest_map.get((node_id, metric), points[-1].value)
            series_list.append(
                MetricSeries(
                    node_id=node_id,
                    metric=metric,
                    label=meta.label,
                    kind=meta.kind,
                    unit=meta.unit,
                    last=round(last_val, 4),
                    avg=round(weighted_sum / total_count, 4) if total_count > 0 else round(last_val, 4),
                    min=min(pt.min_value for pt in points),
                    max=max(pt.max_value for pt in points),
                    sample_count=total_count,
                    points=points,
                )
            )

        return MetricsQueryResult(
            window=query.window,
            generated_at=round(end_ts, 3),
            bucket_seconds=round(bucket_s, 3),
            available_nodes=available_nodes,
            available_metrics=available_metrics,
            series=series_list,
        )
