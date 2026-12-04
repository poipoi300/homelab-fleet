"""Dedicated SQLite WAL time-series store (`metrics.sqlite`) with downsampling and Prometheus export."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import math
import re
import sqlite3
import time
from collections.abc import AsyncIterator, Iterable, Mapping, Sequence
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
CREATE TABLE IF NOT EXISTS node_specs_history (
    node_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    spec_hash TEXT NOT NULL,
    recorded_at REAL NOT NULL,
    specs_json TEXT NOT NULL,
    canonical_json TEXT NOT NULL DEFAULT '{}',
    changes_json TEXT NOT NULL,
    PRIMARY KEY (node_id, revision)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS node_specs_watermarks (
    node_id TEXT PRIMARY KEY,
    last_observed_at REAL NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS latest_static_gauges (
    node_id TEXT NOT NULL,
    metric TEXT NOT NULL,
    ts REAL NOT NULL,
    value REAL NOT NULL,
    target_fp TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (node_id, metric)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS static_gauges_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    topology_revision INTEGER NOT NULL
) WITHOUT ROWID;
"""

# Static hardware/capacity attributes belong in versioned `node_specs_history`, never flat-line time-series charts.
STATIC_SPEC_METRICS: frozenset[str] = frozenset(
    {
        "cpu_count",
        "cpu_physical_cores",
        "ram_total_bytes",
        "disk_total_bytes",
        "disk_used_bytes",
        "uptime_s",
        "ports_total",
        "pools_total",
        "vms_total",
    }
)
# Local-host-exclusive gauges/metrics emitted only by `observe_local_host` (never by remote appliance drivers).
LOCAL_HOST_STATIC_METRICS: frozenset[str] = frozenset(
    {
        "cpu_count",
        "cpu_physical_cores",
        "ram_total_bytes",
        "disk_total_bytes",
        "disk_used_bytes",
        "uptime_s",
    }
)
LOCAL_HOST_DYNAMIC_METRICS: frozenset[str] = frozenset(
    {
        "cpu_percent",
        "ram_used_bytes",
        "ram_percent",
        "disk_percent",
        "load_1m",
    }
)
_GENERIC_HOSTNAMES: frozenset[str] = frozenset({"localhost", "localhost.localdomain"})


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
    """Extract strictly finite non-boolean dynamic numeric samples from an observation payload."""
    extracted: list[tuple[str, float]] = []
    seen_up = False
    for key, value in metrics.items():
        if key in STATIC_SPEC_METRICS:
            continue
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


_NUMERIC_CANONICAL_FIELDS: frozenset[str] = frozenset({"memory", "disk", "zfs_pools", "vms", "switch_ports"})


def _is_legacy_display_canonical(field: str, prev_canon: str | None, next_canon: str | None) -> bool:
    """Detect a legacy display string (e.g. '64.0 GiB') being upgraded to an exact numeric canonical value."""
    return (
        field in _NUMERIC_CANONICAL_FIELDS
        and prev_canon is not None
        and not prev_canon.isdigit()
        and next_canon is not None
        and next_canon.isdigit()
    )


def _format_gib(raw_bytes: int | float) -> str:
    return f"{float(raw_bytes) / (1024.0**3):.1f} GiB"


def _format_exact_capacity(field: str, raw_canonical: str | None, display_val: str | None) -> str | None:
    """Format exact byte capacity when a fine-grained resize rounds to the same 0.1 GiB display text."""
    if raw_canonical is None:
        return display_val
    if field in {"memory", "disk"} and raw_canonical.isdigit():
        raw_bytes = int(raw_canonical)
        suffix = " (/)" if field == "disk" else ""
        return f"{raw_bytes / (1024.0**3):.2f} GiB ({raw_bytes:,} B){suffix}"
    return display_val


@dataclass(frozen=True)
class ExtractedNodeSpecs:
    """Extracted display specs, exact-precision canonical map for hashing, and unavailable probe fields."""

    display: dict[str, str]
    canonical: dict[str, str]
    unavailable: frozenset[str]


@dataclass(frozen=True)
class SpecSnapshotInput:
    """One node's prepared spec snapshot inside an atomic `commit_observation_batch` transaction."""

    node_id: str
    display: Mapping[str, str]
    canonical: Mapping[str, str]
    unavailable: frozenset[str] = frozenset()
    preserve_missing: bool = False
    recorded_at: float | None = None


@dataclass(frozen=True)
class LiveSpecSnapshot:
    """Fresh live telemetry summary paired with its observation timestamp and canonical hardware signature."""

    observed_at: float
    canonical: dict[str, str]
    values: dict[str, str]
    unavailable: frozenset[str] = frozenset()


def _format_uptime(uptime_s: int) -> str:
    days, rem = divmod(max(0, uptime_s), 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    parts: list[str] = []
    if days:
        parts.append(f"{days}d")
    if hours or days:
        parts.append(f"{hours}h")
    parts.append(f"{minutes}m")
    return " ".join(parts)


def _clean_spec_text(raw: object) -> str | None:
    if not isinstance(raw, str):
        return None
    cleaned = " ".join(raw.strip().split())
    if not cleaned or len(cleaned) > 200 or find_secret_violation(cleaned) is not None:
        return None
    return cleaned


def _int_metric(metrics: Mapping[str, JsonValue], key: str) -> int | None:
    val = metrics.get(key)
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    if not math.isfinite(float(val)):
        return None
    return int(val)


def extract_node_specs_bundle(metrics: Mapping[str, JsonValue]) -> ExtractedNodeSpecs:
    """Extract display specs, exact-capacity canonical values for hashing, and unavailable probe fields."""
    specs: dict[str, str] = {}
    canonical: dict[str, str] = {}
    unavailable: set[str] = set()

    raw_unavail = metrics.get("spec_unavailable")
    if isinstance(raw_unavail, list):
        for item in raw_unavail:
            if isinstance(item, str) and METRIC_NAME_RE.fullmatch(item):
                unavailable.add(item)

    os_name = _clean_spec_text(metrics.get("os_pretty")) or _clean_spec_text(metrics.get("os"))
    if os_name is not None:
        specs["os"] = os_name
        canonical["os"] = os_name
    kernel = _clean_spec_text(metrics.get("kernel"))
    if kernel is not None:
        specs["kernel"] = kernel
        canonical["kernel"] = kernel
    hostname = _clean_spec_text(metrics.get("hostname"))
    if hostname is not None:
        specs["hostname"] = hostname
        canonical["hostname"] = hostname
    arch = _clean_spec_text(metrics.get("arch"))
    if arch is not None:
        specs["arch"] = arch
        canonical["arch"] = arch

    cpu_model = _clean_spec_text(metrics.get("cpu_model"))
    phys = _int_metric(metrics, "cpu_physical_cores")
    logical = _int_metric(metrics, "cpu_count")
    if cpu_model is not None:
        if phys and logical:
            specs["cpu"] = f"{cpu_model} ({phys}C / {logical}T)"
        elif logical:
            specs["cpu"] = f"{cpu_model} ({logical}T)"
        else:
            specs["cpu"] = cpu_model
        canonical["cpu"] = specs["cpu"]
    elif logical and logical > 0:
        specs["cpu"] = f"{phys}C / {logical}T" if phys and phys > 0 else f"{logical} threads"
        canonical["cpu"] = specs["cpu"]

    gpu = _clean_spec_text(metrics.get("gpu"))
    if gpu is not None:
        specs["gpu"] = gpu
        canonical["gpu"] = gpu

    ram_total = _int_metric(metrics, "ram_total_bytes")
    if ram_total is not None and ram_total > 0:
        specs["memory"] = _format_gib(ram_total)
        canonical["memory"] = str(ram_total)

    disk_total = _int_metric(metrics, "disk_total_bytes")
    if disk_total is not None and disk_total > 0:
        specs["disk"] = f"{_format_gib(disk_total)} (/)"
        canonical["disk"] = str(disk_total)

    version = _clean_spec_text(metrics.get("version"))
    if version is not None:
        specs["version"] = version
        canonical["version"] = version
    pools_total = _int_metric(metrics, "pools_total")
    if pools_total is not None and pools_total >= 0:
        specs["zfs_pools"] = f"{pools_total} pools"
        canonical["zfs_pools"] = str(pools_total)
    vms_total = _int_metric(metrics, "vms_total")
    if vms_total is not None and vms_total >= 0:
        specs["vms"] = f"{vms_total} VMs"
        canonical["vms"] = str(vms_total)
    ports_total = _int_metric(metrics, "ports_total")
    if ports_total is not None and ports_total >= 0:
        specs["switch_ports"] = f"{ports_total} ports"
        canonical["switch_ports"] = str(ports_total)

    return ExtractedNodeSpecs(display=specs, canonical=canonical, unavailable=frozenset(unavailable))


def extract_node_specs(metrics: Mapping[str, JsonValue]) -> dict[str, str]:
    """Extract slow-changing neofetch-style hardware/OS display specs (excluding volatile telemetry)."""
    return extract_node_specs_bundle(metrics).display


def extract_live_spec_summary(metrics: Mapping[str, JsonValue]) -> dict[str, str]:
    """Extract live volatile readouts shown alongside a node's neofetch card (never versioned)."""
    live: dict[str, str] = {}
    uptime_s = _int_metric(metrics, "uptime_s")
    if uptime_s is not None:
        live["uptime"] = _format_uptime(uptime_s)
    ram_used = _int_metric(metrics, "ram_used_bytes")
    ram_total = _int_metric(metrics, "ram_total_bytes")
    ram_pct = metrics.get("ram_percent")
    if (
        ram_used is not None
        and ram_total is not None
        and ram_total > 0
        and isinstance(ram_pct, (int, float))
        and not isinstance(ram_pct, bool)
        and math.isfinite(float(ram_pct))
    ):
        live["memory_used"] = f"{_format_gib(ram_used)} / {_format_gib(ram_total)} ({float(ram_pct):.1f}%)"
    disk_used = _int_metric(metrics, "disk_used_bytes")
    disk_total = _int_metric(metrics, "disk_total_bytes")
    disk_pct = metrics.get("disk_percent")
    if (
        disk_used is not None
        and disk_total is not None
        and disk_total > 0
        and isinstance(disk_pct, (int, float))
        and not isinstance(disk_pct, bool)
        and math.isfinite(float(disk_pct))
    ):
        live["disk_used"] = f"{_format_gib(disk_used)} / {_format_gib(disk_total)} ({float(disk_pct):.1f}%)"
    load_1m = metrics.get("load_1m")
    if isinstance(load_1m, (int, float)) and not isinstance(load_1m, bool) and math.isfinite(float(load_1m)):
        live["load"] = f"{float(load_1m):.2f}"
    return live


class SpecFieldChange(BaseModel):
    """Single hardware or OS spec field diff between consecutive spec revisions."""

    model_config = ConfigDict(extra="forbid")

    field: str = Field(json_schema_extra=ui(format="code"))
    before: str | None = None
    after: str | None = None


def _clean_spec_maps(
    specs: Mapping[str, str],
    canonical_specs: Mapping[str, str] | None = None,
) -> tuple[dict[str, str], dict[str, str]]:
    clean_display: dict[str, str] = {}
    clean_canonical: dict[str, str] = {}
    for key, value in sorted(specs.items()):
        if not METRIC_NAME_RE.fullmatch(key) or is_sensitive_key(key) or find_secret_violation(key) is not None:
            continue
        cleaned_val = _clean_spec_text(value)
        if cleaned_val is not None:
            clean_display[key] = cleaned_val
            raw_canon = canonical_specs.get(key) if canonical_specs is not None else None
            cleaned_canon = _clean_spec_text(raw_canon) if raw_canon is not None else cleaned_val
            clean_canonical[key] = cleaned_canon if cleaned_canon is not None else cleaned_val
    return clean_display, clean_canonical


def _serialize_canonical_specs(clean_canonical: Mapping[str, str]) -> tuple[str, str]:
    """Serialize cleaned canonical specs and return `(canonical_json, sha256_hex)`."""
    canonical_json = json.dumps(clean_canonical, sort_keys=True, separators=(",", ":"))
    return canonical_json, hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def compute_spec_hash(
    specs: Mapping[str, str],
    canonical_specs: Mapping[str, str] | None = None,
) -> str | None:
    """Return the canonical SHA-256 spec hash matching `node_specs_history.spec_hash`, or None when empty."""
    _display, clean_canonical = _clean_spec_maps(specs, canonical_specs)
    if not clean_canonical:
        return None
    _canonical_json, spec_hash = _serialize_canonical_specs(clean_canonical)
    return spec_hash


def _normalize_spec_hostname(hostname: str | None) -> str | None:
    if not isinstance(hostname, str):
        return None
    norm = hostname.strip().lower()
    if not norm or norm in _GENERIC_HOSTNAMES:
        return None
    return norm


@dataclass(frozen=True)
class _StoredSpecRow:
    recorded_at: float
    spec_hash: str
    display: dict[str, str]
    canonical: dict[str, str]
    raw_display: str
    raw_canonical: str
    orig_revision: int


def _parse_stored_spec_row(row: sqlite3.Row) -> _StoredSpecRow:
    raw_disp = str(row["specs_json"])
    raw_canon = str(row["canonical_json"] or "{}")
    parsed_disp = json.loads(raw_disp)
    disp = {str(k): str(v) for k, v in parsed_disp.items()} if isinstance(parsed_disp, dict) else {}
    parsed_canon = json.loads(raw_canon)
    canon = (
        {str(k): str(v) for k, v in parsed_canon.items()}
        if isinstance(parsed_canon, dict) and parsed_canon
        else dict(disp)
    )
    return _StoredSpecRow(
        recorded_at=float(row["recorded_at"]),
        spec_hash=str(row["spec_hash"]),
        display=disp,
        canonical=canon,
        raw_display=raw_disp,
        raw_canonical=raw_canon,
        orig_revision=int(row["revision"]),
    )


def _rebuild_spec_chain(
    node_id: str,
    rows: Sequence[_StoredSpecRow],
) -> list[tuple[str, int, str, float, str, str, str]]:
    """Renumber surviving/merged spec snapshots `1..N`, recomputing diffs and collapsing unchanged duplicates."""
    rebuilt: list[tuple[str, int, str, float, str, str, str]] = []
    prev_disp: dict[str, str] | None = None
    prev_canon: dict[str, str] | None = None
    for row in rows:
        if prev_disp is None or prev_canon is None:
            changes: list[SpecFieldChange] = []
        else:
            changes = _diff_spec_maps(prev_disp, prev_canon, row.display, row.canonical)
            if not changes:
                # Preserve exact-canonical backfill if an earlier legacy row (`{}`) is followed by an exact row.
                prev_entry = rebuilt[-1]
                if prev_entry[5] == "{}" and row.raw_canonical != "{}":
                    rebuilt[-1] = (
                        prev_entry[0],
                        prev_entry[1],
                        row.spec_hash,
                        prev_entry[3],
                        prev_entry[4],
                        row.raw_canonical,
                        prev_entry[6],
                    )
                    prev_canon = row.canonical
                continue
        rebuilt.append(
            (
                node_id,
                len(rebuilt) + 1,
                row.spec_hash,
                row.recorded_at,
                row.raw_display,
                row.raw_canonical,
                json.dumps([c.model_dump(mode="json") for c in changes], separators=(",", ":")),
            )
        )
        prev_disp = row.display
        prev_canon = row.canonical
    return rebuilt


def _diff_spec_maps(
    prev_display: Mapping[str, str],
    prev_canonical: Mapping[str, str],
    cur_display: Mapping[str, str],
    cur_canonical: Mapping[str, str],
) -> list[SpecFieldChange]:
    changes: list[SpecFieldChange] = []
    for key in sorted(set(prev_canonical) | set(cur_canonical)):
        before_raw = prev_canonical.get(key)
        after_raw = cur_canonical.get(key)
        if before_raw == after_raw:
            continue
        before_disp = prev_display.get(key)
        after_disp = cur_display.get(key)
        # Per-field legacy backfill: upgrading a carried-forward/legacy display string to exact bytes
        # with identical display text is NOT a hardware change.
        if (
            before_disp is not None
            and before_disp == after_disp
            and _is_legacy_display_canonical(key, before_raw, after_raw)
        ):
            continue
        if before_disp is not None and after_disp is not None and before_disp == after_disp:
            before_disp = _format_exact_capacity(key, before_raw, before_disp)
            after_disp = _format_exact_capacity(key, after_raw, after_disp)
        changes.append(SpecFieldChange(field=key, before=before_disp, after=after_disp))
    return changes


class SpecRevisionEntry(BaseModel):
    """One dated, content-hashed hardware/OS spec snapshot in a node's changelog."""

    model_config = ConfigDict(extra="forbid")

    revision: int
    recorded_at: float
    spec_hash: str = Field(json_schema_extra=ui(format="code"))
    specs: dict[str, str] = Field(default_factory=dict)
    changes: list[SpecFieldChange] = Field(default_factory=list)


class NodeSpecsCard(BaseModel):
    """Neofetch-style current specs plus dated version history for one fleet node."""

    model_config = ConfigDict(extra="forbid")

    node_id: str = Field(json_schema_extra=ui(format="code"))
    revision: int
    recorded_at: float
    spec_hash: str = Field(json_schema_extra=ui(format="code"))
    specs: dict[str, str] = Field(default_factory=dict)
    live: dict[str, str] = Field(default_factory=dict)
    history: list[SpecRevisionEntry] = Field(default_factory=list)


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
    """Downsampled metrics and versioned node specs returned by `inventory.query-metrics`."""

    model_config = ConfigDict(extra="forbid")

    window: MetricWindow
    generated_at: float
    bucket_seconds: float
    available_nodes: list[str] = Field(default_factory=list)
    available_metrics: list[str] = Field(default_factory=list)
    node_specs: list[NodeSpecsCard] = Field(default_factory=list)
    series: list[MetricSeries] = Field(default_factory=list)


@dataclass(frozen=True)
class LatestSample:
    """Most recent finite sample for one `(node_id, metric)` pair."""

    node_id: str
    metric: str
    ts: float
    value: float


def extract_static_prometheus_samples(
    observations: Iterable[tuple[str, float, Mapping[str, JsonValue]]],
    *,
    max_age_s: float = 600.0,
    now: float | None = None,
) -> list[LatestSample]:
    """Extract fresh static capacity gauges from live observations for Prometheus `/metrics` without bloating charts."""
    since = (time.time() if now is None else now) - max_age_s
    samples: list[LatestSample] = []
    for node_id, observed_at, metrics in observations:
        if isinstance(observed_at, bool) or not math.isfinite(observed_at) or observed_at < since:
            continue
        for key in sorted(STATIC_SPEC_METRICS):
            val = metrics.get(key)
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                continue
            numeric = float(val)
            if not math.isfinite(numeric):
                continue
            samples.append(LatestSample(node_id=node_id, metric=key, ts=float(observed_at), value=numeric))
    return samples


def merge_latest_samples(*groups: Iterable[LatestSample]) -> list[LatestSample]:
    """Merge sample lists keeping the newest timestamp per `(node_id, metric)`."""
    by_key: dict[tuple[str, str], LatestSample] = {}
    for group in groups:
        for sample in group:
            key = (sample.node_id, sample.metric)
            prev = by_key.get(key)
            if prev is None or sample.ts >= prev.ts:
                by_key[key] = sample
    return sorted(by_key.values(), key=lambda s: (s.metric, s.node_id))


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
        self._dirty_tx = False
        self._rollback_tasks: set[asyncio.Task[None]] = set()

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
            async with writer.execute("PRAGMA table_info(node_specs_history)") as cur:
                cols = {str(r["name"]) for r in await cur.fetchall()}
            if "canonical_json" not in cols:
                await writer.execute(
                    "ALTER TABLE node_specs_history ADD COLUMN canonical_json TEXT NOT NULL DEFAULT '{}'"
                )
            async with writer.execute("PRAGMA table_info(latest_static_gauges)") as gcur:
                gcols = {str(r["name"]) for r in await gcur.fetchall()}
            if "target_fp" not in gcols:
                await writer.execute("ALTER TABLE latest_static_gauges ADD COLUMN target_fp TEXT NOT NULL DEFAULT ''")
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

    async def _rollback_if_active(self) -> None:
        with contextlib.suppress(sqlite3.OperationalError):
            await self._writer.execute("ROLLBACK")

    async def _deferred_rollback(self) -> None:
        async with self._writing:
            if self._dirty_tx or self._writer.in_transaction:
                await self._rollback_if_active()
                self._dirty_tx = False

    def _schedule_deferred_rollback(self) -> None:
        task = asyncio.create_task(self._deferred_rollback())
        self._rollback_tasks.add(task)
        task.add_done_callback(self._rollback_tasks.discard)

    @contextlib.asynccontextmanager
    async def _write_transaction(self) -> AsyncIterator[None]:
        async with self._writing:
            if self._dirty_tx or self._writer.in_transaction:
                await self._rollback_if_active()
                self._dirty_tx = False
            began = False
            self._dirty_tx = True
            try:
                await self._writer.execute("BEGIN IMMEDIATE")
                began = True
                yield
                await self._writer.execute("COMMIT")
                self._dirty_tx = False
            except BaseException:
                if began:
                    await self._rollback_if_active()
                    self._dirty_tx = False
                else:
                    # `BEGIN IMMEDIATE` may still finish on aiosqlite's worker thread once a competing lock clears.
                    self._schedule_deferred_rollback()
                raise

    async def close(self) -> None:
        pending = list(self._rollback_tasks)
        for task in pending:
            with contextlib.suppress(BaseException):
                await task
        if self._dirty_tx or self._writer.in_transaction:
            with contextlib.suppress(BaseException):
                await self._rollback_if_active()
            self._dirty_tx = False
        try:
            await self._reader.close()
        finally:
            await self._writer.close()

    async def _record_batch_tx(self, samples: Sequence[tuple[str, str, float, float]]) -> int:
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
        await self._writer.executemany(
            "INSERT OR REPLACE INTO metric_samples (node_id, metric, ts, value) VALUES (?, ?, ?, ?)",
            clean,
        )
        return len(clean)

    async def record_batch(self, samples: Sequence[tuple[str, str, float, float]]) -> int:
        """Persist one tick's `(node_id, metric, ts, value)` rows in a single atomic transaction."""
        if not samples:
            return 0
        async with self._write_transaction():
            return await self._record_batch_tx(samples)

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
            async with self._write_transaction():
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
            total_deleted += deleted
            if deleted < chunk_size:
                break

        for _ in range(max_chunks):
            async with self._write_transaction():
                async with self._writer.execute("SELECT COUNT(*) FROM metric_samples") as cnt_cur:
                    row = await cnt_cur.fetchone()
                row_count = int(row[0]) if row is not None else 0
                excess = row_count - max_rows
                if excess <= 0:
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
            total_deleted += deleted
            if deleted < chunk_size:
                break
        async with self._write_transaction():
            await self._writer.execute("DELETE FROM latest_static_gauges WHERE ts < ?", (cutoff,))
        return total_deleted

    async def _sync_static_gauges_tx(
        self,
        samples: Sequence[LatestSample],
        *,
        topology_revision: int | None = None,
        keep_node_ids: set[str] | None = None,
        target_fingerprints: Mapping[str, str] | None = None,
        now: float | None = None,
        retention_s: float = DEFAULT_RETENTION_S,
    ) -> bool:
        cutoff = (time.time() if now is None else now) - max(60.0, retention_s)
        if topology_revision is not None:
            async with self._writer.execute("SELECT topology_revision FROM static_gauges_meta WHERE id = 1") as cur:
                row = await cur.fetchone()
            stored_rev = int(row["topology_revision"]) if row is not None else 0
            if topology_revision < stored_rev:
                return False
            await self._writer.execute(
                """
                INSERT INTO static_gauges_meta (id, topology_revision)
                VALUES (1, ?)
                ON CONFLICT(id) DO UPDATE
                SET topology_revision = MAX(topology_revision, excluded.topology_revision)
                """,
                (topology_revision,),
            )
        await self._writer.execute("DELETE FROM latest_static_gauges WHERE ts < ?", (cutoff,))
        if keep_node_ids is not None:
            if not keep_node_ids:
                await self._writer.execute("DELETE FROM latest_static_gauges")
            else:
                sorted_ids = sorted(keep_node_ids)
                placeholders = ", ".join("?" for _ in sorted_ids)
                await self._writer.execute(
                    f"DELETE FROM latest_static_gauges WHERE node_id NOT IN ({placeholders})",
                    sorted_ids,
                )
        if target_fingerprints:
            for nid, fp in target_fingerprints.items():
                await self._writer.execute(
                    "DELETE FROM latest_static_gauges WHERE node_id = ? AND target_fp != '' AND target_fp != ?",
                    (nid, fp),
                )
        clean: list[tuple[str, str, float, float, str]] = []
        for sample in samples:
            if sample.metric not in STATIC_SPEC_METRICS:
                continue
            if isinstance(sample.value, bool) or isinstance(sample.ts, bool):
                continue
            if not (math.isfinite(sample.ts) and math.isfinite(sample.value)):
                continue
            if keep_node_ids is not None and sample.node_id not in keep_node_ids:
                continue
            fp = target_fingerprints.get(sample.node_id, "") if target_fingerprints else ""
            clean.append((sample.node_id, sample.metric, float(sample.ts), float(sample.value), fp))
        if clean:
            await self._writer.executemany(
                """
                INSERT INTO latest_static_gauges (node_id, metric, ts, value, target_fp)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(node_id, metric) DO UPDATE
                SET ts = excluded.ts, value = excluded.value, target_fp = excluded.target_fp
                WHERE excluded.ts >= latest_static_gauges.ts
                """,
                clean,
            )
        return True

    async def commit_observation_batch(
        self,
        *,
        metric_rows: Sequence[tuple[str, str, float, float]],
        static_samples: Sequence[LatestSample],
        spec_snapshots: Sequence[SpecSnapshotInput],
        topology_revision: int | None = None,
        keep_node_ids: set[str] | None = None,
        target_fingerprints: Mapping[str, str] | None = None,
        now: float | None = None,
    ) -> bool:
        """Atomically gate static gauges, telemetry samples, and spec history on one `topology_revision` check.

        Returns `False` without writing any table if another runtime already committed a newer `topology_revision`.
        """
        async with self._write_transaction():
            accepted = await self._sync_static_gauges_tx(
                static_samples,
                topology_revision=topology_revision,
                keep_node_ids=keep_node_ids,
                target_fingerprints=target_fingerprints,
                now=now,
            )
            if not accepted:
                return False
            if metric_rows:
                await self._record_batch_tx(metric_rows)
            for item in spec_snapshots:
                await self._record_spec_snapshot_tx(
                    item.node_id,
                    item.display,
                    canonical_specs=item.canonical,
                    unavailable_fields=item.unavailable,
                    preserve_missing=item.preserve_missing,
                    recorded_at=item.recorded_at,
                )
        return True

    async def latest_static_gauges(
        self,
        *,
        max_age_s: float = 600.0,
        now: float | None = None,
    ) -> list[LatestSample]:
        """Return persisted static capacity gauges recorded within `max_age_s`."""
        since = (time.time() if now is None else now) - max_age_s
        sql = """
            SELECT node_id, metric, ts, value
            FROM latest_static_gauges
            WHERE ts >= ?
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

    async def record_spec_snapshot(
        self,
        node_id: str,
        specs: Mapping[str, str],
        *,
        canonical_specs: Mapping[str, str] | None = None,
        unavailable_fields: Iterable[str] = (),
        preserve_missing: bool = False,
        recorded_at: float | None = None,
    ) -> SpecRevisionEntry | None:
        """Record a new dated spec revision ONLY when canonical specs differ and observation time is monotonic."""
        async with self._write_transaction():
            return await self._record_spec_snapshot_tx(
                node_id,
                specs,
                canonical_specs=canonical_specs,
                unavailable_fields=unavailable_fields,
                preserve_missing=preserve_missing,
                recorded_at=recorded_at,
            )

    async def _record_spec_snapshot_tx(
        self,
        node_id: str,
        specs: Mapping[str, str],
        *,
        canonical_specs: Mapping[str, str] | None = None,
        unavailable_fields: Iterable[str] = (),
        preserve_missing: bool = False,
        recorded_at: float | None = None,
    ) -> SpecRevisionEntry | None:
        clean_display, clean_canonical = _clean_spec_maps(specs, canonical_specs)
        unavail_set = {k for k in unavailable_fields if METRIC_NAME_RE.fullmatch(k)}
        ts = time.time() if recorded_at is None else float(recorded_at)
        if not math.isfinite(ts):
            ts = time.time()

        async with self._writer.execute(
            """
            SELECT revision, spec_hash, recorded_at, specs_json, canonical_json
            FROM node_specs_history
            WHERE node_id = ?
            ORDER BY revision DESC
            LIMIT 1
            """,
            (node_id,),
        ) as cur:
            latest = await cur.fetchone()

        async with self._writer.execute(
            "SELECT last_observed_at FROM node_specs_watermarks WHERE node_id = ?",
            (node_id,),
        ) as wm_cur:
            wm_row = await wm_cur.fetchone()

        watermark: float | None = None
        if wm_row is not None:
            watermark = float(wm_row["last_observed_at"])
        if latest is not None:
            latest_ts = float(latest["recorded_at"])
            watermark = latest_ts if watermark is None else max(watermark, latest_ts)

        # Reject stale out-of-order probes so delayed scans never overwrite newer specs.
        if watermark is not None and ts < watermark:
            return None

        # Always advance the watermark monotonically — even for offline/spec-less observations.
        await self._writer.execute(
            """
            INSERT INTO node_specs_watermarks (node_id, last_observed_at)
            VALUES (?, ?)
            ON CONFLICT(node_id) DO UPDATE SET last_observed_at = MAX(last_observed_at, excluded.last_observed_at)
            """,
            (node_id, ts),
        )

        if not clean_display:
            return None

        prev_display: dict[str, str] = {}
        prev_canonical: dict[str, str] = {}
        raw_prev_canon_str = ""
        if latest is not None:
            raw_prev = json.loads(str(latest["specs_json"]))
            if isinstance(raw_prev, dict):
                prev_display = {str(k): str(v) for k, v in raw_prev.items()}
            raw_prev_canon_str = str(latest["canonical_json"] or "{}")
            raw_prev_canon = json.loads(raw_prev_canon_str)
            if isinstance(raw_prev_canon, dict) and raw_prev_canon:
                prev_canonical = {str(k): str(v) for k, v in raw_prev_canon.items()}
            else:
                prev_canonical = dict(prev_display)

            # Carry forward unavailable fields (even when a degraded fallback like core-count is present)
            # and preserve omitted fields on non-online observations.
            for key, prev_val in prev_display.items():
                if key in unavail_set or (preserve_missing and key not in clean_display):
                    clean_display[key] = prev_val
                    clean_canonical[key] = prev_canonical.get(key, prev_val)

        display_json = json.dumps(clean_display, sort_keys=True, separators=(",", ":"))
        canonical_json, spec_hash = _serialize_canonical_specs(clean_canonical)

        changes: list[SpecFieldChange] = []
        if latest is not None:
            if str(latest["spec_hash"]) == spec_hash and raw_prev_canon_str == canonical_json:
                return None
            changes = _diff_spec_maps(prev_display, prev_canonical, clean_display, clean_canonical)

            if not changes:
                # Backfill exact canonical baseline onto the existing latest revision without creating a false rev.
                if raw_prev_canon_str != canonical_json or str(latest["spec_hash"]) != spec_hash:
                    await self._writer.execute(
                        """
                        UPDATE node_specs_history
                        SET canonical_json = ?, spec_hash = ?
                        WHERE node_id = ? AND revision = ?
                        """,
                        (canonical_json, spec_hash, node_id, int(latest["revision"])),
                    )
                return None

        next_rev = 1 if latest is None else int(latest["revision"]) + 1
        changes_json = json.dumps(
            [c.model_dump(mode="json") for c in changes],
            separators=(",", ":"),
        )
        await self._writer.execute(
            """
            INSERT INTO node_specs_history (
                node_id, revision, spec_hash, recorded_at, specs_json, canonical_json, changes_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (node_id, next_rev, spec_hash, ts, display_json, canonical_json, changes_json),
        )

        return SpecRevisionEntry(
            revision=next_rev,
            recorded_at=round(ts, 3),
            spec_hash=spec_hash,
            specs=clean_display,
            changes=changes,
        )

    async def has_node_specs(self, node_id: str) -> bool:
        """Return True when `node_specs_history` already contains at least one revision for `node_id`."""
        async with (
            self._reading,
            self._reader.execute(
                "SELECT 1 FROM node_specs_history WHERE node_id = ? LIMIT 1",
                (node_id,),
            ) as cur,
        ):
            return await cur.fetchone() is not None

    async def reassign_misattributed_local_host_data(
        self,
        *,
        local_node_id: str,
        target_node_ids: Iterable[str] | None = None,
        excluded_node_ids: Iterable[str] = (),
        local_hostname: str | None = None,
        local_spec_hash: str | None = None,
        remote_driver_node_ids: Iterable[str] = (),
    ) -> int:
        """Reassign local-host specs, static gauges, and samples previously recorded under another `node_id`.

        Matching spec revisions are merged chronologically into `local_node_id` rather than dropped, so a mistaken
        config change can be reversed without losing hardware changelog history. When `target_node_ids` is set
        (config change), local-host gauges and samples for those nodes are also moved immediately. When omitted
        (startup reconciliation), scans other nodes in `node_specs_history` and moves only rows matching this
        machine's spec hash or non-generic hostname.
        """
        excluded = {local_node_id, *excluded_node_ids}
        remote_set = set(remote_driver_node_ids)
        norm_hostname = _normalize_spec_hostname(local_hostname)
        static_sorted = sorted(LOCAL_HOST_STATIC_METRICS)
        static_placeholders = ", ".join("?" for _ in static_sorted)
        dynamic_sorted = sorted(LOCAL_HOST_DYNAMIC_METRICS)
        dynamic_placeholders = ", ".join("?" for _ in dynamic_sorted)
        non_remote_dynamic_sorted = sorted(LOCAL_HOST_DYNAMIC_METRICS | {"up"})
        non_remote_dynamic_placeholders = ", ".join("?" for _ in non_remote_dynamic_sorted)

        moved_revs = 0
        async with self._write_transaction():
            async with self._writer.execute(
                """
                SELECT revision, spec_hash, recorded_at, specs_json, canonical_json
                FROM node_specs_history
                WHERE node_id = ?
                ORDER BY revision ASC
                """,
                (local_node_id,),
            ) as cur:
                dest_rows = [_parse_stored_spec_row(r) for r in await cur.fetchall()]

            local_hashes: set[str] = {local_spec_hash} if local_spec_hash else set()
            local_hashes.update(r.spec_hash for r in dest_rows)

            if target_node_ids is not None:
                candidates = sorted(nid for nid in set(target_node_ids) if nid not in excluded)
            else:
                if not local_hashes and norm_hostname is None:
                    return 0
                async with self._writer.execute(
                    "SELECT DISTINCT node_id FROM node_specs_history WHERE node_id != ?",
                    (local_node_id,),
                ) as cur:
                    candidates = sorted(str(r[0]) for r in await cur.fetchall() if str(r[0]) not in excluded)

            incoming_for_dest: list[_StoredSpecRow] = []
            for nid in candidates:
                async with self._writer.execute(
                    """
                    SELECT revision, spec_hash, recorded_at, specs_json, canonical_json
                    FROM node_specs_history
                    WHERE node_id = ?
                    ORDER BY revision ASC
                    """,
                    (nid,),
                ) as cur:
                    parsed_rows = [_parse_stored_spec_row(r) for r in await cur.fetchall()]

                surviving: list[_StoredSpecRow] = []
                matched: list[_StoredSpecRow] = []
                for row in parsed_rows:
                    row_host = _normalize_spec_hostname(row.display.get("hostname"))
                    if row.spec_hash in local_hashes or (norm_hostname is not None and row_host == norm_hostname):
                        matched.append(row)
                    else:
                        surviving.append(row)

                if matched:
                    moved_revs += len(matched)
                    incoming_for_dest.extend(matched)
                    await self._writer.execute("DELETE FROM node_specs_history WHERE node_id = ?", (nid,))
                    if not surviving:
                        await self._writer.execute("DELETE FROM node_specs_watermarks WHERE node_id = ?", (nid,))
                    else:
                        # Keep `node_specs_watermarks` monotonic when revisions survive so stale probes stay rejected.
                        rebuilt_src = _rebuild_spec_chain(nid, surviving)
                        await self._writer.executemany(
                            """
                            INSERT INTO node_specs_history (
                                node_id, revision, spec_hash, recorded_at, specs_json, canonical_json, changes_json
                            )
                            VALUES (?, ?, ?, ?, ?, ?, ?)
                            """,
                            rebuilt_src,
                        )

                if target_node_ids is not None or matched:
                    await self._writer.execute(
                        f"""
                        INSERT INTO latest_static_gauges (node_id, metric, ts, value, target_fp)
                        SELECT ?, metric, ts, value, ''
                        FROM latest_static_gauges
                        WHERE node_id = ? AND metric IN ({static_placeholders})
                        ON CONFLICT(node_id, metric) DO UPDATE
                        SET ts = excluded.ts, value = excluded.value, target_fp = excluded.target_fp
                        WHERE excluded.ts > latest_static_gauges.ts
                        """,
                        (local_node_id, nid, *static_sorted),
                    )
                    if nid in remote_set:
                        await self._writer.execute(
                            f"""
                            INSERT OR IGNORE INTO metric_samples (node_id, metric, ts, value)
                            SELECT ?, metric, ts, value
                            FROM metric_samples
                            WHERE node_id = ? AND metric IN ({dynamic_placeholders})
                            """,
                            (local_node_id, nid, *dynamic_sorted),
                        )
                        await self._writer.execute(
                            f"DELETE FROM latest_static_gauges WHERE node_id = ? AND metric IN ({static_placeholders})",
                            (nid, *static_sorted),
                        )
                        await self._writer.execute(
                            f"DELETE FROM metric_samples WHERE node_id = ? AND metric IN ({dynamic_placeholders})",
                            (nid, *dynamic_sorted),
                        )
                    else:
                        await self._writer.execute(
                            f"""
                            INSERT OR IGNORE INTO metric_samples (node_id, metric, ts, value)
                            SELECT ?, metric, ts, value
                            FROM metric_samples
                            WHERE node_id = ? AND metric IN ({non_remote_dynamic_placeholders})
                            """,
                            (local_node_id, nid, *non_remote_dynamic_sorted),
                        )
                        await self._writer.execute("DELETE FROM latest_static_gauges WHERE node_id = ?", (nid,))
                        await self._writer.execute("DELETE FROM metric_samples WHERE node_id = ?", (nid,))

            if incoming_for_dest:
                merged_sources: list[tuple[float, int, int, _StoredSpecRow]] = [
                    *((r.recorded_at, 0, r.orig_revision, r) for r in dest_rows),
                    *((r.recorded_at, 1, r.orig_revision, r) for r in incoming_for_dest),
                ]
                merged_sources.sort(key=lambda item: (item[0], item[1], item[2]))
                ordered_dest = [item[3] for item in merged_sources]
                rebuilt_dest = _rebuild_spec_chain(local_node_id, ordered_dest)
                await self._writer.execute("DELETE FROM node_specs_history WHERE node_id = ?", (local_node_id,))
                await self._writer.executemany(
                    """
                    INSERT INTO node_specs_history (
                        node_id, revision, spec_hash, recorded_at, specs_json, canonical_json, changes_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    rebuilt_dest,
                )
                max_dest_ts = max(r.recorded_at for r in ordered_dest)
                await self._writer.execute(
                    """
                    INSERT INTO node_specs_watermarks (node_id, last_observed_at)
                    VALUES (?, ?)
                    ON CONFLICT(node_id) DO UPDATE
                    SET last_observed_at = MAX(last_observed_at, excluded.last_observed_at)
                    """,
                    (local_node_id, max_dest_ts),
                )

        return moved_revs

    async def list_node_specs(
        self,
        *,
        node_id: str | None = None,
        history_limit: int = 25,
        live_by_node: Mapping[str, LiveSpecSnapshot | Mapping[str, str]] | None = None,
    ) -> list[NodeSpecsCard]:
        """Return each node's latest hardware/OS specs card plus newest-first dated revision history."""
        where_clause = "WHERE node_id = ?" if node_id is not None else ""
        params: list[object] = [node_id] if node_id is not None else []
        params.append(max(1, history_limit))
        sql = f"""
            SELECT node_id, revision, spec_hash, recorded_at, specs_json, canonical_json, changes_json
            FROM (
                SELECT node_id, revision, spec_hash, recorded_at, specs_json, canonical_json, changes_json,
                       ROW_NUMBER() OVER (PARTITION BY node_id ORDER BY revision DESC) AS rn
                FROM node_specs_history
                {where_clause}
            )
            WHERE rn <= ?
            ORDER BY node_id ASC, revision DESC
        """
        async with self._reading, self._reader.execute(sql, params) as cur:
            rows = await cur.fetchall()

        grouped: dict[str, list[SpecRevisionEntry]] = {}
        latest_canonical_by_node: dict[str, dict[str, str]] = {}
        latest_raw_ts_by_node: dict[str, float] = {}
        for row in rows:
            nid = str(row["node_id"])
            raw_specs = json.loads(str(row["specs_json"]))
            specs_dict = {str(k): str(v) for k, v in raw_specs.items()} if isinstance(raw_specs, dict) else {}
            if nid not in latest_canonical_by_node:
                raw_canon = json.loads(str(row["canonical_json"] or "{}"))
                latest_canonical_by_node[nid] = (
                    {str(k): str(v) for k, v in raw_canon.items()}
                    if isinstance(raw_canon, dict) and raw_canon
                    else dict(specs_dict)
                )
                latest_raw_ts_by_node[nid] = float(row["recorded_at"])
            raw_changes = json.loads(str(row["changes_json"]))
            changes = [
                SpecFieldChange.model_validate(item)
                for item in (raw_changes if isinstance(raw_changes, list) else [])
                if isinstance(item, dict)
            ]
            grouped.setdefault(nid, []).append(
                SpecRevisionEntry(
                    revision=int(row["revision"]),
                    recorded_at=round(float(row["recorded_at"]), 3),
                    spec_hash=str(row["spec_hash"]),
                    specs=specs_dict,
                    changes=changes,
                )
            )

        cards: list[NodeSpecsCard] = []
        for nid in sorted(grouped):
            history = grouped[nid]
            latest = history[0]
            live_map: dict[str, str] = {}
            if live_by_node and nid in live_by_node:
                raw_live = live_by_node[nid]
                if isinstance(raw_live, LiveSpecSnapshot):
                    latest_canon = latest_canonical_by_node.get(nid, {})
                    latest_raw_ts = latest_raw_ts_by_node.get(nid, latest.recorded_at)
                    specs_match = all(
                        latest_canon.get(k) == v for k, v in raw_live.canonical.items() if k not in raw_live.unavailable
                    )
                    if raw_live.observed_at >= latest_raw_ts - 1e-6 and specs_match:
                        live_map = dict(raw_live.values)
                else:
                    live_map = dict(raw_live)
            cards.append(
                NodeSpecsCard(
                    node_id=nid,
                    revision=latest.revision,
                    recorded_at=latest.recorded_at,
                    spec_hash=latest.spec_hash,
                    specs=latest.specs,
                    live=live_map,
                    history=history,
                )
            )
        return cards

    async def query_series(
        self,
        query: MetricsQueryInput,
        *,
        now: float | None = None,
        live_by_node: Mapping[str, LiveSpecSnapshot | Mapping[str, str]] | None = None,
    ) -> MetricsQueryResult:
        """Downsample recorded dynamic metrics over the requested window and include versioned node specs."""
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
        else:
            placeholders = ", ".join("?" for _ in STATIC_SPEC_METRICS)
            clauses.append(f"metric NOT IN ({placeholders})")
            params.extend(sorted(STATIC_SPEC_METRICS))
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
        static_placeholders = ", ".join("?" for _ in STATIC_SPEC_METRICS)
        static_sorted = sorted(STATIC_SPEC_METRICS)
        async with self._reading:
            async with self._reader.execute(
                f"""
                SELECT DISTINCT node_id FROM (
                    SELECT node_id FROM metric_samples
                    WHERE ts >= ? AND metric NOT IN ({static_placeholders})
                    UNION
                    SELECT node_id FROM node_specs_history
                )
                ORDER BY node_id ASC
                """,
                (since, *static_sorted),
            ) as cur:
                available_nodes = [str(r[0]) for r in await cur.fetchall()]
            async with self._reader.execute(
                f"""
                SELECT DISTINCT metric
                FROM metric_samples
                WHERE ts >= ? AND metric NOT IN ({static_placeholders})
                ORDER BY metric ASC
                """,
                (since, *static_sorted),
            ) as cur:
                available_metrics = [str(r[0]) for r in await cur.fetchall()]
            async with self._reader.execute(bucket_sql, (bucket_s, *params)) as cur:
                bucket_rows = await cur.fetchall()
            async with self._reader.execute(latest_sql, params) as cur:
                latest_map = {(str(r["node_id"]), str(r["metric"])): float(r["value"]) for r in await cur.fetchall()}

        node_specs = await self.list_node_specs(node_id=query.node_id, live_by_node=live_by_node)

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
            node_specs=node_specs,
            series=series_list,
        )
