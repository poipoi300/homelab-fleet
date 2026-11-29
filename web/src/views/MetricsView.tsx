import { History, RefreshCw, Search, Server } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type {
  MetricSeries,
  MetricsQueryResult,
  MetricWindow,
  NodeSpecsCard,
  SpecRevisionEntry,
} from "@/api/client";

const WINDOWS: { id: MetricWindow; label: string }[] = [
  { id: "15m", label: "15m" },
  { id: "1h", label: "1h" },
  { id: "6h", label: "6h" },
  { id: "24h", label: "24h" },
];

const AUTO_REFRESH_MS = 30_000;

const INTEGER_UNITS = new Set([
  "queries",
  "domains",
  "pools",
  "vms",
  "ports",
  "records",
  "routes",
  "drift",
  "cores",
  "RPM",
]);

export function formatMetricValue(value: number, unit: string): string {
  if (!Number.isFinite(value)) return "—";
  if (unit === "%") return `${value.toFixed(1)}%`;
  if (unit === "ms") return `${value < 10 ? value.toFixed(1) : Math.round(value)} ms`;
  if (unit === "W") return `${value.toFixed(1)} W`;
  if (unit === "°C") return `${value.toFixed(1)} °C`;
  if (unit === "status") return value >= 0.5 ? "online" : "down";
  if (unit === "load") return value.toFixed(2);
  if (unit === "bytes") {
    const abs = Math.abs(value);
    if (abs >= 1024 ** 3) return `${(value / 1024 ** 3).toFixed(1)} GiB`;
    if (abs >= 1024 ** 2) return `${(value / 1024 ** 2).toFixed(1)} MiB`;
    if (abs >= 1024) return `${(value / 1024).toFixed(1)} KiB`;
    return `${Math.round(value)} B`;
  }
  if (INTEGER_UNITS.has(unit)) {
    return unit === "RPM" ? `${Math.round(value)} RPM` : `${Math.round(value)}`;
  }
  const formatted = Number.isInteger(value) ? String(value) : value.toFixed(2);
  return unit ? `${formatted} ${unit}` : formatted;
}

function formatAxisTime(ts: number, window: MetricWindow): string {
  const date = new Date(ts * 1000);
  const hh = String(date.getHours()).padStart(2, "0");
  const mm = String(date.getMinutes()).padStart(2, "0");
  if (window === "24h") {
    const mon = String(date.getMonth() + 1).padStart(2, "0");
    const day = String(date.getDate()).padStart(2, "0");
    return `${mon}-${day} ${hh}:${mm}`;
  }
  return `${hh}:${mm}`;
}

export function formatSpecDate(ts: number): string {
  if (!Number.isFinite(ts) || ts <= 0) return "—";
  const date = new Date(ts * 1000);
  const yyyy = date.getFullYear();
  const mon = String(date.getMonth() + 1).padStart(2, "0");
  const day = String(date.getDate()).padStart(2, "0");
  const hh = String(date.getHours()).padStart(2, "0");
  const mm = String(date.getMinutes()).padStart(2, "0");
  return `${yyyy}-${mon}-${day} ${hh}:${mm}`;
}

const SPEC_FIELD_ORDER = [
  "os",
  "kernel",
  "hostname",
  "arch",
  "cpu",
  "gpu",
  "memory",
  "disk",
  "version",
  "zfs_pools",
  "vms",
  "switch_ports",
] as const;

const SPEC_FIELD_LABELS: Record<string, string> = {
  os: "OS",
  kernel: "Kernel",
  hostname: "Host",
  arch: "Arch",
  cpu: "CPU",
  gpu: "GPU",
  memory: "Memory",
  disk: "Disk",
  version: "Version",
  zfs_pools: "ZFS Pools",
  vms: "VMs",
  switch_ports: "Switch Ports",
  uptime: "Uptime",
  load: "Load (1m)",
};

const MONO_SPEC_FIELDS = new Set([
  "kernel",
  "hostname",
  "arch",
  "memory",
  "disk",
  "uptime",
  "load",
]);

function specFieldLabel(field: string): string {
  return (
    SPEC_FIELD_LABELS[field] ??
    field
      .replaceAll("_", " ")
      .replaceAll("-", " ")
      .replace(/\b\w/g, (ch) => ch.toUpperCase())
  );
}

function NodeSpecsPanel({ card }: { card: NodeSpecsCard }) {
  const [historyOpen, setHistoryOpen] = useState(false);
  const [selectedRev, setSelectedRev] = useState<number | null>(null);
  const historyToggleRef = useRef<HTMLButtonElement | null>(null);
  const latestRevBtnRef = useRef<HTMLButtonElement | null>(null);

  const fallbackEntry: SpecRevisionEntry = {
    revision: card.revision,
    recorded_at: card.recorded_at,
    spec_hash: card.spec_hash,
    specs: card.specs,
    changes: [],
  };
  const activeEntry =
    (selectedRev !== null
      ? card.history.find((item) => item.revision === selectedRev)
      : undefined) ??
    card.history[0] ??
    fallbackEntry;
  const isLatest = activeEntry.revision === card.revision;

  const orderedRows = useMemo(() => {
    const specs = activeEntry.specs;
    const rows: Array<{ key: string; label: string; value: string; mono: boolean }> = [];
    const seen = new Set<string>();
    for (const key of SPEC_FIELD_ORDER) {
      let val = specs[key];
      if (isLatest && key === "memory" && card.live.memory_used) {
        val = card.live.memory_used;
      } else if (isLatest && key === "disk" && card.live.disk_used) {
        val = card.live.disk_used;
      }
      if (!val) continue;
      seen.add(key);
      rows.push({
        key,
        label: specFieldLabel(key),
        value: val,
        mono: MONO_SPEC_FIELDS.has(key),
      });
    }
    for (const key of Object.keys(specs).sort()) {
      if (seen.has(key)) continue;
      const val = specs[key];
      if (!val) continue;
      rows.push({
        key,
        label: specFieldLabel(key),
        value: val,
        mono: MONO_SPEC_FIELDS.has(key),
      });
    }
    if (isLatest && card.live.uptime) {
      rows.push({ key: "uptime", label: "Uptime", value: card.live.uptime, mono: true });
    }
    if (isLatest && card.live.load) {
      rows.push({ key: "load", label: "Load (1m)", value: card.live.load, mono: true });
    }
    return rows;
  }, [
    activeEntry.specs,
    card.live.disk_used,
    card.live.load,
    card.live.memory_used,
    card.live.uptime,
    isLatest,
  ]);

  const title = activeEntry.specs.hostname ?? card.node_id;
  const revBadgeClass = isLatest
    ? "figures rounded-full border border-[var(--fleet-info-border)] bg-[var(--fleet-info-bg)] px-2 py-0.5 font-mono text-[11px] font-medium text-[var(--fleet-info-text)]"
    : "figures rounded-full border border-[var(--fleet-warn-border)] bg-[var(--fleet-warn-bg)] px-2 py-0.5 font-mono text-[11px] font-medium text-[var(--fleet-warn-text)]";

  return (
    <article
      aria-label={`Hardware specs for ${card.node_id}`}
      className="flex min-w-0 flex-col gap-3 overflow-hidden rounded-xl border border-[var(--fleet-border)] bg-[var(--fleet-surface)] p-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex min-w-0 items-center gap-2.5">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] text-[var(--fleet-muted)]">
            <Server aria-hidden className="h-4 w-4" />
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="truncate text-sm font-semibold text-[var(--fleet-text)]">{title}</h2>
              {title !== card.node_id ? (
                <code className="rounded border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--fleet-muted)]">
                  {card.node_id}
                </code>
              ) : null}
              <span className={revBadgeClass}>v{activeEntry.revision}</span>
            </div>
            <p className="figures mt-0.5 flex flex-wrap items-center gap-2 text-xs text-[var(--fleet-muted)]">
              <span>Recorded {formatSpecDate(activeEntry.recorded_at)}</span>
              <span aria-hidden>·</span>
              <code className="font-mono text-[11px]" title={activeEntry.spec_hash}>
                {activeEntry.spec_hash.slice(0, 8)}
              </code>
            </p>
          </div>
        </div>

        <button
          ref={historyToggleRef}
          type="button"
          aria-expanded={historyOpen}
          onClick={() => setHistoryOpen((open) => !open)}
          className={
            historyOpen
              ? "inline-flex items-center gap-1.5 rounded-md border border-[var(--fleet-accent)] bg-[var(--fleet-surface-subtle)] px-2.5 py-1.5 text-xs font-medium text-[var(--fleet-text)] transition-colors duration-150"
              : "inline-flex items-center gap-1.5 rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2.5 py-1.5 text-xs font-medium text-[var(--fleet-text)] transition-colors duration-150 hover:border-slate-400 dark:hover:border-zinc-500"
          }
        >
          <History aria-hidden className="h-3.5 w-3.5 text-[var(--fleet-muted)]" />
          <span className="figures">History ({card.history.length})</span>
        </button>
      </div>

      {!isLatest ? (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-[var(--fleet-warn-border)] bg-[var(--fleet-warn-bg)] px-3 py-2 text-xs text-[var(--fleet-warn-text)]"
        >
          <span>
            Viewing historical snapshot{" "}
            <strong className="figures font-mono">v{activeEntry.revision}</strong> recorded{" "}
            <span className="figures font-mono">{formatSpecDate(activeEntry.recorded_at)}</span>.
          </span>
          <button
            type="button"
            onClick={() => {
              setSelectedRev(null);
              const target = historyOpen ? latestRevBtnRef.current : historyToggleRef.current;
              target?.focus();
            }}
            className="rounded border border-[var(--fleet-warn-border)] bg-[var(--fleet-surface)] px-2 py-0.5 text-xs font-medium text-[var(--fleet-text)] hover:border-slate-400 dark:hover:border-zinc-500"
          >
            Return to latest (v{card.revision})
          </button>
        </div>
      ) : null}

      <dl className="m-0 grid min-w-0 grid-cols-1 gap-x-6 gap-y-2 rounded-lg border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] p-3 sm:grid-cols-2">
        {orderedRows.map((row) => (
          <div key={row.key} className="flex min-w-0 items-baseline gap-3 text-xs">
            <dt className="w-20 shrink-0 font-medium text-[var(--fleet-muted)] sm:w-24">
              {row.label}
            </dt>
            <dd
              className={
                row.mono
                  ? "figures m-0 min-w-0 max-w-full font-mono text-[var(--fleet-text)] [overflow-wrap:anywhere]"
                  : "m-0 min-w-0 max-w-full text-[var(--fleet-text)] [overflow-wrap:anywhere]"
              }
            >
              {row.value}
            </dd>
          </div>
        ))}
      </dl>

      {historyOpen ? (
        <div className="flex min-w-0 flex-col gap-2 border-t border-[var(--fleet-border)] pt-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-xs font-semibold text-[var(--fleet-text)]">Revision History</h3>
            <span className="text-[11px] text-[var(--fleet-muted)]">
              New revision recorded only when hardware or OS specs change.
            </span>
          </div>
          <ol className="m-0 flex min-w-0 list-none flex-col gap-2 p-0">
            {card.history.map((entry) => {
              const selected = entry.revision === activeEntry.revision;
              const entryIsLatest = entry.revision === card.revision;
              return (
                <li key={entry.revision} className="min-w-0">
                  <button
                    ref={entryIsLatest ? latestRevBtnRef : undefined}
                    type="button"
                    aria-pressed={selected}
                    onClick={() => setSelectedRev(entryIsLatest ? null : entry.revision)}
                    className={
                      selected
                        ? "flex w-full min-w-0 flex-col gap-1.5 overflow-hidden rounded-lg border border-[var(--fleet-accent)] bg-[var(--fleet-surface-subtle)] p-2.5 text-left transition-colors"
                        : "flex w-full min-w-0 flex-col gap-1.5 overflow-hidden rounded-lg border border-[var(--fleet-border)] bg-[var(--fleet-surface)] p-2.5 text-left transition-colors hover:border-slate-400 dark:hover:border-zinc-600"
                    }
                  >
                    <div className="flex w-full min-w-0 flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="figures font-mono text-xs font-semibold text-[var(--fleet-text)]">
                          v{entry.revision}
                        </span>
                        {entryIsLatest ? (
                          <span className="rounded-full border border-[var(--fleet-good-border)] bg-[var(--fleet-good-bg)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--fleet-good-text)]">
                            latest
                          </span>
                        ) : null}
                      </div>
                      <div className="figures flex items-center gap-2 font-mono text-[11px] text-[var(--fleet-muted)]">
                        <span>{formatSpecDate(entry.recorded_at)}</span>
                        <span>{entry.spec_hash.slice(0, 8)}</span>
                      </div>
                    </div>

                    {entry.changes.length === 0 ? (
                      <p className="m-0 text-xs text-[var(--fleet-muted)]">
                        {entry.revision === 1 ? "Initial hardware baseline" : "Snapshot recorded"}
                      </p>
                    ) : (
                      <ul className="m-0 flex w-full min-w-0 list-none flex-col gap-1 p-0 text-xs">
                        {entry.changes.map((chg) => (
                          <li
                            key={chg.field}
                            className="flex min-w-0 max-w-full flex-wrap items-baseline gap-x-1.5 gap-y-0.5"
                          >
                            <span className="shrink-0 font-medium text-[var(--fleet-muted)]">
                              {specFieldLabel(chg.field)}:
                            </span>
                            {chg.before !== null && chg.after !== null ? (
                              <>
                                <span className="min-w-0 max-w-full font-mono text-[var(--fleet-muted)] line-through [overflow-wrap:anywhere]">
                                  {chg.before}
                                </span>
                                <span aria-hidden className="shrink-0 text-[var(--fleet-muted)]">
                                  →
                                </span>
                                <span className="min-w-0 max-w-full font-mono text-[var(--fleet-text)] [overflow-wrap:anywhere]">
                                  {chg.after}
                                </span>
                              </>
                            ) : chg.after !== null ? (
                              <span className="min-w-0 max-w-full font-mono text-[var(--fleet-good-text)] [overflow-wrap:anywhere]">
                                + {chg.after}
                              </span>
                            ) : (
                              <span className="min-w-0 max-w-full font-mono text-[var(--fleet-bad-text)] [overflow-wrap:anywhere]">
                                - {chg.before ?? ""}
                              </span>
                            )}
                          </li>
                        ))}
                      </ul>
                    )}
                  </button>
                </li>
              );
            })}
          </ol>
        </div>
      ) : null}
    </article>
  );
}

export function computeDomain(series: MetricSeries): [number, number] {
  const values = series.points.map((pt) => pt.value);
  const rawMin = values.length > 0 ? Math.min(...values) : 0;
  const rawMax = values.length > 0 ? Math.max(...values) : 1;
  if (series.unit === "%" && rawMin >= 0 && rawMax <= 100) {
    return [0, 100];
  }
  if (series.unit === "status") {
    return [0, 1];
  }
  if (rawMin === rawMax) {
    const pad = Math.max(Math.abs(rawMax) * 0.15, 1);
    const lower = rawMin >= 0 ? Math.max(0, rawMin - pad) : rawMin - pad;
    return [lower, rawMax + pad];
  }
  const span = rawMax - rawMin;
  const pad = span * 0.1;
  const lower = rawMin >= 0 ? Math.max(0, rawMin - pad) : rawMin - pad;
  return [lower, rawMax + pad];
}

interface PlottedPoint {
  x: number;
  y: number;
  pt: MetricSeries["points"][number];
}

function computeGapThreshold(
  coords: PlottedPoint[],
  bucketSeconds: number,
  floorSeconds: number,
): number {
  let cadenceFloor = 0;
  if (coords.length >= 3) {
    const deltas: number[] = [];
    for (let i = 1; i < coords.length; i += 1) {
      const prev = coords[i - 1];
      const cur = coords[i];
      if (prev && cur) {
        const dt = cur.pt.ts - prev.pt.ts;
        if (dt > 0) deltas.push(dt);
      }
    }
    if (deltas.length > 0) {
      deltas.sort((a, b) => a - b);
      const mid = Math.floor(deltas.length / 2);
      const median =
        deltas.length % 2 === 1
          ? (deltas[mid] ?? 0)
          : ((deltas[mid - 1] ?? 0) + (deltas[mid] ?? 0)) / 2;
      cadenceFloor = median * 2.5;
    }
  }
  return Math.max(cadenceFloor, bucketSeconds * 2.5, floorSeconds);
}

function splitGapSegments(coords: PlottedPoint[], gapThresholdS: number): PlottedPoint[][] {
  if (coords.length === 0) return [];
  const segments: PlottedPoint[][] = [];
  let current: PlottedPoint[] = [];
  for (const item of coords) {
    const prev = current[current.length - 1];
    if (prev && item.pt.ts - prev.pt.ts > gapThresholdS) {
      segments.push(current);
      current = [item];
    } else {
      current.push(item);
    }
  }
  if (current.length > 0) segments.push(current);
  return segments;
}

export function MetricSparkline({
  series,
  bucketSeconds = 60,
}: {
  series: MetricSeries;
  bucketSeconds?: number;
}) {
  const width = 88;
  const height = 22;
  const padY = 3;
  const [yMin, yMax] = computeDomain(series);
  const ySpan = yMax - yMin || 1;
  const pts = series.points;
  const minTs = pts[0]?.ts ?? 0;
  const maxTs = pts[pts.length - 1]?.ts ?? minTs;
  const tsSpan = maxTs - minTs;
  const coords: PlottedPoint[] = pts.map((pt, idx) => {
    const fracX =
      pts.length === 1 ? 0.5 : tsSpan > 0 ? (pt.ts - minTs) / tsSpan : idx / (pts.length - 1);
    const x = fracX * width;
    const y = padY + (1 - (pt.value - yMin) / ySpan) * (height - padY * 2);
    return { x, y, pt };
  });
  const segments = splitGapSegments(coords, computeGapThreshold(coords, bucketSeconds, 180));
  const lastCoord = coords[coords.length - 1];

  return (
    <div
      className="flex items-center justify-between gap-2 rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2.5 py-1.5 text-xs"
      title={`${series.label}: ${formatMetricValue(series.last, series.unit)}`}
    >
      <div className="min-w-0 truncate text-[var(--fleet-muted)]">
        <span>{series.label}</span>
        <span className="figures ml-1.5 font-mono font-medium text-[var(--fleet-text)]">
          {formatMetricValue(series.last, series.unit)}
        </span>
      </div>
      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="h-5 w-20 shrink-0 overflow-visible"
        aria-hidden="true"
      >
        {coords.length === 1 && lastCoord ? (
          <>
            <line
              x1={0}
              y1={lastCoord.y}
              x2={width}
              y2={lastCoord.y}
              stroke="var(--fleet-accent)"
              strokeWidth="1.25"
              strokeDasharray="2 2"
              opacity="0.6"
            />
            <circle cx={lastCoord.x} cy={lastCoord.y} r="2.2" fill="var(--fleet-accent)" />
          </>
        ) : (
          segments.map((seg) =>
            seg.length === 1 && seg[0] ? (
              <circle
                key={seg[0].pt.ts}
                cx={seg[0].x}
                cy={seg[0].y}
                r="2"
                fill="var(--fleet-accent)"
              />
            ) : (
              <polyline
                key={seg[0]?.pt.ts ?? 0}
                points={seg.map((c) => `${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(" ")}
                fill="none"
                stroke="var(--fleet-accent)"
                strokeWidth="1.5"
                strokeLinejoin="round"
                strokeLinecap="round"
              />
            ),
          )
        )}
      </svg>
    </div>
  );
}

function MetricPanel({
  series,
  window,
  bucketSeconds,
}: {
  series: MetricSeries;
  window: MetricWindow;
  bucketSeconds: number;
}) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const width = 420;
  const height = 148;
  const padLeft = 56;
  const padRight = 12;
  const padTop = 12;
  const padBottom = 24;
  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;

  const [yMin, yMax] = computeDomain(series);
  const ySpan = yMax - yMin || 1;
  const pts = series.points;
  const minTs = pts[0]?.ts ?? 0;
  const maxTs = pts[pts.length - 1]?.ts ?? minTs;
  const tsSpan = maxTs - minTs;

  const coords: PlottedPoint[] = pts.map((pt, idx) => {
    const fracX =
      pts.length === 1 ? 0.5 : tsSpan > 0 ? (pt.ts - minTs) / tsSpan : idx / (pts.length - 1);
    const x = padLeft + fracX * plotW;
    const y = padTop + (1 - (pt.value - yMin) / ySpan) * plotH;
    return { x, y, pt };
  });

  const baselineY = padTop + plotH;
  const gapThresholdS = computeGapThreshold(coords, bucketSeconds, 90);
  const segments = splitGapSegments(coords, gapThresholdS);

  const gridFracs = series.unit === "status" ? [0, 1] : [0, 1 / 3, 2 / 3, 1];
  const gridTicks = gridFracs.map((frac) => {
    const val = yMax - frac * ySpan;
    const y = padTop + frac * plotH;
    return { val, y };
  });

  const activePoint =
    hoverIdx !== null && hoverIdx >= 0 && hoverIdx < coords.length ? coords[hoverIdx] : null;
  const shownIdx = hoverIdx !== null && hoverIdx < coords.length ? hoverIdx : coords.length - 1;
  const shownPoint = shownIdx >= 0 ? coords[shownIdx] : null;
  const midTs = minTs + tsSpan / 2;

  const selectNearestToClientX = (clientX: number, rect: DOMRect) => {
    if (coords.length === 0) return;
    if (rect.width <= 0) {
      setHoverIdx(coords.length - 1);
      return;
    }
    const rel = Math.max(0, Math.min(1, (clientX - rect.left) / rect.width));
    const targetX = padLeft + rel * plotW;
    let bestIdx = 0;
    let bestDist = Number.POSITIVE_INFINITY;
    for (let i = 0; i < coords.length; i += 1) {
      const candidate = coords[i];
      if (!candidate) continue;
      const dist = Math.abs(candidate.x - targetX);
      if (dist < bestDist) {
        bestDist = dist;
        bestIdx = i;
      }
    }
    setHoverIdx(bestIdx);
  };

  return (
    <article className="flex flex-col gap-3 rounded-xl border border-[var(--fleet-border)] bg-[var(--fleet-surface)] p-4">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="truncate text-sm font-semibold text-[var(--fleet-text)]">
              {series.label}
            </h2>
            <code className="rounded border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--fleet-muted)]">
              {series.node_id}
            </code>
            <span className="rounded-full border border-[var(--fleet-border)] px-2 py-0.5 text-[11px] text-[var(--fleet-muted)]">
              {series.kind}
            </span>
          </div>
          <p className="mt-0.5 font-mono text-xs text-[var(--fleet-muted)]">{series.metric}</p>
        </div>
        <div className="text-right">
          <div className="figures font-mono text-base font-semibold text-[var(--fleet-text)]">
            {activePoint
              ? formatMetricValue(activePoint.pt.value, series.unit)
              : formatMetricValue(series.last, series.unit)}
          </div>
          <div className="figures text-[11px] text-[var(--fleet-muted)]">
            {activePoint ? `@ ${formatAxisTime(activePoint.pt.ts, window)}` : "latest"}
          </div>
        </div>
      </div>

      <figure aria-label={`${series.label} on ${series.node_id}`} className="m-0">
        <svg viewBox={`0 0 ${width} ${height}`} className="h-36 w-full select-none">
          <title>
            {series.label} on {series.node_id}
          </title>
          {gridTicks.map((tick) => (
            <g key={tick.y.toFixed(2)}>
              <line
                x1={padLeft}
                y1={tick.y}
                x2={width - padRight}
                y2={tick.y}
                stroke="var(--fleet-border)"
                strokeDasharray="3 3"
                strokeWidth="1"
              />
              <text
                x={padLeft - 6}
                y={tick.y + 3}
                textAnchor="end"
                fill="var(--fleet-muted)"
                className="figures font-mono text-[10px]"
              >
                {formatMetricValue(tick.val, series.unit)}
              </text>
            </g>
          ))}

          {coords.length === 1 && coords[0] ? (
            <>
              <line
                x1={padLeft}
                y1={coords[0].y}
                x2={width - padRight}
                y2={coords[0].y}
                stroke="var(--fleet-accent)"
                strokeWidth="1.5"
                strokeDasharray="4 4"
                opacity="0.7"
              />
              <circle cx={coords[0].x} cy={coords[0].y} r="4" fill="var(--fleet-accent)" />
            </>
          ) : (
            segments.map((seg) => {
              const firstSeg = seg[0];
              const lastSeg = seg[seg.length - 1];
              if (!firstSeg || !lastSeg) return null;
              if (seg.length === 1) {
                return (
                  <circle
                    key={`pt-${firstSeg.pt.ts}`}
                    cx={firstSeg.x}
                    cy={firstSeg.y}
                    r="3.5"
                    fill="var(--fleet-accent)"
                  />
                );
              }
              const segPoly = seg.map((c) => `${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(" ");
              const segArea = `${firstSeg.x.toFixed(1)},${baselineY.toFixed(1)} ${segPoly} ${lastSeg.x.toFixed(1)},${baselineY.toFixed(1)}`;
              return (
                <g key={`seg-${firstSeg.pt.ts}`}>
                  <polygon points={segArea} fill="var(--fleet-accent)" fillOpacity="0.12" />
                  <polyline
                    points={segPoly}
                    fill="none"
                    stroke="var(--fleet-accent)"
                    strokeWidth="2"
                    strokeLinejoin="round"
                    strokeLinecap="round"
                  />
                </g>
              );
            })
          )}

          {activePoint ? (
            <g>
              <line
                x1={activePoint.x}
                y1={padTop}
                x2={activePoint.x}
                y2={baselineY}
                stroke="var(--fleet-muted)"
                strokeDasharray="2 2"
                strokeWidth="1"
              />
              <circle
                cx={activePoint.x}
                cy={activePoint.y}
                r="4"
                fill="var(--fleet-accent)"
                stroke="var(--fleet-surface)"
                strokeWidth="2"
              />
            </g>
          ) : null}

          {pts.length > 0 ? (
            <text
              x={padLeft}
              y={height - 6}
              textAnchor="start"
              fill="var(--fleet-muted)"
              className="figures font-mono text-[10px]"
            >
              {formatAxisTime(minTs, window)}
            </text>
          ) : null}
          {tsSpan > 0 && pts.length > 2 ? (
            <text
              x={padLeft + plotW / 2}
              y={height - 6}
              textAnchor="middle"
              fill="var(--fleet-muted)"
              className="figures font-mono text-[10px]"
            >
              {formatAxisTime(midTs, window)}
            </text>
          ) : null}
          {tsSpan > 0 && pts.length > 1 ? (
            <text
              x={width - padRight}
              y={height - 6}
              textAnchor="end"
              fill="var(--fleet-muted)"
              className="figures font-mono text-[10px]"
            >
              {formatAxisTime(maxTs, window)}
            </text>
          ) : null}

          {coords.length > 0 ? (
            <rect
              x={padLeft}
              y={padTop}
              width={plotW}
              height={plotH}
              fill="transparent"
              role="slider"
              tabIndex={0}
              aria-label={`Inspect ${series.label} samples on ${series.node_id}`}
              aria-valuemin={0}
              aria-valuemax={Math.max(0, coords.length - 1)}
              aria-valuenow={shownIdx}
              aria-valuetext={
                shownPoint
                  ? `${formatMetricValue(shownPoint.pt.value, series.unit)} at ${formatAxisTime(shownPoint.pt.ts, window)}`
                  : undefined
              }
              data-testid={`chart-overlay-${series.node_id}-${series.metric}`}
              style={{ touchAction: "pan-y" }}
              onPointerDown={(event) =>
                selectNearestToClientX(event.clientX, event.currentTarget.getBoundingClientRect())
              }
              onPointerMove={(event) =>
                selectNearestToClientX(event.clientX, event.currentTarget.getBoundingClientRect())
              }
              onPointerLeave={(event) => {
                if (event.pointerType === "mouse") setHoverIdx(null);
              }}
              onBlur={() => setHoverIdx(null)}
              onKeyDown={(event) => {
                const fallback = coords.length - 1;
                if (event.key === "ArrowLeft") {
                  event.preventDefault();
                  setHoverIdx((cur) => Math.max(0, (cur ?? fallback) - 1));
                } else if (event.key === "ArrowRight") {
                  event.preventDefault();
                  setHoverIdx((cur) => Math.min(coords.length - 1, (cur ?? fallback) + 1));
                } else if (event.key === "Home") {
                  event.preventDefault();
                  setHoverIdx(0);
                } else if (event.key === "End") {
                  event.preventDefault();
                  setHoverIdx(coords.length - 1);
                }
              }}
            />
          ) : null}
        </svg>
      </figure>

      <div className="figures flex flex-wrap items-center justify-between gap-2 border-t border-[var(--fleet-border)] pt-2 font-mono text-xs text-[var(--fleet-muted)]">
        <div className="flex flex-wrap items-center gap-3">
          <span>
            Last{" "}
            <strong className="text-[var(--fleet-text)]">
              {formatMetricValue(series.last, series.unit)}
            </strong>
          </span>
          <span>
            Avg{" "}
            <strong className="text-[var(--fleet-text)]">
              {formatMetricValue(series.avg, series.unit)}
            </strong>
          </span>
          <span>
            Min{" "}
            <strong className="text-[var(--fleet-text)]">
              {formatMetricValue(series.min, series.unit)}
            </strong>
          </span>
          <span>
            Max{" "}
            <strong className="text-[var(--fleet-text)]">
              {formatMetricValue(series.max, series.unit)}
            </strong>
          </span>
        </div>
        <span>{series.sample_count} samples</span>
      </div>
    </article>
  );
}

export function MetricsView({
  onQueryMetrics,
  initialData = null,
}: {
  onQueryMetrics?: (params: {
    window: MetricWindow;
    node_id?: string;
    metric?: string;
    max_points?: number;
  }) => Promise<MetricsQueryResult>;
  initialData?: MetricsQueryResult | null;
}) {
  const [window, setWindow] = useState<MetricWindow>(initialData?.window ?? "1h");
  const [selectedNode, setSelectedNode] = useState<string>("all");
  const [query, setQuery] = useState<string>("");
  const [data, setData] = useState<MetricsQueryResult | null>(initialData);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [staleSince, setStaleSince] = useState<number | null>(null);
  const requestSeqRef = useRef(0);

  const loadMetrics = useCallback(
    async (nextWindow: MetricWindow, nextNode: string, { background = false } = {}) => {
      if (!onQueryMetrics) return;
      const seq = ++requestSeqRef.current;
      if (!background) {
        setLoading(true);
        setError(null);
      }
      try {
        const res = await onQueryMetrics({
          window: nextWindow,
          ...(nextNode !== "all" ? { node_id: nextNode } : {}),
          max_points: 120,
        });
        if (seq === requestSeqRef.current) {
          setData(res);
          setError(null);
          setStaleSince(null);
        }
      } catch (err: unknown) {
        if (seq === requestSeqRef.current) {
          if (background) {
            setStaleSince((prev) => prev ?? Date.now() / 1000);
          } else {
            setError(String(err));
          }
        }
      } finally {
        if (seq === requestSeqRef.current) {
          setLoading(false);
        }
      }
    },
    [onQueryMetrics],
  );

  useEffect(() => {
    if (!onQueryMetrics) return;
    if (!initialData || window !== initialData.window || selectedNode !== "all") {
      void loadMetrics(window, selectedNode);
    }
    const timer = setInterval(() => {
      if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
      void loadMetrics(window, selectedNode, { background: true });
    }, AUTO_REFRESH_MS);
    return () => clearInterval(timer);
  }, [initialData, loadMetrics, onQueryMetrics, selectedNode, window]);

  const availableNodes = data?.available_nodes ?? [];
  const missingSelectedNode = selectedNode !== "all" && !availableNodes.includes(selectedNode);

  const filteredSpecs = useMemo(() => {
    const items = data?.node_specs ?? [];
    const needle = query.trim().toLowerCase();
    return items.filter((card) => {
      if (selectedNode !== "all" && card.node_id !== selectedNode) return false;
      if (!needle) return true;
      if (card.node_id.toLowerCase().includes(needle)) return true;
      for (const [k, v] of Object.entries(card.specs)) {
        if (
          k.toLowerCase().includes(needle) ||
          specFieldLabel(k).toLowerCase().includes(needle) ||
          v.toLowerCase().includes(needle)
        ) {
          return true;
        }
      }
      for (const [k, v] of Object.entries(card.live)) {
        if (k.toLowerCase().includes(needle) || v.toLowerCase().includes(needle)) {
          return true;
        }
      }
      for (const entry of card.history) {
        for (const chg of entry.changes) {
          if (
            chg.field.toLowerCase().includes(needle) ||
            (chg.before?.toLowerCase().includes(needle) ?? false) ||
            (chg.after?.toLowerCase().includes(needle) ?? false)
          ) {
            return true;
          }
        }
      }
      return false;
    });
  }, [data, query, selectedNode]);

  const filteredSeries = useMemo(() => {
    const items = data?.series ?? [];
    const needle = query.trim().toLowerCase();
    return items.filter((series) => {
      if (selectedNode !== "all" && series.node_id !== selectedNode) return false;
      if (!needle) return true;
      return (
        series.label.toLowerCase().includes(needle) ||
        series.metric.toLowerCase().includes(needle) ||
        series.node_id.toLowerCase().includes(needle)
      );
    });
  }, [data, query, selectedNode]);

  return (
    <section className="mx-auto flex w-full max-w-6xl flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-[var(--fleet-text)]">Metrics</h1>
          <p className="text-sm text-[var(--fleet-muted)]">
            Versioned hardware specs and live SQLite telemetry sampled into{" "}
            <code className="font-mono text-xs text-[var(--fleet-text)]">metrics.sqlite</code> and
            exported at{" "}
            <code className="font-mono text-xs text-[var(--fleet-text)]">GET /metrics</code>.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <fieldset
            aria-label="Time window"
            className="m-0 flex items-center gap-1 rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface)] p-0.5"
          >
            {WINDOWS.map((item) => {
              const active = window === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setWindow(item.id)}
                  className={
                    active
                      ? "rounded bg-slate-900 px-2.5 py-1 font-mono text-xs font-medium text-white dark:bg-zinc-800 dark:text-zinc-50"
                      : "rounded px-2.5 py-1 font-mono text-xs text-[var(--fleet-muted)] hover:text-[var(--fleet-text)]"
                  }
                >
                  {item.label}
                </button>
              );
            })}
          </fieldset>

          <select
            aria-label="Filter metrics by node"
            value={selectedNode}
            onChange={(event) => setSelectedNode(event.target.value)}
            className="rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface)] px-2.5 py-1.5 text-xs text-[var(--fleet-text)]"
          >
            <option value="all">All nodes</option>
            {missingSelectedNode ? (
              <option value={selectedNode}>
                {selectedNode} (no samples in {window})
              </option>
            ) : null}
            {availableNodes.map((nodeId) => (
              <option key={nodeId} value={nodeId}>
                {nodeId}
              </option>
            ))}
          </select>

          <label className="relative flex items-center">
            <Search
              aria-hidden
              className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-[var(--fleet-muted)]"
            />
            <input
              type="search"
              aria-label="Filter metrics"
              placeholder="Filter metrics..."
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              className="w-44 rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface)] py-1.5 pr-2.5 pl-8 text-xs text-[var(--fleet-text)] placeholder:text-[var(--fleet-muted)]"
            />
          </label>

          {onQueryMetrics ? (
            <button
              type="button"
              disabled={loading}
              onClick={() => void loadMetrics(window, selectedNode)}
              className="inline-flex items-center gap-1.5 rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface)] px-3 py-1.5 text-xs font-medium text-[var(--fleet-text)] transition-colors duration-150 hover:border-slate-400 disabled:cursor-not-allowed disabled:opacity-50 dark:hover:border-zinc-600"
            >
              <RefreshCw
                aria-hidden
                className={loading ? "h-3.5 w-3.5 animate-spin" : "h-3.5 w-3.5"}
              />
              <span>{loading ? "Loading..." : "Refresh"}</span>
            </button>
          ) : null}
        </div>
      </div>

      {error ? (
        <div
          role="alert"
          className="rounded-md border border-[var(--fleet-bad-border)] bg-[var(--fleet-bad-bg)] px-3 py-2 text-xs text-[var(--fleet-bad-text)]"
        >
          {error}
        </div>
      ) : staleSince !== null ? (
        <div
          role="status"
          className="rounded-md border border-[var(--fleet-warn-border)] bg-[var(--fleet-warn-bg)] px-3 py-2 text-xs text-[var(--fleet-warn-text)]"
        >
          Live refresh failed; showing cached metrics (stale since{" "}
          <span className="figures font-mono">{formatAxisTime(staleSince, window)}</span>).
        </div>
      ) : null}

      {filteredSpecs.length > 0 ? (
        <div
          className={
            filteredSpecs.length === 1
              ? "grid grid-cols-1 gap-4"
              : "grid grid-cols-1 gap-4 xl:grid-cols-2"
          }
        >
          {filteredSpecs.map((card) => (
            <NodeSpecsPanel key={card.node_id} card={card} />
          ))}
        </div>
      ) : null}

      {filteredSeries.length === 0 && filteredSpecs.length === 0 && !error ? (
        <div
          aria-live="polite"
          className="rounded-xl border border-dashed border-[var(--fleet-border)] bg-[var(--fleet-surface)] p-8 text-center text-sm text-[var(--fleet-muted)]"
        >
          {loading
            ? "Loading live telemetry..."
            : `No metric samples recorded in the last ${window}. Keep homelab-fleet serve running or run Probe fleet to collect telemetry.`}
        </div>
      ) : filteredSeries.length > 0 ? (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {filteredSeries.map((series) => (
            <MetricPanel
              key={`${series.node_id}:${series.metric}`}
              series={series}
              window={window}
              bucketSeconds={data?.bucket_seconds ?? 30}
            />
          ))}
        </div>
      ) : null}
    </section>
  );
}
