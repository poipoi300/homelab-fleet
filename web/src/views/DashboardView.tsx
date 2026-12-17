import { ExternalLink, Power, RefreshCw, Search, SlidersHorizontal } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import {
  type DashboardState,
  type DeployedRevisionSummary,
  type Draft,
  type ManagedServiceCapabilities,
  type MetricSeries,
  type MetricsQueryResult,
  type MetricWindow,
  reachableFromViewer,
  type ServiceCard,
  type StepOutcome,
  safeHttpUrl,
} from "@/api/client";
import { SchemaForm } from "@/schema/SchemaForm";
import { StatusBadge } from "@/schema/SchemaView";
import type { JsonSchema, Tone } from "@/schema/schema";
import { ForgeObservations } from "@/views/ForgeObservations";
import { MetricSparkline } from "@/views/MetricsView";

const SPARKLINE_PRIORITY = [
  "dns_latency_ms",
  "latency_ms",
  "cpu_percent",
  "ram_percent",
  "max_temp_c",
  "power_watts",
  "pools_online",
  "drift_count",
  "up",
];

const STATUS_TONE = {
  online: "good",
  offline: "bad",
  degraded: "warn",
  stopped: "neutral",
  starting: "info",
  stopping: "warn",
  planned: "info",
  unknown: "neutral",
} satisfies Record<ServiceCard["status"], Tone>;

const VERIFICATION_TONE = {
  verified: "good",
  unpinned: "warn",
  hash_mismatch: "bad",
  missing: "bad",
  unimported: "info",
} satisfies Record<ManagedServiceCapabilities["verification"], Tone>;

function formatBuiltAtUtc(ts: number): { iso: string; display: string } | null {
  if (!Number.isFinite(ts)) return null;
  const dt = new Date(ts * 1000);
  if (Number.isNaN(dt.getTime())) return null;
  const iso = dt.toISOString();
  return { iso, display: `${iso.slice(0, 16).replace("T", " ")} UTC` };
}

function DeployedRevisionRow({ revision }: { revision: DeployedRevisionSummary }) {
  const shortDeployed = revision.deployed_sha.slice(0, 7);
  const shortTarget = revision.target_sha ? revision.target_sha.slice(0, 7) : null;
  const showLagArrow = revision.status === "stale" && shortTarget !== null;
  const showBehind = typeof revision.commits_behind === "number" && revision.commits_behind > 0;
  const built = formatBuiltAtUtc(revision.built_at);
  const showMetaRow = Boolean(revision.branch || built);
  const showBadges = revision.status === "stale" || revision.last_build_ok === false;
  return (
    <div
      data-testid="deployed-revision"
      className="flex flex-col gap-1 rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2.5 py-1.5 text-xs text-[var(--fleet-muted)]"
    >
      <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-1">
        <div className="inline-flex min-w-0 flex-wrap items-center gap-1.5">
          <span className="text-[var(--fleet-muted)]">Revision</span>
          <span className="figures inline-flex min-w-0 items-center gap-1 font-mono font-medium text-[var(--fleet-text)]">
            <code title={revision.deployed_sha}>{shortDeployed}</code>
            {showLagArrow && revision.target_sha ? (
              <>
                <span aria-hidden className="text-[var(--fleet-text)]">
                  →
                </span>
                <code title={revision.target_sha}>{shortTarget}</code>
              </>
            ) : null}
          </span>
          {showBehind ? (
            <span className="figures font-medium text-[var(--fleet-warn-text)]">
              ({revision.commits_behind} behind)
            </span>
          ) : null}
        </div>
        {showBadges ? (
          <div className="inline-flex shrink-0 items-center gap-1">
            {revision.status === "stale" ? <StatusBadge label="stale" tone="warn" /> : null}
            {revision.last_build_ok === false ? (
              <StatusBadge label="build failed" tone="bad" />
            ) : null}
          </div>
        ) : null}
      </div>
      {showMetaRow ? (
        <div className="flex items-center justify-between gap-2 text-[var(--fleet-muted)]">
          {revision.branch ? (
            <span className="min-w-0 truncate font-mono" title={revision.branch}>
              {revision.branch}
            </span>
          ) : (
            <span />
          )}
          {built ? (
            <time dateTime={built.iso} className="figures shrink-0 font-mono">
              {built.display}
            </time>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

export function DashboardView({
  cards,
  categories,
  forge,
  capabilities = [],
  metricSeries,
  onQueryMetrics,
  onToggle,
  onProbeFleet,
  onStagePin,
  onStageExposure,
  onInvokeServiceAction,
  onOpenPlan,
}: {
  cards: ServiceCard[];
  categories: string[];
  forge?: DashboardState["forge"];
  capabilities?: ManagedServiceCapabilities[];
  metricSeries?: MetricSeries[];
  onQueryMetrics?: (params: {
    window: MetricWindow;
    max_points?: number;
  }) => Promise<MetricsQueryResult>;
  onToggle: (nodeId: string, enabled: boolean) => void;
  onProbeFleet?: () => Promise<void>;
  onStagePin?: (nodeId: string, contractId: string) => Promise<Draft>;
  onStageExposure?: (
    nodeId: string,
    payload: { mode: string; hostname?: string; auth_required?: boolean },
  ) => Promise<Draft>;
  onInvokeServiceAction?: (nodeId: string, actionId: string) => Promise<StepOutcome>;
  onOpenPlan?: () => void;
}) {
  const [query, setQuery] = useState("");
  const [selectedCategory, setSelectedCategory] = useState<string>("all");
  const [probing, setProbing] = useState(false);
  const [probeStatus, setProbeStatus] = useState<string | null>(null);
  const [probeError, setProbeError] = useState<string | null>(null);
  const [fetchedSeries, setFetchedSeries] = useState<MetricSeries[]>([]);
  const [fetchedBucketSeconds, setFetchedBucketSeconds] = useState<number>(60);
  const [expandedNodeId, setExpandedNodeId] = useState<string | null>(null);
  const [exposureValues, setExposureValues] = useState<Record<string, Record<string, unknown>>>({});
  const [capBusy, setCapBusy] = useState<string | null>(null);
  const [capStatus, setCapStatus] = useState<{ message: string; hasDraft?: boolean } | null>(null);
  const [capError, setCapError] = useState<string | null>(null);

  useEffect(() => {
    if (metricSeries !== undefined || !onQueryMetrics) return;
    let cancelled = false;
    const refreshSparklines = () => {
      if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
      void onQueryMetrics({ window: "1h", max_points: 36 })
        .then((res) => {
          if (!cancelled) {
            setFetchedSeries(res.series ?? []);
            if (typeof res.bucket_seconds === "number") {
              setFetchedBucketSeconds(res.bucket_seconds);
            }
          }
        })
        .catch(() => {
          // Sparklines are optional enhancements; ignore transient metric fetch failures.
        });
    };
    refreshSparklines();
    const timer = setInterval(refreshSparklines, 30_000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [metricSeries, onQueryMetrics]);

  const sparklineByNode = useMemo(() => {
    const items = metricSeries ?? fetchedSeries;
    const byNode = new Map<string, MetricSeries[]>();
    for (const item of items) {
      if (item.points.length === 0) continue;
      const list = byNode.get(item.node_id) ?? [];
      list.push(item);
      byNode.set(item.node_id, list);
    }
    const chosen = new Map<string, MetricSeries>();
    for (const [nodeId, list] of byNode.entries()) {
      list.sort((a, b) => {
        const ra = SPARKLINE_PRIORITY.indexOf(a.metric);
        const rb = SPARKLINE_PRIORITY.indexOf(b.metric);
        return (ra === -1 ? 99 : ra) - (rb === -1 ? 99 : rb);
      });
      if (list[0]) chosen.set(nodeId, list[0]);
    }
    return chosen;
  }, [fetchedSeries, metricSeries]);

  const capabilitiesByNode = useMemo(() => {
    const map = new Map<string, ManagedServiceCapabilities>();
    for (const item of capabilities) {
      if (item.node_id) map.set(item.node_id, item);
    }
    return map;
  }, [capabilities]);

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return cards.filter((card) => {
      if (selectedCategory !== "all" && card.category !== selectedCategory) return false;
      if (!needle) return true;
      return (
        card.title.toLowerCase().includes(needle) ||
        card.host_label.toLowerCase().includes(needle) ||
        card.category.toLowerCase().includes(needle) ||
        card.tags.some((tag) => tag.toLowerCase().includes(needle))
      );
    });
  }, [cards, query, selectedCategory]);

  return (
    <section className="mx-auto flex w-full max-w-6xl flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-[var(--fleet-text)]">
            Services
          </h1>
          <p className="text-sm text-[var(--fleet-muted)]">
            Click any card to open the service directly. Expand the sidebar for rack, canvas, and
            plan tools.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <label className="relative flex items-center">
            <Search
              aria-hidden
              className="pointer-events-none absolute left-2.5 h-4 w-4 text-[var(--fleet-muted)]"
            />
            <input
              type="search"
              aria-label="Filter services"
              placeholder="Filter services..."
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              className="w-60 rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface)] py-1.5 pr-3 pl-8 text-sm text-[var(--fleet-text)] placeholder:text-[var(--fleet-muted)]"
            />
          </label>
          {onProbeFleet ? (
            <button
              type="button"
              disabled={probing}
              onClick={() => {
                setProbeError(null);
                setProbeStatus(null);
                setProbing(true);
                void onProbeFleet()
                  .then(() => {
                    setProbeStatus("Live fleet observations refreshed.");
                    if (metricSeries === undefined && onQueryMetrics) {
                      void onQueryMetrics({ window: "1h", max_points: 36 })
                        .then((res) => {
                          setFetchedSeries(res.series ?? []);
                          if (typeof res.bucket_seconds === "number") {
                            setFetchedBucketSeconds(res.bucket_seconds);
                          }
                        })
                        .catch(() => {});
                    }
                  })
                  .catch((err: unknown) => setProbeError(String(err)))
                  .finally(() => setProbing(false));
              }}
              className="inline-flex items-center gap-1.5 rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface)] px-3 py-1.5 text-xs font-medium text-[var(--fleet-text)] transition-colors duration-150 hover:border-slate-400 disabled:cursor-not-allowed disabled:opacity-50 dark:hover:border-zinc-600"
            >
              <RefreshCw
                aria-hidden
                className={probing ? "h-3.5 w-3.5 animate-spin" : "h-3.5 w-3.5"}
              />
              <span>{probing ? "Probing..." : "Probe fleet"}</span>
            </button>
          ) : null}
        </div>
      </div>

      {probeError ? (
        <div
          role="alert"
          className="rounded-md border border-[var(--fleet-bad-border)] bg-[var(--fleet-bad-bg)] px-3 py-2 text-xs text-[var(--fleet-bad-text)]"
        >
          {probeError}
        </div>
      ) : null}
      {probeStatus ? (
        <div
          role="status"
          className="rounded-md border border-[var(--fleet-good-border)] bg-[var(--fleet-good-bg)] px-3 py-2 text-xs text-[var(--fleet-good-text)]"
        >
          {probeStatus}
        </div>
      ) : null}

      {capError ? (
        <div
          role="alert"
          className="rounded-md border border-[var(--fleet-bad-border)] bg-[var(--fleet-bad-bg)] px-3 py-2 text-xs text-[var(--fleet-bad-text)]"
        >
          {capError}
        </div>
      ) : null}
      {capStatus ? (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-[var(--fleet-good-border)] bg-[var(--fleet-good-bg)] px-3 py-2 text-xs text-[var(--fleet-good-text)]"
        >
          <span>{capStatus.message}</span>
          {capStatus.hasDraft && onOpenPlan ? (
            <button
              type="button"
              onClick={onOpenPlan}
              className="rounded border border-[var(--fleet-good-border)] bg-[var(--fleet-surface)] px-2.5 py-1 text-xs font-medium text-[var(--fleet-text)] hover:border-slate-400 dark:hover:border-zinc-500"
            >
              Review in Plan &amp; Apply
            </button>
          ) : null}
        </div>
      ) : null}

      <fieldset className="m-0 flex flex-wrap gap-2 border-0 p-0" aria-label="Service categories">
        {["all", ...categories].map((category) => {
          const active = selectedCategory === category;
          return (
            <button
              key={category}
              type="button"
              aria-pressed={active}
              onClick={() => setSelectedCategory(category)}
              className={
                active
                  ? "rounded-full border border-slate-500 bg-slate-900 px-3 py-1 text-xs font-medium text-white dark:border-zinc-600 dark:bg-zinc-800 dark:text-zinc-50"
                  : "rounded-full border border-[var(--fleet-border)] bg-[var(--fleet-surface)] px-3 py-1 text-xs font-medium text-[var(--fleet-muted)] hover:text-[var(--fleet-text)]"
              }
            >
              {category === "all" ? `All (${cards.length})` : category}
            </button>
          );
        })}
      </fieldset>

      {filtered.length === 0 ? (
        <div className="rounded-lg border border-dashed border-[var(--fleet-border)] p-8 text-center text-sm text-[var(--fleet-muted)]">
          No services match the current filter.
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {filtered.map((card) => {
            const launchHref = card.launch_url ? safeHttpUrl(card.launch_url) : null;
            const unreachableHref =
              launchHref !== null && !reachableFromViewer(launchHref, window.location.hostname);
            const safeHref = unreachableHref ? null : launchHref;
            const launchNote = unreachableHref
              ? `${launchHref} is a loopback address on the control plane's machine, so it cannot open from this browser.`
              : card.launch_note;
            const safePublicHref = card.public_url ? safeHttpUrl(card.public_url) : null;
            const primaryHref = safeHref ?? safePublicHref;
            const showDualLinks = Boolean(
              safeHref && safePublicHref && safeHref !== safePublicHref,
            );
            const cap = capabilitiesByNode.get(card.node_id);
            const sparkline = sparklineByNode.get(card.node_id);
            const isExpanded = expandedNodeId === card.node_id;
            const isBusyState = card.status === "starting" || card.status === "stopping";
            const isOnDemand = card.lifecycle_policy === "on_demand";
            const showDualOnDemandControls =
              isOnDemand &&
              !isBusyState &&
              (card.status === "degraded" || card.status === "unknown");
            const nextToggleEnabled = isOnDemand ? card.status !== "online" : !card.enabled;
            const toggleLabel =
              card.status === "starting"
                ? "Starting..."
                : card.status === "stopping"
                  ? "Stopping..."
                  : isOnDemand
                    ? card.status === "online"
                      ? "Stop"
                      : "Start"
                    : card.enabled
                      ? "Stop"
                      : "Start";
            const expSchema = cap?.exposure_form_schema as JsonSchema | null | undefined;
            const expKey = `${card.node_id}:${cap?.current_exposure_mode ?? ""}:${cap?.pinned_sha256 ?? ""}`;
            const expFormValue = exposureValues[expKey] ?? {
              mode:
                cap?.current_exposure_mode ??
                cap?.descriptor?.capabilities.exposure?.default_mode ??
                "loopback",
              hostname: cap?.descriptor?.capabilities.exposure?.reverse_proxy_hostname ?? "",
              auth_required: cap?.descriptor?.capabilities.exposure?.auth_required ?? true,
            };
            return (
              <article
                key={card.node_id}
                className="group flex flex-col justify-between gap-4 rounded-xl border border-[var(--fleet-border)] bg-[var(--fleet-surface)] p-4 transition-colors hover:border-slate-300 dark:hover:border-zinc-700"
              >
                <div className="flex flex-col gap-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      {primaryHref ? (
                        <a
                          href={primaryHref}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1.5 text-base font-medium text-[var(--fleet-text)] hover:text-[var(--fleet-accent)]"
                        >
                          <span className="truncate">{card.title}</span>
                          <ExternalLink aria-hidden className="h-3.5 w-3.5 shrink-0 opacity-60" />
                        </a>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 text-base font-medium text-[var(--fleet-text)]">
                          <span className="truncate">{card.title}</span>
                        </span>
                      )}
                      <p className="mt-0.5 text-xs text-[var(--fleet-muted)]">
                        {card.host_label}
                        {card.port ? <span className="figures"> · :{card.port}</span> : null}
                      </p>
                      {!primaryHref && launchNote ? (
                        <p className="mt-1 text-xs text-[var(--fleet-muted)]">{launchNote}</p>
                      ) : null}
                    </div>
                    <div className="flex flex-col items-end gap-1">
                      <div className="flex items-center gap-1">
                        <StatusBadge label={card.status} tone={STATUS_TONE[card.status]} />
                        {card.drift ? <StatusBadge label="drift" tone="warn" /> : null}
                      </div>
                      <span className="text-xs text-[var(--fleet-muted)]">
                        {card.status_source}
                      </span>
                    </div>
                  </div>

                  {card.deployed_revision || sparkline ? (
                    <div className="flex flex-col gap-2">
                      {card.deployed_revision ? (
                        <DeployedRevisionRow revision={card.deployed_revision} />
                      ) : null}

                      {sparkline ? (
                        <MetricSparkline series={sparkline} bucketSeconds={fetchedBucketSeconds} />
                      ) : null}
                    </div>
                  ) : null}

                  {isExpanded && cap ? (
                    <div className="flex flex-col gap-3 rounded-lg border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] p-3 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono font-medium text-[var(--fleet-text)]">
                          {cap.contract_id}
                        </span>
                        <StatusBadge
                          label={cap.verification}
                          tone={VERIFICATION_TONE[cap.verification]}
                        />
                      </div>
                      {cap.descriptor?.capabilities.lifecycle ? (
                        <div className="text-[var(--fleet-muted)]">
                          Supervisor:{" "}
                          <code className="font-mono text-[var(--fleet-text)]">
                            {cap.descriptor.capabilities.lifecycle.supervisor.unit}
                          </code>{" "}
                          ({cap.descriptor.capabilities.lifecycle.policy})
                        </div>
                      ) : null}
                      {cap.pinned_sha256 ? (
                        <div className="font-mono text-[var(--fleet-muted)]">
                          Pin: {cap.pinned_sha256.slice(0, 12)}
                        </div>
                      ) : null}
                      {(cap.verification === "unpinned" || cap.verification === "hash_mismatch") &&
                      onStagePin ? (
                        <button
                          type="button"
                          disabled={capBusy !== null}
                          onClick={() => {
                            setCapError(null);
                            setCapStatus(null);
                            setCapBusy(`pin-${card.node_id}`);
                            void onStagePin(card.node_id, cap.contract_id)
                              .then((draft) =>
                                setCapStatus({
                                  message: `Staged contract pin draft ${draft.draft_id} for ${card.title}.`,
                                  hasDraft: true,
                                }),
                              )
                              .catch((err: unknown) => setCapError(String(err)))
                              .finally(() => setCapBusy(null));
                          }}
                          className="self-start rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface)] px-2.5 py-1 text-xs font-medium text-[var(--fleet-text)] hover:border-slate-400 disabled:opacity-50 dark:hover:border-zinc-500"
                        >
                          {capBusy === `pin-${card.node_id}`
                            ? "Staging pin..."
                            : "Stage contract pin"}
                        </button>
                      ) : null}
                      {cap.verification === "verified" && expSchema && onStageExposure ? (
                        <form
                          className="flex flex-col gap-2 border-t border-[var(--fleet-border)] pt-2"
                          onSubmit={(event) => {
                            event.preventDefault();
                            setCapError(null);
                            setCapStatus(null);
                            setCapBusy(`exp-${card.node_id}`);
                            const mode = String(expFormValue.mode ?? "loopback");
                            const hostname =
                              typeof expFormValue.hostname === "string" &&
                              expFormValue.hostname.trim()
                                ? expFormValue.hostname.trim()
                                : undefined;
                            const authRequired =
                              typeof expFormValue.auth_required === "boolean"
                                ? expFormValue.auth_required
                                : undefined;
                            void onStageExposure(card.node_id, {
                              mode,
                              ...(hostname ? { hostname } : {}),
                              ...(authRequired !== undefined
                                ? { auth_required: authRequired }
                                : {}),
                            })
                              .then((draft) => {
                                setExposureValues((prev) => {
                                  const next = { ...prev };
                                  delete next[expKey];
                                  return next;
                                });
                                setCapStatus({
                                  message: `Staged ${mode} exposure draft ${draft.draft_id} for ${card.title}.`,
                                  hasDraft: true,
                                });
                              })
                              .catch((err: unknown) => setCapError(String(err)))
                              .finally(() => setCapBusy(null));
                          }}
                        >
                          <SchemaForm
                            schema={expSchema}
                            value={expFormValue}
                            onChange={(next) =>
                              setExposureValues((prev) => ({ ...prev, [expKey]: next }))
                            }
                          />
                          <button
                            type="submit"
                            disabled={capBusy !== null}
                            className="self-start rounded-md bg-slate-900 px-2.5 py-1 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50 dark:bg-zinc-100 dark:text-zinc-950 dark:hover:bg-zinc-200"
                          >
                            {capBusy === `exp-${card.node_id}`
                              ? "Staging..."
                              : "Stage exposure draft"}
                          </button>
                        </form>
                      ) : null}
                      {cap.verification === "verified" &&
                      onInvokeServiceAction &&
                      (cap.descriptor?.capabilities.actions.length ?? 0) > 0 ? (
                        <div className="flex flex-wrap gap-1.5 border-t border-[var(--fleet-border)] pt-2">
                          {cap.descriptor?.capabilities.actions.map((act) => (
                            <button
                              key={act.id}
                              type="button"
                              disabled={capBusy !== null}
                              onClick={() => {
                                setCapError(null);
                                setCapStatus(null);
                                setCapBusy(`act-${card.node_id}-${act.id}`);
                                void onInvokeServiceAction(card.node_id, act.id)
                                  .then((out) => setCapStatus({ message: out.detail }))
                                  .catch((err: unknown) => setCapError(String(err)))
                                  .finally(() => setCapBusy(null));
                              }}
                              className="rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface)] px-2 py-1 text-xs font-medium text-[var(--fleet-text)] hover:border-slate-400 disabled:opacity-50 dark:hover:border-zinc-500"
                            >
                              {act.title}
                            </button>
                          ))}
                        </div>
                      ) : null}
                    </div>
                  ) : null}
                </div>

                <div className="flex items-center justify-between gap-2 border-t border-[var(--fleet-border)] pt-3">
                  <span className="text-xs text-[var(--fleet-muted)]">{card.category}</span>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {cap ? (
                      <button
                        type="button"
                        aria-expanded={isExpanded}
                        onClick={() =>
                          setExpandedNodeId((cur) => (cur === card.node_id ? null : card.node_id))
                        }
                        className="inline-flex items-center gap-1 rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-bg)] px-2 py-1 text-xs font-medium text-[var(--fleet-text)] hover:border-slate-400 dark:hover:border-zinc-500"
                      >
                        <SlidersHorizontal aria-hidden className="h-3 w-3" />
                        <span>Capabilities</span>
                      </button>
                    ) : null}
                    {card.controllable ? (
                      showDualOnDemandControls ? (
                        <>
                          <button
                            type="button"
                            onClick={() => onToggle(card.node_id, true)}
                            className="inline-flex items-center gap-1 rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-bg)] px-2.5 py-1 text-xs font-medium text-[var(--fleet-text)] hover:border-slate-400 dark:hover:border-zinc-500"
                          >
                            <Power aria-hidden className="h-3 w-3" />
                            Start
                          </button>
                          <button
                            type="button"
                            onClick={() => onToggle(card.node_id, false)}
                            className="inline-flex items-center gap-1 rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-bg)] px-2.5 py-1 text-xs font-medium text-[var(--fleet-text)] hover:border-slate-400 dark:hover:border-zinc-500"
                          >
                            <Power aria-hidden className="h-3 w-3" />
                            Stop
                          </button>
                        </>
                      ) : (
                        <button
                          type="button"
                          disabled={isBusyState}
                          onClick={() => onToggle(card.node_id, nextToggleEnabled)}
                          className="inline-flex items-center gap-1 rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-bg)] px-2.5 py-1 text-xs font-medium text-[var(--fleet-text)] hover:border-slate-400 disabled:cursor-not-allowed disabled:opacity-50 dark:hover:border-zinc-500"
                        >
                          <Power aria-hidden className="h-3 w-3" />
                          {toggleLabel}
                        </button>
                      )
                    ) : null}
                    {showDualLinks && safeHref && safePublicHref ? (
                      <>
                        <a
                          href={safeHref}
                          target="_blank"
                          rel="noreferrer"
                          title={`Open local address (${safeHref})`}
                          className="rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-bg)] px-2.5 py-1 text-xs font-medium text-[var(--fleet-text)] hover:border-slate-400 dark:hover:border-zinc-500"
                        >
                          Local
                        </a>
                        <a
                          href={safePublicHref}
                          target="_blank"
                          rel="noreferrer"
                          title={`Open public address (${safePublicHref})`}
                          className="rounded-md bg-slate-900 px-2.5 py-1 text-xs font-medium text-white hover:bg-slate-800 dark:bg-zinc-800 dark:text-zinc-100 dark:hover:bg-zinc-700"
                        >
                          Public
                        </a>
                      </>
                    ) : safeHref ? (
                      <a
                        href={safeHref}
                        target="_blank"
                        rel="noreferrer"
                        className="rounded-md bg-slate-900 px-2.5 py-1 text-xs font-medium text-white hover:bg-slate-800 dark:bg-zinc-800 dark:text-zinc-100 dark:hover:bg-zinc-700"
                      >
                        Open
                      </a>
                    ) : safePublicHref ? (
                      <a
                        href={safePublicHref}
                        target="_blank"
                        rel="noreferrer"
                        title={`Open public address (${safePublicHref})`}
                        className="rounded-md bg-slate-900 px-2.5 py-1 text-xs font-medium text-white hover:bg-slate-800 dark:bg-zinc-800 dark:text-zinc-100 dark:hover:bg-zinc-700"
                      >
                        Public
                      </a>
                    ) : (
                      <span className="rounded-md border border-[var(--fleet-border)] px-2.5 py-1 text-xs text-[var(--fleet-muted)]">
                        {unreachableHref || !(card.launch_url || card.public_url)
                          ? "No link"
                          : "Invalid URL"}
                      </span>
                    )}
                  </div>
                </div>
              </article>
            );
          })}
        </div>
      )}
      {forge ? <ForgeObservations forge={forge} /> : null}
    </section>
  );
}
