import { ExternalLink, Power, RefreshCw, Search } from "lucide-react";
import { useMemo, useState } from "react";
import { type ServiceCard, safeHttpUrl } from "@/api/client";
import { StatusBadge } from "@/schema/SchemaView";
import type { Tone } from "@/schema/schema";

const STATUS_TONE = {
  online: "good",
  offline: "bad",
  degraded: "warn",
  stopped: "neutral",
  planned: "info",
  unknown: "neutral",
} satisfies Record<ServiceCard["status"], Tone>;

export function DashboardView({
  cards,
  categories,
  onToggle,
  onProbeFleet,
}: {
  cards: ServiceCard[];
  categories: string[];
  onToggle: (nodeId: string, enabled: boolean) => void;
  onProbeFleet?: () => Promise<void>;
}) {
  const [query, setQuery] = useState("");
  const [selectedCategory, setSelectedCategory] = useState<string>("all");
  const [probing, setProbing] = useState(false);
  const [probeStatus, setProbeStatus] = useState<string | null>(null);
  const [probeError, setProbeError] = useState<string | null>(null);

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
                  .then(() => setProbeStatus("Live fleet observations refreshed."))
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
            const safeHref = safeHttpUrl(card.launch_url);
            return (
              <article
                key={card.node_id}
                className="group flex flex-col justify-between gap-4 rounded-xl border border-[var(--fleet-border)] bg-[var(--fleet-surface)] p-4 transition-colors hover:border-slate-300 dark:hover:border-zinc-700"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    {safeHref ? (
                      <a
                        href={safeHref}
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
                  </div>
                  <div className="flex flex-col items-end gap-1">
                    <div className="flex items-center gap-1">
                      <StatusBadge label={card.status} tone={STATUS_TONE[card.status]} />
                      {card.drift ? <StatusBadge label="drift" tone="warn" /> : null}
                    </div>
                    <span className="text-xs text-[var(--fleet-muted)]">{card.status_source}</span>
                  </div>
                </div>

                <div className="flex items-center justify-between gap-2 border-t border-[var(--fleet-border)] pt-3">
                  <span className="text-xs text-[var(--fleet-muted)]">{card.category}</span>
                  <div className="flex items-center gap-2">
                    {card.controllable ? (
                      <button
                        type="button"
                        onClick={() => onToggle(card.node_id, !card.enabled)}
                        className="inline-flex items-center gap-1 rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-bg)] px-2.5 py-1 text-xs font-medium text-[var(--fleet-text)] hover:border-slate-400 dark:hover:border-zinc-500"
                      >
                        <Power aria-hidden className="h-3 w-3" />
                        {card.enabled ? "Stop" : "Start"}
                      </button>
                    ) : null}
                    {safeHref ? (
                      <a
                        href={safeHref}
                        target="_blank"
                        rel="noreferrer"
                        className="rounded-md bg-slate-900 px-2.5 py-1 text-xs font-medium text-white hover:bg-slate-800 dark:bg-zinc-800 dark:text-zinc-100 dark:hover:bg-zinc-700"
                      >
                        Open
                      </a>
                    ) : (
                      <span className="rounded-md border border-[var(--fleet-border)] px-2.5 py-1 text-xs text-[var(--fleet-muted)]">
                        Invalid URL
                      </span>
                    )}
                  </div>
                </div>
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
}
