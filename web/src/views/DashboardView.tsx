import { ExternalLink, Power, Search } from "lucide-react";
import { useMemo, useState } from "react";
import { type ServiceCard, safeHttpUrl } from "@/api/client";
import { StatusBadge } from "@/schema/SchemaView";
import type { Tone } from "@/schema/schema";

const STATUS_TONE: Record<ServiceCard["status"], Tone> = {
  online: "good",
  stopped: "neutral",
  planned: "info",
  degraded: "warn",
  unknown: "neutral",
};

export function DashboardView({
  cards,
  categories,
  onToggle,
}: {
  cards: ServiceCard[];
  categories: string[];
  onToggle: (nodeId: string, enabled: boolean) => void;
}) {
  const [query, setQuery] = useState("");
  const [selectedCategory, setSelectedCategory] = useState<string>("all");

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
          <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-zinc-50">
            Services
          </h1>
          <p className="text-sm text-slate-600 dark:text-zinc-400">
            Click any card to open the service directly. Expand the sidebar for rack, canvas, and
            plan tools.
          </p>
        </div>
        <label className="relative flex items-center">
          <Search
            aria-hidden
            className="pointer-events-none absolute left-2.5 h-4 w-4 text-slate-400 dark:text-zinc-400"
          />
          <input
            type="search"
            aria-label="Filter services"
            placeholder="Filter services..."
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            className="w-64 rounded-md border border-slate-300 bg-white py-1.5 pr-3 pl-8 text-sm text-slate-900 placeholder:text-slate-400 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-100 dark:placeholder:text-zinc-500"
          />
        </label>
      </div>

      <div className="flex flex-wrap gap-2" role="tablist" aria-label="Service categories">
        {["all", ...categories].map((category) => {
          const active = selectedCategory === category;
          return (
            <button
              key={category}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setSelectedCategory(category)}
              className={
                active
                  ? "rounded-full border border-slate-400 bg-slate-900 px-3 py-1 text-xs font-medium text-white dark:border-zinc-600 dark:bg-zinc-800 dark:text-zinc-50"
                  : "rounded-full border border-slate-200 bg-white px-3 py-1 text-xs font-medium text-slate-600 hover:border-slate-300 hover:text-slate-900 dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-400 dark:hover:border-zinc-700 dark:hover:text-zinc-200"
              }
            >
              {category === "all" ? `All (${cards.length})` : category}
            </button>
          );
        })}
      </div>

      {filtered.length === 0 ? (
        <div className="rounded-lg border border-dashed border-slate-300 p-8 text-center text-sm text-slate-500 dark:border-zinc-800 dark:text-zinc-400">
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
                    <StatusBadge label={card.status} tone={STATUS_TONE[card.status]} />
                    <span className="text-[10px] text-[var(--fleet-muted)]">
                      {card.status_source}
                    </span>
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
