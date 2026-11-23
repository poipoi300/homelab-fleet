import { ExternalLink, Power, Search } from "lucide-react";
import { useMemo, useState } from "react";
import { StatusBadge } from "@/schema/SchemaView";
import type { Tone } from "@/schema/schema";

export interface ServiceCardData {
  node_id: string;
  title: string;
  category: string;
  host_label: string;
  launch_url: string;
  port: number | null;
  status: "online" | "stopped" | "planned" | "degraded" | "unknown";
  controllable: boolean;
  enabled: boolean;
  runtime: string;
  tags: string[];
}

const STATUS_TONE: Record<ServiceCardData["status"], Tone> = {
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
  cards: ServiceCardData[];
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
          <h1 className="text-xl font-semibold tracking-tight text-zinc-50">Services</h1>
          <p className="text-sm text-zinc-400">
            Click any card to open the service directly. Expand the sidebar for rack, canvas, and
            plan tools.
          </p>
        </div>
        <label className="relative flex items-center">
          <Search
            aria-hidden
            className="pointer-events-none absolute left-2.5 h-4 w-4 text-zinc-400"
          />
          <input
            type="search"
            aria-label="Filter services"
            placeholder="Filter services..."
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            className="w-64 rounded-md border border-zinc-800 bg-zinc-900 py-1.5 pr-3 pl-8 text-sm text-zinc-100 placeholder:text-zinc-500"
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
                  ? "rounded-full border border-zinc-600 bg-zinc-800 px-3 py-1 text-xs font-medium text-zinc-50"
                  : "rounded-full border border-zinc-800 bg-zinc-950 px-3 py-1 text-xs font-medium text-zinc-400 hover:border-zinc-700 hover:text-zinc-200"
              }
            >
              {category === "all" ? `All (${cards.length})` : category}
            </button>
          );
        })}
      </div>

      {filtered.length === 0 ? (
        <div className="rounded-lg border border-dashed border-zinc-800 p-8 text-center text-sm text-zinc-400">
          No services match the current filter.
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {filtered.map((card) => (
            <article
              key={card.node_id}
              className="group flex flex-col justify-between gap-4 rounded-xl border border-zinc-800 bg-zinc-900/60 p-4 transition-colors hover:border-zinc-700 hover:bg-zinc-900"
            >
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <a
                    href={card.launch_url}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1.5 text-base font-medium text-zinc-100 hover:text-sky-300"
                  >
                    <span className="truncate">{card.title}</span>
                    <ExternalLink aria-hidden className="h-3.5 w-3.5 shrink-0 opacity-60" />
                  </a>
                  <p className="mt-0.5 text-xs text-zinc-400">
                    {card.host_label}
                    {card.port ? <span className="figures"> · :{card.port}</span> : null}
                  </p>
                </div>
                <StatusBadge label={card.status} tone={STATUS_TONE[card.status]} />
              </div>

              <div className="flex items-center justify-between gap-2 border-t border-zinc-800/80 pt-3">
                <span className="text-xs text-zinc-400">{card.category}</span>
                <div className="flex items-center gap-2">
                  {card.controllable ? (
                    <button
                      type="button"
                      onClick={() => onToggle(card.node_id, !card.enabled)}
                      className="inline-flex items-center gap-1 rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1 text-xs font-medium text-zinc-200 hover:border-zinc-500"
                    >
                      <Power aria-hidden className="h-3 w-3" />
                      {card.enabled ? "Stop" : "Start"}
                    </button>
                  ) : null}
                  <a
                    href={card.launch_url}
                    target="_blank"
                    rel="noreferrer"
                    className="rounded-md bg-zinc-800 px-2.5 py-1 text-xs font-medium text-zinc-100 hover:bg-zinc-700"
                  >
                    Open
                  </a>
                </div>
              </div>
            </article>
          ))}
        </div>
      )}
    </section>
  );
}
