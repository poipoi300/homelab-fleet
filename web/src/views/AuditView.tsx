import type { AuditEntry } from "@/api/client";
import { StatusBadge } from "@/schema/SchemaView";

function outcomeTone(outcome: string): "good" | "bad" | "warn" | "info" {
  if (outcome === "ok") return "good";
  if (outcome.startsWith("denied") || outcome.startsWith("error")) return "bad";
  if (outcome.startsWith("blocked")) return "warn";
  return "info";
}

function formatTimestamp(ts: number): string {
  try {
    return new Date(ts * 1000).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return String(ts);
  }
}

export function AuditView({ entries }: { entries: AuditEntry[] }) {
  return (
    <section className="mx-auto flex w-full max-w-5xl flex-col gap-6">
      <div>
        <h1 className="text-xl font-semibold text-[var(--fleet-text)]">Audit Log</h1>
        <p className="text-sm text-[var(--fleet-muted)]">
          Live append-only ledger of UI, API, CLI, enrollment, and MCP operations.
        </p>
      </div>

      {entries.length === 0 ? (
        <div className="rounded-xl border border-dashed border-[var(--fleet-border)] bg-[var(--fleet-surface)] p-6 text-center text-sm text-[var(--fleet-muted)]">
          No audit events recorded yet.
        </div>
      ) : (
        <ul
          aria-label="Recent audit log entries"
          className="flex flex-col divide-y divide-[var(--fleet-border)] rounded-xl border border-[var(--fleet-border)] bg-[var(--fleet-surface)]"
        >
          {entries.map((entry) => (
            <li
              key={entry.id}
              className="flex min-w-0 flex-col gap-1.5 px-4 py-3 text-xs sm:flex-row sm:items-center sm:justify-between sm:gap-4"
            >
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <code className="min-w-0 break-all font-mono font-semibold text-[var(--fleet-text)]">
                    {entry.action}
                  </code>
                  <span className="font-mono text-[var(--fleet-muted)]">
                    {entry.actor} · {entry.channel} ({entry.tier})
                  </span>
                </div>
                <p className="min-w-0 break-words text-[var(--fleet-muted)]">{entry.summary}</p>
              </div>
              <div className="flex shrink-0 items-center gap-2.5">
                <span className="figures font-mono text-[var(--fleet-muted)]">
                  {formatTimestamp(entry.ts)}
                </span>
                <StatusBadge label={entry.outcome} tone={outcomeTone(entry.outcome)} />
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
