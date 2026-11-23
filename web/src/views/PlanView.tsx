import { StatusBadge } from "@/schema/SchemaView";
import type { Tone } from "@/schema/schema";

export interface DraftSummary {
  draft_id: string;
  title: string;
  base_revision: number;
  source: string;
}

export interface ExecutionPlanData {
  plan_id: string;
  draft_id: string;
  blocked: boolean;
  highest_risk: "low" | "medium" | "high" | "control_plane_critical";
  cut_vertices: string[];
  diagnostics: { code: string; severity: "error" | "warning" | "info"; message: string }[];
  phases: {
    phase_id: string;
    title: string;
    order: number;
    parallel_safe: boolean;
    steps: {
      step_id: string;
      node_id: string;
      operation: string;
      risk: "low" | "medium" | "high" | "control_plane_critical";
      summary: string;
    }[];
  }[];
}

const RISK_TONE: Record<ExecutionPlanData["highest_risk"], Tone> = {
  low: "good",
  medium: "info",
  high: "warn",
  control_plane_critical: "bad",
};

export function PlanView({
  drafts,
  lastPlan,
  onSimulate,
}: {
  drafts: DraftSummary[];
  lastPlan: ExecutionPlanData | null;
  onSimulate: (draftId: string) => void;
}) {
  return (
    <section className="mx-auto flex w-full max-w-5xl flex-col gap-6">
      <div>
        <h1 className="text-xl font-semibold text-zinc-50">Plan &amp; Apply</h1>
        <p className="text-sm text-zinc-400">
          Run preflight checks, inspect cut-vertex reachability warnings, and review phased diffs
          before applying any draft.
        </p>
      </div>

      <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-4">
        <h2 className="text-sm font-semibold text-zinc-200">Staged Drafts ({drafts.length})</h2>
        {drafts.length === 0 ? (
          <p className="mt-2 text-xs text-zinc-400">
            No staged drafts yet. Create a draft via the UI, CLI, or MCP (`topology__create_draft`).
          </p>
        ) : (
          <ul className="mt-3 flex flex-col gap-2">
            {drafts.map((draft) => (
              <li
                key={draft.draft_id}
                className="flex items-center justify-between rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2"
              >
                <div>
                  <div className="text-sm font-medium text-zinc-100">{draft.title}</div>
                  <div className="figures font-mono text-xs text-zinc-400">
                    {draft.draft_id} · base rev {draft.base_revision} · {draft.source}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => onSimulate(draft.draft_id)}
                  className="rounded-md bg-sky-600 px-3 py-1 text-xs font-medium text-white hover:bg-sky-500"
                >
                  Run fleet plan
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>

      {lastPlan ? (
        <div className="flex flex-col gap-4 rounded-xl border border-zinc-800 bg-zinc-900/50 p-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="font-mono text-sm font-semibold text-zinc-100">{lastPlan.plan_id}</h2>
              <p className="text-xs text-zinc-400">
                Cut vertices: {lastPlan.cut_vertices.join(", ") || "none"}
              </p>
            </div>
            <div className="flex gap-2">
              <StatusBadge
                label={lastPlan.blocked ? "blocked" : "ready"}
                tone={lastPlan.blocked ? "bad" : "good"}
              />
              <StatusBadge label={lastPlan.highest_risk} tone={RISK_TONE[lastPlan.highest_risk]} />
            </div>
          </div>

          {lastPlan.diagnostics.length > 0 ? (
            <div className="flex flex-col gap-1.5">
              {lastPlan.diagnostics.map((diag) => (
                <div
                  key={`${diag.code}:${diag.severity}:${diag.message}`}
                  className="flex items-start gap-2 rounded-md border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs"
                >
                  <StatusBadge
                    label={diag.severity}
                    tone={
                      diag.severity === "error"
                        ? "bad"
                        : diag.severity === "warning"
                          ? "warn"
                          : "info"
                    }
                  />
                  <span className="text-zinc-200">{diag.message}</span>
                </div>
              ))}
            </div>
          ) : null}

          <div className="flex flex-col gap-3">
            {lastPlan.phases.map((phase) => (
              <div
                key={phase.phase_id}
                className="rounded-lg border border-zinc-800 bg-zinc-950 p-3"
              >
                <div className="flex items-center justify-between text-xs font-semibold text-zinc-200">
                  <span>
                    Phase {phase.order}: {phase.title}
                  </span>
                  <span className="text-zinc-400">
                    {phase.parallel_safe ? "parallel-safe" : "ordered"}
                  </span>
                </div>
                <ul className="mt-2 flex flex-col gap-1.5">
                  {phase.steps.map((step) => (
                    <li
                      key={step.step_id}
                      className="flex items-center justify-between text-xs text-zinc-300"
                    >
                      <span>{step.summary}</span>
                      <StatusBadge label={step.risk} tone={RISK_TONE[step.risk]} />
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </div>
      ) : null}
    </section>
  );
}
