import { useState } from "react";
import type { ApplyResult, ApprovalReceipt, Draft, ExecutionPlan } from "@/api/client";
import { StatusBadge } from "@/schema/SchemaView";
import type { Tone } from "@/schema/schema";

const RISK_TONE: Record<ExecutionPlan["highest_risk"], Tone> = {
  low: "good",
  medium: "info",
  high: "warn",
  control_plane_critical: "bad",
};

export function PlanView({
  drafts,
  lastPlan,
  onCreateDraft,
  onSimulate,
  onMintApproval,
  onApply,
}: {
  drafts: Draft[];
  lastPlan: ExecutionPlan | null;
  onCreateDraft?: (draftId: string, title: string) => Promise<void>;
  onSimulate: (draftId: string) => void;
  onMintApproval?: (draftId: string) => Promise<ApprovalReceipt>;
  onApply?: (draftId: string, approvalToken?: string) => Promise<ApplyResult>;
}) {
  const [newDraftId, setNewDraftId] = useState("");
  const [newTitle, setNewTitle] = useState("");
  const [receipt, setReceipt] = useState<ApprovalReceipt | null>(null);
  const [applyBanner, setApplyBanner] = useState<string | null>(null);

  const needsApproval =
    lastPlan !== null &&
    (lastPlan.highest_risk === "high" || lastPlan.highest_risk === "control_plane_critical");
  const tokenMatchesPlan =
    receipt !== null &&
    lastPlan !== null &&
    receipt.plan_id === lastPlan.plan_id &&
    receipt.topology_hash === lastPlan.topology_hash;

  return (
    <section className="mx-auto flex w-full max-w-5xl flex-col gap-6">
      <div>
        <h1 className="text-xl font-semibold text-zinc-50">Plan &amp; Apply</h1>
        <p className="text-sm text-zinc-400">
          Create drafts, run preflight checks, inspect cut-vertex reachability and field diffs, mint
          human approval tokens, and apply safely.
        </p>
      </div>

      {onCreateDraft ? (
        <form
          onSubmit={(event) => {
            event.preventDefault();
            const id = newDraftId.trim();
            const title = newTitle.trim();
            if (!id || !title) return;
            void onCreateDraft(id, title).then(() => {
              setNewDraftId("");
              setNewTitle("");
            });
          }}
          className="flex flex-wrap items-end gap-2 rounded-xl border border-zinc-800 bg-zinc-900/40 p-4"
        >
          <label className="flex flex-col gap-1 text-xs text-zinc-400">
            <span>Draft ID</span>
            <input
              type="text"
              placeholder="add-caddy-route"
              value={newDraftId}
              onChange={(event) => setNewDraftId(event.target.value)}
              className="w-48 rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 font-mono text-xs text-zinc-100"
            />
          </label>
          <label className="flex flex-1 flex-col gap-1 text-xs text-zinc-400">
            <span>Title</span>
            <input
              type="text"
              placeholder="Describe the change..."
              value={newTitle}
              onChange={(event) => setNewTitle(event.target.value)}
              className="min-w-48 rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1.5 text-xs text-zinc-100"
            />
          </label>
          <button
            type="submit"
            className="rounded-md bg-zinc-100 px-3 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-zinc-200"
          >
            Create Draft
          </button>
        </form>
      ) : null}

      {applyBanner ? (
        <div
          role="status"
          className="rounded-md border border-emerald-700/60 bg-emerald-950/50 px-3 py-2 text-xs text-emerald-200"
        >
          {applyBanner}
        </div>
      ) : null}

      <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-4">
        <h2 className="text-sm font-semibold text-zinc-200">Staged Drafts ({drafts.length})</h2>
        {drafts.length === 0 ? (
          <p className="mt-2 text-xs text-zinc-400">
            No staged drafts yet. Create a draft above or via CLI/MCP (`topology__create_draft`).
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
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge
                label={lastPlan.blocked ? "blocked" : "ready"}
                tone={lastPlan.blocked ? "bad" : "good"}
              />
              <StatusBadge label={lastPlan.highest_risk} tone={RISK_TONE[lastPlan.highest_risk]} />
              {needsApproval && !lastPlan.blocked && onMintApproval ? (
                <button
                  type="button"
                  onClick={() => {
                    void onMintApproval(lastPlan.draft_id).then((minted) => setReceipt(minted));
                  }}
                  className="rounded-md border border-amber-600 bg-amber-950/60 px-3 py-1 text-xs font-medium text-amber-200 hover:bg-amber-900/60"
                >
                  Mint Approval Token
                </button>
              ) : null}
              {!lastPlan.blocked && onApply ? (
                <button
                  type="button"
                  disabled={needsApproval && !tokenMatchesPlan}
                  onClick={() => {
                    void onApply(
                      lastPlan.draft_id,
                      tokenMatchesPlan ? receipt?.approval_token : undefined,
                    ).then((result) => {
                      setReceipt(null);
                      setApplyBanner(
                        `Applied ${result.plan_id} -> revision ${result.new_revision} (${result.executed_steps} steps).`,
                      );
                    });
                  }}
                  className="rounded-md bg-emerald-600 px-3 py-1 text-xs font-medium text-white hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-40"
                >
                  Apply Plan
                </button>
              ) : null}
            </div>
          </div>

          {tokenMatchesPlan && receipt ? (
            <div className="rounded-md border border-amber-700/60 bg-amber-950/40 px-3 py-2 text-xs text-amber-200">
              Human approval minted by <code className="font-mono">{receipt.issued_by}</code> for
              topology hash <code className="font-mono">{receipt.topology_hash}</code>. Ready to
              apply.
            </div>
          ) : null}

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
                <ul className="mt-2 flex flex-col gap-2">
                  {phase.steps.map((step) => (
                    <li
                      key={step.step_id}
                      className="flex flex-col gap-1.5 rounded border border-zinc-900 bg-zinc-900/40 p-2 text-xs text-zinc-300"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span>{step.summary}</span>
                        <StatusBadge label={step.risk} tone={RISK_TONE[step.risk]} />
                      </div>
                      <div className="flex flex-wrap gap-3 font-mono text-[11px] text-zinc-400">
                        <span>driver: {step.driver}</span>
                        <span>verify: {step.verification.check_kind}</span>
                        {step.rollback ? (
                          <span>
                            rollback: {step.rollback.strategy}
                            {step.rollback.deadman_timeout_s
                              ? ` (${step.rollback.deadman_timeout_s}s)`
                              : ""}
                          </span>
                        ) : null}
                      </div>
                      {step.changes.length > 0 ? (
                        <ul className="space-y-0.5 border-t border-zinc-800/80 pt-1 font-mono text-[11px] text-zinc-400">
                          {step.changes.map((change) => (
                            <li key={change.field}>
                              {change.field}: {JSON.stringify(change.before)} -&gt;{" "}
                              {JSON.stringify(change.after)}
                            </li>
                          ))}
                        </ul>
                      ) : null}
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
