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
  committedRevision,
  lastPlan,
  plansByDraft = {},
  staleDraftIds = [],
  receiptsByDraft,
  onCreateDraft,
  onSimulate,
  onMintApproval,
  onApply,
}: {
  drafts: Draft[];
  committedRevision?: number;
  lastPlan: ExecutionPlan | null;
  plansByDraft?: Record<string, ExecutionPlan>;
  staleDraftIds?: string[];
  receiptsByDraft?: Record<string, ApprovalReceipt>;
  onCreateDraft?: (draftId: string, title: string) => Promise<void>;
  onSimulate: (draftId: string) => Promise<ExecutionPlan | null>;
  onMintApproval?: (
    draftId: string,
    expectedTopologyHash: string,
    expectedPlanId: string,
  ) => Promise<ApprovalReceipt>;
  onApply?: (
    draftId: string,
    expectedTopologyHash: string,
    expectedPlanId: string,
    approvalToken?: string,
  ) => Promise<ApplyResult>;
}) {
  const [newDraftId, setNewDraftId] = useState("");
  const [newTitle, setNewTitle] = useState("");
  const [selectedDraftId, setSelectedDraftId] = useState<string | null>(
    lastPlan?.draft_id ?? drafts[0]?.draft_id ?? null,
  );
  const [localReceipts, setLocalReceipts] = useState<Record<string, ApprovalReceipt>>({});
  const [applyBanner, setApplyBanner] = useState<string | null>(null);
  const [planError, setPlanError] = useState<string | null>(null);

  const selectedDraft = selectedDraftId
    ? (drafts.find((draft) => draft.draft_id === selectedDraftId) ?? null)
    : null;
  const activeDraftId = selectedDraft?.draft_id ?? null;
  const receipt = activeDraftId
    ? receiptsByDraft !== undefined
      ? (receiptsByDraft[activeDraftId] ?? null)
      : (localReceipts[activeDraftId] ?? null)
    : null;
  const selectedIsStale = activeDraftId !== null && staleDraftIds.includes(activeDraftId);
  const lastPlanMatchesSelected =
    selectedDraft !== null &&
    !selectedIsStale &&
    lastPlan !== null &&
    lastPlan.draft_id === selectedDraft.draft_id &&
    lastPlan.base_revision === selectedDraft.base_revision &&
    (committedRevision === undefined || lastPlan.committed_revision === committedRevision) &&
    lastPlan.generated_at >= selectedDraft.created_at &&
    (!selectedDraft.topology_hash || lastPlan.topology_hash === selectedDraft.topology_hash);
  const activePlan =
    activeDraftId && !selectedIsStale
      ? (plansByDraft[activeDraftId] ?? (lastPlanMatchesSelected ? lastPlan : null))
      : null;

  const needsApproval =
    activePlan !== null &&
    (activePlan.highest_risk === "high" || activePlan.highest_risk === "control_plane_critical");
  const tokenMatchesPlan =
    receipt !== null &&
    activePlan !== null &&
    receipt.plan_id === activePlan.plan_id &&
    receipt.topology_hash === activePlan.topology_hash;
  const tokenMismatchesPlan =
    needsApproval && receipt !== null && activePlan !== null && !tokenMatchesPlan;

  return (
    <section className="mx-auto flex w-full max-w-5xl flex-col gap-6">
      <div>
        <h1 className="text-xl font-semibold text-[var(--fleet-text)]">Plan &amp; Apply</h1>
        <p className="text-sm text-[var(--fleet-muted)]">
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
            setPlanError(null);
            void onCreateDraft(id, title)
              .then(() => {
                setNewDraftId("");
                setNewTitle("");
                setSelectedDraftId(id);
              })
              .catch((err: unknown) => setPlanError(String(err)));
          }}
          className="flex flex-wrap items-end gap-2 rounded-xl border border-[var(--fleet-border)] bg-[var(--fleet-surface)] p-4"
        >
          <label className="flex w-full flex-col gap-1 text-xs text-[var(--fleet-muted)] sm:w-auto">
            <span>Draft ID</span>
            <input
              type="text"
              placeholder="add-caddy-route"
              value={newDraftId}
              onChange={(event) => setNewDraftId(event.target.value)}
              className="w-full rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2.5 py-1.5 font-mono text-xs text-[var(--fleet-text)] placeholder:text-[var(--fleet-muted)] sm:w-48"
            />
          </label>
          <label className="flex min-w-0 flex-1 flex-col gap-1 text-xs text-[var(--fleet-muted)]">
            <span>Title</span>
            <input
              type="text"
              placeholder="Describe the change..."
              value={newTitle}
              onChange={(event) => setNewTitle(event.target.value)}
              className="w-full min-w-0 rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2.5 py-1.5 text-xs text-[var(--fleet-text)] placeholder:text-[var(--fleet-muted)] sm:min-w-48"
            />
          </label>
          <button
            type="submit"
            className="rounded-md bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 dark:bg-zinc-100 dark:text-zinc-950 dark:hover:bg-zinc-200"
          >
            Create Draft
          </button>
        </form>
      ) : null}

      {planError ? (
        <div
          role="alert"
          className="rounded-md border border-[var(--fleet-bad-border)] bg-[var(--fleet-bad-bg)] px-3 py-2 text-xs break-words [overflow-wrap:anywhere] text-[var(--fleet-bad-text)]"
        >
          {planError}
        </div>
      ) : null}

      {applyBanner ? (
        <div
          role="status"
          className="rounded-md border border-[var(--fleet-good-border)] bg-[var(--fleet-good-bg)] px-3 py-2 text-xs break-words [overflow-wrap:anywhere] text-[var(--fleet-good-text)]"
        >
          {applyBanner}
        </div>
      ) : null}

      <div className="rounded-xl border border-[var(--fleet-border)] bg-[var(--fleet-surface)] p-4">
        <h2 className="text-sm font-semibold text-[var(--fleet-text)]">
          Staged Drafts ({drafts.length})
        </h2>
        {drafts.length === 0 ? (
          <p className="mt-2 text-xs text-[var(--fleet-muted)]">
            No staged drafts yet. Create a draft above or via CLI/MCP (
            <code className="font-mono text-[var(--fleet-text)]">topology__create_draft</code>).
          </p>
        ) : (
          <ul className="mt-3 divide-y divide-[var(--fleet-border)]">
            {drafts.map((draft) => {
              const isSelected = activeDraftId === draft.draft_id;
              return (
                <li
                  key={draft.draft_id}
                  aria-current={isSelected ? "true" : undefined}
                  className={
                    isSelected
                      ? "flex flex-wrap items-center justify-between gap-2 border-l-2 border-sky-600 bg-sky-50/40 px-3 py-2.5 dark:border-sky-500 dark:bg-sky-950/20"
                      : "flex flex-wrap items-center justify-between gap-2 px-1 py-2.5"
                  }
                >
                  <div>
                    <div className="text-sm font-medium text-[var(--fleet-text)]">
                      {draft.title}
                    </div>
                    <div className="figures font-mono text-xs text-[var(--fleet-muted)]">
                      {draft.draft_id} · base rev {draft.base_revision} · {draft.source}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setPlanError(null);
                      setApplyBanner(null);
                      setSelectedDraftId(draft.draft_id);
                      void onSimulate(draft.draft_id).catch((err: unknown) =>
                        setPlanError(String(err)),
                      );
                    }}
                    className="rounded-md bg-sky-700 px-3 py-1 text-xs font-medium text-white hover:bg-sky-800"
                  >
                    Run fleet plan
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </div>

      {selectedIsStale && !activePlan ? (
        <div
          role="alert"
          className="rounded-md border border-[var(--fleet-warn-border)] bg-[var(--fleet-warn-bg)] px-3 py-2 text-xs text-[var(--fleet-warn-text)]"
        >
          Draft <code className="font-mono">{activeDraftId}</code> changed after the last plan run.
          Re-run <strong>Run fleet plan</strong> to inspect the updated diff before applying.
        </div>
      ) : null}

      {activePlan ? (
        <div className="flex flex-col gap-4 rounded-xl border border-[var(--fleet-border)] bg-[var(--fleet-surface)] p-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="min-w-0">
              <h2 className="break-all font-mono text-sm font-semibold text-[var(--fleet-text)]">
                {activePlan.plan_id}
              </h2>
              <p className="text-xs text-[var(--fleet-muted)]">
                Cut vertices: {activePlan.cut_vertices.join(", ") || "none"}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge
                label={activePlan.blocked ? "blocked" : "ready"}
                tone={activePlan.blocked ? "bad" : "good"}
              />
              <StatusBadge
                label={activePlan.highest_risk}
                tone={RISK_TONE[activePlan.highest_risk]}
              />
              {needsApproval && !activePlan.blocked && onMintApproval ? (
                <button
                  type="button"
                  onClick={() => {
                    setPlanError(null);
                    void onMintApproval(
                      activePlan.draft_id,
                      activePlan.topology_hash,
                      activePlan.plan_id,
                    )
                      .then((minted) => {
                        if (receiptsByDraft === undefined) {
                          const mintedDraftId = activePlan.draft_id;
                          setLocalReceipts((prev) => ({ ...prev, [mintedDraftId]: minted }));
                        }
                      })
                      .catch((err: unknown) => setPlanError(String(err)));
                  }}
                  className="rounded-md border border-[var(--fleet-warn-border)] bg-[var(--fleet-warn-bg)] px-3 py-1 text-xs font-medium text-[var(--fleet-warn-text)] hover:brightness-95"
                >
                  Mint Approval Token
                </button>
              ) : null}
              {!activePlan.blocked && onApply ? (
                <button
                  type="button"
                  disabled={needsApproval && !tokenMatchesPlan}
                  onClick={() => {
                    setPlanError(null);
                    const appliedDraftId = activePlan.draft_id;
                    void onApply(
                      appliedDraftId,
                      activePlan.topology_hash,
                      activePlan.plan_id,
                      tokenMatchesPlan ? receipt?.approval_token : undefined,
                    )
                      .then((result) => {
                        setLocalReceipts((prev) => {
                          if (!(appliedDraftId in prev)) return prev;
                          const next = { ...prev };
                          delete next[appliedDraftId];
                          return next;
                        });
                        setSelectedDraftId(null);
                        setApplyBanner(
                          `Applied ${result.plan_id} -> revision ${result.new_revision} (${result.executed_steps} steps, mode: ${result.execution_mode}).`,
                        );
                      })
                      .catch((err: unknown) => setPlanError(String(err)));
                  }}
                  className="rounded-md bg-emerald-700 px-3 py-1 text-xs font-medium text-white hover:bg-emerald-800 disabled:cursor-not-allowed disabled:opacity-40"
                >
                  Apply Plan
                </button>
              ) : null}
            </div>
          </div>

          {tokenMatchesPlan && receipt ? (
            <div className="border-l-2 border-[var(--fleet-warn-border)] bg-[var(--fleet-warn-bg)] px-3 py-2 text-xs break-words text-[var(--fleet-warn-text)]">
              Human approval minted by{" "}
              <code className="break-all font-mono">{receipt.issued_by}</code> for topology hash{" "}
              <code className="break-all font-mono">{receipt.topology_hash}</code>. Ready to apply.
            </div>
          ) : null}

          {tokenMismatchesPlan && receipt ? (
            <div
              role="alert"
              className="border-l-2 border-[var(--fleet-warn-border)] bg-[var(--fleet-warn-bg)] px-3 py-2 text-xs break-words text-[var(--fleet-warn-text)]"
            >
              Minted approval token (<code className="break-all font-mono">{receipt.plan_id}</code>)
              does not match the currently reviewed plan (
              <code className="break-all font-mono">{activePlan.plan_id}</code>). Mint a fresh
              approval token for this plan before applying.
            </div>
          ) : null}

          {activePlan.diagnostics.length > 0 ? (
            <div className="flex flex-col gap-2 border-t border-[var(--fleet-border)] pt-3">
              {activePlan.diagnostics.map((diag) => (
                <div
                  key={`${diag.code}:${diag.severity}:${diag.message}`}
                  className="flex items-start gap-2 border-l-2 border-[var(--fleet-border)] py-0.5 pl-3 text-xs"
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
                  <span className="max-w-prose min-w-0 break-words text-[var(--fleet-text)]">
                    {diag.message}
                  </span>
                </div>
              ))}
            </div>
          ) : null}

          <div className="flex flex-col gap-4">
            {activePlan.phases.length === 0 ? (
              <p className="border-t border-[var(--fleet-border)] pt-3 text-xs text-[var(--fleet-muted)]">
                No changes relative to committed revision {activePlan.committed_revision}.
              </p>
            ) : null}
            {activePlan.phases.map((phase) => (
              <div key={phase.phase_id} className="border-t border-[var(--fleet-border)] pt-4">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-semibold text-[var(--fleet-text)]">
                  <span>
                    Phase {phase.order}: {phase.title}
                  </span>
                  <span className="text-[var(--fleet-muted)]">
                    {phase.parallel_safe ? "parallel-safe" : "ordered"}
                  </span>
                </div>
                <ul className="mt-2 divide-y divide-[var(--fleet-border)]">
                  {phase.steps.map((step) => (
                    <li
                      key={step.step_id}
                      className="flex min-w-0 flex-col gap-1.5 py-2.5 text-xs text-[var(--fleet-text)]"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="min-w-0 font-medium break-words">{step.summary}</span>
                        <StatusBadge label={step.risk} tone={RISK_TONE[step.risk]} />
                      </div>
                      <div className="flex flex-wrap gap-3 font-mono text-xs text-[var(--fleet-muted)]">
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
                        <ul className="mt-1 max-w-full space-y-1 border-l-2 border-[var(--fleet-border)] pl-3 font-mono text-xs text-[var(--fleet-muted)]">
                          {step.changes.map((change) => (
                            <li
                              key={change.field}
                              className="max-w-prose min-w-0 break-words whitespace-pre-wrap [overflow-wrap:anywhere]"
                            >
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
