import { AlertTriangle, ArrowRight, ExternalLink, RefreshCw } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import {
  ApiError,
  cancelGitHubLogin,
  fetchWorkerAccess,
  type GitHubDevicePrompt,
  startGitHubLogin,
  type WorkerAccess,
  type WorkerAccessReport,
} from "@/api/client";
import { StatusBadge } from "@/schema/SchemaView";
import type { Tone } from "@/schema/schema";

const STATUS = {
  ready: { label: "Signed in", tone: "good" },
  sign_in_required: { label: "Sign-in required", tone: "warn" },
  missing_cli: { label: "GitHub CLI missing", tone: "warn" },
  not_configured: { label: "Worker SSH not configured", tone: "warn" },
  unavailable: { label: "Check unavailable", tone: "warn" },
  pending: { label: "Awaiting approval", tone: "info" },
  failed: { label: "Sign-in failed", tone: "bad" },
} satisfies Record<WorkerAccess["status"], { label: string; tone: Tone }>;

export function useWorkerAccess(enabled: boolean) {
  const [lastReport, setReport] = useState<WorkerAccessReport>();
  const [checkFailed, setCheckFailed] = useState(false);
  const [checking, setChecking] = useState(false);
  const check = useRef<(fresh?: boolean) => Promise<void>>(null);

  useEffect(() => {
    if (!enabled) return;
    let timer: ReturnType<typeof setTimeout>;
    let request: AbortController | undefined;
    let failures = 0;
    async function poll(fresh = false) {
      clearTimeout(timer);
      request?.abort();
      request = new AbortController();
      const { signal } = request;
      setChecking(true);
      try {
        const result = await fetchWorkerAccess(signal, fresh);
        if (signal.aborted) return;
        failures = 0;
        setReport(result);
        setCheckFailed(false);
        const pending = result.workers.some((worker) => worker.status === "pending");
        timer = setTimeout(poll, pending ? 4000 : 60_000);
      } catch (error) {
        if (signal.aborted) return;
        const transient =
          error instanceof TypeError || (error instanceof ApiError && error.status >= 500);
        // Keep initiating rows mounted during an outage, but withhold codes until reverified.
        if (!transient) setReport(undefined);
        setCheckFailed(true);
        failures += 1;
        timer = setTimeout(poll, transient && failures <= 3 ? 4000 : 60_000);
      } finally {
        if (!signal.aborted) setChecking(false);
      }
    }
    check.current = poll;
    void poll();
    return () => {
      check.current = null;
      request?.abort();
      clearTimeout(timer);
    };
  }, [enabled]);

  const refresh = (fresh = false) => check.current?.(fresh);
  const report = enabled ? lastReport : undefined;
  const attention = report?.workers.filter((worker) => worker.status !== "ready").length ?? 0;
  return { report, checking, checkFailed, attention, refresh, enabled };
}

export function WorkerAccessWarning({ count, onOpen }: { count: number; onOpen: () => void }) {
  return (
    <div className="mx-auto mb-4 max-w-6xl" role="status">
      <button
        type="button"
        className="figures flex items-center gap-2 rounded-md border border-[var(--fleet-warn-border)] bg-[var(--fleet-warn-bg)] px-3 py-2 text-left text-xs font-medium text-[var(--fleet-warn-text)] transition-colors duration-150 hover:border-current"
        onClick={onOpen}
      >
        <AlertTriangle aria-hidden className="h-4 w-4 shrink-0" />
        Review GitHub access for {count} {count === 1 ? "worker" : "workers"}
        <ArrowRight aria-hidden className="h-4 w-4 shrink-0" />
      </button>
    </div>
  );
}

type Access = ReturnType<typeof useWorkerAccess>;

const SECONDARY =
  "inline-flex items-center gap-1.5 rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface)] px-3 py-1.5 text-xs font-medium text-[var(--fleet-text)] transition-colors duration-150 hover:border-slate-400 disabled:cursor-not-allowed disabled:opacity-50 dark:hover:border-zinc-600";

export function WorkerAccessView({ report, checking, checkFailed, refresh, enabled }: Access) {
  return (
    <section className="mx-auto flex w-full max-w-6xl flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Worker access</h1>
          <p className="text-sm text-[var(--fleet-muted)]">
            GitHub CLI sign-in on each worker.{" "}
            {report &&
              !report.can_login &&
              "Only operators can sign in. Connect over HTTPS or directly on localhost."}
          </p>
        </div>
        <button
          type="button"
          className={SECONDARY}
          onClick={() => void refresh(true)}
          disabled={checking || !enabled}
        >
          <RefreshCw
            aria-hidden
            className={checking ? "h-3.5 w-3.5 animate-spin" : "h-3.5 w-3.5"}
          />
          <span>{checking ? "Checking…" : "Check again"}</span>
        </button>
      </div>
      {checkFailed ? (
        <p role="alert" className="text-sm text-[var(--fleet-bad-text)]">
          Fleet couldn’t check worker access. Try again in a moment.
        </p>
      ) : null}
      {report?.workers.length === 0 ? (
        <p className="text-sm text-[var(--fleet-muted)]">No live workers found.</p>
      ) : report ? (
        <ul
          hidden={checkFailed}
          aria-label="GitHub access"
          className="divide-y divide-[var(--fleet-border)] rounded-xl border border-[var(--fleet-border)] bg-[var(--fleet-surface)]"
        >
          {report.workers.map((worker) => (
            <li
              key={worker.node_id}
              className="flex flex-wrap items-center gap-x-3 gap-y-2 px-4 py-3 text-sm"
            >
              <div className="min-w-0 flex-1 basis-full [overflow-wrap:anywhere] sm:basis-48">
                <h2 className="font-semibold">{worker.label}</h2>
                <code className="text-xs text-[var(--fleet-muted)]">{worker.node_id}</code>
              </div>
              <StatusBadge {...STATUS[worker.status]} />
              {worker.status === "not_configured" ? (
                <p className="basis-full text-xs text-[var(--fleet-muted)]">
                  Add <code>{worker.node_id}.conf</code> to Fleet’s worker SSH directory for a
                  trusted connection.
                </p>
              ) : worker.status === "unavailable" ? (
                <p className="basis-full text-xs text-[var(--fleet-muted)]">
                  Check the worker’s SSH connection and access to GitHub, then try again.
                </p>
              ) : null}
              {report.can_login &&
              (worker.status === "sign_in_required" ||
                worker.status === "failed" ||
                (worker.status === "pending" && worker.attempt_id)) ? (
                <GitHubLogin worker={worker} refresh={refresh} checkFailed={checkFailed} />
              ) : null}
            </li>
          ))}
        </ul>
      ) : null}
    </section>
  );
}

function pendingAttempt(worker: WorkerAccess) {
  return worker.status === "pending" ? worker.attempt_id : null;
}

function GitHubLogin({
  worker,
  refresh,
  checkFailed,
}: {
  worker: WorkerAccess;
  refresh: Access["refresh"];
  checkFailed: boolean;
}) {
  const [issuedPrompt, setPrompt] = useState<GitHubDevicePrompt | null>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<{ attemptId: string | null; text: string } | null>(null);
  const attemptId = pendingAttempt(worker);
  const prompt = issuedPrompt?.attempt_id === attemptId ? issuedPrompt : null;
  const error = failure?.attemptId === attemptId ? failure.text : null;

  useEffect(() => {
    setPrompt((current) => (current?.attempt_id === pendingAttempt(worker) ? current : null));
  }, [worker]);

  useEffect(() => {
    if (!issuedPrompt) return;
    const timer = setTimeout(
      () => {
        setPrompt(null);
        setFailure({
          attemptId: issuedPrompt.attempt_id,
          text: "This code expired. Cancel the pending sign-in before trying again.",
        });
      },
      issuedPrompt.expires_at * 1000 - Date.now(),
    );
    return () => clearTimeout(timer);
  }, [issuedPrompt]);

  async function signIn() {
    setBusy(true);
    setPrompt(null);
    setFailure(null);
    try {
      if (attemptId) {
        await cancelGitHubLogin(worker.node_id, attemptId);
      } else {
        setPrompt(await startGitHubLogin(worker.node_id));
      }
    } catch {
      setFailure({
        attemptId,
        text: attemptId
          ? "Couldn’t cancel sign-in. Try again."
          : "Couldn’t start sign-in. Check the worker and try again.",
      });
    } finally {
      await refresh();
      setBusy(false);
    }
  }

  if (checkFailed) return null;

  return (
    <>
      <button
        key={attemptId}
        type="button"
        aria-label={
          attemptId ? `Cancel sign-in for ${worker.label}` : `Sign in to GitHub on ${worker.label}`
        }
        className={
          attemptId
            ? SECONDARY
            : "rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white transition-colors duration-150 hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-zinc-800 dark:text-zinc-50 dark:hover:bg-zinc-700"
        }
        disabled={busy}
        onClick={() => void signIn()}
      >
        {busy ? "Please wait…" : attemptId ? "Cancel sign-in" : "Sign in to GitHub"}
      </button>
      {error ? (
        <p role="alert" className="basis-full text-xs text-[var(--fleet-bad-text)]">
          {error}
        </p>
      ) : null}
      {attemptId && !busy && !prompt && !error ? (
        <p className="basis-full text-xs text-[var(--fleet-muted)]">
          The code appears only where you started sign-in. If you lost it, cancel and start again.
        </p>
      ) : null}
      {attemptId && prompt && prompt.expires_at * 1000 > Date.now() ? (
        <div
          role="status"
          className="basis-full space-y-2 rounded-md border border-[var(--fleet-info-border)] bg-[var(--fleet-info-bg)] p-3 text-[var(--fleet-info-text)]"
        >
          <p className="[overflow-wrap:anywhere]">
            To authorize <strong>{worker.label}</strong>, enter this one-time code on GitHub. Only
            approve a sign-in you started. Discard the code if you cancel.
          </p>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
            <code className="figures select-all text-lg font-semibold">{prompt.user_code}</code>
            <a
              href="https://github.com/login/device"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 font-medium underline hover:no-underline"
            >
              Open GitHub <ExternalLink aria-hidden className="h-3.5 w-3.5" />
            </a>
            <span className="figures text-xs">
              Expires at {new Date(prompt.expires_at * 1000).toLocaleTimeString()}
            </span>
          </div>
        </div>
      ) : null}
    </>
  );
}
