import { useEffect, useState } from "react";
import type { DashboardState } from "@/api/client";
import { StatusBadge } from "@/schema/SchemaView";

type ForgeInventory = DashboardState["forge"];
type Worker = ForgeInventory["workers"][number];

const ERROR_LABEL: Record<NonNullable<Worker["error"]>, string> = {
  credentials: "Authentication failed",
  timeout: "Poll timed out",
  http: "Snapshot unavailable",
  invalid: "Invalid snapshot",
  incomplete: "Incomplete snapshot",
  schema: "Unsupported snapshot version",
  older: "Older snapshot received",
};

export function ForgeObservations({ forge }: { forge: ForgeInventory }) {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const expiry = Math.min(
      ...forge.workers.map(({ stale_at }) =>
        stale_at != null && stale_at * 1000 > now ? stale_at * 1000 : Infinity,
      ),
    );
    if (!Number.isFinite(expiry)) return;
    const timer = setTimeout(() => setNow(Date.now()), Math.max(0, expiry - Date.now()));
    return () => clearTimeout(timer);
  }, [forge.workers, now]);

  if (forge.workers.length === 0) return null;

  return (
    <section aria-labelledby="forge-observations" className="flex flex-col gap-3">
      <h2 id="forge-observations" className="text-sm font-semibold text-[var(--fleet-text)]">
        Forge worker observations
      </h2>
      <ul className="flex flex-wrap gap-x-5 gap-y-2 text-xs text-[var(--fleet-muted)]">
        {forge.workers.map((worker) => {
          const observed = worker.observed_at == null ? null : new Date(worker.observed_at * 1000);
          const stale =
            worker.error != null || (worker.stale_at != null && worker.stale_at * 1000 <= now);
          const label = observed
            ? stale
              ? "Stale"
              : "Fresh"
            : worker.error
              ? "Unavailable"
              : "Pending";
          return (
            <li key={worker.worker_id} className="flex flex-wrap items-center gap-2">
              <code title={worker.machine ?? undefined}>{worker.worker_id}</code>
              <StatusBadge label={label} tone={stale ? "warn" : observed ? "good" : "neutral"} />
              {observed ? (
                <time dateTime={observed.toISOString()} className="figures">
                  {observed.toLocaleString()}
                </time>
              ) : null}
              {worker.error ? <span>{ERROR_LABEL[worker.error]}</span> : null}
            </li>
          );
        })}
      </ul>
      {forge.projects.length > 0 ? (
        <ul className="divide-y divide-[var(--fleet-border)] rounded-lg border border-[var(--fleet-border)] bg-[var(--fleet-surface)]">
          {forge.projects.map(({ canonical_origin, checkouts }) => (
            <li
              key={canonical_origin ?? `${checkouts[0]?.worker_id}:${checkouts[0]?.project.id}`}
              className="flex flex-col gap-2 px-3 py-2.5"
            >
              <h3 className="break-all font-mono text-xs font-semibold text-[var(--fleet-text)]">
                {canonical_origin ?? checkouts[0]?.project.id}
              </h3>
              <ul className="flex flex-col gap-2 text-xs text-[var(--fleet-muted)]">
                {checkouts.map(({ worker_id, project }) => (
                  <li
                    key={`${worker_id}:${project.id}`}
                    className="flex flex-wrap items-center gap-x-3 gap-y-1"
                  >
                    <StatusBadge label={worker_id} tone="neutral" />
                    <code>{project.id}</code>
                    {project.git?.branch ? (
                      <code className="break-all">{project.git.branch}</code>
                    ) : null}
                    {project.git?.head_sha ? (
                      <code title={project.git.head_sha}>{project.git.head_sha.slice(0, 7)}</code>
                    ) : null}
                    {project.gates.checks_result ? (
                      <span>Checks {project.gates.checks_result}</span>
                    ) : null}
                    {project.services.map((service) => (
                      <span key={service.id} className="inline-flex flex-wrap items-center gap-1.5">
                        <code>{service.id}</code>
                        <span>{service.state}</span>
                        {service.port != null ? (
                          <code className="figures">:{service.port}</code>
                        ) : null}
                      </span>
                    ))}
                    {project.deployments.map((deployment) => (
                      <span
                        key={deployment.id}
                        className="inline-flex flex-wrap items-center gap-1.5"
                      >
                        <code>{deployment.id}</code>
                        <StatusBadge
                          label={deployment.health}
                          tone={deployment.health === "down" ? "bad" : "neutral"}
                        />
                        {deployment.status_code != null ? (
                          <span className="figures">{deployment.status_code}</span>
                        ) : null}
                      </span>
                    ))}
                  </li>
                ))}
              </ul>
            </li>
          ))}
        </ul>
      ) : null}
    </section>
  );
}
