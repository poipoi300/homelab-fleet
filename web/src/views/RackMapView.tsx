import { type CSSProperties, useState } from "react";
import type { CloneBladeResult, FleetRackSnapshot } from "@/api/client";
import { StatusBadge } from "@/schema/SchemaView";

function compactPortTarget(nodeId: string): string {
  if (nodeId === "gateway-1") return "gw-1";
  if (nodeId === "pihole-host") return "pihole";
  if (nodeId === "workstation-1") return "pc";
  const bladeBmc = /^truenas-(r\d+)-(c\d+)-ipmi$/.exec(nodeId);
  if (bladeBmc) return `${bladeBmc[1]}${bladeBmc[2]}-bmc`;
  const blade = /^truenas-(r\d+)-(c\d+)$/.exec(nodeId);
  if (blade) return `${blade[1]}${blade[2]}`;
  return nodeId.replace(/^truenas-/, "");
}

export function RackMapView({
  snapshot,
  onCloneBlade,
  onOpenPlan,
}: {
  snapshot: FleetRackSnapshot;
  onCloneBlade?: (sourceNodeId: string) => Promise<CloneBladeResult>;
  onOpenPlan?: () => void;
}) {
  const [cloning, setCloning] = useState(false);
  const [cloneResult, setCloneResult] = useState<CloneBladeResult | null>(null);
  const [cloneError, setCloneError] = useState<string | null>(null);

  return (
    <section className="mx-auto flex w-full max-w-6xl flex-col gap-6">
      <div>
        <h1 className="text-xl font-semibold text-[var(--fleet-text)]">Physical Rack Map</h1>
        <p className="text-sm text-[var(--fleet-muted)]">
          U-slot layout, blade matrix (truenas-r&#123;row&#125;-c&#123;col&#125;), and UniFi switch
          faceplate ports.
        </p>
      </div>

      {cloneError ? (
        <div
          role="alert"
          className="rounded-md border border-[var(--fleet-bad-border)] bg-[var(--fleet-bad-bg)] px-3 py-2 text-xs text-[var(--fleet-bad-text)]"
        >
          {cloneError}
        </div>
      ) : null}
      {cloneResult ? (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-[var(--fleet-good-border)] bg-[var(--fleet-good-bg)] px-3 py-2 text-xs text-[var(--fleet-good-text)]"
        >
          <span>
            Staged draft <code className="font-mono">{cloneResult.draft_id}</code> cloning{" "}
            <code className="font-mono">{cloneResult.source_node_id}</code> into{" "}
            <code className="font-mono">{cloneResult.cloned_node_ids.join(", ")}</code>.
          </span>
          {onOpenPlan ? (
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

      {snapshot.racks.map((entry) => (
        <div
          key={entry.rack.id}
          className="flex flex-col gap-5 rounded-xl border border-[var(--fleet-border)] bg-[var(--fleet-surface)] p-5"
        >
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-[var(--fleet-text)]">{entry.rack.name}</h2>
            <span className="figures text-xs text-[var(--fleet-muted)]">
              {entry.rack.total_u}U rack
            </span>
          </div>

          <div className="grid gap-6 lg:grid-cols-2">
            <div className="flex flex-col gap-2">
              <h3 className="text-xs font-semibold tracking-wider text-[var(--fleet-muted)] uppercase">
                Rack Units
              </h3>
              <ul aria-label={`${entry.rack.name} U units`} className="flex flex-col gap-2">
                {entry.u_units.map((unit) => (
                  <li
                    key={unit.node_id}
                    aria-label={`U${unit.u_start} ${unit.label} ${unit.lifecycle}`}
                    className="flex items-center justify-between rounded-lg border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-3 py-2"
                  >
                    <div className="flex items-center gap-3">
                      <span className="figures w-10 font-mono text-xs text-[var(--fleet-muted)]">
                        U{unit.u_start}
                      </span>
                      <div>
                        <div className="text-sm font-medium text-[var(--fleet-text)]">
                          {unit.label}
                        </div>
                        <div className="figures font-mono text-xs text-[var(--fleet-muted)]">
                          {unit.management_ip ?? unit.kind}
                        </div>
                      </div>
                    </div>
                    <StatusBadge
                      label={unit.lifecycle}
                      tone={
                        unit.lifecycle === "live"
                          ? "good"
                          : unit.lifecycle === "planned"
                            ? "info"
                            : "neutral"
                      }
                    />
                  </li>
                ))}
              </ul>
            </div>

            {entry.blade_cells.length > 0 ? (
              <div className="flex flex-col gap-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-xs font-semibold tracking-wider text-[var(--fleet-muted)] uppercase">
                    Blade Chassis ({entry.rack.blade_rows} × {entry.rack.blade_cols})
                  </h3>
                  {onCloneBlade &&
                  entry.blade_cells.some(
                    (cell) => cell.lifecycle === "live" && cell.node_id !== null,
                  ) ? (
                    <button
                      type="button"
                      disabled={cloning}
                      onClick={() => {
                        const liveBlade = entry.blade_cells.find(
                          (cell) => cell.lifecycle === "live" && cell.node_id !== null,
                        );
                        if (!liveBlade?.node_id) return;
                        setCloneError(null);
                        setCloneResult(null);
                        setCloning(true);
                        void onCloneBlade(liveBlade.node_id)
                          .then((res) => setCloneResult(res))
                          .catch((err: unknown) => setCloneError(String(err)))
                          .finally(() => setCloning(false));
                      }}
                      className="rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2.5 py-1 text-xs font-medium text-[var(--fleet-text)] transition-colors duration-150 hover:border-slate-400 disabled:cursor-not-allowed disabled:opacity-50 dark:hover:border-zinc-500"
                    >
                      {cloning ? "Staging clone..." : "Clone live blade to planned bays"}
                    </button>
                  ) : null}
                </div>
                <ul
                  aria-label={`Blade chassis ${entry.rack.chassis_id ?? entry.rack.id}`}
                  className="grid grid-cols-1 gap-3 sm:grid-cols-[repeat(var(--blade-cols),minmax(0,1fr))]"
                  style={
                    {
                      "--blade-cols": String(entry.rack.blade_cols),
                    } as CSSProperties
                  }
                >
                  {entry.blade_cells.map((cell) => (
                    <li
                      key={cell.expected_hostname}
                      aria-label={`Row ${cell.row} Column ${cell.col} ${cell.expected_hostname} ${cell.lifecycle}`}
                      className={
                        cell.lifecycle === "live"
                          ? "min-w-0 rounded-lg border border-[var(--fleet-good-border)] bg-[var(--fleet-good-bg)] p-3"
                          : "min-w-0 rounded-lg border border-dashed border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] p-3"
                      }
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <code className="figures min-w-0 break-all font-mono text-xs font-semibold text-[var(--fleet-text)]">
                          {cell.expected_hostname}
                        </code>
                        <StatusBadge
                          label={cell.lifecycle}
                          tone={
                            cell.lifecycle === "live"
                              ? "good"
                              : cell.lifecycle === "planned"
                                ? "info"
                                : "neutral"
                          }
                        />
                      </div>
                      <div
                        className={
                          cell.lifecycle === "live"
                            ? "figures mt-2 space-y-0.5 font-mono text-xs text-[var(--fleet-good-text)]"
                            : "figures mt-2 space-y-0.5 font-mono text-xs text-[var(--fleet-muted)]"
                        }
                      >
                        <div>Host: {cell.management_ip ?? "unassigned"}</div>
                        <div>IPMI: {cell.bmc_ip ?? "unassigned"}</div>
                      </div>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </div>

          {entry.switch_ports.length > 0 ? (
            <div className="flex flex-col gap-2">
              <h3 className="text-xs font-semibold tracking-wider text-[var(--fleet-muted)] uppercase">
                Switch Faceplate ({entry.switch_ports.length} ports)
              </h3>
              <ul
                aria-label="UniFi switch faceplate ports"
                className="grid grid-cols-3 gap-1.5 sm:grid-cols-6 xl:grid-cols-12"
              >
                {entry.switch_ports.map((port) => {
                  const isFailover = port.shared_bmc_mode === "failover";
                  const sharedSuffix = port.shared_bmc_id
                    ? ` + BMC ${port.shared_bmc_ip ?? port.shared_bmc_id} (${isFailover ? "failover NC-SI" : "shared NC-SI"})`
                    : "";
                  const label = port.target_label
                    ? `Port ${port.port}: ${port.target_label}${sharedSuffix} (VLAN ${port.vlan_id ?? 1})`
                    : `Port ${port.port}: unused`;
                  return (
                    <li
                      key={`${port.switch_id}-${port.port}`}
                      aria-label={label}
                      title={label}
                      className={
                        port.target_node_id
                          ? "rounded border border-[var(--fleet-info-border)] bg-[var(--fleet-info-bg)] px-2 py-1.5 text-center"
                          : "rounded border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2 py-1.5 text-center"
                      }
                    >
                      <div className="figures font-mono text-xs font-semibold text-[var(--fleet-text)]">
                        P{port.port}
                      </div>
                      <div
                        className={
                          port.target_node_id
                            ? "truncate font-mono text-xs text-[var(--fleet-info-text)]"
                            : "truncate text-xs text-[var(--fleet-muted)]"
                        }
                      >
                        {port.target_node_id ? compactPortTarget(port.target_node_id) : "free"}
                      </div>
                      {port.shared_bmc_id ? (
                        <div className="truncate font-mono text-[10px] font-medium text-[var(--fleet-warn-text)]">
                          {isFailover ? "+ BMC (failover)" : "+ BMC (shared)"}
                        </div>
                      ) : null}
                    </li>
                  );
                })}
              </ul>
            </div>
          ) : null}
        </div>
      ))}

      {snapshot.off_rack_nodes.length > 0 ? (
        <div className="rounded-xl border border-[var(--fleet-border)] bg-[var(--fleet-surface)] p-4">
          <h2 className="text-xs font-semibold tracking-wider text-[var(--fleet-muted)] uppercase">
            Off-Rack Nodes
          </h2>
          <div className="mt-2 flex flex-wrap gap-2">
            {snapshot.off_rack_nodes.map((nodeId) => (
              <code
                key={nodeId}
                className="rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2.5 py-1 font-mono text-xs text-[var(--fleet-text)]"
              >
                {nodeId}
              </code>
            ))}
          </div>
        </div>
      ) : null}
    </section>
  );
}
