import type { CSSProperties } from "react";
import type { FleetRackSnapshot } from "@/api/client";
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

export function RackMapView({ snapshot }: { snapshot: FleetRackSnapshot }) {
  return (
    <section className="mx-auto flex w-full max-w-6xl flex-col gap-6">
      <div>
        <h1 className="text-xl font-semibold text-[var(--fleet-text)]">Physical Rack Map</h1>
        <p className="text-sm text-[var(--fleet-muted)]">
          U-slot layout, blade matrix (truenas-r&#123;row&#125;-c&#123;col&#125;), and UniFi switch
          faceplate ports.
        </p>
      </div>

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
                <h3 className="text-xs font-semibold tracking-wider text-[var(--fleet-muted)] uppercase">
                  Blade Chassis ({entry.rack.blade_rows} × {entry.rack.blade_cols})
                </h3>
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
                className="grid grid-cols-4 gap-1.5 sm:grid-cols-6 xl:grid-cols-12"
              >
                {entry.switch_ports.map((port) => {
                  const label = port.target_label
                    ? `Port ${port.port}: ${port.target_label} (VLAN ${port.vlan_id ?? 1})`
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
