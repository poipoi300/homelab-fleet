import type { FleetRackSnapshot } from "@/api/client";
import { StatusBadge } from "@/schema/SchemaView";

export function RackMapView({ snapshot }: { snapshot: FleetRackSnapshot }) {
  return (
    <section className="mx-auto flex w-full max-w-6xl flex-col gap-6">
      <div>
        <h1 className="text-xl font-semibold text-slate-900 dark:text-zinc-50">
          Physical Rack Map
        </h1>
        <p className="text-sm text-slate-600 dark:text-zinc-400">
          U-slot layout, blade matrix (truenas-r&#123;row&#125;-c&#123;col&#125;), and UniFi switch
          faceplate ports.
        </p>
      </div>

      {snapshot.racks.map((entry) => (
        <div
          key={entry.rack.id}
          className="flex flex-col gap-5 rounded-xl border border-slate-200 bg-white p-5 dark:border-zinc-800 dark:bg-zinc-900/50"
        >
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-slate-900 dark:text-zinc-100">
              {entry.rack.name}
            </h2>
            <span className="figures text-xs text-slate-500 dark:text-zinc-400">
              {entry.rack.total_u}U rack
            </span>
          </div>

          <div className="grid gap-6 lg:grid-cols-2">
            <div className="flex flex-col gap-2">
              <h3 className="text-xs font-semibold tracking-wider text-slate-500 uppercase dark:text-zinc-400">
                Rack Units
              </h3>
              <ul aria-label={`${entry.rack.name} U units`} className="flex flex-col gap-2">
                {entry.u_units.map((unit) => (
                  <li
                    key={unit.node_id}
                    aria-label={`U${unit.u_start} ${unit.label} ${unit.lifecycle}`}
                    className="flex items-center justify-between rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 dark:border-zinc-800 dark:bg-zinc-950"
                  >
                    <div className="flex items-center gap-3">
                      <span className="figures w-10 font-mono text-xs text-slate-500 dark:text-zinc-500">
                        U{unit.u_start}
                      </span>
                      <div>
                        <div className="text-sm font-medium text-slate-900 dark:text-zinc-100">
                          {unit.label}
                        </div>
                        <div className="figures font-mono text-xs text-slate-500 dark:text-zinc-400">
                          {unit.management_ip ?? unit.kind}
                        </div>
                      </div>
                    </div>
                    <StatusBadge
                      label={unit.lifecycle}
                      tone={unit.lifecycle === "live" ? "good" : "info"}
                    />
                  </li>
                ))}
              </ul>
            </div>

            {entry.blade_cells.length > 0 ? (
              <div className="flex flex-col gap-2">
                <h3 className="text-xs font-semibold tracking-wider text-slate-500 uppercase dark:text-zinc-400">
                  Blade Chassis ({entry.rack.blade_rows} × {entry.rack.blade_cols})
                </h3>
                <ul
                  aria-label={`Blade chassis ${entry.rack.chassis_id ?? entry.rack.id}`}
                  className="grid gap-3"
                  style={{
                    gridTemplateColumns: `repeat(${entry.rack.blade_cols}, minmax(0, 1fr))`,
                  }}
                >
                  {entry.blade_cells.map((cell) => (
                    <li
                      key={cell.expected_hostname}
                      aria-label={`Row ${cell.row} Column ${cell.col} ${cell.expected_hostname} ${cell.lifecycle}`}
                      className={
                        cell.lifecycle === "live"
                          ? "rounded-lg border border-emerald-300 bg-emerald-50/70 p-3 dark:border-emerald-800/60 dark:bg-emerald-950/20"
                          : "rounded-lg border border-dashed border-slate-300 bg-slate-50 p-3 dark:border-zinc-700 dark:bg-zinc-950/70"
                      }
                    >
                      <div className="flex items-center justify-between gap-2">
                        <code className="figures font-mono text-xs font-semibold text-slate-900 dark:text-zinc-100">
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
                      <div className="figures mt-2 space-y-0.5 font-mono text-xs text-slate-600 dark:text-zinc-400">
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
              <h3 className="text-xs font-semibold tracking-wider text-slate-500 uppercase dark:text-zinc-400">
                Switch Faceplate ({entry.switch_ports.length} ports)
              </h3>
              <ul
                aria-label="UniFi switch faceplate ports"
                className="grid grid-cols-6 gap-1.5 sm:grid-cols-12"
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
                          ? "rounded border border-sky-300 bg-sky-50 px-2 py-1.5 text-center dark:border-sky-700/60 dark:bg-sky-950/40"
                          : "rounded border border-slate-200 bg-slate-50 px-2 py-1.5 text-center opacity-60 dark:border-zinc-800 dark:bg-zinc-950"
                      }
                    >
                      <div className="figures font-mono text-xs font-semibold text-slate-900 dark:text-zinc-100">
                        P{port.port}
                      </div>
                      <div className="truncate text-[10px] text-slate-500 dark:text-zinc-400">
                        {port.target_node_id ?? "free"}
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
        <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900/40">
          <h3 className="text-xs font-semibold tracking-wider text-slate-500 uppercase dark:text-zinc-400">
            Off-Rack Nodes
          </h3>
          <div className="mt-2 flex flex-wrap gap-2">
            {snapshot.off_rack_nodes.map((nodeId) => (
              <code
                key={nodeId}
                className="rounded-md border border-slate-300 bg-slate-50 px-2.5 py-1 font-mono text-xs text-slate-800 dark:border-zinc-700 dark:bg-zinc-950 dark:text-zinc-200"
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
