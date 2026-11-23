import { StatusBadge } from "@/schema/SchemaView";

export interface RackSnapshotData {
  racks: {
    rack: {
      id: string;
      name: string;
      total_u: number;
      chassis_id: string | null;
      blade_rows: number;
      blade_cols: number;
    };
    u_units: {
      node_id: string;
      label: string;
      kind: string;
      lifecycle: "live" | "planned" | "decommissioned";
      u_start: number;
      u_height: number;
      management_ip: string | null;
    }[];
    blade_cells: {
      row: number;
      col: number;
      expected_hostname: string;
      node_id: string | null;
      label: string | null;
      lifecycle: "live" | "planned" | "decommissioned" | "empty";
      management_ip: string | null;
      bmc_ip: string | null;
    }[];
    switch_ports: {
      switch_id: string;
      port: number;
      vlan_id: number | null;
      poe: boolean;
      speed_mbps: number | null;
      target_node_id: string | null;
      target_label: string | null;
    }[];
  }[];
  off_rack_nodes: string[];
}

export function RackMapView({ snapshot }: { snapshot: RackSnapshotData }) {
  return (
    <section className="mx-auto flex w-full max-w-6xl flex-col gap-6">
      <div>
        <h1 className="text-xl font-semibold text-zinc-50">Physical Rack Map</h1>
        <p className="text-sm text-zinc-400">
          U-slot layout, blade matrix (truenas-r&#123;row&#125;-c&#123;col&#125;), and UniFi switch
          faceplate ports.
        </p>
      </div>

      {snapshot.racks.map((entry) => (
        <div
          key={entry.rack.id}
          className="flex flex-col gap-5 rounded-xl border border-zinc-800 bg-zinc-900/50 p-5"
        >
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-zinc-100">{entry.rack.name}</h2>
            <span className="figures text-xs text-zinc-400">{entry.rack.total_u}U rack</span>
          </div>

          <div className="grid gap-6 lg:grid-cols-2">
            <div className="flex flex-col gap-2">
              <h3 className="text-xs font-semibold tracking-wider text-zinc-400 uppercase">
                Rack Units
              </h3>
              {entry.u_units.map((unit) => (
                <div
                  key={unit.node_id}
                  className="flex items-center justify-between rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2"
                >
                  <div className="flex items-center gap-3">
                    <span className="figures w-10 font-mono text-xs text-zinc-500">
                      U{unit.u_start}
                    </span>
                    <div>
                      <div className="text-sm font-medium text-zinc-100">{unit.label}</div>
                      <div className="figures font-mono text-xs text-zinc-400">
                        {unit.management_ip ?? unit.kind}
                      </div>
                    </div>
                  </div>
                  <StatusBadge
                    label={unit.lifecycle}
                    tone={unit.lifecycle === "live" ? "good" : "info"}
                  />
                </div>
              ))}
            </div>

            {entry.blade_cells.length > 0 ? (
              <div className="flex flex-col gap-2">
                <h3 className="text-xs font-semibold tracking-wider text-zinc-400 uppercase">
                  Blade Chassis ({entry.rack.blade_rows} × {entry.rack.blade_cols})
                </h3>
                <div
                  className="grid gap-3"
                  style={{
                    gridTemplateColumns: `repeat(${entry.rack.blade_cols}, minmax(0, 1fr))`,
                  }}
                >
                  {entry.blade_cells.map((cell) => (
                    <div
                      key={cell.expected_hostname}
                      className={
                        cell.lifecycle === "live"
                          ? "rounded-lg border border-emerald-800/60 bg-emerald-950/20 p-3"
                          : "rounded-lg border border-dashed border-zinc-700 bg-zinc-950/70 p-3"
                      }
                    >
                      <div className="flex items-center justify-between gap-2">
                        <code className="figures font-mono text-xs font-semibold text-zinc-100">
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
                      <div className="figures mt-2 space-y-0.5 font-mono text-xs text-zinc-400">
                        <div>Host: {cell.management_ip ?? "unassigned"}</div>
                        <div>IPMI: {cell.bmc_ip ?? "unassigned"}</div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            ) : null}
          </div>

          {entry.switch_ports.length > 0 ? (
            <div className="flex flex-col gap-2">
              <h3 className="text-xs font-semibold tracking-wider text-zinc-400 uppercase">
                Switch Faceplate ({entry.switch_ports.length} ports)
              </h3>
              <div className="grid grid-cols-6 gap-1.5 sm:grid-cols-12">
                {entry.switch_ports.map((port) => (
                  <div
                    key={`${port.switch_id}-${port.port}`}
                    title={
                      port.target_label
                        ? `Port ${port.port}: ${port.target_label} (VLAN ${port.vlan_id ?? 1})`
                        : `Port ${port.port}: unused`
                    }
                    className={
                      port.target_node_id
                        ? "rounded border border-sky-700/60 bg-sky-950/40 px-2 py-1.5 text-center"
                        : "rounded border border-zinc-800 bg-zinc-950 px-2 py-1.5 text-center opacity-50"
                    }
                  >
                    <div className="figures font-mono text-xs font-semibold text-zinc-100">
                      P{port.port}
                    </div>
                    <div className="truncate text-[10px] text-zinc-400">
                      {port.target_node_id ?? "free"}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          ) : null}
        </div>
      ))}

      {snapshot.off_rack_nodes.length > 0 ? (
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/40 p-4">
          <h3 className="text-xs font-semibold tracking-wider text-zinc-400 uppercase">
            Off-Rack Nodes
          </h3>
          <div className="mt-2 flex flex-wrap gap-2">
            {snapshot.off_rack_nodes.map((nodeId) => (
              <code
                key={nodeId}
                className="rounded-md border border-zinc-700 bg-zinc-950 px-2.5 py-1 font-mono text-xs text-zinc-200"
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
