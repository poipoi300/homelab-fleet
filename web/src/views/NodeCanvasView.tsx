import { useMemo, useState } from "react";
import { SchemaView, StatusBadge } from "@/schema/SchemaView";
import type { JsonSchema } from "@/schema/schema";

export interface CanvasNode {
  id: string;
  label: string;
  lifecycle: "live" | "planned" | "decommissioned";
  control_plane_role: string;
  config: Record<string, unknown> & { kind: string };
  canvas_pos: { x: number; y: number };
}

export interface CanvasEdge {
  id: string;
  source_node: string;
  source_socket: string;
  target_node: string;
  target_socket: string;
  data: Record<string, unknown> & { kind: string };
}

export interface DriverCatalogEntry {
  node_kind: string;
  title: string;
  description: string;
  category: string;
  transport: string;
  config_schema: JsonSchema;
}

type LayerFilter = "all" | "physical" | "network" | "apps";

const EDGE_LAYER: Record<string, Exclude<LayerFilter, "all">> = {
  ethernet: "physical",
  manages_bmc: "physical",
  dns_record: "network",
  wireguard_peer: "network",
  http_upstream: "apps",
  auth_policy: "apps",
  hosts_workload: "apps",
  depends_on: "apps",
};

export function NodeCanvasView({
  nodes,
  edges,
  drivers,
}: {
  nodes: CanvasNode[];
  edges: CanvasEdge[];
  drivers: DriverCatalogEntry[];
}) {
  const [layer, setLayer] = useState<LayerFilter>("all");
  const [selectedId, setSelectedId] = useState<string | null>(nodes[0]?.id ?? null);

  const visibleEdges = useMemo(
    () => (layer === "all" ? edges : edges.filter((edge) => EDGE_LAYER[edge.data.kind] === layer)),
    [edges, layer],
  );

  const nodeMap = useMemo(() => new Map(nodes.map((node) => [node.id, node])), [nodes]);
  const selected = selectedId ? (nodeMap.get(selectedId) ?? null) : null;
  const driverMap = useMemo(
    () => new Map(drivers.map((driver) => [driver.node_kind, driver])),
    [drivers],
  );
  const selectedDriver = selected ? (driverMap.get(selected.config.kind) ?? null) : null;

  return (
    <section className="mx-auto flex w-full max-w-6xl flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-zinc-50">Node Canvas</h1>
          <p className="text-sm text-zinc-400">
            Typed topology graph with layer lenses and schema-driven node inspection.
          </p>
        </div>
        <div className="flex gap-1.5" role="tablist" aria-label="Canvas layer filter">
          {(["all", "physical", "network", "apps"] as const).map((option) => (
            <button
              key={option}
              type="button"
              role="tab"
              aria-selected={layer === option}
              onClick={() => setLayer(option)}
              className={
                layer === option
                  ? "rounded-md border border-sky-600 bg-sky-950/60 px-3 py-1 text-xs font-medium text-sky-200"
                  : "rounded-md border border-zinc-800 bg-zinc-900 px-3 py-1 text-xs font-medium text-zinc-400 hover:text-zinc-200"
              }
            >
              {option}
            </button>
          ))}
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-[1fr_20rem]">
        <div className="relative min-h-[34rem] overflow-auto rounded-xl border border-zinc-800 bg-zinc-950 p-4">
          <svg
            aria-label="Topology edges"
            className="pointer-events-none absolute inset-0 h-[920px] w-[1420px]"
          >
            {visibleEdges.map((edge) => {
              const src = nodeMap.get(edge.source_node);
              const dst = nodeMap.get(edge.target_node);
              if (!src || !dst) return null;
              const x1 = src.canvas_pos.x + 190;
              const y1 = src.canvas_pos.y + 30;
              const x2 = dst.canvas_pos.x;
              const y2 = dst.canvas_pos.y + 30;
              const mx = (x1 + x2) / 2;
              return (
                <path
                  key={edge.id}
                  d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
                  fill="none"
                  stroke="#38bdf8"
                  strokeOpacity={0.45}
                  strokeWidth={1.75}
                />
              );
            })}
          </svg>
          <div className="relative h-[900px] w-[1400px]">
            {nodes.map((node) => {
              const active = node.id === selected?.id;
              return (
                <button
                  key={node.id}
                  type="button"
                  onClick={() => setSelectedId(node.id)}
                  style={{ left: node.canvas_pos.x, top: node.canvas_pos.y }}
                  className={
                    active
                      ? "absolute w-48 rounded-lg border border-sky-500 bg-zinc-900 p-2.5 text-left shadow-lg"
                      : "absolute w-48 rounded-lg border border-zinc-800 bg-zinc-900/90 p-2.5 text-left hover:border-zinc-600"
                  }
                >
                  <div className="flex items-center justify-between gap-1">
                    <span className="truncate text-xs font-semibold text-zinc-100">
                      {node.label}
                    </span>
                  </div>
                  <div className="mt-1 flex items-center justify-between text-[11px] text-zinc-400">
                    <span className="font-mono">{node.config.kind}</span>
                    <span>{node.lifecycle}</span>
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        <aside className="flex flex-col gap-3 rounded-xl border border-zinc-800 bg-zinc-900/60 p-4">
          {selected ? (
            <>
              <div className="flex items-start justify-between gap-2">
                <div>
                  <h2 className="text-sm font-semibold text-zinc-100">{selected.label}</h2>
                  <code className="font-mono text-xs text-zinc-400">{selected.id}</code>
                </div>
                <StatusBadge
                  label={selected.lifecycle}
                  tone={selected.lifecycle === "live" ? "good" : "info"}
                />
              </div>
              {selectedDriver ? (
                <>
                  <p className="text-xs text-zinc-400">{selectedDriver.description}</p>
                  <div className="border-t border-zinc-800 pt-3">
                    <SchemaView schema={selectedDriver.config_schema} value={selected.config} />
                  </div>
                </>
              ) : null}
            </>
          ) : (
            <p className="text-xs text-zinc-400">Select a node to inspect its schema.</p>
          )}
        </aside>
      </div>
    </section>
  );
}
