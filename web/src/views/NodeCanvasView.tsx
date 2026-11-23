import { useMemo, useState } from "react";
import type { Draft, DriverDescriptor, FleetNode, TopologyEdge } from "@/api/client";
import { SchemaForm } from "@/schema/SchemaForm";
import { SchemaView, StatusBadge } from "@/schema/SchemaView";
import type { JsonSchema } from "@/schema/schema";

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
  drafts,
  drivers,
  onSaveNodeToDraft,
}: {
  nodes: FleetNode[];
  edges: TopologyEdge[];
  drafts: Draft[];
  drivers: DriverDescriptor[];
  onSaveNodeToDraft?: (draftId: string, node: FleetNode) => Promise<void>;
}) {
  const [layer, setLayer] = useState<LayerFilter>("all");
  const [activeDraftId, setActiveDraftId] = useState<string>("committed");
  const [selectedId, setSelectedId] = useState<string | null>(nodes[0]?.id ?? null);
  const [editedConfig, setEditedConfig] = useState<Record<string, unknown> | null>(null);
  const [saveMessage, setSaveMessage] = useState<string | null>(null);

  const activeDraft = useMemo(
    () => drafts.find((item) => item.draft_id === activeDraftId) ?? null,
    [drafts, activeDraftId],
  );
  const activeNodes = activeDraft ? activeDraft.graph.nodes : nodes;
  const activeEdges = activeDraft ? activeDraft.graph.edges : edges;

  const visibleEdges = useMemo(
    () =>
      layer === "all"
        ? activeEdges
        : activeEdges.filter((edge) => EDGE_LAYER[edge.data.kind] === layer),
    [activeEdges, layer],
  );

  const nodeMap = useMemo(() => new Map(activeNodes.map((node) => [node.id, node])), [activeNodes]);
  const selected = selectedId ? (nodeMap.get(selectedId) ?? null) : null;
  const driverMap = useMemo(
    () => new Map(drivers.map((driver) => [driver.node_kind, driver])),
    [drivers],
  );
  const selectedDriver = selected ? (driverMap.get(selected.config.kind) ?? null) : null;

  const selectNode = (node: FleetNode) => {
    setSelectedId(node.id);
    setEditedConfig(null);
    setSaveMessage(null);
  };

  return (
    <section className="mx-auto flex w-full max-w-6xl flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-zinc-50">Node Canvas</h1>
          <p className="text-sm text-zinc-400">
            Typed topology graph with declared node sockets, layer lenses, and schema-driven draft
            editing.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <label className="flex items-center gap-1.5 text-xs text-zinc-400">
            <span>Graph</span>
            <select
              aria-label="Active graph source"
              value={activeDraftId}
              onChange={(event) => {
                setActiveDraftId(event.target.value);
                setEditedConfig(null);
                setSaveMessage(null);
              }}
              className="rounded-md border border-zinc-700 bg-zinc-900 px-2 py-1 text-xs text-zinc-100"
            >
              <option value="committed">Committed (read-only)</option>
              {drafts.map((draft) => (
                <option key={draft.draft_id} value={draft.draft_id}>
                  Draft: {draft.draft_id}
                </option>
              ))}
            </select>
          </label>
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
      </div>

      <div className="grid gap-4 lg:grid-cols-[1fr_22rem]">
        <div className="relative min-h-[34rem] overflow-auto rounded-xl border border-zinc-800 bg-zinc-950 p-4">
          <svg
            aria-label="Topology edges"
            className="pointer-events-none absolute inset-0 h-[920px] w-[1420px]"
          >
            {visibleEdges.map((edge) => {
              const src = nodeMap.get(edge.source_node);
              const dst = nodeMap.get(edge.target_node);
              if (!src || !dst) return null;
              const srcPos = src.canvas_pos ?? { x: 0, y: 0 };
              const dstPos = dst.canvas_pos ?? { x: 0, y: 0 };
              const x1 = srcPos.x + 208;
              const y1 = srcPos.y + 34;
              const x2 = dstPos.x;
              const y2 = dstPos.y + 34;
              const mx = (x1 + x2) / 2;
              return (
                <g key={edge.id}>
                  <path
                    d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
                    fill="none"
                    stroke="#38bdf8"
                    strokeOpacity={0.5}
                    strokeWidth={1.75}
                  />
                  <text
                    x={mx}
                    y={(y1 + y2) / 2 - 4}
                    textAnchor="middle"
                    fill="#94a3b8"
                    fontSize={10}
                  >
                    {edge.data.kind}
                  </text>
                </g>
              );
            })}
          </svg>
          <div className="relative h-[900px] w-[1400px]">
            {activeNodes.map((node) => {
              const active = node.id === selected?.id;
              const drv = driverMap.get(node.config.kind);
              const inSockets = (drv?.sockets ?? []).filter((sock) => sock.direction === "in");
              const outSockets = (drv?.sockets ?? []).filter((sock) => sock.direction === "out");
              return (
                <button
                  key={node.id}
                  type="button"
                  onClick={() => selectNode(node)}
                  style={{ left: node.canvas_pos?.x ?? 0, top: node.canvas_pos?.y ?? 0 }}
                  className={
                    active
                      ? "absolute w-52 rounded-lg border border-sky-500 bg-zinc-900 p-2.5 text-left shadow-lg"
                      : "absolute w-52 rounded-lg border border-zinc-800 bg-zinc-900/90 p-2.5 text-left hover:border-zinc-600"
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
                  {inSockets.length > 0 || outSockets.length > 0 ? (
                    <div className="mt-2 flex items-start justify-between gap-2 border-t border-zinc-800 pt-1.5 text-[10px]">
                      <div className="flex flex-col gap-0.5 text-emerald-300">
                        {inSockets.map((sock) => (
                          <span key={sock.id} data-socket={`in:${sock.id}`}>
                            ● {sock.id}
                          </span>
                        ))}
                      </div>
                      <div className="flex flex-col items-end gap-0.5 text-sky-300">
                        {outSockets.map((sock) => (
                          <span key={sock.id} data-socket={`out:${sock.id}`}>
                            {sock.id} ●
                          </span>
                        ))}
                      </div>
                    </div>
                  ) : null}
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
                  {saveMessage ? (
                    <div
                      role="status"
                      className="rounded-md border border-emerald-700/60 bg-emerald-950/50 px-2.5 py-1.5 text-xs text-emerald-200"
                    >
                      {saveMessage}
                    </div>
                  ) : null}
                  <div className="border-t border-zinc-800 pt-3">
                    {activeDraft && onSaveNodeToDraft ? (
                      <form
                        className="flex flex-col gap-3"
                        onSubmit={(event) => {
                          event.preventDefault();
                          const nextConfig = (editedConfig ??
                            selected.config) as FleetNode["config"];
                          void onSaveNodeToDraft(activeDraft.draft_id, {
                            ...selected,
                            config: nextConfig,
                          }).then(() => setSaveMessage(`Updated ${selected.id} in draft.`));
                        }}
                      >
                        <SchemaForm
                          schema={selectedDriver.config_schema as JsonSchema}
                          value={
                            editedConfig ?? (selected.config as unknown as Record<string, unknown>)
                          }
                          onChange={setEditedConfig}
                          omit={["kind"]}
                        />
                        <button
                          type="submit"
                          className="self-start rounded-md bg-sky-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-sky-500"
                        >
                          Save node to draft
                        </button>
                      </form>
                    ) : (
                      <SchemaView
                        schema={selectedDriver.config_schema as JsonSchema}
                        value={selected.config as unknown as Record<string, unknown>}
                      />
                    )}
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
