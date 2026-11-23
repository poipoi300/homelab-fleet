import { useMemo, useState } from "react";
import type { Draft, DriverDescriptor, FleetNode, SocketSpec, TopologyEdge } from "@/api/client";
import { SchemaForm } from "@/schema/SchemaForm";
import { SchemaView, StatusBadge } from "@/schema/SchemaView";
import type { JsonSchema } from "@/schema/schema";

type LayerFilter = "all" | "physical" | "network" | "apps";
type EdgeKind = TopologyEdge["data"]["kind"];

const EDGE_KINDS: readonly EdgeKind[] = [
  "ethernet",
  "manages_bmc",
  "dns_record",
  "http_upstream",
  "auth_policy",
  "wireguard_peer",
  "hosts_workload",
  "depends_on",
];

const EDGE_LAYER: Record<EdgeKind, Exclude<LayerFilter, "all">> = {
  ethernet: "physical",
  manages_bmc: "physical",
  dns_record: "network",
  wireguard_peer: "network",
  http_upstream: "apps",
  auth_policy: "apps",
  hosts_workload: "apps",
  depends_on: "apps",
};

function findSocket(
  driverMap: Map<string, DriverDescriptor>,
  node: FleetNode | undefined,
  kind: EdgeKind,
  direction: SocketSpec["direction"],
): string | null {
  if (!node) return null;
  const drv = driverMap.get(node.config.kind);
  const match = drv?.sockets.find((sock) => sock.kind === kind && sock.direction === direction);
  return match?.id ?? null;
}

export function NodeCanvasView({
  nodes,
  edges,
  drafts,
  drivers,
  onSaveNodeToDraft,
  onSaveEdgeToDraft,
  onDeleteEdgeFromDraft,
}: {
  nodes: FleetNode[];
  edges: TopologyEdge[];
  drafts: Draft[];
  drivers: DriverDescriptor[];
  onSaveNodeToDraft?: (draftId: string, node: FleetNode) => Promise<void>;
  onSaveEdgeToDraft?: (draftId: string, edge: TopologyEdge) => Promise<void>;
  onDeleteEdgeFromDraft?: (draftId: string, edgeId: string) => Promise<void>;
}) {
  const [layer, setLayer] = useState<LayerFilter>("all");
  const [activeDraftId, setActiveDraftId] = useState<string>("committed");
  const [selectedId, setSelectedId] = useState<string | null>(nodes[0]?.id ?? null);
  const [editedConfig, setEditedConfig] = useState<Record<string, unknown> | null>(null);
  const [saveMessage, setSaveMessage] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);

  // Full 8-kind typed edge editor state for drafts
  const [edgeId, setEdgeId] = useState("");
  const [edgeSourceNode, setEdgeSourceNode] = useState("");
  const [edgeTargetNode, setEdgeTargetNode] = useState("");
  const [edgeKind, setEdgeKind] = useState<EdgeKind>("depends_on");
  const [edgeSwitchPort, setEdgeSwitchPort] = useState("12");
  const [edgeHostOrFqdn, setEdgeHostOrFqdn] = useState("app.home.arpa");
  const [edgeUpstreamPort, setEdgeUpstreamPort] = useState("8000");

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
  const selectedEdges = useMemo(
    () =>
      selected
        ? activeEdges.filter(
            (edge) => edge.source_node === selected.id || edge.target_node === selected.id,
          )
        : [],
    [activeEdges, selected],
  );

  const selectNode = (node: FleetNode) => {
    setSelectedId(node.id);
    setEditedConfig(null);
    setSaveMessage(null);
    setSaveError(null);
  };

  const buildTypedEdge = (): TopologyEdge | null => {
    const id = edgeId.trim();
    const srcId = edgeSourceNode || activeNodes[0]?.id || "";
    const dstId = edgeTargetNode || activeNodes[1]?.id || "";
    if (!id || !srcId || !dstId || srcId === dstId) return null;
    const srcNode = nodeMap.get(srcId);
    const dstNode = nodeMap.get(dstId);
    const srcSocket = findSocket(driverMap, srcNode, edgeKind, "out");
    const dstSocket = findSocket(driverMap, dstNode, edgeKind, "in");
    const fallbackSockets: Record<EdgeKind, [string, string]> = {
      ethernet: ["ports", dstNode?.config.kind === "gateway" ? "lan-uplink" : "nic"],
      manages_bmc: ["manages", "bmc"],
      dns_record: ["records", "dns-target"],
      http_upstream: ["upstreams", "http-in"],
      auth_policy: ["policies", "auth"],
      wireguard_peer: ["peers", "wg-client"],
      hosts_workload: ["workloads", "hosted-on"],
      depends_on: ["depends", "dep-in"],
    };
    const [defaultSrc, defaultDst] = fallbackSockets[edgeKind];
    const source_socket = srcSocket ?? defaultSrc;
    const target_socket = dstSocket ?? defaultDst;

    const host = edgeHostOrFqdn.trim() || "app.home.arpa";
    const dataMap: Record<EdgeKind, TopologyEdge["data"]> = {
      ethernet: {
        kind: "ethernet",
        switch_port: Number.parseInt(edgeSwitchPort, 10) || 1,
        vlan_id: 1,
        trunk_vlans: [],
        poe: false,
        speed_mbps: 1000,
      },
      manages_bmc: { kind: "manages_bmc", channel: "lanplus" },
      dns_record: { kind: "dns_record", fqdn: host, record_type: "A", target_ip: null },
      http_upstream: {
        kind: "http_upstream",
        hostname: host,
        upstream_port: Number.parseInt(edgeUpstreamPort, 10) || 8000,
        tls_upstream: false,
        websocket: false,
        auth_required: true,
      },
      auth_policy: {
        kind: "auth_policy",
        domain_pattern: host,
        policy: "two_factor",
        justification: null,
      },
      wireguard_peer: {
        kind: "wireguard_peer",
        allowed_ips: ["10.8.0.10/32"],
        keepalive_s: 25,
      },
      hosts_workload: { kind: "hosts_workload", isolation: "native" },
      depends_on: { kind: "depends_on", hard: true },
    };

    return {
      id,
      source_node: srcId,
      source_socket,
      target_node: dstId,
      target_socket,
      data: dataMap[edgeKind],
    };
  };

  return (
    <section className="mx-auto flex w-full max-w-6xl flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-900 dark:text-zinc-50">Node Canvas</h1>
          <p className="text-sm text-slate-600 dark:text-zinc-400">
            Typed topology graph with declared node sockets, layer lenses, and schema-driven draft
            editing.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <label className="flex items-center gap-1.5 text-xs text-slate-600 dark:text-zinc-400">
            <span>Graph</span>
            <select
              aria-label="Active graph source"
              value={activeDraftId}
              onChange={(event) => {
                setActiveDraftId(event.target.value);
                setEditedConfig(null);
                setSaveMessage(null);
                setSaveError(null);
              }}
              className="rounded-md border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-100"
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
                    ? "rounded-md border border-sky-500 bg-sky-50 px-3 py-1 text-xs font-medium text-sky-900 dark:border-sky-600 dark:bg-sky-950/60 dark:text-sky-200"
                    : "rounded-md border border-slate-200 bg-white px-3 py-1 text-xs font-medium text-slate-600 hover:text-slate-900 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-200"
                }
              >
                {option}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-[1fr_22rem]">
        <div className="relative min-h-[34rem] overflow-auto rounded-xl border border-slate-200 bg-slate-100/70 p-4 dark:border-zinc-800 dark:bg-zinc-950">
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
                    stroke="#0284c7"
                    strokeOpacity={0.55}
                    strokeWidth={1.75}
                  />
                  <text
                    x={mx}
                    y={(y1 + y2) / 2 - 4}
                    textAnchor="middle"
                    fill="#64748b"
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
                      ? "absolute w-52 rounded-lg border border-sky-500 bg-white p-2.5 text-left shadow-lg dark:bg-zinc-900"
                      : "absolute w-52 rounded-lg border border-slate-300 bg-white/95 p-2.5 text-left hover:border-slate-400 dark:border-zinc-800 dark:bg-zinc-900/90 dark:hover:border-zinc-600"
                  }
                >
                  <div className="flex items-center justify-between gap-1">
                    <span className="truncate text-xs font-semibold text-slate-900 dark:text-zinc-100">
                      {node.label}
                    </span>
                  </div>
                  <div className="mt-1 flex items-center justify-between text-[11px] text-slate-500 dark:text-zinc-400">
                    <span className="font-mono">{node.config.kind}</span>
                    <span>{node.lifecycle}</span>
                  </div>
                  {inSockets.length > 0 || outSockets.length > 0 ? (
                    <div className="mt-2 flex items-start justify-between gap-2 border-t border-slate-200 pt-1.5 text-[10px] dark:border-zinc-800">
                      <div className="flex flex-col gap-0.5 text-emerald-700 dark:text-emerald-300">
                        {inSockets.map((sock) => (
                          <span key={sock.id} data-socket={`in:${sock.id}`}>
                            ● {sock.id}
                          </span>
                        ))}
                      </div>
                      <div className="flex flex-col items-end gap-0.5 text-sky-700 dark:text-sky-300">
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

        <aside className="flex flex-col gap-3 rounded-xl border border-slate-200 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900/60">
          {saveError ? (
            <div
              role="alert"
              className="rounded-md border border-rose-300 bg-rose-50 px-2.5 py-1.5 text-xs text-rose-800 dark:border-rose-700/70 dark:bg-rose-950/60 dark:text-rose-200"
            >
              {saveError}
            </div>
          ) : null}
          {saveMessage ? (
            <div
              role="status"
              className="rounded-md border border-emerald-300 bg-emerald-50 px-2.5 py-1.5 text-xs text-emerald-800 dark:border-emerald-700/60 dark:bg-emerald-950/50 dark:text-emerald-200"
            >
              {saveMessage}
            </div>
          ) : null}

          {selected ? (
            <>
              <div className="flex items-start justify-between gap-2">
                <div>
                  <h2 className="text-sm font-semibold text-slate-900 dark:text-zinc-100">
                    {selected.label}
                  </h2>
                  <code className="font-mono text-xs text-slate-500 dark:text-zinc-400">
                    {selected.id}
                  </code>
                </div>
                <StatusBadge
                  label={selected.lifecycle}
                  tone={selected.lifecycle === "live" ? "good" : "info"}
                />
              </div>
              {selectedDriver ? (
                <>
                  <p className="text-xs text-slate-600 dark:text-zinc-400">
                    {selectedDriver.description}
                  </p>
                  <div className="border-t border-slate-200 pt-3 dark:border-zinc-800">
                    {activeDraft && onSaveNodeToDraft ? (
                      <form
                        className="flex flex-col gap-3"
                        onSubmit={(event) => {
                          event.preventDefault();
                          setSaveError(null);
                          const nextConfig = (editedConfig ??
                            selected.config) as FleetNode["config"];
                          void onSaveNodeToDraft(activeDraft.draft_id, {
                            ...selected,
                            config: nextConfig,
                          })
                            .then(() => setSaveMessage(`Updated ${selected.id} in draft.`))
                            .catch((err: unknown) => {
                              setSaveMessage(null);
                              setSaveError(String(err));
                            });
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

              {activeDraft && onDeleteEdgeFromDraft && selectedEdges.length > 0 ? (
                <div className="flex flex-col gap-1.5 border-t border-slate-200 pt-3 dark:border-zinc-800">
                  <h3 className="text-xs font-semibold text-slate-800 dark:text-zinc-200">
                    Connected Edges ({selectedEdges.length})
                  </h3>
                  <ul className="flex flex-col gap-1">
                    {selectedEdges.map((edge) => (
                      <li
                        key={edge.id}
                        className="flex items-center justify-between gap-2 rounded border border-slate-200 bg-slate-50 px-2 py-1 text-[11px] dark:border-zinc-800 dark:bg-zinc-950"
                      >
                        <span className="truncate font-mono text-slate-700 dark:text-zinc-300">
                          {edge.id} ({edge.data.kind})
                        </span>
                        <button
                          type="button"
                          aria-label={`Delete edge ${edge.id}`}
                          onClick={() => {
                            setSaveError(null);
                            void onDeleteEdgeFromDraft(activeDraft.draft_id, edge.id)
                              .then(() => setSaveMessage(`Deleted edge ${edge.id} from draft.`))
                              .catch((err: unknown) => {
                                setSaveMessage(null);
                                setSaveError(String(err));
                              });
                          }}
                          className="rounded border border-rose-300 px-1.5 py-0.5 text-[10px] font-medium text-rose-700 hover:bg-rose-50 dark:border-rose-800 dark:text-rose-300 dark:hover:bg-rose-950/60"
                        >
                          Remove
                        </button>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}
            </>
          ) : (
            <p className="text-xs text-slate-600 dark:text-zinc-400">
              Select a node to inspect its schema.
            </p>
          )}

          {activeDraft && onSaveEdgeToDraft && activeNodes.length >= 2 ? (
            <form
              className="flex flex-col gap-2 border-t border-slate-200 pt-3 dark:border-zinc-800"
              onSubmit={(event) => {
                event.preventDefault();
                setSaveError(null);
                const built = buildTypedEdge();
                if (!built) {
                  setSaveError("Edge ID and two distinct nodes are required.");
                  return;
                }
                void onSaveEdgeToDraft(activeDraft.draft_id, built)
                  .then(() => {
                    setEdgeId("");
                    setSaveMessage(`Added edge ${built.id} to draft.`);
                  })
                  .catch((err: unknown) => {
                    setSaveMessage(null);
                    setSaveError(String(err));
                  });
              }}
            >
              <h3 className="text-xs font-semibold text-slate-800 dark:text-zinc-200">
                Add Edge to Draft
              </h3>
              <input
                type="text"
                aria-label="New edge ID"
                placeholder="edge-id (e.g. dep-app-db)"
                value={edgeId}
                onChange={(event) => setEdgeId(event.target.value)}
                className="rounded-md border border-slate-300 bg-slate-50 px-2 py-1 font-mono text-xs text-slate-900 dark:border-zinc-700 dark:bg-zinc-950 dark:text-zinc-100"
              />
              <select
                aria-label="Edge kind"
                value={edgeKind}
                onChange={(event) => setEdgeKind(event.target.value as EdgeKind)}
                className="rounded-md border border-slate-300 bg-slate-50 px-2 py-1 text-xs text-slate-900 dark:border-zinc-700 dark:bg-zinc-950 dark:text-zinc-100"
              >
                {EDGE_KINDS.map((kind) => (
                  <option key={kind} value={kind}>
                    {kind}
                  </option>
                ))}
              </select>
              <div className="grid grid-cols-2 gap-1.5">
                <select
                  aria-label="Edge source node"
                  value={edgeSourceNode || activeNodes[0]?.id || ""}
                  onChange={(event) => setEdgeSourceNode(event.target.value)}
                  className="rounded-md border border-slate-300 bg-slate-50 px-2 py-1 text-xs text-slate-900 dark:border-zinc-700 dark:bg-zinc-950 dark:text-zinc-100"
                >
                  {activeNodes.map((node) => (
                    <option key={node.id} value={node.id}>
                      {node.id}
                    </option>
                  ))}
                </select>
                <select
                  aria-label="Edge target node"
                  value={edgeTargetNode || activeNodes[1]?.id || ""}
                  onChange={(event) => setEdgeTargetNode(event.target.value)}
                  className="rounded-md border border-slate-300 bg-slate-50 px-2 py-1 text-xs text-slate-900 dark:border-zinc-700 dark:bg-zinc-950 dark:text-zinc-100"
                >
                  {activeNodes.map((node) => (
                    <option key={node.id} value={node.id}>
                      {node.id}
                    </option>
                  ))}
                </select>
              </div>
              {edgeKind === "ethernet" ? (
                <input
                  type="number"
                  aria-label="Ethernet switch port"
                  min={1}
                  max={64}
                  value={edgeSwitchPort}
                  onChange={(event) => setEdgeSwitchPort(event.target.value)}
                  className="figures rounded-md border border-slate-300 bg-slate-50 px-2 py-1 text-xs text-slate-900 dark:border-zinc-700 dark:bg-zinc-950 dark:text-zinc-100"
                />
              ) : null}
              {edgeKind === "dns_record" ||
              edgeKind === "http_upstream" ||
              edgeKind === "auth_policy" ? (
                <input
                  type="text"
                  aria-label="Edge hostname or pattern"
                  placeholder="app.home.arpa"
                  value={edgeHostOrFqdn}
                  onChange={(event) => setEdgeHostOrFqdn(event.target.value)}
                  className="rounded-md border border-slate-300 bg-slate-50 px-2 py-1 font-mono text-xs text-slate-900 dark:border-zinc-700 dark:bg-zinc-950 dark:text-zinc-100"
                />
              ) : null}
              {edgeKind === "http_upstream" ? (
                <input
                  type="number"
                  aria-label="HTTP upstream port"
                  min={1}
                  max={65535}
                  value={edgeUpstreamPort}
                  onChange={(event) => setEdgeUpstreamPort(event.target.value)}
                  className="figures rounded-md border border-slate-300 bg-slate-50 px-2 py-1 text-xs text-slate-900 dark:border-zinc-700 dark:bg-zinc-950 dark:text-zinc-100"
                />
              ) : null}
              <button
                type="submit"
                className="self-start rounded-md border border-sky-600 bg-sky-600 px-3 py-1 text-xs font-medium text-white hover:bg-sky-500"
              >
                Add edge to draft
              </button>
            </form>
          ) : null}
        </aside>
      </div>
    </section>
  );
}
