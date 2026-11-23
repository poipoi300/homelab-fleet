import { useEffect, useMemo, useRef, useState } from "react";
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

const TRUENAS_OVERRIDE_SYNC_FIELDS = new Set([
  "hostname",
  "custom_hostname",
  "management_ip",
  "api_url",
  "bmc_node_id",
  "zfs_pools",
]);

export function syncProfileBackedNode(
  selected: FleetNode,
  nextConfig: FleetNode["config"],
): FleetNode {
  if (!selected.profile_id) {
    return { ...selected, config: nextConfig };
  }
  const oldCfg = selected.config as unknown as Record<string, unknown>;
  const syncedCfg: Record<string, unknown> = {
    ...(nextConfig as unknown as Record<string, unknown>),
  };
  const nextParams: Record<string, string | number | boolean> = { ...(selected.params ?? {}) };
  const nextOverrides: Record<string, unknown> = {
    ...((selected.overrides as Record<string, unknown> | undefined) ?? {}),
  };
  const isTrueNas = syncedCfg.kind === "truenas_blade";
  const skipOverrideFields = new Set<string>();

  if (
    typeof nextParams.mgmt_ip === "string" &&
    typeof syncedCfg.management_ip === "string" &&
    syncedCfg.management_ip !== oldCfg.management_ip
  ) {
    const oldIp = typeof oldCfg.management_ip === "string" ? oldCfg.management_ip : "";
    nextParams.mgmt_ip = syncedCfg.management_ip;
    delete nextOverrides.management_ip;
    skipOverrideFields.add("management_ip");
    if (
      typeof syncedCfg.api_url === "string" &&
      syncedCfg.api_url === oldCfg.api_url &&
      oldIp &&
      oldCfg.api_url === `https://${oldIp}`
    ) {
      syncedCfg.api_url = `https://${syncedCfg.management_ip}`;
      delete nextOverrides.api_url;
      skipOverrideFields.add("api_url");
    }
  }

  for (const [field, value] of Object.entries(syncedCfg)) {
    if (field === "kind" || skipOverrideFields.has(field)) continue;
    if (isTrueNas && !TRUENAS_OVERRIDE_SYNC_FIELDS.has(field)) continue;
    if (!isTrueNas && (field.endsWith("_ref") || field.endsWith("_secret"))) continue;
    if (JSON.stringify(value) !== JSON.stringify(oldCfg[field])) {
      nextOverrides[field] = value;
    }
  }

  return {
    ...selected,
    params: nextParams,
    overrides: nextOverrides as FleetNode["overrides"],
    config: syncedCfg as unknown as FleetNode["config"],
  };
}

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
  const activeDraftIdRef = useRef<string>(activeDraftId);
  const [selectedId, setSelectedId] = useState<string | null>(nodes[0]?.id ?? null);
  const selectedIdRef = useRef<string | null>(selectedId);
  const [editedConfig, setEditedConfig] = useState<Record<string, unknown> | null>(null);
  const [saveMessage, setSaveMessage] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);

  // Full 8-kind typed edge editor state for drafts
  const [edgeId, setEdgeId] = useState("");
  const [edgeSourceNode, setEdgeSourceNode] = useState("");
  const [edgeTargetNode, setEdgeTargetNode] = useState("");
  const [edgeKind, setEdgeKind] = useState<EdgeKind>("depends_on");
  const [edgeSwitchPort, setEdgeSwitchPort] = useState("12");
  const [edgeVlanId, setEdgeVlanId] = useState("1");
  const [edgeHostOrFqdn, setEdgeHostOrFqdn] = useState("app.home.arpa");
  const [edgeDnsRecordType, setEdgeDnsRecordType] = useState<"A" | "AAAA" | "CNAME">("A");
  const [edgeDnsTargetIp, setEdgeDnsTargetIp] = useState("");
  const [edgeUpstreamPort, setEdgeUpstreamPort] = useState("8000");
  const [edgeAuthRequired, setEdgeAuthRequired] = useState(true);
  const [edgeWebsocket, setEdgeWebsocket] = useState(false);
  const [edgeTlsUpstream, setEdgeTlsUpstream] = useState(false);
  const [edgeAuthPolicy, setEdgeAuthPolicy] = useState<
    "two_factor" | "one_factor" | "bypass" | "deny"
  >("two_factor");
  const [edgeAuthJustification, setEdgeAuthJustification] = useState("");
  const [edgeIsolation, setEdgeIsolation] = useState<"native" | "docker" | "vm" | "lxc">("native");
  const [edgeAllowedIps, setEdgeAllowedIps] = useState("10.8.0.10/32");
  const [edgeTrunkVlans, setEdgeTrunkVlans] = useState("");
  const [edgePoe, setEdgePoe] = useState(false);
  const [edgeSpeedMbps, setEdgeSpeedMbps] = useState("1000");
  const [edgeBmcChannel, setEdgeBmcChannel] = useState("lanplus");
  const [edgeKeepaliveS, setEdgeKeepaliveS] = useState("25");
  const [edgeHardDep, setEdgeHardDep] = useState(true);
  const [zoomMode, setZoomMode] = useState<"fit" | "75" | "100">("75");
  const [viewportWidth, setViewportWidth] = useState<number>(800);
  const canvasViewportRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const el = canvasViewportRef.current;
    if (!el) return;
    const syncWidth = () => {
      if (el.clientWidth > 0) setViewportWidth(el.clientWidth);
    };
    syncWidth();
    if (typeof ResizeObserver !== "undefined") {
      const obs = new ResizeObserver(syncWidth);
      obs.observe(el);
      return () => obs.disconnect();
    }
    window.addEventListener("resize", syncWidth);
    return () => window.removeEventListener("resize", syncWidth);
  }, []);

  useEffect(() => {
    selectedIdRef.current = selectedId;
  }, [selectedId]);

  useEffect(() => {
    activeDraftIdRef.current = activeDraftId;
  }, [activeDraftId]);

  useEffect(() => {
    if (activeDraftId !== "committed" && !drafts.some((item) => item.draft_id === activeDraftId)) {
      setActiveDraftId("committed");
      setEditedConfig(null);
    }
  }, [activeDraftId, drafts]);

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

  const compatibleSourceNodes = useMemo(() => {
    if (driverMap.size === 0) return activeNodes;
    const filtered = activeNodes.filter(
      (node) => findSocket(driverMap, node, edgeKind, "out") !== null,
    );
    return filtered.length > 0 ? filtered : activeNodes;
  }, [activeNodes, driverMap, edgeKind]);
  const compatibleTargetNodes = useMemo(() => {
    if (driverMap.size === 0) return activeNodes;
    const filtered = activeNodes.filter(
      (node) => findSocket(driverMap, node, edgeKind, "in") !== null,
    );
    return filtered.length > 0 ? filtered : activeNodes;
  }, [activeNodes, driverMap, edgeKind]);
  const effectiveSourceNode =
    compatibleSourceNodes.some((node) => node.id === edgeSourceNode) &&
    compatibleTargetNodes.some((target) => target.id !== edgeSourceNode)
      ? edgeSourceNode
      : (compatibleSourceNodes.find((node) =>
          compatibleTargetNodes.some((target) => target.id !== node.id),
        )?.id ??
        compatibleSourceNodes[0]?.id ??
        "");
  const effectiveTargetNode =
    compatibleTargetNodes.some((node) => node.id === edgeTargetNode) &&
    edgeTargetNode !== effectiveSourceNode
      ? edgeTargetNode
      : (compatibleTargetNodes.find((node) => node.id !== effectiveSourceNode)?.id ??
        compatibleTargetNodes[0]?.id ??
        "");

  const selectNode = (node: FleetNode) => {
    setSelectedId(node.id);
    setEditedConfig(null);
    setSaveMessage(null);
    setSaveError(null);
  };

  const buildTypedEdge = (): TopologyEdge | null => {
    const id = edgeId.trim();
    const srcId = effectiveSourceNode;
    const dstId = effectiveTargetNode;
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
    const allowedIps = edgeAllowedIps
      .split(",")
      .map((item) => item.trim())
      .filter(Boolean);
    const trunkVlans = edgeTrunkVlans
      .split(",")
      .map((item) => item.trim())
      .filter((item) => /^\d+$/.test(item))
      .map((item) => Number.parseInt(item, 10));
    const parsedSpeed = edgeSpeedMbps.trim() === "" ? null : Number.parseInt(edgeSpeedMbps, 10);
    const parsedKeepalive =
      edgeKeepaliveS.trim() === "" ? null : Number.parseInt(edgeKeepaliveS, 10);
    const dataMap: Record<EdgeKind, TopologyEdge["data"]> = {
      ethernet: {
        kind: "ethernet",
        switch_port: Number.parseInt(edgeSwitchPort, 10) || 1,
        vlan_id: Number.parseInt(edgeVlanId, 10) || 1,
        trunk_vlans: trunkVlans,
        poe: edgePoe,
        speed_mbps: parsedSpeed !== null && !Number.isNaN(parsedSpeed) ? parsedSpeed : null,
      },
      manages_bmc: { kind: "manages_bmc", channel: edgeBmcChannel.trim() || "lanplus" },
      dns_record: {
        kind: "dns_record",
        fqdn: host,
        record_type: edgeDnsRecordType,
        target_ip: edgeDnsTargetIp.trim() || null,
      },
      http_upstream: {
        kind: "http_upstream",
        hostname: host,
        upstream_port: Number.parseInt(edgeUpstreamPort, 10) || 8000,
        tls_upstream: edgeTlsUpstream,
        websocket: edgeWebsocket,
        auth_required: edgeAuthRequired,
      },
      auth_policy: {
        kind: "auth_policy",
        domain_pattern: host,
        policy: edgeAuthPolicy,
        justification: edgeAuthJustification.trim() || null,
      },
      wireguard_peer: {
        kind: "wireguard_peer",
        allowed_ips: allowedIps.length > 0 ? allowedIps : ["10.8.0.10/32"],
        keepalive_s:
          parsedKeepalive !== null && !Number.isNaN(parsedKeepalive) ? parsedKeepalive : null,
      },
      hosts_workload: { kind: "hosts_workload", isolation: edgeIsolation },
      depends_on: { kind: "depends_on", hard: edgeHardDep },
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

  const canvasBounds = useMemo(() => {
    let maxX = 1100;
    let maxY = 820;
    for (const node of activeNodes) {
      const pos = node.canvas_pos ?? { x: 0, y: 0 };
      if (pos.x > maxX) maxX = pos.x;
      if (pos.y > maxY) maxY = pos.y;
    }
    return { width: maxX + 280, height: maxY + 240 };
  }, [activeNodes]);

  const canvasScale =
    zoomMode === "100"
      ? 1
      : zoomMode === "75"
        ? 0.75
        : Math.min(1, Math.max(0.5, (viewportWidth - 40) / canvasBounds.width));

  const edgeGeometries = useMemo(() => {
    const socketOffsetFor = (
      node: FleetNode,
      socketId: string,
      direction: "in" | "out",
    ): number => {
      const drv = driverMap.get(node.config.kind);
      const socks = (drv?.sockets ?? []).filter((sock) => sock.direction === direction);
      const sockIndex = socks.findIndex((sock) => sock.id === socketId);
      if (sockIndex < 0) return 38;
      return 70 + sockIndex * 18;
    };
    const labelForEdge = (edge: TopologyEdge): string => {
      const data = edge.data;
      if (data.kind === "ethernet") return `P${data.switch_port} · V${data.vlan_id}`;
      if (data.kind === "http_upstream") return data.hostname;
      if (data.kind === "dns_record") return `${data.record_type} ${data.fqdn}`;
      if (data.kind === "auth_policy") return `auth:${data.policy}`;
      if (data.kind === "hosts_workload") return `hosts:${data.isolation}`;
      if (data.kind === "manages_bmc") return `bmc:${data.channel}`;
      if (data.kind === "wireguard_peer") return data.allowed_ips[0] ?? "wireguard";
      return data.hard ? "depends:hard" : "depends:soft";
    };
    const pairBuckets = new Map<string, TopologyEdge[]>();
    for (const edge of visibleEdges) {
      const pairKey =
        edge.source_node < edge.target_node
          ? `${edge.source_node}::${edge.target_node}`
          : `${edge.target_node}::${edge.source_node}`;
      const list = pairBuckets.get(pairKey) ?? [];
      list.push(edge);
      pairBuckets.set(pairKey, list);
    }
    const rawEdges = visibleEdges.flatMap((edge) => {
      const src = nodeMap.get(edge.source_node);
      const dst = nodeMap.get(edge.target_node);
      if (!src || !dst) return [];
      const pairKey =
        edge.source_node < edge.target_node
          ? `${edge.source_node}::${edge.target_node}`
          : `${edge.target_node}::${edge.source_node}`;
      const siblings = pairBuckets.get(pairKey) ?? [edge];
      const idx = siblings.indexOf(edge);
      const offset = (idx - (siblings.length - 1) / 2) * 26;
      const srcPos = src.canvas_pos ?? { x: 0, y: 0 };
      const dstPos = dst.canvas_pos ?? { x: 0, y: 0 };
      const srcSockY = socketOffsetFor(src, edge.source_socket, "out");
      const dstSockY = socketOffsetFor(dst, edge.target_socket, "in");
      const cardWidth = 208;
      let path: string;
      let labelX: number;
      let labelY: number;

      if (dstPos.x >= srcPos.x + cardWidth + 12) {
        const x1 = srcPos.x + cardWidth;
        const y1 = srcPos.y + srcSockY + offset;
        const x2 = dstPos.x;
        const y2 = dstPos.y + dstSockY + offset;
        const mx = (x1 + x2) / 2;
        path = `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`;
        labelX = mx;
        labelY = (y1 + y2) / 2;
      } else if (srcPos.x >= dstPos.x + cardWidth + 12) {
        const x1 = srcPos.x;
        const y1 = srcPos.y + srcSockY + offset;
        const x2 = dstPos.x + cardWidth;
        const y2 = dstPos.y + dstSockY + offset;
        const mx = (x1 + x2) / 2;
        path = `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`;
        labelX = mx;
        labelY = (y1 + y2) / 2;
      } else {
        const x1 = srcPos.x + cardWidth;
        const y1 = srcPos.y + srcSockY;
        const x2 = dstPos.x + cardWidth;
        const y2 = dstPos.y + dstSockY;
        const bowX = Math.max(x1, x2) + 52 + idx * 24;
        path = `M ${x1} ${y1} C ${bowX} ${y1}, ${bowX} ${y2}, ${x2} ${y2}`;
        labelX = bowX + 6;
        labelY = (y1 + y2) / 2;
      }
      const label = labelForEdge(edge);
      const pillWidth = Math.max(44, label.length * 6.0 + 10);
      const span = Math.abs(dstPos.x - srcPos.x);
      const candidateXs =
        span > cardWidth + 120
          ? [
              labelX,
              (Math.min(srcPos.x, dstPos.x) + cardWidth + labelX) / 2,
              (labelX + Math.max(srcPos.x, dstPos.x)) / 2,
              Math.min(srcPos.x, dstPos.x) + cardWidth + 46,
              Math.max(srcPos.x, dstPos.x) - 46,
            ]
          : [labelX];
      return [{ edge, path, labelX, labelY, candidateXs, label, pillWidth }];
    });
    const nodeBoxes = Array.from(nodeMap.values(), (node) => {
      const pos = node.canvas_pos ?? { x: 0, y: 0 };
      return { x1: pos.x, y1: pos.y, x2: pos.x + 208, y2: pos.y + 184 };
    });
    const pillBoxes: Array<{ x1: number; y1: number; x2: number; y2: number }> = [];
    const hits = (
      boxes: Array<{ x1: number; y1: number; x2: number; y2: number }>,
      x: number,
      y: number,
      w: number,
      pad = 2,
    ) => {
      const halfW = w / 2 + pad;
      const halfH = 10 + pad;
      return boxes.some(
        (box) =>
          x - halfW < box.x2 && x + halfW > box.x1 && y - halfH < box.y2 && y + halfH > box.y1,
      );
    };
    return rawEdges.map((item) => {
      let bestX = item.labelX;
      let bestY = item.labelY;
      let foundClear = false;
      for (const cx of item.candidateXs) {
        if (
          !hits(pillBoxes, cx, item.labelY, item.pillWidth) &&
          !hits(nodeBoxes, cx, item.labelY, item.pillWidth, 0)
        ) {
          bestX = cx;
          bestY = item.labelY;
          foundClear = true;
          break;
        }
        for (let step = 1; step <= 14; step += 1) {
          for (const cy of [item.labelY + step * 24, item.labelY - step * 24]) {
            if (
              cy >= 14 &&
              !hits(pillBoxes, cx, cy, item.pillWidth) &&
              !hits(nodeBoxes, cx, cy, item.pillWidth, 0)
            ) {
              bestX = cx;
              bestY = cy;
              foundClear = true;
              break;
            }
          }
          if (foundClear) break;
        }
        if (foundClear) break;
      }
      if (!foundClear) {
        for (let step = 1; step <= 20; step += 1) {
          const cy = item.labelY + step * 24;
          if (!hits(pillBoxes, bestX, cy, item.pillWidth)) {
            bestY = cy;
            break;
          }
        }
      }
      pillBoxes.push({
        x1: bestX - item.pillWidth / 2 - 2,
        y1: bestY - 12,
        x2: bestX + item.pillWidth / 2 + 2,
        y2: bestY + 12,
      });
      return {
        edge: item.edge,
        path: item.path,
        labelX: bestX,
        labelY: bestY,
        label: item.label,
        pillWidth: item.pillWidth,
      };
    });
  }, [visibleEdges, nodeMap, driverMap]);

  return (
    <section className="mx-auto flex w-full max-w-6xl flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-[var(--fleet-text)]">Node Canvas</h1>
          <p className="text-sm text-[var(--fleet-muted)]">
            Typed topology graph with declared node sockets, layer lenses, and schema-driven draft
            editing.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <label className="flex items-center gap-1.5 text-xs text-[var(--fleet-muted)]">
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
              className="rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface)] px-2 py-1 text-xs text-[var(--fleet-text)]"
            >
              <option value="committed">Committed (read-only)</option>
              {drafts.map((draft) => (
                <option key={draft.draft_id} value={draft.draft_id}>
                  Draft: {draft.draft_id}
                </option>
              ))}
            </select>
          </label>
          <fieldset className="m-0 flex gap-1.5 border-0 p-0" aria-label="Canvas layer filter">
            {(["all", "physical", "network", "apps"] as const).map((option) => (
              <button
                key={option}
                type="button"
                aria-pressed={layer === option}
                onClick={() => setLayer(option)}
                className={
                  layer === option
                    ? "rounded-md border border-[var(--fleet-info-border)] bg-[var(--fleet-info-bg)] px-3 py-1 text-xs font-medium text-[var(--fleet-info-text)]"
                    : "rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface)] px-3 py-1 text-xs font-medium text-[var(--fleet-muted)] hover:text-[var(--fleet-text)]"
                }
              >
                {option}
              </button>
            ))}
          </fieldset>
          <fieldset className="m-0 flex gap-1.5 border-0 p-0" aria-label="Canvas zoom">
            {(
              [
                { id: "fit", label: "Fit" },
                { id: "75", label: "75%" },
                { id: "100", label: "100%" },
              ] as const
            ).map((preset) => (
              <button
                key={preset.id}
                type="button"
                aria-pressed={zoomMode === preset.id}
                onClick={() => setZoomMode(preset.id)}
                className={
                  zoomMode === preset.id
                    ? "rounded-md border border-[var(--fleet-info-border)] bg-[var(--fleet-info-bg)] px-2.5 py-1 text-xs font-medium text-[var(--fleet-info-text)]"
                    : "rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface)] px-2.5 py-1 text-xs font-medium text-[var(--fleet-muted)] hover:text-[var(--fleet-text)]"
                }
              >
                {preset.label}
              </button>
            ))}
          </fieldset>
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-[1fr_22rem]">
        <div
          ref={canvasViewportRef}
          className="relative h-[min(72vh,44rem)] min-h-[30rem] overflow-auto rounded-xl border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] p-4"
        >
          <div
            style={{
              width: Math.ceil(canvasBounds.width * canvasScale),
              height: Math.ceil(canvasBounds.height * canvasScale),
            }}
          >
            <div
              className="relative"
              style={{
                width: canvasBounds.width,
                height: canvasBounds.height,
                transform: canvasScale === 1 ? undefined : `scale(${canvasScale})`,
                transformOrigin: "top left",
              }}
            >
              <svg
                aria-label="Topology edges"
                width={canvasBounds.width}
                height={canvasBounds.height}
                className="pointer-events-none absolute inset-0"
              >
                {edgeGeometries.map(({ edge, path, labelX, labelY, label, pillWidth }) => (
                  <g key={edge.id}>
                    <path
                      d={path}
                      fill="none"
                      stroke="var(--fleet-edge-stroke)"
                      strokeOpacity={0.65}
                      strokeWidth={1.75}
                    />
                    <rect
                      x={labelX - pillWidth / 2}
                      y={labelY - 10}
                      width={pillWidth}
                      height={20}
                      rx={4}
                      fill="var(--fleet-surface)"
                      fillOpacity={0.92}
                      stroke="var(--fleet-border)"
                      strokeWidth={0.75}
                    />
                    <text
                      x={labelX}
                      y={labelY + 4}
                      textAnchor="middle"
                      fill="var(--fleet-edge-label)"
                      fontSize={12}
                    >
                      {label}
                    </text>
                  </g>
                ))}
              </svg>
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
                        ? "absolute w-52 rounded-lg border border-sky-600 bg-[var(--fleet-surface)] p-2.5 text-left shadow-lg dark:border-sky-500"
                        : "absolute w-52 rounded-lg border border-[var(--fleet-border)] bg-[var(--fleet-surface)] p-2.5 text-left hover:border-slate-400 dark:hover:border-zinc-600"
                    }
                  >
                    <div className="flex items-center justify-between gap-1">
                      <span className="truncate text-xs font-semibold text-[var(--fleet-text)]">
                        {node.label}
                      </span>
                    </div>
                    <div className="mt-1 flex items-center justify-between text-xs text-[var(--fleet-muted)]">
                      <span className="font-mono">{node.config.kind}</span>
                      <span>{node.lifecycle}</span>
                    </div>
                    {inSockets.length > 0 || outSockets.length > 0 ? (
                      <div className="mt-2 flex items-start justify-between gap-2 border-t border-[var(--fleet-border)] pt-1.5 text-xs">
                        <div className="flex flex-col gap-0.5 text-[var(--fleet-good-text)]">
                          {inSockets.map((sock) => (
                            <span key={sock.id} data-socket={`in:${sock.id}`}>
                              ● {sock.id}
                            </span>
                          ))}
                        </div>
                        <div className="flex flex-col items-end gap-0.5 text-[var(--fleet-info-text)]">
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
        </div>

        <aside className="flex max-h-[min(72vh,44rem)] flex-col gap-3 overflow-y-auto rounded-xl border border-[var(--fleet-border)] bg-[var(--fleet-surface)] p-4">
          {saveError ? (
            <div
              role="alert"
              className="rounded-md border border-[var(--fleet-bad-border)] bg-[var(--fleet-bad-bg)] px-2.5 py-1.5 text-xs text-[var(--fleet-bad-text)]"
            >
              {saveError}
            </div>
          ) : null}
          {saveMessage ? (
            <div
              role="status"
              className="rounded-md border border-[var(--fleet-good-border)] bg-[var(--fleet-good-bg)] px-2.5 py-1.5 text-xs text-[var(--fleet-good-text)]"
            >
              {saveMessage}
            </div>
          ) : null}

          {selected ? (
            <>
              <div className="flex items-start justify-between gap-2">
                <div>
                  <h2 className="text-sm font-semibold text-[var(--fleet-text)]">
                    {selected.label}
                  </h2>
                  <code className="font-mono text-xs text-[var(--fleet-muted)]">{selected.id}</code>
                </div>
                <StatusBadge
                  label={selected.lifecycle}
                  tone={
                    selected.lifecycle === "live"
                      ? "good"
                      : selected.lifecycle === "planned"
                        ? "info"
                        : "neutral"
                  }
                />
              </div>
              {selectedDriver ? (
                <>
                  <p className="text-xs text-[var(--fleet-muted)]">{selectedDriver.description}</p>
                  {selected.profile_id ? (
                    <div className="rounded-md border border-[var(--fleet-info-border)] bg-[var(--fleet-info-bg)] px-2.5 py-1.5 text-xs text-[var(--fleet-info-text)]">
                      Profile <code className="font-mono">{selected.profile_id}</code> · config
                      edits sync to node overrides/params.
                    </div>
                  ) : null}
                  <div className="border-t border-[var(--fleet-border)] pt-3">
                    {activeDraft && onSaveNodeToDraft ? (
                      <form
                        className="flex flex-col gap-3"
                        onSubmit={(event) => {
                          event.preventDefault();
                          setSaveError(null);
                          const targetDraftId = activeDraft.draft_id;
                          const targetNodeId = selected.id;
                          const submittedConfig = editedConfig;
                          const nextConfig = (submittedConfig ??
                            selected.config) as FleetNode["config"];
                          const syncedNode = syncProfileBackedNode(selected, nextConfig);
                          void onSaveNodeToDraft(targetDraftId, syncedNode)
                            .then(() => {
                              if (
                                activeDraftIdRef.current === targetDraftId &&
                                selectedIdRef.current === targetNodeId
                              ) {
                                setEditedConfig((current) =>
                                  current === submittedConfig ? null : current,
                                );
                              }
                              setSaveMessage(`Updated ${targetNodeId} in draft.`);
                            })
                            .catch((err: unknown) => {
                              setSaveMessage(null);
                              setSaveError(String(err));
                            });
                        }}
                      >
                        <SchemaForm
                          key={`${activeDraft.draft_id}:${selected.id}`}
                          schema={selectedDriver.config_schema as JsonSchema}
                          value={
                            editedConfig ?? (selected.config as unknown as Record<string, unknown>)
                          }
                          onChange={(next) => {
                            setEditedConfig(next);
                            setSaveMessage(null);
                            setSaveError(null);
                          }}
                          omit={["kind"]}
                        />
                        <button
                          type="submit"
                          className="self-start rounded-md bg-sky-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-sky-800"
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
                <div className="flex flex-col gap-1.5 border-t border-[var(--fleet-border)] pt-3">
                  <h3 className="text-xs font-semibold text-[var(--fleet-text)]">
                    Connected Edges ({selectedEdges.length})
                  </h3>
                  <ul className="divide-y divide-[var(--fleet-border)]">
                    {selectedEdges.map((edge) => (
                      <li
                        key={edge.id}
                        className="flex items-center justify-between gap-2 py-1.5 text-xs"
                      >
                        <span className="truncate font-mono text-[var(--fleet-text)]">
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
                          className="rounded border border-[var(--fleet-bad-border)] bg-[var(--fleet-bad-bg)] px-2 py-0.5 text-xs font-medium text-[var(--fleet-bad-text)] hover:brightness-95"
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
            <p className="text-xs text-[var(--fleet-muted)]">
              Select a node to inspect its schema.
            </p>
          )}

          {activeDraft && onSaveEdgeToDraft && activeNodes.length >= 2 ? (
            <form
              className="flex flex-col gap-2 border-t border-[var(--fleet-border)] pt-3"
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
              <h3 className="text-xs font-semibold text-[var(--fleet-text)]">Add Edge to Draft</h3>
              <input
                type="text"
                aria-label="New edge ID"
                placeholder="edge-id (e.g. dep-app-db)"
                value={edgeId}
                onChange={(event) => setEdgeId(event.target.value)}
                className="rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2 py-1 font-mono text-xs text-[var(--fleet-text)] placeholder:text-[var(--fleet-muted)]"
              />
              <select
                aria-label="Edge kind"
                value={edgeKind}
                onChange={(event) => setEdgeKind(event.target.value as EdgeKind)}
                className="rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2 py-1 text-xs text-[var(--fleet-text)]"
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
                  value={effectiveSourceNode}
                  onChange={(event) => setEdgeSourceNode(event.target.value)}
                  className="rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2 py-1 text-xs text-[var(--fleet-text)]"
                >
                  {compatibleSourceNodes.map((node) => (
                    <option key={node.id} value={node.id}>
                      {node.id}
                    </option>
                  ))}
                </select>
                <select
                  aria-label="Edge target node"
                  value={effectiveTargetNode}
                  onChange={(event) => setEdgeTargetNode(event.target.value)}
                  className="rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2 py-1 text-xs text-[var(--fleet-text)]"
                >
                  {compatibleTargetNodes.map((node) => (
                    <option key={node.id} value={node.id}>
                      {node.id}
                    </option>
                  ))}
                </select>
              </div>
              {edgeKind === "ethernet" ? (
                <div className="grid grid-cols-2 gap-1.5">
                  <input
                    type="number"
                    aria-label="Ethernet switch port"
                    min={1}
                    max={96}
                    value={edgeSwitchPort}
                    onChange={(event) => setEdgeSwitchPort(event.target.value)}
                    className="figures rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2 py-1 text-xs text-[var(--fleet-text)]"
                  />
                  <input
                    type="number"
                    aria-label="Ethernet VLAN ID"
                    min={1}
                    max={4094}
                    value={edgeVlanId}
                    onChange={(event) => setEdgeVlanId(event.target.value)}
                    className="figures rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2 py-1 text-xs text-[var(--fleet-text)]"
                  />
                </div>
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
                  className="rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2 py-1 font-mono text-xs text-[var(--fleet-text)] placeholder:text-[var(--fleet-muted)]"
                />
              ) : null}
              {edgeKind === "dns_record" ? (
                <div className="grid grid-cols-[5.5rem_1fr] gap-1.5">
                  <select
                    aria-label="DNS record type"
                    value={edgeDnsRecordType}
                    onChange={(event) =>
                      setEdgeDnsRecordType(event.target.value as "A" | "AAAA" | "CNAME")
                    }
                    className="rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2 py-1 text-xs text-[var(--fleet-text)]"
                  >
                    <option value="A">A</option>
                    <option value="AAAA">AAAA</option>
                    <option value="CNAME">CNAME</option>
                  </select>
                  <input
                    type="text"
                    aria-label="DNS target IP"
                    placeholder="Optional target IP"
                    value={edgeDnsTargetIp}
                    onChange={(event) => setEdgeDnsTargetIp(event.target.value)}
                    className="rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2 py-1 font-mono text-xs text-[var(--fleet-text)] placeholder:text-[var(--fleet-muted)]"
                  />
                </div>
              ) : null}
              {edgeKind === "http_upstream" ? (
                <div className="flex flex-col gap-1.5">
                  <input
                    type="number"
                    aria-label="HTTP upstream port"
                    min={1}
                    max={65535}
                    value={edgeUpstreamPort}
                    onChange={(event) => setEdgeUpstreamPort(event.target.value)}
                    className="figures rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2 py-1 text-xs text-[var(--fleet-text)]"
                  />
                  <div className="flex flex-wrap gap-3 text-xs text-[var(--fleet-text)]">
                    <label className="inline-flex items-center gap-1">
                      <input
                        type="checkbox"
                        checked={edgeAuthRequired}
                        onChange={(event) => setEdgeAuthRequired(event.target.checked)}
                      />
                      <span>Auth</span>
                    </label>
                    <label className="inline-flex items-center gap-1">
                      <input
                        type="checkbox"
                        checked={edgeWebsocket}
                        onChange={(event) => setEdgeWebsocket(event.target.checked)}
                      />
                      <span>WebSocket</span>
                    </label>
                    <label className="inline-flex items-center gap-1">
                      <input
                        type="checkbox"
                        checked={edgeTlsUpstream}
                        onChange={(event) => setEdgeTlsUpstream(event.target.checked)}
                      />
                      <span>TLS</span>
                    </label>
                  </div>
                </div>
              ) : null}
              {edgeKind === "auth_policy" ? (
                <div className="flex flex-col gap-1.5">
                  <select
                    aria-label="Auth policy level"
                    value={edgeAuthPolicy}
                    onChange={(event) =>
                      setEdgeAuthPolicy(
                        event.target.value as "two_factor" | "one_factor" | "bypass" | "deny",
                      )
                    }
                    className="rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2 py-1 text-xs text-[var(--fleet-text)]"
                  >
                    <option value="two_factor">two_factor</option>
                    <option value="one_factor">one_factor</option>
                    <option value="bypass">bypass</option>
                    <option value="deny">deny</option>
                  </select>
                  {edgeAuthPolicy === "bypass" ? (
                    <input
                      type="text"
                      aria-label="Bypass justification"
                      placeholder="Justification for auth bypass"
                      value={edgeAuthJustification}
                      onChange={(event) => setEdgeAuthJustification(event.target.value)}
                      className="rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2 py-1 text-xs text-[var(--fleet-text)] placeholder:text-[var(--fleet-muted)]"
                    />
                  ) : null}
                </div>
              ) : null}
              {edgeKind === "hosts_workload" ? (
                <select
                  aria-label="Workload isolation"
                  value={edgeIsolation}
                  onChange={(event) =>
                    setEdgeIsolation(event.target.value as "native" | "docker" | "vm" | "lxc")
                  }
                  className="rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2 py-1 text-xs text-[var(--fleet-text)]"
                >
                  <option value="native">native</option>
                  <option value="docker">docker</option>
                  <option value="vm">vm</option>
                  <option value="lxc">lxc</option>
                </select>
              ) : null}
              {edgeKind === "wireguard_peer" ? (
                <input
                  type="text"
                  aria-label="WireGuard allowed IPs"
                  placeholder="10.8.0.10/32"
                  value={edgeAllowedIps}
                  onChange={(event) => setEdgeAllowedIps(event.target.value)}
                  className="rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2 py-1 font-mono text-xs text-[var(--fleet-text)] placeholder:text-[var(--fleet-muted)]"
                />
              ) : null}
              {edgeKind === "ethernet" ||
              edgeKind === "manages_bmc" ||
              edgeKind === "wireguard_peer" ||
              edgeKind === "depends_on" ? (
                <details className="rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2.5 py-1.5 text-xs text-[var(--fleet-muted)]">
                  <summary className="cursor-pointer font-medium text-[var(--fleet-text)]">
                    Advanced edge options
                  </summary>
                  <div className="mt-2 flex flex-col gap-1.5">
                    {edgeKind === "ethernet" ? (
                      <>
                        <input
                          type="text"
                          aria-label="Ethernet trunk VLANs"
                          placeholder="Trunk VLANs (e.g. 10, 20)"
                          value={edgeTrunkVlans}
                          onChange={(event) => setEdgeTrunkVlans(event.target.value)}
                          className="rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface)] px-2 py-1 font-mono text-xs text-[var(--fleet-text)] placeholder:text-[var(--fleet-muted)]"
                        />
                        <div className="flex items-center justify-between gap-2">
                          <input
                            type="number"
                            aria-label="Ethernet speed Mbps"
                            min={10}
                            max={100000}
                            value={edgeSpeedMbps}
                            onChange={(event) => setEdgeSpeedMbps(event.target.value)}
                            className="figures w-28 rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface)] px-2 py-1 text-xs text-[var(--fleet-text)]"
                          />
                          <label className="inline-flex items-center gap-1 text-[var(--fleet-text)]">
                            <input
                              type="checkbox"
                              checked={edgePoe}
                              onChange={(event) => setEdgePoe(event.target.checked)}
                            />
                            <span>PoE</span>
                          </label>
                        </div>
                      </>
                    ) : null}
                    {edgeKind === "manages_bmc" ? (
                      <input
                        type="text"
                        aria-label="BMC channel"
                        value={edgeBmcChannel}
                        onChange={(event) => setEdgeBmcChannel(event.target.value)}
                        className="rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface)] px-2 py-1 font-mono text-xs text-[var(--fleet-text)]"
                      />
                    ) : null}
                    {edgeKind === "wireguard_peer" ? (
                      <input
                        type="number"
                        aria-label="WireGuard keepalive seconds"
                        min={0}
                        max={300}
                        value={edgeKeepaliveS}
                        onChange={(event) => setEdgeKeepaliveS(event.target.value)}
                        className="figures rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface)] px-2 py-1 text-xs text-[var(--fleet-text)]"
                      />
                    ) : null}
                    {edgeKind === "depends_on" ? (
                      <label className="inline-flex items-center gap-1 text-[var(--fleet-text)]">
                        <input
                          type="checkbox"
                          checked={edgeHardDep}
                          onChange={(event) => setEdgeHardDep(event.target.checked)}
                        />
                        <span>Hard dependency</span>
                      </label>
                    ) : null}
                  </div>
                </details>
              ) : null}
              <button
                type="submit"
                className="self-start rounded-md border border-sky-700 bg-sky-700 px-3 py-1 text-xs font-medium text-white hover:bg-sky-800"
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
