import {
  Activity,
  GitBranch,
  KeyRound,
  Layers,
  LayoutGrid,
  Menu,
  Moon,
  Network,
  ScrollText,
  Server,
  Settings,
  Sun,
  X,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  type ApplyResult,
  type ApprovalReceipt,
  type AuditState,
  applyStreamMessage,
  type CapabilitiesState,
  type CloneBladeResult,
  callServiceAction,
  type DashboardState,
  type Done,
  type Draft,
  type DriverDescriptor,
  type ExecutionPlan,
  type ExecutionRun,
  type FleetNode,
  type FleetRackSnapshot,
  type FleetStates,
  fetchDescriptors,
  fetchServiceConfig,
  fetchServiceState,
  type HardwareMixin,
  type MetricsQueryResult,
  type MetricWindow,
  type NodeProfile,
  type ProvisioningBundle,
  type ResolvedProfile,
  type ServiceDescriptor,
  type StepOutcome,
  type StreamMessage,
  type TopologyEdge,
  type TopologyState,
  updateServiceConfig,
} from "./api/client";
import type { JsonSchema } from "./schema/schema";
import { AuditView } from "./views/AuditView";
import { DashboardView } from "./views/DashboardView";
import { MetricsView } from "./views/MetricsView";
import { NodeCanvasView } from "./views/NodeCanvasView";
import { PlanView } from "./views/PlanView";
import { ProfilesView } from "./views/ProfilesView";
import { RackMapView } from "./views/RackMapView";
import { SettingsView } from "./views/SettingsView";
import { useWorkerAccess, WorkerAccessView, WorkerAccessWarning } from "./views/WorkerAccess";

export type ViewId =
  | "dashboard"
  | "worker-access"
  | "metrics"
  | "rack"
  | "canvas"
  | "plan"
  | "profiles"
  | "audit"
  | "settings";

const NAV_ITEMS: { id: ViewId; label: string; icon: typeof LayoutGrid }[] = [
  { id: "dashboard", label: "Dashboard", icon: LayoutGrid },
  { id: "metrics", label: "Metrics", icon: Activity },
  { id: "worker-access", label: "Worker access", icon: KeyRound },
  { id: "rack", label: "Rack Map", icon: Server },
  { id: "canvas", label: "Node Canvas", icon: Network },
  { id: "plan", label: "Plan & Apply", icon: GitBranch },
  { id: "profiles", label: "Profiles & USB", icon: Layers },
  { id: "audit", label: "Audit Log", icon: ScrollText },
  { id: "settings", label: "Settings", icon: Settings },
];

const PLACEHOLDER_ARCUS_SHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const THEME_STORAGE_KEY = "homelab-fleet-theme";

function makeDraftId(prefix: string, slug: string): string {
  const rand =
    typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
      ? crypto.randomUUID().replace(/-/g, "").slice(0, 8)
      : Math.random().toString(36).slice(2, 10);
  const maxSlugLen = Math.max(1, 63 - prefix.length - rand.length - 2);
  const cleanSlug =
    slug
      .toLowerCase()
      .replace(/[^a-z0-9-]/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, maxSlugLen)
      .replace(/-+$/g, "") || "item";
  return `${prefix}-${cleanSlug}-${rand}`;
}

function detectInitialTheme(): "dark" | "light" {
  if (typeof window !== "undefined") {
    try {
      const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
      if (saved === "light" || saved === "dark") return saved;
    } catch {
      // Ignore storage access errors in restricted browser contexts.
    }
    if (typeof window.matchMedia === "function") {
      return window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
    }
  }
  return "dark";
}

export interface AppProps {
  initialStates?: FleetStates;
  initialDescriptors?: ServiceDescriptor[];
  initialConfigs?: Record<string, Record<string, unknown>>;
  disableLiveFetch?: boolean;
}

interface CachedDraftPlan {
  plan: ExecutionPlan;
  profilesSig: string;
  topologyRevAtSimulate: number;
  dirtyLocally: boolean;
}

interface OptimisticDraftEntry {
  draft: Draft;
  supersededHashes: string[];
  seenOnServer: boolean;
  stagedAt: number;
}

export function App({
  initialStates = {},
  initialDescriptors = [],
  initialConfigs = {},
  disableLiveFetch = false,
}: AppProps) {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [activeView, setActiveView] = useState<ViewId>("dashboard");
  const access = useWorkerAccess(!disableLiveFetch);
  const [theme, setTheme] = useState<"dark" | "light">(detectInitialTheme);
  const [connectionState, setConnectionState] = useState<"live" | "reconnecting">("live");
  const [states, setStates] = useState<FleetStates>(initialStates);
  const statesRef = useRef<FleetStates>(initialStates);
  // Render-only optimistic draft overlay — NEVER mutates statesRef.current so WS RFC 6902 patches stay exact.
  const [optimisticDrafts, setOptimisticDrafts] = useState<Record<string, OptimisticDraftEntry>>(
    {},
  );
  const draftMutationSeqRef = useRef<Record<string, number>>({});
  const [cachedPlans, setCachedPlans] = useState<Record<string, CachedDraftPlan>>({});
  const [approvalReceipts, setApprovalReceipts] = useState<Record<string, ApprovalReceipt>>({});
  const [descriptors, setDescriptors] = useState<ServiceDescriptor[]>(initialDescriptors);
  const descriptorsRef = useRef<ServiceDescriptor[]>(initialDescriptors);
  const [configs, setConfigs] = useState<Record<string, Record<string, unknown>>>(initialConfigs);
  const [error, setError] = useState<string | null>(null);
  const queryMetrics = useCallback(
    async (params: {
      window: MetricWindow;
      node_id?: string;
      metric?: string;
      max_points?: number;
    }) => await callServiceAction<MetricsQueryResult>("inventory", "query-metrics", params),
    [],
  );

  useEffect(() => {
    descriptorsRef.current = descriptors;
  }, [descriptors]);

  useEffect(() => {
    statesRef.current = states;
    const topo = states.topology?.state as Partial<TopologyState> | undefined;
    const liveIds = new Set((topo?.drafts ?? []).map((draft) => draft.draft_id));
    for (const optId of Object.keys(optimisticDrafts)) liveIds.add(optId);
    setCachedPlans((prev) => {
      const keys = Object.keys(prev);
      if (keys.every((id) => liveIds.has(id))) return prev;
      const next: Record<string, CachedDraftPlan> = {};
      for (const id of keys) {
        const entry = prev[id];
        if (entry && liveIds.has(id)) next[id] = entry;
      }
      return next;
    });
    setApprovalReceipts((prev) => {
      const keys = Object.keys(prev);
      if (keys.every((id) => liveIds.has(id))) return prev;
      const next: Record<string, ApprovalReceipt> = {};
      for (const id of keys) {
        const entry = prev[id];
        if (entry && liveIds.has(id)) next[id] = entry;
      }
      return next;
    });
  }, [states, optimisticDrafts]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const media = window.matchMedia("(prefers-color-scheme: light)");
    const onChange = (event: MediaQueryListEvent) => {
      try {
        const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
        if (saved === "light" || saved === "dark") return;
      } catch {
        // Ignore storage access errors in restricted browser contexts.
      }
      setTheme(event.matches ? "light" : "dark");
    };
    if (typeof media.addEventListener === "function") {
      media.addEventListener("change", onChange);
      return () => media.removeEventListener("change", onChange);
    }
    return undefined;
  }, []);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      if (
        target &&
        (target.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName))
      ) {
        return;
      }
      if (event.key === "[") setSidebarOpen((open) => !open);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  useEffect(() => {
    if (disableLiveFetch) return;
    let closed = false;
    let attempt = 0;
    let retryTimer: ReturnType<typeof setTimeout> | null = null;
    let activeSocket: WebSocket | null = null;
    let metadataInFlight: Promise<void> | null = null;

    const loadMetadata = () => {
      if (metadataInFlight) return;
      metadataInFlight = fetchDescriptors()
        .then(async (list) => {
          if (closed) return;
          setDescriptors(list);
          const entries = await Promise.all(
            list.map(async (desc) => [desc.id, await fetchServiceConfig(desc.id)] as const),
          );
          if (!closed) {
            setConfigs(Object.fromEntries(entries));
            setError(null);
          }
        })
        .catch((err: unknown) => {
          if (!closed) setError(String(err));
        })
        .finally(() => {
          metadataInFlight = null;
        });
    };

    loadMetadata();

    const connect = () => {
      if (closed) return;
      const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
      const socket = new WebSocket(`${protocol}//${window.location.host}/api/events`);
      activeSocket = socket;
      socket.onopen = () => {
        const reconnected = attempt > 0;
        attempt = 0;
        setConnectionState("live");
        if (reconnected || descriptorsRef.current.length === 0) {
          loadMetadata();
        }
      };
      socket.onmessage = (event) => {
        let message: StreamMessage;
        try {
          message = JSON.parse(String(event.data)) as StreamMessage;
        } catch {
          return;
        }
        const prevTopo = statesRef.current.topology?.state as Partial<TopologyState> | undefined;
        const prevDraftIds = new Set((prevTopo?.drafts ?? []).map((draft) => draft.draft_id));
        const result = applyStreamMessage(statesRef.current, message);
        statesRef.current = result.states;
        setStates(result.states);
        if (message.kind === "hello") {
          setOptimisticDrafts({});
        } else if (message.kind === "state" && message.patch.service === "topology") {
          const topoAfter = result.states.topology?.state as Partial<TopologyState> | undefined;
          const afterCommittedRev = topoAfter?.committed?.revision ?? 0;
          const incomingById = new Map(
            (topoAfter?.drafts ?? []).map((draft) => [draft.draft_id, draft]),
          );
          setOptimisticDrafts((prev) => {
            const entries = Object.entries(prev);
            if (entries.length === 0) return prev;
            let mutated = false;
            const next: Record<string, OptimisticDraftEntry> = {};
            for (const [id, entry] of entries) {
              const incoming = incomingById.get(id);
              if (incoming === undefined) {
                // Drop immediately if the draft was already present on the server (so this patch deleted/applied it)
                // or if committed revision advanced past the draft's base revision.
                if (
                  entry.seenOnServer ||
                  prevDraftIds.has(id) ||
                  afterCommittedRev > entry.draft.base_revision
                ) {
                  mutated = true;
                  continue;
                }
                next[id] = entry;
                continue;
              }
              const stillBehind =
                Boolean(incoming.topology_hash) &&
                incoming.topology_hash !== entry.draft.topology_hash &&
                entry.supersededHashes.includes(incoming.topology_hash);
              if (stillBehind) {
                if (!entry.seenOnServer) {
                  mutated = true;
                  next[id] = { ...entry, seenOnServer: true };
                } else {
                  next[id] = entry;
                }
                continue;
              }
              mutated = true;
            }
            return mutated ? next : prev;
          });
        }
        if (message.kind === "event" && message.event.type === "service.config_reloaded") {
          const svcId = message.event.service;
          void fetchServiceConfig(svcId)
            .then((cfg) => {
              if (!closed) setConfigs((prev) => ({ ...prev, [svcId]: cfg }));
            })
            .catch(() => {
              // Ignore transient config sync failures during reconnect.
            });
        }
        if (result.needsResync && socket.readyState === WebSocket.OPEN) {
          socket.send(JSON.stringify({ kind: "resync" }));
        }
      };
      socket.onclose = () => {
        if (closed) return;
        setConnectionState("reconnecting");
        const delayMs = Math.min(500 * 2 ** attempt, 5000);
        attempt += 1;
        retryTimer = setTimeout(connect, delayMs);
      };
    };

    connect();
    return () => {
      closed = true;
      if (retryTimer) clearTimeout(retryTimer);
      activeSocket?.close();
    };
  }, [disableLiveFetch]);

  useEffect(() => {
    if (disableLiveFetch) return;
    if (Object.keys(optimisticDrafts).length === 0) return;
    let cancelled = false;
    const timer = setTimeout(() => {
      const fetchStartedAt = Date.now();
      void fetchServiceState("topology")
        .then((snap) => {
          if (cancelled) return;
          if (
            typeof snap?.rev !== "number" ||
            !snap.state ||
            !Array.isArray((snap.state as Partial<TopologyState>).drafts)
          ) {
            return;
          }
          const prevTopoRev = statesRef.current.topology?.rev ?? -1;
          if (snap.rev >= prevTopoRev) {
            const nextStates = { ...statesRef.current, topology: snap };
            statesRef.current = nextStates;
            setStates(nextStates);
          }
          setOptimisticDrafts((prev) => {
            let mutated = false;
            const next: Record<string, OptimisticDraftEntry> = {};
            for (const [id, entry] of Object.entries(prev)) {
              if (entry.stagedAt <= fetchStartedAt) {
                mutated = true;
                continue;
              }
              next[id] = entry;
            }
            return mutated ? next : prev;
          });
        })
        .catch(() => {
          // Transient fetch failures recover on subsequent WS patches or reconnect hello.
        });
    }, 150);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [disableLiveFetch, optimisticDrafts]);

  const nextDraftMutationSeq = (draftId: string): number => {
    const next = (draftMutationSeqRef.current[draftId] ?? 0) + 1;
    draftMutationSeqRef.current[draftId] = next;
    return next;
  };

  const stageOptimisticDraft = (updatedDraft: Draft, mutationSeq: number) => {
    if (!updatedDraft?.draft_id || !updatedDraft.graph) return;
    // Ignore stale out-of-order HTTP responses when a newer mutation has already been dispatched for this draft.
    if ((draftMutationSeqRef.current[updatedDraft.draft_id] ?? 0) !== mutationSeq) return;
    const topo = statesRef.current.topology?.state as Partial<TopologyState> | undefined;
    const existing = (topo?.drafts ?? []).find((d) => d.draft_id === updatedDraft.draft_id);
    const serverHash = existing?.topology_hash ?? null;
    if (serverHash && updatedDraft.topology_hash && serverHash === updatedDraft.topology_hash) {
      clearOptimisticDraft(updatedDraft.draft_id);
      return;
    }
    const alreadyOnServer = Boolean(existing);
    setOptimisticDrafts((prev) => {
      const prior = prev[updatedDraft.draft_id];
      const superseded = new Set<string>(prior?.supersededHashes ?? []);
      if (serverHash) superseded.add(serverHash);
      if (prior?.draft.topology_hash) superseded.add(prior.draft.topology_hash);
      if (updatedDraft.topology_hash) superseded.delete(updatedDraft.topology_hash);
      return {
        ...prev,
        [updatedDraft.draft_id]: {
          draft: updatedDraft,
          supersededHashes: Array.from(superseded),
          seenOnServer: Boolean(prior?.seenOnServer || alreadyOnServer),
          stagedAt: Date.now(),
        },
      };
    });
  };

  const clearOptimisticDraft = (draftId: string) => {
    setOptimisticDrafts((prev) => {
      if (!(draftId in prev)) return prev;
      const next = { ...prev };
      delete next[draftId];
      return next;
    });
  };

  const invalidateDraftPlan = (
    draftId: string,
    { markStale = true }: { markStale?: boolean } = {},
  ) => {
    setCachedPlans((prev) => {
      const existing = prev[draftId];
      if (!existing) return prev;
      if (!markStale) {
        const next = { ...prev };
        delete next[draftId];
        return next;
      }
      return { ...prev, [draftId]: { ...existing, dirtyLocally: true } };
    });
  };

  const dashboardState = (states.dashboard?.state ?? {}) as Partial<DashboardState>;
  const capabilitiesState = (states.capabilities?.state ?? {}) as Partial<CapabilitiesState>;
  const rackState = (states.rack?.state ?? {
    racks: [],
    off_rack_nodes: [],
  }) as unknown as FleetRackSnapshot;
  const topologyState = (states.topology?.state ?? {}) as Partial<TopologyState>;
  const displayDrafts: Draft[] = (() => {
    const serverDrafts = topologyState.drafts ?? [];
    const optimisticEntries = Object.values(optimisticDrafts);
    if (optimisticEntries.length === 0) return serverDrafts;
    const merged = serverDrafts.map((draft) => optimisticDrafts[draft.draft_id]?.draft ?? draft);
    const seenIds = new Set(serverDrafts.map((draft) => draft.draft_id));
    const additions = optimisticEntries
      .map((entry) => entry.draft)
      .filter((draft) => !seenIds.has(draft.draft_id));
    return [...additions, ...merged];
  })();
  const currentProfilesSig = JSON.stringify(states.profiles?.state ?? null);
  const currentTopologyRev = states.topology?.rev ?? 0;
  const committedRevision = topologyState.committed?.revision ?? 0;
  const plansByDraft: Record<string, ExecutionPlan> = {};
  const staleDraftIds: string[] = [];
  for (const draft of displayDrafts) {
    const cached = cachedPlans[draft.draft_id];
    if (!cached) continue;
    const profilesMatch = cached.profilesSig === currentProfilesSig;
    const baseAndCommittedMatch =
      cached.plan.base_revision === draft.base_revision &&
      cached.plan.committed_revision === committedRevision;
    const hashMatches =
      Boolean(draft.topology_hash) && cached.plan.topology_hash === draft.topology_hash;
    const awaitingInitialWsCatchup =
      !cached.dirtyLocally &&
      currentTopologyRev === cached.topologyRevAtSimulate &&
      baseAndCommittedMatch &&
      profilesMatch &&
      !(draft.draft_id in optimisticDrafts);
    const isFresh =
      !cached.dirtyLocally &&
      profilesMatch &&
      baseAndCommittedMatch &&
      (hashMatches || awaitingInitialWsCatchup);
    if (isFresh) {
      plansByDraft[draft.draft_id] = cached.plan;
    } else {
      staleDraftIds.push(draft.draft_id);
    }
  }
  const driversState = (states.drivers?.state ?? {}) as {
    drivers?: DriverDescriptor[];
    edge_schemas?: Record<string, JsonSchema>;
  };
  const plannerState = (states.planner?.state ?? {}) as {
    last_plan?: ExecutionPlan | null;
    active_run?: ExecutionRun | null;
    recent_runs?: ExecutionRun[];
  };
  const profilesState = (states.profiles?.state ?? {}) as {
    profiles?: NodeProfile[];
    mixins?: HardwareMixin[];
  };

  return (
    <div className="flex min-h-screen bg-[var(--fleet-bg)] text-[var(--fleet-text)] transition-colors duration-150">
      {sidebarOpen ? (
        <>
          <button
            type="button"
            aria-label="Dismiss operator sidebar"
            onClick={() => setSidebarOpen(false)}
            className="fixed inset-0 z-30 bg-black/40 md:hidden"
          />
          <aside
            id="operator-sidebar"
            aria-label="Operator navigation"
            className="fixed inset-y-0 left-0 z-40 flex w-60 shrink-0 flex-col border-r border-[var(--fleet-border)] bg-[var(--fleet-surface)] p-3 shadow-xl md:static md:z-auto md:shadow-none"
          >
            <div className="flex items-center justify-between px-2 py-1.5">
              <span className="font-mono text-xs font-semibold tracking-wider text-[var(--fleet-text)] uppercase">
                homelab-fleet
              </span>
              <button
                type="button"
                aria-label="Close sidebar"
                onClick={() => setSidebarOpen(false)}
                className="rounded p-1 text-[var(--fleet-muted)] transition-colors duration-150 hover:bg-slate-100 hover:text-[var(--fleet-text)] dark:hover:bg-zinc-800"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <nav className="mt-3 flex flex-col gap-1">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const current = activeView === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    aria-current={current ? "page" : undefined}
                    onClick={() => {
                      setActiveView(item.id);
                      if (typeof window !== "undefined" && window.innerWidth < 768) {
                        setSidebarOpen(false);
                      }
                    }}
                    className={
                      current
                        ? "flex items-center gap-2.5 rounded-md bg-slate-200/80 px-2.5 py-2 text-left text-sm font-medium text-[var(--fleet-text)] dark:bg-zinc-800"
                        : "flex items-center gap-2.5 rounded-md px-2.5 py-2 text-left text-sm text-[var(--fleet-muted)] transition-colors duration-150 hover:bg-slate-100 hover:text-[var(--fleet-text)] dark:hover:bg-zinc-800/60"
                    }
                  >
                    <Icon aria-hidden className="h-4 w-4" />
                    <span>{item.label}</span>
                    {item.id === "worker-access" && access.attention > 0 ? (
                      <span className="figures ml-auto rounded-full border border-[var(--fleet-warn-border)] bg-[var(--fleet-warn-bg)] px-2 text-xs font-medium text-[var(--fleet-warn-text)]">
                        {access.attention}
                        <span className="sr-only"> needing attention</span>
                      </span>
                    ) : null}
                  </button>
                );
              })}
            </nav>
          </aside>
        </>
      ) : null}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center justify-between border-b border-[var(--fleet-border)] bg-[var(--fleet-surface)] px-4 py-3">
          <div className="flex items-center gap-3">
            <button
              type="button"
              aria-label="Toggle operator sidebar"
              aria-controls={sidebarOpen ? "operator-sidebar" : undefined}
              aria-expanded={sidebarOpen}
              onClick={() => setSidebarOpen((open) => !open)}
              className="inline-flex items-center gap-1.5 rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface)] px-2.5 py-1.5 text-xs font-medium text-[var(--fleet-text)] transition-colors duration-150 hover:border-slate-400 dark:hover:border-zinc-700"
            >
              <Menu aria-hidden className="h-4 w-4" />
              <span>Menu</span>
            </button>
            <span className="font-mono text-xs text-[var(--fleet-muted)]">homelab-fleet</span>
            {connectionState === "reconnecting" ? (
              <span className="rounded border border-[var(--fleet-warn-border)] bg-[var(--fleet-warn-bg)] px-2 py-0.5 text-xs font-medium text-[var(--fleet-warn-text)]">
                reconnecting
              </span>
            ) : null}
          </div>
          <div className="flex items-center gap-3">
            <span className="hidden text-xs text-[var(--fleet-muted)] sm:inline">
              Press [ to toggle operator tools
            </span>
            <button
              type="button"
              aria-label="Toggle color theme"
              onClick={() =>
                setTheme((current) => {
                  const next = current === "dark" ? "light" : "dark";
                  try {
                    window.localStorage.setItem(THEME_STORAGE_KEY, next);
                  } catch {
                    // Ignore storage access errors in restricted browser contexts.
                  }
                  return next;
                })
              }
              className="rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface)] p-1.5 text-[var(--fleet-text)] transition-colors duration-150 hover:border-slate-400 dark:hover:border-zinc-700"
            >
              {theme === "dark" ? (
                <Sun className="h-3.5 w-3.5" />
              ) : (
                <Moon className="h-3.5 w-3.5" />
              )}
            </button>
          </div>
        </header>

        {error ? (
          <div
            role="alert"
            className="mx-6 mt-4 rounded-md border border-[var(--fleet-bad-border)] bg-[var(--fleet-bad-bg)] px-3 py-2 text-xs text-[var(--fleet-bad-text)]"
          >
            {error}
          </div>
        ) : null}

        <main className="flex-1 p-6">
          {activeView === "worker-access" ? <WorkerAccessView {...access} /> : null}
          {activeView === "dashboard" && access.attention > 0 ? (
            <WorkerAccessWarning
              count={access.attention}
              onOpen={() => setActiveView("worker-access")}
            />
          ) : null}
          {activeView === "dashboard" ? (
            <DashboardView
              cards={dashboardState.cards ?? []}
              categories={dashboardState.categories ?? []}
              forge={dashboardState.forge}
              capabilities={capabilitiesState.services ?? []}
              onQueryMetrics={disableLiveFetch ? undefined : queryMetrics}
              onToggle={(nodeId, enabled) => {
                setError(null);
                void callServiceAction("dashboard", "toggle-service", {
                  node_id: nodeId,
                  enabled,
                }).catch((err: unknown) => setError(String(err)));
              }}
              onProbeFleet={async () => {
                setError(null);
                await callServiceAction("inventory", "probe-fleet", {});
              }}
              onStagePin={async (nodeId, contractId) => {
                setError(null);
                const draftId = makeDraftId("pin", contractId);
                const draft = await callServiceAction<Draft>("capabilities", "stage-pin", {
                  node_id: nodeId,
                  contract_id: contractId,
                  draft_id: draftId,
                });
                const seq = nextDraftMutationSeq(draft.draft_id);
                stageOptimisticDraft(draft, seq);
                return draft;
              }}
              onStageExposure={async (nodeId, payload) => {
                setError(null);
                const draftId = makeDraftId("exp", nodeId);
                const draft = await callServiceAction<Draft>("capabilities", "stage-exposure", {
                  node_id: nodeId,
                  draft_id: draftId,
                  ...payload,
                });
                const seq = nextDraftMutationSeq(draft.draft_id);
                stageOptimisticDraft(draft, seq);
                return draft;
              }}
              onInvokeServiceAction={async (nodeId, actionId) => {
                setError(null);
                return await callServiceAction<StepOutcome>("capabilities", "invoke-action", {
                  node_id: nodeId,
                  action_id: actionId,
                });
              }}
              onOpenPlan={() => setActiveView("plan")}
            />
          ) : null}
          {activeView === "metrics" ? <MetricsView onQueryMetrics={queryMetrics} /> : null}
          {activeView === "rack" ? (
            <RackMapView
              snapshot={rackState}
              onCloneBlade={async (sourceNodeId) => {
                setError(null);
                const draftId = `clone-${sourceNodeId}-${Date.now().toString(36).slice(-5)}`;
                return await callServiceAction<CloneBladeResult>("profiles", "clone-blade", {
                  draft_id: draftId,
                  source_node_id: sourceNodeId,
                });
              }}
              onOpenPlan={() => setActiveView("plan")}
            />
          ) : null}
          {activeView === "canvas" ? (
            <NodeCanvasView
              nodes={topologyState.committed?.nodes ?? []}
              edges={topologyState.committed?.edges ?? []}
              drafts={displayDrafts}
              drivers={driversState.drivers ?? []}
              edgeSchemas={driversState.edge_schemas ?? {}}
              onSaveNodeToDraft={async (draftId, node: FleetNode) => {
                setError(null);
                const seq = nextDraftMutationSeq(draftId);
                const updated = await callServiceAction<Draft>("topology", "upsert-node", {
                  draft_id: draftId,
                  node,
                });
                if (updated && typeof updated.draft_id === "string" && updated.graph) {
                  stageOptimisticDraft(updated, seq);
                }
                invalidateDraftPlan(draftId);
              }}
              onSaveEdgeToDraft={async (draftId, edge: TopologyEdge) => {
                setError(null);
                const seq = nextDraftMutationSeq(draftId);
                const updated = await callServiceAction<Draft>("topology", "upsert-edge", {
                  draft_id: draftId,
                  edge,
                });
                if (updated && typeof updated.draft_id === "string" && updated.graph) {
                  stageOptimisticDraft(updated, seq);
                }
                invalidateDraftPlan(draftId);
              }}
              onDeleteEdgeFromDraft={async (draftId, edgeId: string) => {
                setError(null);
                const seq = nextDraftMutationSeq(draftId);
                const updated = await callServiceAction<Draft>("topology", "delete-edge", {
                  draft_id: draftId,
                  edge_id: edgeId,
                });
                if (updated && typeof updated.draft_id === "string" && updated.graph) {
                  stageOptimisticDraft(updated, seq);
                }
                invalidateDraftPlan(draftId);
              }}
            />
          ) : null}
          {activeView === "plan" ? (
            <PlanView
              drafts={displayDrafts}
              committedRevision={topologyState.committed?.revision}
              lastPlan={plannerState.last_plan ?? null}
              activeRun={plannerState.active_run ?? null}
              recentRuns={plannerState.recent_runs ?? []}
              plansByDraft={plansByDraft}
              staleDraftIds={staleDraftIds}
              receiptsByDraft={approvalReceipts}
              onConfirmRun={async (runId) => {
                setError(null);
                return await callServiceAction<ApplyResult>("planner", "confirm-run", {
                  run_id: runId,
                });
              }}
              onRollbackRun={async (runId) => {
                setError(null);
                return await callServiceAction<ExecutionRun>("planner", "rollback-run", {
                  run_id: runId,
                });
              }}
              onCreateDraft={async (draftId, title) => {
                setError(null);
                const seq = nextDraftMutationSeq(draftId);
                const created = await callServiceAction<Draft>("topology", "create-draft", {
                  draft_id: draftId,
                  title,
                  source: "ui",
                });
                if (created && typeof created.draft_id === "string" && created.graph) {
                  stageOptimisticDraft(created, seq);
                }
              }}
              onSimulate={async (draftId) => {
                setError(null);
                const plan = await callServiceAction<ExecutionPlan>("planner", "simulate", {
                  draft_id: draftId,
                });
                const profilesSig = JSON.stringify(statesRef.current.profiles?.state ?? null);
                const topologyRevAtSimulate = statesRef.current.topology?.rev ?? 0;
                setCachedPlans((prev) => ({
                  ...prev,
                  [draftId]: {
                    plan,
                    profilesSig,
                    topologyRevAtSimulate,
                    dirtyLocally: false,
                  },
                }));
                return plan;
              }}
              onMintApproval={async (draftId, expectedTopologyHash, expectedPlanId) => {
                setError(null);
                const minted = await callServiceAction<ApprovalReceipt>(
                  "planner",
                  "mint-approval",
                  {
                    draft_id: draftId,
                    expected_topology_hash: expectedTopologyHash,
                    expected_plan_id: expectedPlanId,
                  },
                );
                setApprovalReceipts((prev) => ({ ...prev, [draftId]: minted }));
                return minted;
              }}
              onApply={async (draftId, expectedTopologyHash, expectedPlanId, approvalToken) => {
                setError(null);
                nextDraftMutationSeq(draftId);
                const result = await callServiceAction<ApplyResult>("planner", "apply", {
                  draft_id: draftId,
                  expected_topology_hash: expectedTopologyHash,
                  expected_plan_id: expectedPlanId,
                  ...(approvalToken ? { approval_token: approvalToken } : {}),
                });
                clearOptimisticDraft(draftId);
                invalidateDraftPlan(draftId, { markStale: false });
                setApprovalReceipts((prev) => {
                  if (!(draftId in prev)) return prev;
                  const next = { ...prev };
                  delete next[draftId];
                  return next;
                });
                return result;
              }}
            />
          ) : null}
          {activeView === "profiles" ? (
            <ProfilesView
              profiles={profilesState.profiles ?? []}
              mixins={profilesState.mixins ?? []}
              nodes={topologyState.committed?.nodes ?? []}
              onResolveProfile={async (profileId, node) => {
                setError(null);
                return await callServiceAction<ResolvedProfile>("profiles", "resolve", {
                  profile_id: profileId,
                  mixin_ids: node?.mixins ?? [],
                  overrides: node?.overrides ?? {},
                  params: node?.params ?? {},
                  node_id: node?.id ?? "preview-node",
                });
              }}
              onPreviewUsb={async (nodeId, sshPublicKey) => {
                setError(null);
                return await callServiceAction<ProvisioningBundle>(
                  "profiles",
                  "preview-usb-bundle",
                  {
                    node_id: nodeId,
                    bundle: {
                      ssh_authorized_keys: [sshPublicKey],
                      arcus_sha256: PLACEHOLDER_ARCUS_SHA,
                    },
                  },
                );
              }}
              onBuildUsb={async (
                nodeId,
                sshPublicKey,
                hubUrl,
                hubCertSha256,
                arcusVersion,
                arcusSha256,
              ) => {
                setError(null);
                const bundlePayload: Record<string, unknown> = {
                  ssh_authorized_keys: [sshPublicKey],
                  hub_url: hubUrl,
                };
                if (arcusVersion?.trim()) {
                  bundlePayload.arcus_version = arcusVersion.trim();
                }
                if (arcusSha256?.trim()) {
                  bundlePayload.arcus_sha256 = arcusSha256.trim();
                }
                if (hubCertSha256.trim()) {
                  bundlePayload.hub_cert_sha256 = hubCertSha256.trim();
                }
                return await callServiceAction<ProvisioningBundle>("profiles", "build-usb-bundle", {
                  node_id: nodeId,
                  bundle: bundlePayload,
                });
              }}
              onRevokeEnrollment={async (tokenId) => {
                setError(null);
                return await callServiceAction<Done>("profiles", "revoke-enrollment", {
                  token_id: tokenId,
                });
              }}
              onResetEnrollment={async (nodeId) => {
                setError(null);
                return await callServiceAction<Done>("profiles", "reset-enrollment", {
                  node_id: nodeId,
                });
              }}
            />
          ) : null}
          {activeView === "audit" ? (
            <AuditView
              entries={((states.audit?.state ?? {}) as Partial<AuditState>).recent ?? []}
            />
          ) : null}
          {activeView === "settings" ? (
            <SettingsView
              descriptors={descriptors}
              configs={configs}
              onSave={async (serviceId, config) => {
                const saved = await updateServiceConfig(serviceId, config);
                setConfigs((prev) => ({ ...prev, [serviceId]: saved }));
              }}
            />
          ) : null}
        </main>
      </div>
    </div>
  );
}
