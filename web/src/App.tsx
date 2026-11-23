import {
  GitBranch,
  Layers,
  LayoutGrid,
  Menu,
  Moon,
  Network,
  Server,
  Settings,
  Sun,
  X,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import {
  type ApplyResult,
  type ApprovalReceipt,
  applyStreamMessage,
  callServiceAction,
  type DashboardState,
  type Draft,
  type DriverDescriptor,
  type ExecutionPlan,
  type FleetNode,
  type FleetRackSnapshot,
  type FleetStates,
  fetchDescriptors,
  fetchServiceConfig,
  type HardwareMixin,
  type NodeProfile,
  type ProvisioningBundle,
  type ResolvedProfile,
  type ServiceDescriptor,
  type StreamMessage,
  type TopologyEdge,
  type TopologyState,
  updateServiceConfig,
} from "./api/client";
import { DashboardView } from "./views/DashboardView";
import { NodeCanvasView } from "./views/NodeCanvasView";
import { PlanView } from "./views/PlanView";
import { ProfilesView } from "./views/ProfilesView";
import { RackMapView } from "./views/RackMapView";
import { SettingsView } from "./views/SettingsView";

export type ViewId = "dashboard" | "rack" | "canvas" | "plan" | "profiles" | "settings";

const NAV_ITEMS: { id: ViewId; label: string; icon: typeof LayoutGrid }[] = [
  { id: "dashboard", label: "Dashboard", icon: LayoutGrid },
  { id: "rack", label: "Rack Map", icon: Server },
  { id: "canvas", label: "Node Canvas", icon: Network },
  { id: "plan", label: "Plan & Apply", icon: GitBranch },
  { id: "profiles", label: "Profiles & USB", icon: Layers },
  { id: "settings", label: "Settings", icon: Settings },
];

const PLACEHOLDER_ARCUS_SHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const THEME_STORAGE_KEY = "homelab-fleet-theme";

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

export function App({
  initialStates = {},
  initialDescriptors = [],
  initialConfigs = {},
  disableLiveFetch = false,
}: AppProps) {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [activeView, setActiveView] = useState<ViewId>("dashboard");
  const [theme, setTheme] = useState<"dark" | "light">(detectInitialTheme);
  const [connectionState, setConnectionState] = useState<"live" | "reconnecting">("live");
  const [states, setStates] = useState<FleetStates>(initialStates);
  const statesRef = useRef<FleetStates>(initialStates);
  // Render-only optimistic draft overlay — NEVER mutates statesRef.current so WS RFC 6902 patches stay exact.
  const [optimisticDrafts, setOptimisticDrafts] = useState<Record<string, Draft>>({});
  const [plansByDraft, setPlansByDraft] = useState<Record<string, ExecutionPlan>>({});
  const plansByDraftRef = useRef<Record<string, ExecutionPlan>>({});
  const [staleDraftIds, setStaleDraftIds] = useState<string[]>([]);
  const draftSignaturesRef = useRef<Record<string, string>>({});
  const profilesSignatureRef = useRef<string | null>(null);
  const [descriptors, setDescriptors] = useState<ServiceDescriptor[]>(initialDescriptors);
  const descriptorsRef = useRef<ServiceDescriptor[]>(initialDescriptors);
  const [configs, setConfigs] = useState<Record<string, Record<string, unknown>>>(initialConfigs);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    descriptorsRef.current = descriptors;
  }, [descriptors]);

  useEffect(() => {
    plansByDraftRef.current = plansByDraft;
  }, [plansByDraft]);

  useEffect(() => {
    statesRef.current = states;
    const topo = states.topology?.state as Partial<TopologyState> | undefined;
    const rawDrafts = topo?.drafts ?? [];
    const committedRevision = topo?.committed?.revision ?? 0;
    const profilesSig = JSON.stringify(states.profiles?.state ?? null);
    const profilesChanged =
      profilesSignatureRef.current !== null && profilesSignatureRef.current !== profilesSig;
    profilesSignatureRef.current = profilesSig;

    const draftsById: Record<string, Draft> = {};
    const nextSigs: Record<string, string> = {};
    const changed: string[] = [];
    for (const draft of rawDrafts) {
      draftsById[draft.draft_id] = draft;
      const sig = JSON.stringify({
        committed_revision: committedRevision,
        base_revision: draft.base_revision,
        topology_hash: draft.topology_hash,
        graph: draft.graph,
      });
      nextSigs[draft.draft_id] = sig;
      const prevSig = draftSignaturesRef.current[draft.draft_id];
      if (profilesChanged || (prevSig !== undefined && prevSig !== sig)) {
        changed.push(draft.draft_id);
      }
    }
    for (const oldId of Object.keys(draftSignaturesRef.current)) {
      if (!(oldId in nextSigs)) {
        changed.push(oldId);
      }
    }
    draftSignaturesRef.current = nextSigs;
    if (changed.length > 0) {
      const staleIds: string[] = [];
      const removedIds: string[] = [];
      const invalidateIds: string[] = [];
      for (const id of changed) {
        const incoming = draftsById[id];
        if (!incoming) {
          removedIds.push(id);
          invalidateIds.push(id);
          continue;
        }
        const existingPlan = plansByDraftRef.current[id];
        const planAlreadyMatches =
          !profilesChanged &&
          existingPlan !== undefined &&
          existingPlan.base_revision === incoming.base_revision &&
          existingPlan.committed_revision === committedRevision &&
          Boolean(incoming.topology_hash) &&
          existingPlan.topology_hash === incoming.topology_hash;
        if (!planAlreadyMatches) {
          invalidateIds.push(id);
          staleIds.push(id);
        }
      }
      if (invalidateIds.length > 0) {
        setPlansByDraft((prev) => {
          let mutated = false;
          const next = { ...prev };
          for (const id of invalidateIds) {
            if (id in next) {
              delete next[id];
              mutated = true;
            }
          }
          if (mutated) plansByDraftRef.current = next;
          return mutated ? next : prev;
        });
      }
      if (staleIds.length > 0 || removedIds.length > 0) {
        setStaleDraftIds((prev) => {
          const next = new Set(prev);
          for (const id of staleIds) next.add(id);
          for (const id of removedIds) next.delete(id);
          return Array.from(next);
        });
      }
    }
  }, [states]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);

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

    const loadMetadata = () => {
      void fetchDescriptors()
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
        const result = applyStreamMessage(statesRef.current, message);
        statesRef.current = result.states;
        setStates(result.states);
        if (
          message.kind === "hello" ||
          (message.kind === "state" && message.patch.service === "topology")
        ) {
          setOptimisticDrafts({});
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

  const stageOptimisticDraft = (updatedDraft: Draft) => {
    if (!updatedDraft?.draft_id || !updatedDraft.graph) return;
    setOptimisticDrafts((prev) => ({ ...prev, [updatedDraft.draft_id]: updatedDraft }));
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
    setPlansByDraft((prev) => {
      if (!(draftId in prev)) return prev;
      const next = { ...prev };
      delete next[draftId];
      return next;
    });
    if (markStale) {
      setStaleDraftIds((prev) => (prev.includes(draftId) ? prev : [...prev, draftId]));
    } else {
      setStaleDraftIds((prev) => prev.filter((id) => id !== draftId));
    }
  };

  const dashboardState = (states.dashboard?.state ?? {}) as Partial<DashboardState>;
  const rackState = (states.rack?.state ?? {
    racks: [],
    off_rack_nodes: [],
  }) as unknown as FleetRackSnapshot;
  const topologyState = (states.topology?.state ?? {}) as Partial<TopologyState>;
  const displayDrafts: Draft[] = (() => {
    const serverDrafts = topologyState.drafts ?? [];
    const optimisticList = Object.values(optimisticDrafts);
    if (optimisticList.length === 0) return serverDrafts;
    const merged = serverDrafts.map((draft) => optimisticDrafts[draft.draft_id] ?? draft);
    const seenIds = new Set(serverDrafts.map((draft) => draft.draft_id));
    const additions = optimisticList.filter((draft) => !seenIds.has(draft.draft_id));
    return [...additions, ...merged];
  })();
  const driversState = (states.drivers?.state ?? {}) as { drivers?: DriverDescriptor[] };
  const plannerState = (states.planner?.state ?? {}) as { last_plan?: ExecutionPlan | null };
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
          {activeView === "dashboard" ? (
            <DashboardView
              cards={dashboardState.cards ?? []}
              categories={dashboardState.categories ?? []}
              onToggle={(nodeId, enabled) => {
                setError(null);
                void callServiceAction("dashboard", "toggle-service", {
                  node_id: nodeId,
                  enabled,
                }).catch((err: unknown) => setError(String(err)));
              }}
            />
          ) : null}
          {activeView === "rack" ? <RackMapView snapshot={rackState} /> : null}
          {activeView === "canvas" ? (
            <NodeCanvasView
              nodes={topologyState.committed?.nodes ?? []}
              edges={topologyState.committed?.edges ?? []}
              drafts={displayDrafts}
              drivers={driversState.drivers ?? []}
              onSaveNodeToDraft={async (draftId, node: FleetNode) => {
                setError(null);
                const updated = await callServiceAction<Draft>("topology", "upsert-node", {
                  draft_id: draftId,
                  node,
                });
                if (updated && typeof updated.draft_id === "string" && updated.graph) {
                  stageOptimisticDraft(updated);
                }
                invalidateDraftPlan(draftId);
              }}
              onSaveEdgeToDraft={async (draftId, edge: TopologyEdge) => {
                setError(null);
                const updated = await callServiceAction<Draft>("topology", "upsert-edge", {
                  draft_id: draftId,
                  edge,
                });
                if (updated && typeof updated.draft_id === "string" && updated.graph) {
                  stageOptimisticDraft(updated);
                }
                invalidateDraftPlan(draftId);
              }}
              onDeleteEdgeFromDraft={async (draftId, edgeId: string) => {
                setError(null);
                const updated = await callServiceAction<Draft>("topology", "delete-edge", {
                  draft_id: draftId,
                  edge_id: edgeId,
                });
                if (updated && typeof updated.draft_id === "string" && updated.graph) {
                  stageOptimisticDraft(updated);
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
              plansByDraft={plansByDraft}
              staleDraftIds={staleDraftIds}
              onCreateDraft={async (draftId, title) => {
                setError(null);
                const created = await callServiceAction<Draft>("topology", "create-draft", {
                  draft_id: draftId,
                  title,
                  source: "ui",
                });
                if (created && typeof created.draft_id === "string" && created.graph) {
                  stageOptimisticDraft(created);
                }
              }}
              onSimulate={async (draftId) => {
                setError(null);
                const plan = await callServiceAction<ExecutionPlan>("planner", "simulate", {
                  draft_id: draftId,
                });
                setPlansByDraft((prev) => {
                  const next = { ...prev, [draftId]: plan };
                  plansByDraftRef.current = next;
                  return next;
                });
                setStaleDraftIds((prev) => prev.filter((id) => id !== draftId));
                return plan;
              }}
              onMintApproval={async (draftId, expectedTopologyHash, expectedPlanId) => {
                setError(null);
                return await callServiceAction<ApprovalReceipt>("planner", "mint-approval", {
                  draft_id: draftId,
                  expected_topology_hash: expectedTopologyHash,
                  expected_plan_id: expectedPlanId,
                });
              }}
              onApply={async (draftId, expectedTopologyHash, expectedPlanId, approvalToken) => {
                setError(null);
                const result = await callServiceAction<ApplyResult>("planner", "apply", {
                  draft_id: draftId,
                  expected_topology_hash: expectedTopologyHash,
                  expected_plan_id: expectedPlanId,
                  ...(approvalToken ? { approval_token: approvalToken } : {}),
                });
                clearOptimisticDraft(draftId);
                invalidateDraftPlan(draftId, { markStale: false });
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
