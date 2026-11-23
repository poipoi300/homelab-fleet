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
  const [plansByDraft, setPlansByDraft] = useState<Record<string, ExecutionPlan>>({});
  const [descriptors, setDescriptors] = useState<ServiceDescriptor[]>(initialDescriptors);
  const [configs, setConfigs] = useState<Record<string, Record<string, unknown>>>(initialConfigs);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    statesRef.current = states;
  }, [states]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // Ignore storage access errors in restricted browser contexts.
    }
  }, [theme]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      if (target && ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName)) return;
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

    void fetchDescriptors()
      .then(async (list) => {
        if (closed) return;
        setDescriptors(list);
        const entries = await Promise.all(
          list.map(async (desc) => [desc.id, await fetchServiceConfig(desc.id)] as const),
        );
        if (!closed) setConfigs(Object.fromEntries(entries));
      })
      .catch((err: unknown) => {
        if (!closed) setError(String(err));
      });

    const connect = () => {
      if (closed) return;
      const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
      const socket = new WebSocket(`${protocol}//${window.location.host}/api/events`);
      activeSocket = socket;
      socket.onopen = () => {
        attempt = 0;
        setConnectionState("live");
      };
      socket.onmessage = (event) => {
        const message = JSON.parse(String(event.data)) as StreamMessage;
        const result = applyStreamMessage(statesRef.current, message);
        statesRef.current = result.states;
        setStates(result.states);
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

  const invalidateDraftPlan = (draftId: string) => {
    setPlansByDraft((prev) => {
      if (!(draftId in prev)) return prev;
      const next = { ...prev };
      delete next[draftId];
      return next;
    });
  };

  const dashboardState = (states.dashboard?.state ?? {}) as Partial<DashboardState>;
  const rackState = (states.rack?.state ?? {
    racks: [],
    off_rack_nodes: [],
  }) as unknown as FleetRackSnapshot;
  const topologyState = (states.topology?.state ?? {}) as Partial<TopologyState>;
  const driversState = (states.drivers?.state ?? {}) as { drivers?: DriverDescriptor[] };
  const plannerState = (states.planner?.state ?? {}) as { last_plan?: ExecutionPlan | null };
  const profilesState = (states.profiles?.state ?? {}) as {
    profiles?: NodeProfile[];
    mixins?: HardwareMixin[];
  };

  return (
    <div className="flex min-h-screen bg-slate-50 text-slate-900 transition-colors duration-150 dark:bg-zinc-950 dark:text-zinc-100">
      {sidebarOpen ? (
        <aside
          id="operator-sidebar"
          aria-label="Operator navigation"
          className="flex w-60 shrink-0 flex-col border-r border-slate-200 bg-white p-3 dark:border-zinc-800 dark:bg-zinc-900/90"
        >
          <div className="flex items-center justify-between px-2 py-1.5">
            <span className="font-mono text-xs font-semibold tracking-wider text-slate-800 uppercase dark:text-zinc-200">
              homelab-fleet
            </span>
            <button
              type="button"
              aria-label="Close sidebar"
              onClick={() => setSidebarOpen(false)}
              className="rounded p-1 text-slate-500 transition-colors duration-150 hover:bg-slate-100 hover:text-slate-900 dark:text-zinc-400 dark:hover:bg-zinc-800 dark:hover:text-zinc-100"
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
                  onClick={() => setActiveView(item.id)}
                  className={
                    current
                      ? "flex items-center gap-2.5 rounded-md bg-slate-200/80 px-2.5 py-2 text-left text-sm font-medium text-slate-950 dark:bg-zinc-800 dark:text-zinc-50"
                      : "flex items-center gap-2.5 rounded-md px-2.5 py-2 text-left text-sm text-slate-600 transition-colors duration-150 hover:bg-slate-100 hover:text-slate-900 dark:text-zinc-400 dark:hover:bg-zinc-800/60 dark:hover:text-zinc-100"
                  }
                >
                  <Icon aria-hidden className="h-4 w-4" />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>
        </aside>
      ) : null}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center justify-between border-b border-slate-200 bg-white/80 px-4 py-3 dark:border-zinc-900 dark:bg-zinc-950">
          <div className="flex items-center gap-3">
            <button
              type="button"
              aria-label="Toggle operator sidebar"
              aria-controls="operator-sidebar"
              aria-expanded={sidebarOpen}
              onClick={() => setSidebarOpen((open) => !open)}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 transition-colors duration-150 hover:border-slate-400 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-200 dark:hover:border-zinc-700"
            >
              <Menu aria-hidden className="h-4 w-4" />
              <span>Menu</span>
            </button>
            <span className="font-mono text-xs text-slate-500 dark:text-zinc-400">
              homelab-fleet
            </span>
            {connectionState === "reconnecting" ? (
              <span className="rounded bg-amber-100 px-2 py-0.5 text-[11px] font-medium text-amber-800 dark:bg-amber-950 dark:text-amber-300">
                reconnecting
              </span>
            ) : null}
          </div>
          <div className="flex items-center gap-3">
            <span className="text-xs text-slate-500 dark:text-zinc-500">
              Press [ to toggle operator tools
            </span>
            <button
              type="button"
              aria-label="Toggle color theme"
              onClick={() => setTheme((current) => (current === "dark" ? "light" : "dark"))}
              className="rounded-md border border-slate-300 bg-white p-1.5 text-slate-700 transition-colors duration-150 hover:border-slate-400 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-300 dark:hover:border-zinc-700"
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
            className="mx-6 mt-4 rounded-md border border-rose-300 bg-rose-50 px-3 py-2 text-xs text-rose-800 dark:border-rose-800 dark:bg-rose-950/60 dark:text-rose-200"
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
              drafts={topologyState.drafts ?? []}
              drivers={driversState.drivers ?? []}
              onSaveNodeToDraft={async (draftId, node: FleetNode) => {
                setError(null);
                await callServiceAction("topology", "upsert-node", {
                  draft_id: draftId,
                  node,
                });
                invalidateDraftPlan(draftId);
              }}
              onSaveEdgeToDraft={async (draftId, edge: TopologyEdge) => {
                setError(null);
                await callServiceAction("topology", "upsert-edge", {
                  draft_id: draftId,
                  edge,
                });
                invalidateDraftPlan(draftId);
              }}
              onDeleteEdgeFromDraft={async (draftId, edgeId: string) => {
                setError(null);
                await callServiceAction("topology", "delete-edge", {
                  draft_id: draftId,
                  edge_id: edgeId,
                });
                invalidateDraftPlan(draftId);
              }}
            />
          ) : null}
          {activeView === "plan" ? (
            <PlanView
              drafts={topologyState.drafts ?? []}
              lastPlan={plannerState.last_plan ?? null}
              plansByDraft={plansByDraft}
              onCreateDraft={async (draftId, title) => {
                setError(null);
                await callServiceAction("topology", "create-draft", {
                  draft_id: draftId,
                  title,
                  source: "ui",
                });
              }}
              onSimulate={async (draftId) => {
                setError(null);
                const plan = await callServiceAction<ExecutionPlan>("planner", "simulate", {
                  draft_id: draftId,
                });
                setPlansByDraft((prev) => ({ ...prev, [draftId]: plan }));
                return plan;
              }}
              onMintApproval={async (draftId) => {
                setError(null);
                return await callServiceAction<ApprovalReceipt>("planner", "mint-approval", {
                  draft_id: draftId,
                });
              }}
              onApply={async (draftId, approvalToken) => {
                setError(null);
                const result = await callServiceAction<ApplyResult>("planner", "apply", {
                  draft_id: draftId,
                  ...(approvalToken ? { approval_token: approvalToken } : {}),
                });
                invalidateDraftPlan(draftId);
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
