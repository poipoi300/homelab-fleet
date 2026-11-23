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
import { useEffect, useState } from "react";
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
  const [theme, setTheme] = useState<"dark" | "light">("dark");
  const [connectionState, setConnectionState] = useState<"live" | "reconnecting">("live");
  const [states, setStates] = useState<FleetStates>(initialStates);
  const [descriptors, setDescriptors] = useState<ServiceDescriptor[]>(initialDescriptors);
  const [configs, setConfigs] = useState<Record<string, Record<string, unknown>>>(initialConfigs);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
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
        let triggerResync = false;
        setStates((prev) => {
          const result = applyStreamMessage(prev, message);
          triggerResync = result.needsResync;
          return result.states;
        });
        if (triggerResync && socket.readyState === WebSocket.OPEN) {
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
    <div className="flex min-h-screen bg-zinc-950 text-zinc-100">
      {sidebarOpen ? (
        <aside
          id="operator-sidebar"
          aria-label="Operator navigation"
          className="flex w-60 shrink-0 flex-col border-r border-zinc-800 bg-zinc-900/90 p-3"
        >
          <div className="flex items-center justify-between px-2 py-1.5">
            <span className="font-mono text-xs font-semibold tracking-wider text-zinc-200 uppercase">
              homelab-fleet
            </span>
            <button
              type="button"
              aria-label="Close sidebar"
              onClick={() => setSidebarOpen(false)}
              className="rounded p-1 text-zinc-400 hover:bg-zinc-800 hover:text-zinc-100"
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
                      ? "flex items-center gap-2.5 rounded-md bg-zinc-800 px-2.5 py-2 text-left text-sm font-medium text-zinc-50"
                      : "flex items-center gap-2.5 rounded-md px-2.5 py-2 text-left text-sm text-zinc-400 hover:bg-zinc-800/60 hover:text-zinc-100"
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
        <header className="flex items-center justify-between border-b border-zinc-900 px-4 py-3">
          <div className="flex items-center gap-3">
            <button
              type="button"
              aria-label="Toggle operator sidebar"
              aria-controls="operator-sidebar"
              aria-expanded={sidebarOpen}
              onClick={() => setSidebarOpen((open) => !open)}
              className="inline-flex items-center gap-1.5 rounded-md border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-xs font-medium text-zinc-200 hover:border-zinc-700"
            >
              <Menu aria-hidden className="h-4 w-4" />
              <span>Menu</span>
            </button>
            <span className="font-mono text-xs text-zinc-400">homelab-fleet</span>
            {connectionState === "reconnecting" ? (
              <span className="rounded bg-amber-950 px-2 py-0.5 text-[11px] text-amber-300">
                reconnecting
              </span>
            ) : null}
          </div>
          <div className="flex items-center gap-3">
            <span className="text-xs text-zinc-500">Press [ to toggle operator tools</span>
            <button
              type="button"
              aria-label="Toggle color theme"
              onClick={() => setTheme((current) => (current === "dark" ? "light" : "dark"))}
              className="rounded-md border border-zinc-800 bg-zinc-900 p-1.5 text-zinc-300 hover:border-zinc-700"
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
            className="mx-6 mt-4 rounded-md border border-rose-800 bg-rose-950/60 px-3 py-2 text-xs text-rose-200"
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
                }).catch((err: unknown) => {
                  setError(String(err));
                  throw err;
                });
              }}
            />
          ) : null}
          {activeView === "plan" ? (
            <PlanView
              drafts={topologyState.drafts ?? []}
              lastPlan={plannerState.last_plan ?? null}
              onCreateDraft={async (draftId, title) => {
                setError(null);
                await callServiceAction("topology", "create-draft", {
                  draft_id: draftId,
                  title,
                  source: "ui",
                }).catch((err: unknown) => {
                  setError(String(err));
                  throw err;
                });
              }}
              onSimulate={(draftId) => {
                setError(null);
                void callServiceAction("planner", "simulate", { draft_id: draftId }).catch(
                  (err: unknown) => setError(String(err)),
                );
              }}
              onMintApproval={async (draftId) => {
                setError(null);
                return await callServiceAction<ApprovalReceipt>("planner", "mint-approval", {
                  draft_id: draftId,
                });
              }}
              onApply={async (draftId, approvalToken) => {
                setError(null);
                return await callServiceAction<ApplyResult>("planner", "apply", {
                  draft_id: draftId,
                  ...(approvalToken ? { approval_token: approvalToken } : {}),
                });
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
