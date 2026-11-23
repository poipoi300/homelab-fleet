import { GitBranch, Layers, LayoutGrid, Menu, Network, Server, Settings, X } from "lucide-react";
import { useEffect, useState } from "react";
import {
  applyStreamMessage,
  callServiceAction,
  type FleetStates,
  fetchDescriptors,
  fetchServiceConfig,
  type ServiceDescriptor,
  type StreamMessage,
  updateServiceConfig,
} from "./api/client";
import { DashboardView, type ServiceCardData } from "./views/DashboardView";
import {
  type CanvasEdge,
  type CanvasNode,
  type DriverCatalogEntry,
  NodeCanvasView,
} from "./views/NodeCanvasView";
import { type DraftSummary, type ExecutionPlanData, PlanView } from "./views/PlanView";
import { type MixinItem, type ProfileItem, ProfilesView } from "./views/ProfilesView";
import { RackMapView, type RackSnapshotData } from "./views/RackMapView";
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
  const [states, setStates] = useState<FleetStates>(initialStates);
  const [descriptors, setDescriptors] = useState<ServiceDescriptor[]>(initialDescriptors);
  const [configs, setConfigs] = useState<Record<string, Record<string, unknown>>>(initialConfigs);
  const [error, setError] = useState<string | null>(null);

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

    const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    const socket = new WebSocket(`${protocol}//${window.location.host}/api/events`);
    socket.onmessage = (event) => {
      const message = JSON.parse(String(event.data)) as StreamMessage;
      setStates((prev) => applyStreamMessage(prev, message));
    };
    return () => {
      closed = true;
      socket.close();
    };
  }, [disableLiveFetch]);

  const dashboardState = (states.dashboard?.state ?? {}) as {
    cards?: ServiceCardData[];
    categories?: string[];
  };
  const rackState = (states.rack?.state ?? {
    racks: [],
    off_rack_nodes: [],
  }) as unknown as RackSnapshotData;
  const topologyState = (states.topology?.state ?? {}) as {
    committed?: { nodes?: CanvasNode[]; edges?: CanvasEdge[] };
    drafts?: DraftSummary[];
  };
  const driversState = (states.drivers?.state ?? {}) as { drivers?: DriverCatalogEntry[] };
  const plannerState = (states.planner?.state ?? {}) as { last_plan?: ExecutionPlanData | null };
  const profilesState = (states.profiles?.state ?? {}) as {
    profiles?: ProfileItem[];
    mixins?: MixinItem[];
  };

  return (
    <div className="flex min-h-screen bg-zinc-950 text-zinc-100">
      {sidebarOpen ? (
        <aside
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
              aria-expanded={sidebarOpen}
              onClick={() => setSidebarOpen((open) => !open)}
              className="inline-flex items-center gap-1.5 rounded-md border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-xs font-medium text-zinc-200 hover:border-zinc-700"
            >
              <Menu aria-hidden className="h-4 w-4" />
              <span>Menu</span>
            </button>
            <span className="font-mono text-xs text-zinc-400">homelab-fleet</span>
          </div>
          <span className="text-xs text-zinc-500">Press [ to toggle operator tools</span>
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
              drivers={driversState.drivers ?? []}
            />
          ) : null}
          {activeView === "plan" ? (
            <PlanView
              drafts={topologyState.drafts ?? []}
              lastPlan={plannerState.last_plan ?? null}
              onSimulate={(draftId) => {
                void callServiceAction("planner", "simulate", { draft_id: draftId }).catch(
                  (err: unknown) => setError(String(err)),
                );
              }}
            />
          ) : null}
          {activeView === "profiles" ? (
            <ProfilesView
              profiles={profilesState.profiles ?? []}
              mixins={profilesState.mixins ?? []}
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
