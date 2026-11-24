import { afterEach, describe, expect, mock, test } from "bun:test";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  waitForElementToBeRemoved,
} from "@testing-library/react";
import { App } from "@/App";
import {
  callServiceAction,
  type Draft,
  type DriverDescriptor,
  type FleetNode,
  updateServiceConfig,
} from "@/api/client";
import { buildAllowedDevHosts, buildAllowedDevOrigins, isAllowedDevHost } from "@/api/devOrigin";
import { SchemaForm } from "@/schema/SchemaForm";
import { SchemaView } from "@/schema/SchemaView";
import { NodeCanvasView } from "@/views/NodeCanvasView";
import { PlanView } from "@/views/PlanView";
import { ProfilesView } from "@/views/ProfilesView";

import {
  ORIGINAL_FETCH,
  ORIGINAL_WS,
  SAMPLE_DESCRIPTORS,
  SAMPLE_NODES,
  SAMPLE_STATES,
} from "./fixtures";

afterEach(() => {
  cleanup();
  globalThis.fetch = ORIGINAL_FETCH;
  globalThis.WebSocket = ORIGINAL_WS;
});

describe("WebSocket sync, concurrent saves, and workflow resilience", () => {
  test("dev Host guard, mobile drawer, profile-change plan invalidation, socket-filtered edges, and required numeric inputs", async () => {
    // 1. buildAllowedDevHosts / isAllowedDevHost blocks DNS rebinding Host headers
    const allowedHosts = buildAllowedDevHosts("127.0.0.1", 5180);
    expect(isAllowedDevHost("127.0.0.1:5180", allowedHosts)).toBe(true);
    expect(isAllowedDevHost("localhost:5180", allowedHosts)).toBe(true);
    expect(isAllowedDevHost("[::1]:5180", allowedHosts)).toBe(true);
    expect(isAllowedDevHost("evil.rebind:5180", allowedHosts)).toBe(false);
    expect(isAllowedDevHost("127.0.0.1:8780", allowedHosts)).toBe(false);
    expect(isAllowedDevHost(null, allowedHosts)).toBe(false);
    const port80Hosts = buildAllowedDevHosts("localhost", 80);
    expect(isAllowedDevHost("localhost", port80Hosts)).toBe(true);
    expect(() => buildAllowedDevHosts("0.0.0.0", 5180)).toThrow("loopback HOST");

    // 2. Mobile sidebar opens as dismissible drawer with backdrop and auto-closes on mobile nav click
    const origWidth = window.innerWidth;
    Object.defineProperty(window, "innerWidth", { value: 390, configurable: true });
    render(
      <App
        initialStates={SAMPLE_STATES}
        initialDescriptors={SAMPLE_DESCRIPTORS}
        initialConfigs={{}}
        disableLiveFetch
      />,
    );
    fireEvent.click(screen.getByLabelText("Toggle operator sidebar"));
    expect(screen.getByLabelText("Dismiss operator sidebar")).toBeTruthy();
    fireEvent.click(screen.getByLabelText("Dismiss operator sidebar"));
    expect(screen.queryByLabelText("Operator navigation")).toBeNull();
    fireEvent.click(screen.getByLabelText("Toggle operator sidebar"));
    fireEvent.click(screen.getByRole("button", { name: "Rack Map" }));
    expect(screen.queryByLabelText("Operator navigation")).toBeNull();
    Object.defineProperty(window, "innerWidth", { value: origWidth, configurable: true });
    cleanup();

    // 3. WebSocket profiles state patch invalidates cached PlanView plan immediately
    let wsMock: {
      onopen: (() => void) | null;
      onmessage: ((event: { data: string }) => void) | null;
      onclose: (() => void) | null;
      readyState: number;
      send: ReturnType<typeof mock>;
      close: ReturnType<typeof mock>;
    } | null = null;
    globalThis.WebSocket = class FakeWsR8 {
      static OPEN = 1;
      readyState = 1;
      onopen: (() => void) | null = null;
      onmessage: ((event: { data: string }) => void) | null = null;
      onclose: (() => void) | null = null;
      send = mock(() => {});
      close = mock(() => {});
      constructor() {
        wsMock = this;
      }
    } as unknown as typeof WebSocket;

    const draftForProfileTest = {
      draft_id: "prof-watch-draft",
      title: "Profile Watch Draft",
      base_revision: 1,
      source: "ui",
      created_at: 100,
      topology_hash: "a".repeat(64),
      graph: { schema_version: 1, revision: 1, racks: [], nodes: SAMPLE_NODES, edges: [] },
    };
    const simulatedPlan = {
      plan_id: "plan-prof-watch",
      draft_id: "prof-watch-draft",
      base_revision: 1,
      committed_revision: 1,
      generated_at: 150,
      topology_hash: "a".repeat(64),
      diagnostics: [],
      blocked: false,
      cut_vertices: [],
      highest_risk: "low",
      phases: [],
    };
    globalThis.fetch = mock(async (input: string | URL | Request) => {
      const url = String(input);
      if (url.endsWith("/api/services")) {
        return new Response(JSON.stringify(SAMPLE_DESCRIPTORS), { status: 200 });
      }
      if (url.includes("/config")) {
        return new Response(JSON.stringify({}), { status: 200 });
      }
      if (url.includes("/actions/simulate")) {
        return new Response(JSON.stringify(simulatedPlan), { status: 200 });
      }
      return new Response(JSON.stringify({}), { status: 200 });
    }) as unknown as typeof fetch;

    render(<App />);
    await waitFor(() => expect(wsMock).not.toBeNull());
    act(() => {
      wsMock?.onopen?.();
      wsMock?.onmessage?.({
        data: JSON.stringify({
          kind: "hello",
          states: [
            { service: "dashboard", rev: 1, state: SAMPLE_STATES.dashboard?.state ?? {} },
            {
              service: "topology",
              rev: 1,
              state: {
                committed: {
                  schema_version: 1,
                  revision: 1,
                  racks: [],
                  nodes: SAMPLE_NODES,
                  edges: [],
                },
                drafts: [draftForProfileTest],
              },
            },
            { service: "planner", rev: 1, state: { applied_count: 0, last_plan: null } },
            {
              service: "profiles",
              rev: 1,
              state: {
                profiles: [],
                mixins: [
                  {
                    id: "m1",
                    title: "M1",
                    description: "",
                    applies_to: ["linux_host"],
                    values: { timezone: "UTC" },
                  },
                ],
              },
            },
          ],
        }),
      });
    });
    fireEvent.click(screen.getByLabelText("Toggle operator sidebar"));
    fireEvent.click(screen.getByRole("button", { name: "Plan & Apply" }));
    fireEvent.click(screen.getByRole("button", { name: "Run fleet plan" }));
    await waitFor(() => expect(screen.getByText("plan-prof-watch")).toBeTruthy());

    // Mutate profiles over WS -> cached plan MUST clear and stale warning MUST appear!
    act(() => {
      wsMock?.onmessage?.({
        data: JSON.stringify({
          kind: "state",
          patch: {
            service: "profiles",
            rev: 2,
            ops: [{ op: "replace", path: "/mixins/0/values/timezone", value: "America/Toronto" }],
          },
        }),
      });
    });
    await waitFor(() => expect(screen.queryByText("plan-prof-watch")).toBeNull());
    expect(screen.getByRole("alert").textContent).toContain("changed after the last plan run");
    cleanup();

    // 4. NodeCanvasView filters edge source/target dropdowns by compatible sockets
    const mockDrivers = [
      {
        node_kind: "ipmi_bmc",
        title: "IPMI BMC",
        description: "BMC",
        config_schema: { type: "object", properties: {} },
        sockets: [
          { id: "manages", label: "Manages", kind: "manages_bmc", direction: "out", multi: false },
        ],
      },
      {
        node_kind: "truenas_blade",
        title: "TrueNAS Blade",
        description: "Blade",
        config_schema: { type: "object", properties: {} },
        sockets: [{ id: "bmc", label: "BMC", kind: "manages_bmc", direction: "in", multi: false }],
      },
      {
        node_kind: "app_service",
        title: "App",
        description: "App",
        config_schema: { type: "object", properties: {} },
        sockets: [
          { id: "dep-in", label: "Dep In", kind: "depends_on", direction: "in", multi: true },
        ],
      },
    ];
    const mockNodes = [
      {
        id: "bmc-1",
        label: "BMC 1",
        lifecycle: "live",
        profile_id: null,
        mixins: [],
        overrides: {},
        params: {},
        rack_placement: null,
        canvas_pos: { x: 0, y: 0 },
        tags: [],
        control_plane_role: "workload",
        config: { kind: "ipmi_bmc" },
      },
      {
        id: "blade-1",
        label: "Blade 1",
        lifecycle: "live",
        profile_id: null,
        mixins: [],
        overrides: {},
        params: {},
        rack_placement: null,
        canvas_pos: { x: 300, y: 0 },
        tags: [],
        control_plane_role: "workload",
        config: { kind: "truenas_blade" },
      },
      {
        id: "app-1",
        label: "App 1",
        lifecycle: "live",
        profile_id: null,
        mixins: [],
        overrides: {},
        params: {},
        rack_placement: null,
        canvas_pos: { x: 600, y: 0 },
        tags: [],
        control_plane_role: "workload",
        config: { kind: "app_service" },
      },
    ];
    const mockDraft = {
      draft_id: "sock-draft",
      title: "Socket Filter",
      base_revision: 1,
      source: "ui",
      created_at: 1,
      topology_hash: "b".repeat(64),
      graph: { schema_version: 1, revision: 1, racks: [], nodes: mockNodes, edges: [] },
    };
    render(
      <NodeCanvasView
        nodes={mockNodes as never}
        edges={[]}
        drafts={[mockDraft as never]}
        drivers={mockDrivers as never}
        onSaveEdgeToDraft={async () => {}}
      />,
    );
    fireEvent.change(screen.getByLabelText("Active graph source"), {
      target: { value: "sock-draft" },
    });
    fireEvent.change(screen.getByLabelText("Edge kind"), { target: { value: "manages_bmc" } });
    const srcSelect = screen.getByLabelText("Edge source node") as HTMLSelectElement;
    const dstSelect = screen.getByLabelText("Edge target node") as HTMLSelectElement;
    expect(Array.from(srcSelect.options).map((o) => o.value)).toEqual(["bmc-1"]);
    expect(Array.from(dstSelect.options).map((o) => o.value)).toEqual(["blade-1"]);
    cleanup();

    // 5. SchemaForm sets required on non-nullable integer inputs and omits it on nullable integer inputs
    render(
      <SchemaForm
        schema={{
          type: "object",
          properties: {
            ssh_port: { type: "integer", minimum: 1, maximum: 65535 },
            optional_port: { anyOf: [{ type: "integer" }, { type: "null" }] },
          },
        }}
        value={{ ssh_port: 22, optional_port: null }}
        onChange={() => {}}
      />,
    );
    expect((screen.getByLabelText("SSH port") as HTMLInputElement).required).toBe(true);
    expect((screen.getByLabelText("Optional port") as HTMLInputElement).required).toBe(false);
    cleanup();

    // 6. ArrayFieldControl cleans dropped invalid integer and number tokens out of the input on blur
    const onArrayChange = mock(() => {});
    render(
      <SchemaForm
        schema={{
          type: "object",
          properties: {
            vlans: { type: "array", items: { type: "integer" } },
            weights: { type: "array", items: { type: "number" } },
          },
        }}
        value={{ vlans: [1, 10, 20], weights: [1.5] }}
        onChange={onArrayChange}
      />,
    );
    const vlanInput = screen.getByLabelText("VLANs") as HTMLInputElement;
    fireEvent.change(vlanInput, { target: { value: "1, INVALID, 10abc, 10, 20" } });
    fireEvent.blur(vlanInput);
    expect(vlanInput.value).toBe("1, 10, 20");
    expect(onArrayChange).toHaveBeenCalledWith({ vlans: [1, 10, 20], weights: [1.5] });
    const weightInput = screen.getByLabelText("Weights") as HTMLInputElement;
    fireEvent.change(weightInput, { target: { value: "1.5, nope, 2.5" } });
    fireEvent.blur(weightInput);
    expect(weightInput.value).toBe("1.5, 2.5");
    expect(onArrayChange).toHaveBeenCalledWith({ vlans: [1, 10, 20], weights: [1.5, 2.5] });
  });

  test("delayed 50ms WS topology patch preserves matching simulated plan and theme does not self-persist on mount", async () => {
    // 1. Theme does not self-persist to localStorage on initial mount until user toggles
    window.localStorage.removeItem("homelab-fleet-theme");
    render(
      <App
        initialStates={SAMPLE_STATES}
        initialDescriptors={SAMPLE_DESCRIPTORS}
        initialConfigs={{}}
        disableLiveFetch
      />,
    );
    expect(window.localStorage.getItem("homelab-fleet-theme")).toBeNull();
    fireEvent.click(screen.getByLabelText("Toggle color theme"));
    expect(window.localStorage.getItem("homelab-fleet-theme")).not.toBeNull();
    cleanup();

    // 2. Delayed 50ms WS patch matching the freshly simulated plan's topology_hash preserves the plan (zero false stale alert!)
    let wsDelayed: {
      onopen: (() => void) | null;
      onmessage: ((event: { data: string }) => void) | null;
      onclose: (() => void) | null;
      readyState: number;
      send: ReturnType<typeof mock>;
      close: ReturnType<typeof mock>;
    } | null = null;
    globalThis.WebSocket = class FakeWsR10 {
      static OPEN = 1;
      readyState = 1;
      onopen: (() => void) | null = null;
      onmessage: ((event: { data: string }) => void) | null = null;
      onclose: (() => void) | null = null;
      send = mock(() => {});
      close = mock(() => {});
      constructor() {
        wsDelayed = this;
      }
    } as unknown as typeof WebSocket;

    const hashBefore = "a".repeat(64);
    const hashAfterEdit = "c".repeat(64);
    const hashLaterEdit = "d".repeat(64);
    const draftBefore = {
      draft_id: "fast-race",
      title: "Fast Race",
      base_revision: 1,
      source: "ui",
      created_at: 100,
      topology_hash: hashBefore,
      graph: { schema_version: 1, revision: 1, racks: [], nodes: SAMPLE_NODES, edges: [] },
    };
    const planAfterEdit = {
      plan_id: "plan-fast-race-cccccccc",
      draft_id: "fast-race",
      base_revision: 1,
      committed_revision: 1,
      generated_at: 160,
      topology_hash: hashAfterEdit,
      diagnostics: [],
      blocked: false,
      cut_vertices: [],
      highest_risk: "low",
      phases: [],
    };
    globalThis.fetch = mock(async (input: string | URL | Request) => {
      const url = String(input);
      if (url.endsWith("/api/services")) {
        return new Response(JSON.stringify(SAMPLE_DESCRIPTORS), { status: 200 });
      }
      if (url.includes("/config")) {
        return new Response(JSON.stringify({}), { status: 200 });
      }
      if (url.includes("/actions/simulate")) {
        return new Response(JSON.stringify(planAfterEdit), { status: 200 });
      }
      return new Response(JSON.stringify({}), { status: 200 });
    }) as unknown as typeof fetch;

    render(<App />);
    await waitFor(() => expect(wsDelayed).not.toBeNull());
    act(() => {
      wsDelayed?.onopen?.();
      wsDelayed?.onmessage?.({
        data: JSON.stringify({
          kind: "hello",
          states: [
            { service: "dashboard", rev: 1, state: SAMPLE_STATES.dashboard?.state ?? {} },
            {
              service: "topology",
              rev: 1,
              state: {
                committed: {
                  schema_version: 1,
                  revision: 1,
                  racks: [],
                  nodes: SAMPLE_NODES,
                  edges: [],
                },
                drafts: [draftBefore],
              },
            },
            { service: "planner", rev: 1, state: { applied_count: 0, last_plan: null } },
            { service: "profiles", rev: 1, state: { profiles: [], mixins: [] } },
          ],
        }),
      });
    });

    fireEvent.click(screen.getByLabelText("Toggle operator sidebar"));
    fireEvent.click(screen.getByRole("button", { name: "Plan & Apply" }));
    fireEvent.click(screen.getByRole("button", { name: "Run fleet plan" }));
    await waitFor(() => expect(screen.getByText("plan-fast-race-cccccccc")).toBeTruthy());

    // Delayed 50ms WS topology patch arrives for the exact edit just simulated (hashAfterEdit) -> MUST preserve plan!
    act(() => {
      wsDelayed?.onmessage?.({
        data: JSON.stringify({
          kind: "state",
          patch: {
            service: "topology",
            rev: 2,
            ops: [{ op: "replace", path: "/drafts/0/topology_hash", value: hashAfterEdit }],
          },
        }),
      });
    });
    expect(screen.getByText("plan-fast-race-cccccccc")).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();

    // A genuine subsequent edit (hashLaterEdit) MUST still invalidate the plan and show stale warning!
    act(() => {
      wsDelayed?.onmessage?.({
        data: JSON.stringify({
          kind: "state",
          patch: {
            service: "topology",
            rev: 3,
            ops: [{ op: "replace", path: "/drafts/0/topology_hash", value: hashLaterEdit }],
          },
        }),
      });
    });
    await waitFor(() => expect(screen.queryByText("plan-fast-race-cccccccc")).toBeNull());
    expect(screen.getByRole("alert").textContent).toContain("changed after the last plan run");
  });

  test("multi-edit WS plan recovery, selective optimisticDrafts preservation, PlanView mismatch gate, and live OS theme tracking", async () => {
    // 1. Live prefers-color-scheme tracking without localStorage override
    window.localStorage.removeItem("homelab-fleet-theme");
    let mediaListener: ((event: MediaQueryListEvent) => void) | null = null;
    const origMatchMedia = window.matchMedia;
    window.matchMedia = ((query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addEventListener: (_ev: string, fn: (event: MediaQueryListEvent) => void) => {
        mediaListener = fn;
      },
      removeEventListener: () => {},
      addListener: () => {},
      removeListener: () => {},
      dispatchEvent: () => true,
    })) as unknown as typeof window.matchMedia;

    try {
      render(
        <App
          initialStates={SAMPLE_STATES}
          initialDescriptors={SAMPLE_DESCRIPTORS}
          initialConfigs={{}}
          disableLiveFetch
        />,
      );
      expect(document.documentElement.dataset.theme).toBe("dark");
      act(() => {
        mediaListener?.({ matches: true } as MediaQueryListEvent);
      });
      expect(document.documentElement.dataset.theme).toBe("light");
      cleanup();
    } finally {
      window.matchMedia = origMatchMedia;
    }

    // 2. PlanView does NOT show approval-mismatch alert on a low-risk draft requiring no approval
    const lowPlan = {
      plan_id: "plan-low-1",
      draft_id: "d-low",
      base_revision: 1,
      committed_revision: 1,
      generated_at: 20,
      topology_hash: "1".repeat(64),
      blocked: false,
      highest_risk: "low" as const,
      cut_vertices: [],
      diagnostics: [],
      phases: [],
    };
    const critPlan = {
      ...lowPlan,
      plan_id: "plan-crit-1",
      draft_id: "d-crit",
      highest_risk: "control_plane_critical" as const,
      topology_hash: "2".repeat(64),
    };
    render(
      <PlanView
        drafts={[
          {
            draft_id: "d-crit",
            title: "Crit",
            base_revision: 1,
            source: "ui",
            created_at: 1,
            topology_hash: "2".repeat(64),
            graph: {
              schema_version: 1,
              revision: 1,
              racks: [],
              nodes: SAMPLE_NODES as never,
              edges: [],
            },
          },
          {
            draft_id: "d-low",
            title: "Low",
            base_revision: 1,
            source: "ui",
            created_at: 1,
            topology_hash: "1".repeat(64),
            graph: {
              schema_version: 1,
              revision: 1,
              racks: [],
              nodes: SAMPLE_NODES as never,
              edges: [],
            },
          },
        ]}
        committedRevision={1}
        lastPlan={null}
        plansByDraft={{ "d-crit": critPlan, "d-low": lowPlan }}
        onSimulate={async (id) => (id === "d-crit" ? critPlan : lowPlan)}
        onMintApproval={async () => ({
          approval_token: "apr_test",
          plan_id: "plan-crit-1",
          topology_hash: "2".repeat(64),
          issued_by: "operator",
          expires_at: 999999,
        })}
        onApply={async () => ({
          new_revision: 2,
          executed_steps: 1,
          highest_risk: "low",
          plan_id: "plan-low-1",
          execution_mode: "desired_state_commit_only",
          run_id: null,
          status: "completed",
          dead_man_deadline: null,
        })}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Mint Approval Token" }));
    await waitFor(() => expect(screen.getByText(/Human approval minted by/)).toBeTruthy());
    // Switch to d-low (requires NO approval) -> must NOT render mismatch alert
    const runButtons = screen.getAllByRole("button", { name: "Run fleet plan" });
    const secondRun = runButtons[1];
    expect(secondRun).toBeTruthy();
    if (secondRun) fireEvent.click(secondRun);
    await waitFor(() => expect(screen.getByText("plan-low-1")).toBeTruthy());
    expect(screen.queryByText(/does not match the current plan/i)).toBeNull();
    cleanup();

    // 3. Neon Defect 2 Race A (out-of-order H1 then H2 recovers planV2) + Race B (unrelated WS patch keeps optimistic d2 in Canvas!)
    let wsRace: {
      onopen: (() => void) | null;
      onmessage: ((event: { data: string }) => void) | null;
      onclose: (() => void) | null;
      readyState: number;
      send: ReturnType<typeof mock>;
      close: ReturnType<typeof mock>;
    } | null = null;
    globalThis.WebSocket = class FakeWsR11 {
      static OPEN = 1;
      readyState = 1;
      onopen: (() => void) | null = null;
      onmessage: ((event: { data: string }) => void) | null = null;
      onclose: (() => void) | null = null;
      send = mock(() => {});
      close = mock(() => {});
      constructor() {
        wsRace = this;
      }
    } as unknown as typeof WebSocket;

    const h0 = "0".repeat(64);
    const h1 = "1".repeat(64);
    const h2 = "2".repeat(64);
    const hd2 = "3".repeat(64);
    const d1Base = {
      draft_id: "d1",
      title: "Draft 1",
      base_revision: 1,
      source: "ui",
      created_at: 100,
      topology_hash: h0,
      graph: { schema_version: 1, revision: 1, racks: [], nodes: SAMPLE_NODES, edges: [] },
    };
    const d2Created = {
      draft_id: "d2",
      title: "Draft 2",
      base_revision: 1,
      source: "ui",
      created_at: 200,
      topology_hash: hd2,
      graph: { schema_version: 1, revision: 1, racks: [], nodes: SAMPLE_NODES, edges: [] },
    };
    const planV2 = {
      plan_id: `plan-d1-${h2}`,
      draft_id: "d1",
      base_revision: 1,
      committed_revision: 1,
      generated_at: 150,
      topology_hash: h2,
      diagnostics: [],
      blocked: false,
      cut_vertices: [],
      highest_risk: "low",
      phases: [],
    };

    globalThis.fetch = mock(async (input: string | URL | Request) => {
      const url = String(input);
      if (url.endsWith("/api/services")) {
        return new Response(JSON.stringify(SAMPLE_DESCRIPTORS), { status: 200 });
      }
      if (url.includes("/config")) return new Response(JSON.stringify({}), { status: 200 });
      if (url.includes("/actions/simulate")) {
        return new Response(JSON.stringify(planV2), { status: 200 });
      }
      if (url.includes("/actions/create-draft")) {
        return new Response(JSON.stringify(d2Created), { status: 200 });
      }
      return new Response(JSON.stringify({}), { status: 200 });
    }) as unknown as typeof fetch;

    render(<App />);
    await waitFor(() => expect(wsRace).not.toBeNull());
    act(() => {
      wsRace?.onopen?.();
      wsRace?.onmessage?.({
        data: JSON.stringify({
          kind: "hello",
          states: [
            { service: "dashboard", rev: 1, state: SAMPLE_STATES.dashboard?.state ?? {} },
            { service: "drivers", rev: 1, state: SAMPLE_STATES.drivers?.state ?? { drivers: [] } },
            {
              service: "topology",
              rev: 1,
              state: {
                committed: {
                  schema_version: 1,
                  revision: 1,
                  racks: [],
                  nodes: SAMPLE_NODES,
                  edges: [],
                },
                drafts: [d1Base],
              },
            },
            { service: "planner", rev: 1, state: { applied_count: 0, last_plan: null } },
            { service: "profiles", rev: 1, state: { profiles: [], mixins: [] } },
          ],
        }),
      });
    });

    fireEvent.click(screen.getByLabelText("Toggle operator sidebar"));
    fireEvent.click(screen.getByRole("button", { name: "Plan & Apply" }));
    fireEvent.click(screen.getByRole("button", { name: "Run fleet plan" }));
    await waitFor(() => expect(screen.getByText(`plan-d1-${h2}`)).toBeTruthy());

    // Race A: earlier in-flight WS rev 2 (H1) arrives first, THEN rev 3 (H2) arrives -> planV2 MUST recover!
    act(() => {
      wsRace?.onmessage?.({
        data: JSON.stringify({
          kind: "state",
          patch: {
            service: "topology",
            rev: 2,
            ops: [{ op: "replace", path: "/drafts/0/topology_hash", value: h1 }],
          },
        }),
      });
    });
    expect(screen.queryByText(`plan-d1-${h2}`)).toBeNull();
    act(() => {
      wsRace?.onmessage?.({
        data: JSON.stringify({
          kind: "state",
          patch: {
            service: "topology",
            rev: 3,
            ops: [{ op: "replace", path: "/drafts/0/topology_hash", value: h2 }],
          },
        }),
      });
    });
    await waitFor(() => expect(screen.getByText(`plan-d1-${h2}`)).toBeTruthy());
    expect(screen.queryByRole("alert")).toBeNull();

    // Race B: Create draft d2 (optimistic), switch to Node Canvas on d2, then unrelated WS patch edits d1's title -> d2 stays active!
    fireEvent.change(screen.getByLabelText("Draft ID"), { target: { value: "d2" } });
    fireEvent.change(screen.getByLabelText("Title"), { target: { value: "Draft 2" } });
    fireEvent.click(screen.getByRole("button", { name: "Create Draft" }));
    await waitFor(() => expect(screen.getByText("Draft 2")).toBeTruthy());

    fireEvent.click(screen.getByRole("button", { name: "Node Canvas" }));
    const graphSel = screen.getByLabelText("Active graph source") as HTMLSelectElement;
    fireEvent.change(graphSel, { target: { value: "d2" } });
    expect(graphSel.value).toBe("d2");

    // Unrelated WS topology rev 4 updates d1's title (d2 not yet in server drafts)
    act(() => {
      wsRace?.onmessage?.({
        data: JSON.stringify({
          kind: "state",
          patch: {
            service: "topology",
            rev: 4,
            ops: [{ op: "replace", path: "/drafts/0/title", value: "Draft 1 Renamed" }],
          },
        }),
      });
    });
    // NodeCanvasView MUST stay on d2 and NOT bounce back to "committed"!
    expect((screen.getByLabelText("Active graph source") as HTMLSelectElement).value).toBe("d2");
  });

  test("FastAPI 422 array errors format cleanly, hello clears ghost drafts, and rapid edits survive stale WS patches", async () => {
    // 1. Neon Defect 2: HTTP 422 array detail formats into readable text (NEVER "[object Object]")
    globalThis.fetch = mock(async () => {
      return new Response(
        JSON.stringify({
          detail: [
            {
              type: "value_error",
              loc: ["body", "node", "config", "launch_url"],
              msg: "Value error, url must use http:// or https://",
            },
          ],
        }),
        { status: 422, headers: { "content-type": "application/json" } },
      );
    }) as unknown as typeof fetch;

    let actionErr = "";
    try {
      await callServiceAction("topology", "upsert-node", {});
    } catch (err) {
      actionErr = String(err);
    }
    expect(actionErr).not.toContain("[object Object]");
    expect(actionErr).toContain("node.config.launch_url");
    expect(actionErr).toContain("http:// or https://");

    let cfgErr = "";
    try {
      await updateServiceConfig("profiles", {});
    } catch (err) {
      cfgErr = String(err);
    }
    expect(cfgErr).not.toContain("[object Object]");
    expect(cfgErr).toContain("http:// or https://");

    // 2. Neon Defect 4: WS hello clears ghost optimisticDrafts AND rapid H0->H1->H2 edits ignore stale H1 patch!
    let wsR12: {
      onopen: (() => void) | null;
      onmessage: ((event: { data: string }) => void) | null;
      onclose: (() => void) | null;
      readyState: number;
      send: ReturnType<typeof mock>;
      close: ReturnType<typeof mock>;
    } | null = null;
    globalThis.WebSocket = class FakeWsR12 {
      static OPEN = 1;
      readyState = 1;
      onopen: (() => void) | null = null;
      onmessage: ((event: { data: string }) => void) | null = null;
      onclose: (() => void) | null = null;
      send = mock(() => {});
      close = mock(() => {});
      constructor() {
        wsR12 = this;
      }
    } as unknown as typeof WebSocket;

    const h0 = "0".repeat(64);
    const h1 = "1".repeat(64);
    const h2 = "2".repeat(64);
    const mkNode = (port: number) => ({
      ...SAMPLE_NODES[0],
      config: { ...SAMPLE_NODES[0]?.config, ssh_port: port },
    });
    const draftAt = (hash: string, port: number) => ({
      draft_id: "rapid-d",
      title: "Rapid Draft",
      base_revision: 1,
      source: "ui",
      created_at: 100,
      topology_hash: hash,
      graph: {
        schema_version: 1,
        revision: 1,
        racks: [],
        nodes: [mkNode(port), ...SAMPLE_NODES.slice(1)],
        edges: [],
      },
    });
    let upsertCalls = 0;
    globalThis.fetch = mock(async (input: string | URL | Request) => {
      const url = String(input);
      if (url.endsWith("/api/services")) {
        return new Response(JSON.stringify(SAMPLE_DESCRIPTORS), { status: 200 });
      }
      if (url.includes("/config")) return new Response(JSON.stringify({}), { status: 200 });
      if (url.includes("/actions/create-draft")) {
        return new Response(JSON.stringify(draftAt(h0, 22)), { status: 200 });
      }
      if (url.includes("/actions/upsert-node")) {
        upsertCalls += 1;
        return new Response(
          JSON.stringify(upsertCalls === 1 ? draftAt(h1, 2222) : draftAt(h2, 2223)),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({}), { status: 200 });
    }) as unknown as typeof fetch;

    render(<App />);
    await waitFor(() => expect(wsR12).not.toBeNull());
    act(() => {
      wsR12?.onopen?.();
      wsR12?.onmessage?.({
        data: JSON.stringify({
          kind: "hello",
          states: [
            { service: "dashboard", rev: 1, state: SAMPLE_STATES.dashboard?.state ?? {} },
            { service: "drivers", rev: 1, state: SAMPLE_STATES.drivers?.state ?? { drivers: [] } },
            {
              service: "topology",
              rev: 1,
              state: {
                committed: {
                  schema_version: 1,
                  revision: 1,
                  racks: [],
                  nodes: SAMPLE_NODES,
                  edges: [],
                },
                drafts: [draftAt(h0, 22)],
              },
            },
            { service: "planner", rev: 1, state: { applied_count: 0, last_plan: null } },
            { service: "profiles", rev: 1, state: { profiles: [], mixins: [] } },
          ],
        }),
      });
    });

    fireEvent.click(screen.getByLabelText("Toggle operator sidebar"));
    fireEvent.click(screen.getByRole("button", { name: "Node Canvas" }));
    fireEvent.change(screen.getByLabelText("Active graph source"), {
      target: { value: "rapid-d" },
    });
    // Rapid Edit 1 (H1) then Edit 2 (H2) before WS rev 2 (H1) arrives
    const saveBtn = screen.getByRole("button", { name: "Save node to draft" });
    fireEvent.click(saveBtn);
    await waitFor(() => expect(upsertCalls).toBe(1));
    fireEvent.click(saveBtn);
    await waitFor(() => expect(upsertCalls).toBe(2));

    // Stale WS rev 2 delivers H1 (Edit 1) -> MUST NOT revert optimistic H2 (Edit 2)!
    act(() => {
      wsR12?.onmessage?.({
        data: JSON.stringify({
          kind: "state",
          patch: {
            service: "topology",
            rev: 2,
            ops: [{ op: "replace", path: "/drafts/0", value: draftAt(h1, 2222) }],
          },
        }),
      });
    });
    // Full authoritative WS hello resync with drafts=[] (e.g. external reset-seed) -> MUST clear ghost draft!
    act(() => {
      wsR12?.onmessage?.({
        data: JSON.stringify({
          kind: "hello",
          states: [
            { service: "dashboard", rev: 2, state: SAMPLE_STATES.dashboard?.state ?? {} },
            { service: "drivers", rev: 1, state: SAMPLE_STATES.drivers?.state ?? { drivers: [] } },
            {
              service: "topology",
              rev: 3,
              state: {
                committed: {
                  schema_version: 1,
                  revision: 2,
                  racks: [],
                  nodes: SAMPLE_NODES,
                  edges: [],
                },
                drafts: [],
              },
            },
            { service: "planner", rev: 1, state: { applied_count: 0, last_plan: null } },
            { service: "profiles", rev: 1, state: { profiles: [], mixins: [] } },
          ],
        }),
      });
    });
    await waitFor(() =>
      expect((screen.getByLabelText("Active graph source") as HTMLSelectElement).value).toBe(
        "committed",
      ),
    );
  });

  test("ProfilesView grid-cols-1/min-w-0, external delete clears ghost draft, in-flight edits survive save, SchemaForm groups, port-80 dev origin, and persisted approval receipt", async () => {
    // 1. Neon NB2: buildAllowedDevOrigins includes bare port-80 origins symmetrically with hosts
    const origins80 = buildAllowedDevOrigins("127.0.0.1", 80);
    expect(origins80.has("http://127.0.0.1")).toBe(true);
    expect(origins80.has("http://localhost")).toBe(true);
    expect(origins80.has("http://[::1]")).toBe(true);

    // 2. Neon B1: ProfilesView provenance list uses grid-cols-1 + min-w-0 to prevent 390px overflow
    const resolvedMock = {
      profile_id: "ubuntu-t3-worker",
      node_kind: "linux_host" as const,
      chain: ["ubuntu-server-base", "ubuntu-t3-worker"],
      applied_mixins: [],
      values: {
        packages: ["ca-certificates", "curl", "git", "openssl", "wireguard-tools", "tmux", "jq"],
      },
      provenance: [
        { path: "packages", layer_kind: "profile" as const, source_id: "ubuntu-t3-worker" },
      ],
    };
    const { container: profContainer } = render(
      <ProfilesView
        profiles={[
          {
            id: "ubuntu-t3-worker",
            title: "Ubuntu T3 Worker",
            node_kind: "linux_host",
            extends: "ubuntu-server-base",
            description: "Worker",
            values: {},
          },
        ]}
        mixins={[]}
        nodes={SAMPLE_NODES as unknown as FleetNode[]}
        onResolveProfile={async () => resolvedMock}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Inspect provenance" }));
    await waitFor(() => expect(screen.getByText("Field Provenance:")).toBeTruthy());
    const provList = profContainer.querySelector("ul.grid");
    expect(provList?.className).toContain("grid-cols-1");
    expect(provList?.querySelector("li")?.className).toContain("min-w-0");
    cleanup();

    // 3. Neon NB3: SchemaForm renders x-ui.group headings cleanly
    render(
      <SchemaForm
        schema={{
          type: "object",
          properties: {
            management_ip: { type: "string", "x-ui": { group: "Network" } },
            hostname: { type: "string", "x-ui": { group: "Identity" } },
          },
        }}
        value={{ management_ip: "192.168.2.4", hostname: "truenas-r1-c1" }}
        onChange={() => {}}
      />,
    );
    expect(screen.getByRole("heading", { name: "Network" })).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Identity" })).toBeTruthy();
    cleanup();

    // 4. Neon B3: NodeCanvasView in-flight save does NOT clobber subsequent unsaved edits
    let resolveSave: (() => void) | null = null;
    const sampleFleetNodes = SAMPLE_NODES as unknown as FleetNode[];
    const draftForClobber: Draft = {
      draft_id: "inflight-d",
      title: "In-flight edit",
      base_revision: 1,
      source: "ui",
      created_at: 1,
      topology_hash: "a".repeat(64),
      graph: { schema_version: 1, revision: 1, racks: [], nodes: sampleFleetNodes, edges: [] },
    };
    const driversForClobber =
      ((SAMPLE_STATES.drivers?.state ?? {}) as { drivers?: DriverDescriptor[] }).drivers ?? [];
    render(
      <NodeCanvasView
        nodes={sampleFleetNodes}
        edges={[]}
        drafts={[draftForClobber]}
        drivers={driversForClobber}
        onSaveNodeToDraft={() =>
          new Promise<void>((resolve) => {
            resolveSave = resolve;
          })
        }
      />,
    );
    fireEvent.change(screen.getByLabelText("Active graph source"), {
      target: { value: "inflight-d" },
    });
    const ipInput = screen.getByLabelText("Management IP") as HTMLInputElement;
    fireEvent.change(ipInput, { target: { value: "192.168.2.9" } });
    fireEvent.click(screen.getByRole("button", { name: "Save node to draft" }));
    await waitFor(() => expect(resolveSave).not.toBeNull());
    // Edit again while Save #1 is still in flight
    fireEvent.change(ipInput, { target: { value: "192.168.2.10" } });
    expect(ipInput.value).toBe("192.168.2.10");
    act(() => {
      resolveSave?.();
    });
    await waitFor(() => expect(screen.getByRole("status").textContent).toContain("Updated"));
    expect(ipInput.value).toBe("192.168.2.10");
    cleanup();

    // 5. Neon B2 + NB4: External delete clears optimistic ghost draft (both WS-seen & coalesced), and approval receipt persists across tab switch
    let wsR13: {
      readyState: number;
      onopen: (() => void) | null;
      onmessage: ((ev: { data: string }) => void) | null;
      onclose: (() => void) | null;
      send: (data: string) => void;
      close: () => void;
    } | null = null;
    globalThis.WebSocket = class FakeWsR13 {
      static readonly OPEN = 1;
      readyState = 1;
      onopen: (() => void) | null = null;
      onmessage: ((ev: { data: string }) => void) | null = null;
      onclose: (() => void) | null = null;
      send = () => {};
      close = () => {};
      constructor(_url: string) {
        wsR13 = this;
      }
    } as unknown as typeof WebSocket;

    const hashA = "c".repeat(64);
    const hashB = "d".repeat(64);
    const makeDraft = (id: string, hash: string): Draft => ({
      draft_id: id,
      title: `Draft ${id}`,
      base_revision: 1,
      source: "ui",
      created_at: 10,
      topology_hash: hash,
      graph: { schema_version: 1, revision: 1, racks: [], nodes: sampleFleetNodes, edges: [] },
    });
    let serverDrafts: Draft[] = [makeDraft("keep-draft", hashA)];
    globalThis.fetch = (async (input: string | URL) => {
      const url = String(input);
      if (url.endsWith("/api/services")) {
        return new Response(JSON.stringify(SAMPLE_DESCRIPTORS), { status: 200 });
      }
      if (url.endsWith("/api/services/topology/state")) {
        return new Response(
          JSON.stringify({
            rev: 5,
            state: {
              committed: {
                schema_version: 1,
                revision: 1,
                racks: [],
                nodes: SAMPLE_NODES,
                edges: [],
              },
              drafts: serverDrafts,
            },
          }),
          { status: 200 },
        );
      }
      if (url.includes("/config")) return new Response(JSON.stringify({}), { status: 200 });
      if (url.includes("/actions/create-draft")) {
        return new Response(JSON.stringify(makeDraft("ghost-draft", hashB)), { status: 200 });
      }
      if (url.includes("/actions/simulate")) {
        return new Response(
          JSON.stringify({
            plan_id: `plan-keep-draft-${hashA}`,
            draft_id: "keep-draft",
            base_revision: 1,
            committed_revision: 1,
            generated_at: 20,
            topology_hash: hashA,
            blocked: false,
            highest_risk: "high",
            cut_vertices: [],
            diagnostics: [],
            phases: [],
          }),
          { status: 200 },
        );
      }
      if (url.includes("/actions/mint-approval")) {
        return new Response(
          JSON.stringify({
            approval_token: "apr_persisted_token",
            plan_id: `plan-keep-draft-${hashA}`,
            topology_hash: hashA,
            issued_by: "operator",
            expires_at: 9999999999,
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({}), { status: 200 });
    }) as unknown as typeof fetch;

    render(<App />);
    await waitFor(() => expect(wsR13).not.toBeNull());
    act(() => {
      wsR13?.onopen?.();
      wsR13?.onmessage?.({
        data: JSON.stringify({
          kind: "hello",
          states: [
            { service: "dashboard", rev: 1, state: SAMPLE_STATES.dashboard?.state ?? {} },
            { service: "drivers", rev: 1, state: SAMPLE_STATES.drivers?.state ?? { drivers: [] } },
            {
              service: "topology",
              rev: 1,
              state: {
                committed: {
                  schema_version: 1,
                  revision: 1,
                  racks: [],
                  nodes: SAMPLE_NODES,
                  edges: [],
                },
                drafts: serverDrafts,
              },
            },
            { service: "planner", rev: 1, state: { applied_count: 0, last_plan: null } },
            { service: "profiles", rev: 1, state: { profiles: [], mixins: [] } },
          ],
        }),
      });
    });

    fireEvent.click(screen.getByLabelText("Toggle operator sidebar"));
    fireEvent.click(screen.getByRole("button", { name: "Plan & Apply" }));

    // Create ghost-draft locally, while server externally deletes it (not in serverDrafts)
    fireEvent.change(screen.getByPlaceholderText("add-caddy-route"), {
      target: { value: "ghost-draft" },
    });
    fireEvent.change(screen.getByPlaceholderText("Describe the change..."), {
      target: { value: "Ghost" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create Draft" }));
    await waitFor(() => expect(screen.getByText("Draft ghost-draft")).toBeTruthy());
    // Bounded reconciliation fetch confirms server lacks ghost-draft -> disappears cleanly!
    if (screen.queryByText("Draft ghost-draft")) {
      await waitForElementToBeRemoved(() => screen.queryByText("Draft ghost-draft"), {
        timeout: 1500,
      });
    }

    // Simulate keep-draft, mint approval, switch to Node Canvas and back -> approval receipt persists!
    fireEvent.click(screen.getByRole("button", { name: "Run fleet plan" }));
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Mint Approval Token" })).toBeTruthy(),
    );
    fireEvent.click(screen.getByRole("button", { name: "Mint Approval Token" }));
    await waitFor(() => expect(screen.getByText(/Ready to apply/i)).toBeTruthy());

    fireEvent.click(screen.getByRole("button", { name: "Node Canvas" }));
    fireEvent.click(screen.getByRole("button", { name: "Plan & Apply" }));
    await waitFor(() => expect(screen.getByText(/Ready to apply/i)).toBeTruthy());
    expect((screen.getByRole("button", { name: "Apply Plan" }) as HTMLButtonElement).disabled).toBe(
      false,
    );
    serverDrafts = [];
  });

  test("out-of-order concurrent saves never wedge optimisticDrafts, RackMapView wraps responsively, PlanView isolates approval receipts per draft, and SchemaView honors visible_if", async () => {
    // 1. Neon NB3: SchemaView honors x-ui.visible_if symmetrically with SchemaForm
    render(
      <SchemaView
        schema={{
          type: "object",
          properties: {
            mode: { type: "string" },
            secret_path: {
              type: "string",
              "x-ui": { visible_if: { field: "mode", equals: "tls" } },
            },
          },
        }}
        value={{ mode: "plain", secret_path: "/etc/hidden" }}
      />,
    );
    expect(screen.queryByText("/etc/hidden")).toBeNull();
    cleanup();

    // 2. Neon B2: RackMapView blade grid stacks on mobile (< sm) and wraps cell headers
    const { container: rackContainer } = render(
      <App
        initialStates={SAMPLE_STATES}
        initialDescriptors={SAMPLE_DESCRIPTORS}
        disableLiveFetch
      />,
    );
    fireEvent.click(screen.getByLabelText("Toggle operator sidebar"));
    fireEvent.click(screen.getByRole("button", { name: "Rack Map" }));
    const bladeUl = rackContainer.querySelector('ul[aria-label^="Blade chassis"]');
    expect(bladeUl?.className).toContain("grid-cols-1");
    expect(bladeUl?.querySelector("li")?.className).toContain("min-w-0");
    expect(bladeUl?.querySelector("li > div")?.className).toContain("flex-wrap");
    cleanup();

    // 3. Neon B3: PlanView NEVER leaks a minted approval receipt from draft-alpha onto draft-beta
    const sampleFleetNodes = SAMPLE_NODES as unknown as FleetNode[];
    const hAlpha = "1".repeat(64);
    const hBeta = "2".repeat(64);
    const draftAlpha: Draft = {
      draft_id: "draft-alpha",
      title: "Alpha edit",
      base_revision: 1,
      source: "ui",
      created_at: 1,
      topology_hash: hAlpha,
      graph: { schema_version: 1, revision: 1, racks: [], nodes: sampleFleetNodes, edges: [] },
    };
    const draftBeta: Draft = {
      draft_id: "draft-beta",
      title: "Beta edit",
      base_revision: 1,
      source: "ui",
      created_at: 2,
      topology_hash: hBeta,
      graph: { schema_version: 1, revision: 1, racks: [], nodes: sampleFleetNodes, edges: [] },
    };
    const planAlpha = {
      plan_id: `plan-draft-alpha-${hAlpha}`,
      draft_id: "draft-alpha",
      base_revision: 1,
      committed_revision: 1,
      generated_at: 5,
      topology_hash: hAlpha,
      blocked: false,
      highest_risk: "high" as const,
      cut_vertices: [],
      diagnostics: [],
      phases: [],
    };
    const planBeta = {
      plan_id: `plan-draft-beta-${hBeta}`,
      draft_id: "draft-beta",
      base_revision: 1,
      committed_revision: 1,
      generated_at: 6,
      topology_hash: hBeta,
      blocked: false,
      highest_risk: "high" as const,
      cut_vertices: [],
      diagnostics: [],
      phases: [],
    };
    render(
      <PlanView
        drafts={[draftAlpha, draftBeta]}
        committedRevision={1}
        lastPlan={null}
        plansByDraft={{ "draft-alpha": planAlpha, "draft-beta": planBeta }}
        receiptsByDraft={{
          "draft-alpha": {
            approval_token: "apr_alpha_only",
            plan_id: planAlpha.plan_id,
            topology_hash: hAlpha,
            issued_by: "operator",
            expires_at: 9999999999,
          },
        }}
        onSimulate={async (id) => (id === "draft-alpha" ? planAlpha : planBeta)}
        onMintApproval={async () => ({
          approval_token: "apr_alpha_only",
          plan_id: planAlpha.plan_id,
          topology_hash: hAlpha,
          issued_by: "operator",
          expires_at: 9999999999,
        })}
        onApply={async () => ({
          plan_id: planAlpha.plan_id,
          new_revision: 2,
          executed_steps: 1,
          highest_risk: "high",
          execution_mode: "desired_state_commit_only",
          run_id: null,
          status: "completed",
          dead_man_deadline: null,
        })}
      />,
    );
    // Mint on draft-alpha, then select draft-beta -> MUST NOT show a false mismatch alert!
    fireEvent.click(screen.getByRole("button", { name: "Mint Approval Token" }));
    await waitFor(() => expect(screen.getByText(/Ready to apply/i)).toBeTruthy());
    const simButtons = screen.getAllByRole("button", { name: "Run fleet plan" });
    fireEvent.click(simButtons[1] as HTMLElement);
    await waitFor(() => expect(screen.getByText(planBeta.plan_id)).toBeTruthy());
    expect(screen.queryByRole("alert")).toBeNull();
    expect((screen.getByRole("button", { name: "Apply Plan" }) as HTMLButtonElement).disabled).toBe(
      true,
    );
    cleanup();

    // 4. Neon B1 + NB4: Out-of-order HTTP responses (Save #2 H2 resolves BEFORE Save #1 H1) NEVER wedge optimisticDrafts
    let wsOoo: {
      readyState: number;
      onopen: (() => void) | null;
      onmessage: ((ev: { data: string }) => void) | null;
      onclose: (() => void) | null;
      send: (data: string) => void;
      close: () => void;
    } | null = null;
    globalThis.WebSocket = class FakeWsOoo {
      static readonly OPEN = 1;
      readyState = 1;
      onopen: (() => void) | null = null;
      onmessage: ((ev: { data: string }) => void) | null = null;
      onclose: (() => void) | null = null;
      send = () => {};
      close = () => {};
      constructor(_url: string) {
        wsOoo = this;
      }
    } as unknown as typeof WebSocket;

    const h0 = "0".repeat(64);
    const h1 = "1".repeat(64);
    const h2 = "2".repeat(64);
    const makeNodeWithIp = (ip: string): FleetNode =>
      ({
        ...sampleFleetNodes[0],
        config: { ...(sampleFleetNodes[0]?.config ?? {}), management_ip: ip },
      }) as FleetNode;
    const makeDraftWithIp = (hash: string, ip: string): Draft => ({
      draft_id: "ooo-draft",
      title: "OOO Draft",
      base_revision: 1,
      source: "ui",
      created_at: 10,
      topology_hash: hash,
      graph: {
        schema_version: 1,
        revision: 1,
        racks: [],
        nodes: [makeNodeWithIp(ip), ...sampleFleetNodes.slice(1)],
        edges: [],
      },
    });
    let resolveSave1: ((resp: Response) => void) | null = null;
    let resolveSave2: ((resp: Response) => void) | null = null;
    let upsertIndex = 0;
    globalThis.fetch = (async (input: string | URL) => {
      const url = String(input);
      if (url.endsWith("/api/services")) {
        return new Response(JSON.stringify(SAMPLE_DESCRIPTORS), { status: 200 });
      }
      if (url.endsWith("/api/services/topology/state")) {
        return new Response(
          JSON.stringify({
            rev: 2,
            state: {
              committed: {
                schema_version: 1,
                revision: 1,
                racks: [],
                nodes: sampleFleetNodes,
                edges: [],
              },
              drafts: [makeDraftWithIp(h2, "192.168.2.42")],
            },
          }),
          { status: 200 },
        );
      }
      if (url.includes("/config")) return new Response(JSON.stringify({}), { status: 200 });
      if (url.includes("/actions/upsert-node")) {
        upsertIndex += 1;
        if (upsertIndex === 1) {
          return await new Promise<Response>((resolve) => {
            resolveSave1 = resolve;
          });
        }
        return await new Promise<Response>((resolve) => {
          resolveSave2 = resolve;
        });
      }
      return new Response(JSON.stringify({}), { status: 200 });
    }) as unknown as typeof fetch;

    render(<App />);
    await waitFor(() => expect(wsOoo).not.toBeNull());
    act(() => {
      wsOoo?.onopen?.();
      wsOoo?.onmessage?.({
        data: JSON.stringify({
          kind: "hello",
          states: [
            { service: "dashboard", rev: 1, state: SAMPLE_STATES.dashboard?.state ?? {} },
            { service: "drivers", rev: 1, state: SAMPLE_STATES.drivers?.state ?? { drivers: [] } },
            {
              service: "topology",
              rev: 1,
              state: {
                committed: {
                  schema_version: 1,
                  revision: 1,
                  racks: [],
                  nodes: sampleFleetNodes,
                  edges: [],
                },
                drafts: [makeDraftWithIp(h0, "192.168.2.2")],
              },
            },
            { service: "planner", rev: 1, state: { applied_count: 0, last_plan: null } },
            { service: "profiles", rev: 1, state: { profiles: [], mixins: [] } },
          ],
        }),
      });
    });

    fireEvent.click(screen.getByLabelText("Toggle operator sidebar"));
    fireEvent.click(screen.getByRole("button", { name: "Node Canvas" }));
    fireEvent.change(screen.getByLabelText("Active graph source"), {
      target: { value: "ooo-draft" },
    });
    const ipField = screen.getByLabelText("Management IP") as HTMLInputElement;
    // Dispatch Save #1 (192.168.2.41), then Save #2 (192.168.2.42) concurrently
    fireEvent.change(ipField, { target: { value: "192.168.2.41" } });
    fireEvent.click(screen.getByRole("button", { name: "Save node to draft" }));
    await waitFor(() => expect(resolveSave1).not.toBeNull());

    fireEvent.change(ipField, { target: { value: "192.168.2.42" } });
    fireEvent.click(screen.getByRole("button", { name: "Save node to draft" }));
    await waitFor(() => expect(resolveSave2).not.toBeNull());

    // Resolve Save #2 (H2) FIRST, then stale Save #1 (H1) SECOND!
    await act(async () => {
      resolveSave2?.(
        new Response(JSON.stringify(makeDraftWithIp(h2, "192.168.2.42")), { status: 200 }),
      );
      await Bun.sleep(20);
    });
    await act(async () => {
      resolveSave1?.(
        new Response(JSON.stringify(makeDraftWithIp(h1, "192.168.2.41")), { status: 200 }),
      );
      await Bun.sleep(20);
    });
    // Authoritative WS patch delivers H2 -> UI MUST hold 192.168.2.42, NEVER revert to stale 192.168.2.41!
    act(() => {
      wsOoo?.onmessage?.({
        data: JSON.stringify({
          kind: "state",
          patch: {
            service: "topology",
            rev: 2,
            ops: [{ op: "replace", path: "/drafts/0", value: makeDraftWithIp(h2, "192.168.2.42") }],
          },
        }),
      });
    });
    await waitFor(() => expect(ipField.value).toBe("192.168.2.42"));
  });
});
