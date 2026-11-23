import { afterEach, describe, expect, mock, test } from "bun:test";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { App } from "@/App";
import {
  ApiError,
  applyStreamMessage,
  callServiceAction,
  type FleetStates,
  fetchDescriptors,
  fetchServiceConfig,
  fetchServiceState,
  type ServiceDescriptor,
  updateServiceConfig,
} from "@/api/client";
import { SchemaForm } from "@/schema/SchemaForm";
import { SchemaView, StatusBadge } from "@/schema/SchemaView";
import {
  deref,
  fieldsOf,
  isVisible,
  type JsonSchema,
  labelOf,
  resolve,
  toneFor,
} from "@/schema/schema";
import { NodeCanvasView } from "@/views/NodeCanvasView";
import { PlanView } from "@/views/PlanView";

const ORIGINAL_FETCH = globalThis.fetch;

afterEach(() => {
  cleanup();
  globalThis.fetch = ORIGINAL_FETCH;
});

const SAMPLE_SCHEMA: JsonSchema = {
  type: "object",
  $defs: {
    Mode: { type: "string", enum: ["quiet", "balanced"] },
  },
  properties: {
    enabled: { type: "boolean", title: "Enabled", "x-ui": { order: 1, help: "Toggle feature" } },
    mode: { $ref: "#/$defs/Mode", "x-ui": { order: 2, enum_labels: { quiet: "Quiet" } } },
    port: { type: "integer", minimum: 1, maximum: 65535, "x-ui": { order: 3, unit: "tcp" } },
    tags: { type: "array", items: { type: "string" }, "x-ui": { order: 4 } },
    secret_note: {
      type: "string",
      "x-ui": {
        order: 5,
        advanced: true,
        widget: "secret",
        visible_if: { field: "enabled", equals: true },
      },
    },
    status: {
      type: "string",
      "x-ui": { format: "badge", tones: { online: "good", degraded: "warn", failed: "bad" } },
    },
    url: { type: "string", "x-ui": { format: "url" } },
    host: { type: "string", "x-ui": { format: "code" } },
    meta: { type: "object" },
    empty_field: { type: "string" },
    empty_list: { type: "array" },
  },
};

const SAMPLE_DESCRIPTORS: ServiceDescriptor[] = [
  {
    id: "dashboard",
    title: "Dashboard",
    description: "Service cards",
    config_schema: {
      type: "object",
      properties: {
        show_planned_cards: { type: "boolean", title: "Show planned cards" },
      },
    },
    state_schema: { type: "object", properties: {} },
    actions: [],
    events: [],
  },
];

const SAMPLE_STATES: FleetStates = {
  dashboard: {
    rev: 1,
    state: {
      categories: ["AI & Creative", "Core"],
      cards: [
        {
          node_id: "sillytavern-app",
          title: "SillyTavern",
          category: "AI & Creative",
          host_label: "workstation-1.home.arpa",
          launch_url: "http://192.168.2.50:8000",
          port: 8000,
          status: "online",
          controllable: true,
          enabled: true,
          runtime: "external",
          tags: ["ai"],
        },
        {
          node_id: "bitwarden-app",
          title: "Bitwarden",
          category: "Core",
          host_label: "Brain (.2)",
          launch_url: "https://vault.home.arpa",
          port: 8222,
          status: "online",
          controllable: false,
          enabled: true,
          runtime: "docker",
          tags: ["secrets"],
        },
      ],
    },
  },
  rack: {
    rev: 1,
    state: {
      racks: [
        {
          rack: {
            id: "rack-main",
            name: "Home Rack 1",
            total_u: 12,
            chassis_id: "chassis-1",
            blade_rows: 2,
            blade_cols: 2,
          },
          u_units: [
            {
              node_id: "gateway-1",
              label: "Gateway (.1)",
              kind: "gateway",
              lifecycle: "live",
              u_start: 12,
              u_height: 1,
              management_ip: "192.168.2.1",
            },
          ],
          blade_cells: [
            {
              row: 1,
              col: 1,
              expected_hostname: "truenas-r1-c1",
              node_id: "truenas-r1-c1",
              label: "Blade R1-C1",
              lifecycle: "live",
              management_ip: "192.168.2.4",
              bmc_ip: "192.168.2.5",
            },
            {
              row: 1,
              col: 2,
              expected_hostname: "truenas-r1-c2",
              node_id: "truenas-r1-c2",
              label: "Blade R1-C2",
              lifecycle: "planned",
              management_ip: "192.168.2.6",
              bmc_ip: null,
            },
          ],
          switch_ports: [
            {
              switch_id: "unifi-sw-1",
              port: 1,
              vlan_id: 1,
              poe: false,
              speed_mbps: 2500,
              target_node_id: "gateway-1",
              target_label: "Gateway (.1)",
            },
            {
              switch_id: "unifi-sw-1",
              port: 2,
              vlan_id: 1,
              poe: false,
              speed_mbps: null,
              target_node_id: null,
              target_label: null,
            },
          ],
        },
      ],
      off_rack_nodes: ["workstation-1"],
    },
  },
  topology: {
    rev: 1,
    state: {
      committed: {
        nodes: [
          {
            id: "brain-1",
            label: "Brain (.2)",
            lifecycle: "live",
            control_plane_role: "hub",
            config: { kind: "linux_host", management_ip: "192.168.2.2" },
            canvas_pos: { x: 40, y: 40 },
          },
          {
            id: "sillytavern-app",
            label: "SillyTavern",
            lifecycle: "live",
            control_plane_role: "workload",
            config: { kind: "app_service", port: 8000 },
            canvas_pos: { x: 320, y: 40 },
          },
        ],
        edges: [
          {
            id: "e1",
            source_node: "brain-1",
            source_socket: "workloads",
            target_node: "sillytavern-app",
            target_socket: "hosted-on",
            data: { kind: "hosts_workload" },
          },
        ],
      },
      drafts: [{ draft_id: "demo-draft", title: "Demo Draft", base_revision: 1, source: "ui" }],
    },
  },
  drivers: {
    rev: 1,
    state: {
      drivers: [
        {
          node_kind: "linux_host",
          title: "Linux Host",
          description: "Ubuntu host",
          category: "compute",
          transport: "SSH",
          config_schema: {
            type: "object",
            properties: {
              management_ip: { type: "string", "x-ui": { format: "code" } },
            },
          },
        },
      ],
    },
  },
  planner: {
    rev: 1,
    state: {
      last_plan: {
        plan_id: "plan-demo",
        draft_id: "demo-draft",
        blocked: false,
        highest_risk: "low",
        cut_vertices: ["unifi-sw-1"],
        diagnostics: [
          { code: "INFO", severity: "info", message: "All clear" },
          { code: "WARN", severity: "warning", message: "Cut vertex nearby" },
          { code: "ERR", severity: "error", message: "Example blocker" },
        ],
        phases: [
          {
            phase_id: "phase-1",
            title: "Workloads",
            order: 1,
            parallel_safe: false,
            steps: [
              {
                step_id: "stop-silly",
                node_id: "sillytavern-app",
                operation: "stop",
                risk: "low",
                summary: "Stop SillyTavern",
              },
            ],
          },
        ],
      },
    },
  },
  profiles: {
    rev: 1,
    state: {
      profiles: [
        {
          id: "blade-truenas-scale",
          title: "TrueNAS SCALE Blade",
          node_kind: "truenas_blade",
          extends: "base-linux",
          description: "Base blade",
        },
      ],
      mixins: [
        {
          id: "mixin-10gbe-nic",
          title: "10GbE NIC",
          applies_to: ["truenas_blade"],
          description: "SFP+ card",
        },
      ],
    },
  },
};

describe("API client and stream patches", () => {
  test("applies hello, RFC 6902 state patches, missing service no-op, and events", () => {
    const initial = applyStreamMessage(
      {},
      {
        kind: "hello",
        states: [{ service: "dashboard", rev: 1, state: { online_count: 2 } }],
      },
    );
    expect(initial.dashboard?.state.online_count).toBe(2);

    const updated = applyStreamMessage(initial, {
      kind: "state",
      patch: {
        service: "dashboard",
        rev: 2,
        ops: [{ op: "replace", path: "/online_count", value: 3 }],
      },
    });
    expect(updated.dashboard?.rev).toBe(2);
    expect(updated.dashboard?.state.online_count).toBe(3);

    const unknownSvc = applyStreamMessage(updated, {
      kind: "state",
      patch: { service: "unknown", rev: 1, ops: [] },
    });
    expect(unknownSvc).toBe(updated);

    const eventNoop = applyStreamMessage(updated, {
      kind: "event",
      event: { type: "plan.simulated" },
    });
    expect(eventNoop).toBe(updated);
  });

  test("executes HTTP fetches and surfaces ApiError on failure", async () => {
    globalThis.fetch = mock(async (input: string | URL | Request) => {
      const url = String(input);
      if (url.endsWith("/api/services")) {
        return new Response(JSON.stringify(SAMPLE_DESCRIPTORS), { status: 200 });
      }
      if (url.endsWith("/api/services/dashboard/state")) {
        return new Response(JSON.stringify({ rev: 2, state: { total_count: 2 } }), { status: 200 });
      }
      if (url.endsWith("/api/services/dashboard/config")) {
        return new Response(JSON.stringify({ show_planned_cards: false }), { status: 200 });
      }
      if (url.endsWith("/api/services/planner/actions/simulate")) {
        return new Response(JSON.stringify({ plan_id: "plan-1" }), { status: 200 });
      }
      return new Response(JSON.stringify({ detail: "Denied by policy" }), { status: 403 });
    }) as unknown as typeof fetch;

    expect((await fetchDescriptors("http://127.0.0.1:8780")).length).toBe(1);
    expect((await fetchServiceState("dashboard", "http://127.0.0.1:8780")).rev).toBe(2);
    expect(
      (await fetchServiceConfig("dashboard", "http://127.0.0.1:8780")).show_planned_cards,
    ).toBe(false);
    expect(
      (
        await updateServiceConfig(
          "dashboard",
          { show_planned_cards: false },
          "http://127.0.0.1:8780",
        )
      ).show_planned_cards,
    ).toBe(false);
    expect(
      await callServiceAction("planner", "simulate", { draft_id: "d1" }, "http://127.0.0.1:8780"),
    ).toEqual({ plan_id: "plan-1" });

    await expect(
      callServiceAction("planner", "apply", { draft_id: "d1" }, "http://127.0.0.1:8780"),
    ).rejects.toBeInstanceOf(ApiError);
    await expect(
      updateServiceConfig("missing", {}, "http://127.0.0.1:8780"),
    ).rejects.toBeInstanceOf(ApiError);

    globalThis.fetch = mock(
      async () => new Response("server down", { status: 500 }),
    ) as unknown as typeof fetch;
    await expect(fetchDescriptors("http://127.0.0.1:8780")).rejects.toBeInstanceOf(ApiError);
    await expect(fetchServiceState("dashboard", "http://127.0.0.1:8780")).rejects.toBeInstanceOf(
      ApiError,
    );
    await expect(fetchServiceConfig("dashboard", "http://127.0.0.1:8780")).rejects.toBeInstanceOf(
      ApiError,
    );
  });
});

describe("schema resolution, SchemaForm, and SchemaView", () => {
  test("resolves $ref, allOf, nullable anyOf, circular guard, labels, tones, and visibility", () => {
    const refResolved = deref({ $ref: "#/$defs/Mode" }, SAMPLE_SCHEMA);
    expect(refResolved.enum).toEqual(["quiet", "balanced"]);

    const circularRoot: JsonSchema = {
      $defs: { Loop: { $ref: "#/$defs/Loop" } },
    };
    expect(() => deref({ $ref: "#/$defs/Loop" }, circularRoot)).toThrow(/circular/);
    expect(deref({ $ref: "#/$defs/Missing" }, SAMPLE_SCHEMA).$ref).toBe("#/$defs/Missing");

    const allOfResolved = resolve(
      { allOf: [{ $ref: "#/$defs/Mode" }], "x-ui": { help: "Mode choice" } },
      SAMPLE_SCHEMA,
    );
    expect(allOfResolved.schema.enum).toEqual(["quiet", "balanced"]);
    expect(allOfResolved.schema["x-ui"]?.help).toBe("Mode choice");

    const nullable = resolve({ anyOf: [{ type: "string" }, { type: "null" }] }, SAMPLE_SCHEMA);
    expect(nullable.nullable).toBe(true);
    expect(nullable.schema.type).toBe("string");

    expect(labelOf("host_node_id", { title: "Host Node Id" })).toBe("Host node id");
    expect(labelOf("host_node_id", { title: "Custom Host Title" })).toBe("Custom Host Title");
    expect(toneFor({ "x-ui": { tones: { online: "good" } } }, "online")).toBe("good");
    expect(toneFor({}, "online")).toBe("neutral");

    const fields = fieldsOf(SAMPLE_SCHEMA, SAMPLE_SCHEMA);
    const secret = fields.find((f) => f.name === "secret_note");
    expect(secret).toBeDefined();
    if (secret) {
      expect(isVisible(secret, { enabled: true })).toBe(true);
      expect(isVisible(secret, { enabled: false })).toBe(false);
    }
  });

  test("renders and mutates all SchemaForm controls and SchemaView scalar formats", () => {
    let latest: Record<string, unknown> = {
      enabled: true,
      mode: "quiet",
      port: 8000,
      tags: ["ai"],
      secret_note: "secret",
      status: "online",
      url: "https://vault.home.arpa",
      host: "192.168.2.2",
      meta: { role: "hub" },
      empty_field: null,
      empty_list: [],
    };
    render(
      <div>
        <SchemaForm
          schema={SAMPLE_SCHEMA}
          value={latest}
          onChange={(next) => {
            latest = next;
          }}
        />
        <SchemaView schema={SAMPLE_SCHEMA} value={latest} />
        <StatusBadge label="warned" tone="warn" />
        <StatusBadge label="broken" tone="bad" />
        <StatusBadge label="info-only" tone="info" />
        <StatusBadge label="idle" tone="neutral" />
      </div>,
    );

    fireEvent.click(screen.getByText(/Show advanced/));
    const secretInput = screen.getByLabelText("Secret note");
    fireEvent.change(secretInput, { target: { value: "updated" } });
    expect(latest.secret_note).toBe("updated");

    fireEvent.change(screen.getByLabelText("Mode"), { target: { value: "balanced" } });
    expect(latest.mode).toBe("balanced");

    fireEvent.change(screen.getByLabelText(/Port/), { target: { value: "8080" } });
    expect(latest.port).toBe(8080);

    fireEvent.change(screen.getByLabelText(/Port/), { target: { value: "" } });
    expect(latest.port).toBeNull();

    fireEvent.change(screen.getByLabelText("Tags"), { target: { value: "ai, local" } });
    expect(latest.tags).toEqual(["ai", "local"]);

    fireEvent.click(screen.getByLabelText("Enabled"));
    expect(latest.enabled).toBe(false);

    expect(screen.getByText("https://vault.home.arpa")).toBeTruthy();
    expect(screen.getByText('{"role":"hub"}')).toBeTruthy();
  });
});

describe("App shell, default-hidden sidebar, and views", () => {
  test("starts on Dashboard service card grid with sidebar collapsed and navigates all operator views", async () => {
    const fetchMock = mock(async (input: string | URL | Request) => {
      const url = String(input);
      if (url.includes("/actions/toggle-service")) {
        return new Response(JSON.stringify({ detail: "Simulated denial" }), { status: 403 });
      }
      if (url.includes("/actions/simulate")) {
        return new Response(JSON.stringify({ plan_id: "plan-new" }), { status: 200 });
      }
      if (url.includes("/config")) {
        return new Response(JSON.stringify({ show_planned_cards: false }), { status: 200 });
      }
      return new Response(JSON.stringify({}), { status: 200 });
    });
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    render(
      <App
        initialStates={SAMPLE_STATES}
        initialDescriptors={SAMPLE_DESCRIPTORS}
        initialConfigs={{ dashboard: { show_planned_cards: true } }}
        disableLiveFetch
      />,
    );

    // Default view is Dashboard cards, sidebar is collapsed
    expect(screen.getByText("SillyTavern")).toBeTruthy();
    expect(screen.getByText("Bitwarden")).toBeTruthy();
    expect(screen.queryByLabelText("Operator navigation")).toBeNull();

    // Category filter & empty search state
    fireEvent.click(screen.getByRole("tab", { name: "Core" }));
    expect(screen.queryByText("SillyTavern")).toBeNull();
    expect(screen.getByText("Bitwarden")).toBeTruthy();
    fireEvent.click(screen.getByRole("tab", { name: "All (2)" }));

    fireEvent.change(screen.getByLabelText("Filter services"), { target: { value: "no-match" } });
    expect(screen.getByText("No services match the current filter.")).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Filter services"), { target: { value: "" } });

    // Trigger Stop toggle on controllable card and observe error banner from mocked 403
    fireEvent.click(screen.getByRole("button", { name: "Stop" }));
    await waitFor(() => expect(screen.getByRole("alert")).toBeTruthy());

    // Open sidebar with button, then close with X button, then reopen with '['
    fireEvent.click(screen.getByLabelText("Toggle operator sidebar"));
    expect(screen.getByLabelText("Operator navigation")).toBeTruthy();
    fireEvent.click(screen.getByLabelText("Close sidebar"));
    expect(screen.queryByLabelText("Operator navigation")).toBeNull();
    fireEvent.keyDown(window, { key: "[" });
    expect(screen.getByLabelText("Operator navigation")).toBeTruthy();

    // Navigate to Rack Map
    fireEvent.click(screen.getByRole("button", { name: "Rack Map" }));
    expect(screen.getByText("Physical Rack Map")).toBeTruthy();
    expect(screen.getByText("truenas-r1-c1")).toBeTruthy();
    expect(screen.getByText("truenas-r1-c2")).toBeTruthy();

    // Navigate to Node Canvas, switch layer, and select a second node
    fireEvent.click(screen.getByRole("button", { name: "Node Canvas" }));
    expect(screen.getByRole("heading", { name: "Node Canvas" })).toBeTruthy();
    fireEvent.click(screen.getByRole("tab", { name: "apps" }));
    fireEvent.click(screen.getByRole("button", { name: /SillyTavern/ }));

    // Navigate to Plan & Apply and trigger simulate
    fireEvent.click(screen.getByRole("button", { name: "Plan & Apply" }));
    expect(screen.getByText("plan-demo")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Run fleet plan" }));

    // Navigate to Profiles & USB
    fireEvent.click(screen.getByRole("button", { name: "Profiles & USB" }));
    expect(screen.getByText("TrueNAS SCALE Blade")).toBeTruthy();
    expect(screen.getByText("extends base-linux")).toBeTruthy();

    // Navigate to Settings and submit form
    fireEvent.click(screen.getByRole("button", { name: "Settings" }));
    fireEvent.click(screen.getByRole("button", { name: "Save Dashboard" }));
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toContain("Saved Dashboard"),
    );

    // Close sidebar via keyboard shortcut '['
    fireEvent.keyDown(window, { key: "[" });
    expect(screen.queryByLabelText("Operator navigation")).toBeNull();
  });

  test("renders empty states for NodeCanvasView and PlanView", () => {
    render(
      <div>
        <NodeCanvasView nodes={[]} edges={[]} drivers={[]} />
        <PlanView drafts={[]} lastPlan={null} onSimulate={() => {}} />
      </div>,
    );
    expect(screen.getByText("Select a node to inspect its schema.")).toBeTruthy();
    expect(screen.getByText(/No staged drafts yet/)).toBeTruthy();
  });
});
