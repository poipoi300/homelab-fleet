import { afterEach, describe, expect, mock, test } from "bun:test";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { useState } from "react";
import { App } from "@/App";
import {
  ApiError,
  applyStreamMessage,
  callServiceAction,
  type Draft,
  type DriverDescriptor,
  type FleetNode,
  type FleetStates,
  fetchDescriptors,
  fetchServiceConfig,
  fetchServiceState,
  type ServiceDescriptor,
  safeHttpUrl,
  updateServiceConfig,
} from "@/api/client";
import {
  buildAllowedDevHosts,
  buildAllowedDevOrigins,
  isAllowedDevHost,
  isAllowedDevOrigin,
  isLoopbackHost,
} from "@/api/devOrigin";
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
import { AuditView } from "@/views/AuditView";
import { NodeCanvasView } from "@/views/NodeCanvasView";
import { PlanView } from "@/views/PlanView";
import { ProfilesView } from "@/views/ProfilesView";
import { RackMapView } from "@/views/RackMapView";
import { SettingsView } from "@/views/SettingsView";

const ORIGINAL_FETCH = globalThis.fetch;
const ORIGINAL_WS = globalThis.WebSocket;

function ControlledVlanForm() {
  const [val, setVal] = useState<Record<string, unknown>>({ vlans: [1, 10] });
  return (
    <div>
      <SchemaForm
        schema={{
          type: "object",
          properties: {
            vlans: { type: "array", items: { type: "integer" } },
          },
        }}
        value={val}
        onChange={(next) => setVal(next)}
      />
      <span data-testid="controlled-vlans">{JSON.stringify(val.vlans)}</span>
    </div>
  );
}

afterEach(() => {
  cleanup();
  globalThis.fetch = ORIGINAL_FETCH;
  globalThis.WebSocket = ORIGINAL_WS;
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
    vlans: { type: "array", items: { type: "integer" }, "x-ui": { order: 5 } },
    secret_note: {
      type: "string",
      "x-ui": {
        order: 6,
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

const SAMPLE_NODES = [
  {
    id: "brain-1",
    label: "Brain (.2)",
    lifecycle: "live",
    control_plane_role: "hub",
    profile_id: "ubuntu-server-base",
    mixins: [],
    overrides: {},
    params: {},
    rack_placement: null,
    config: {
      kind: "linux_host",
      hostname: "brain-1",
      os_family: "ubuntu",
      management_ip: "192.168.2.2",
      ssh_user: "operator",
      ssh_port: 22,
      arcus_profile: "server-brain",
      keep_lightweight: true,
    },
    canvas_pos: { x: 40, y: 40 },
    tags: ["brain"],
  },
  {
    id: "sillytavern-app",
    label: "SillyTavern",
    lifecycle: "live",
    control_plane_role: "workload",
    profile_id: null,
    mixins: [],
    overrides: {},
    params: {},
    rack_placement: null,
    config: {
      kind: "app_service",
      host_node_id: "brain-1",
      category: "AI & Creative",
      runtime: "external",
      bind_host: "0.0.0.0",
      port: 8000,
      protocol: "tcp",
      launch_url: "http://192.168.2.50:8000",
      health_path: "/",
      controllable: true,
      enabled: true,
      forge_project_id: null,
    },
    canvas_pos: { x: 320, y: 40 },
    tags: ["ai"],
  },
];

const SAMPLE_EDGES = [
  {
    id: "e1",
    source_node: "brain-1",
    source_socket: "workloads",
    target_node: "sillytavern-app",
    target_socket: "hosted-on",
    data: { kind: "hosts_workload", isolation: "native" },
  },
];

const SAMPLE_STATES: FleetStates = {
  dashboard: {
    rev: 1,
    state: {
      categories: ["AI & Creative", "Core"],
      online_count: 1,
      total_count: 2,
      cards: [
        {
          node_id: "sillytavern-app",
          title: "SillyTavern",
          category: "AI & Creative",
          host_label: "workstation-1.home.arpa",
          launch_url: "http://192.168.2.50:8000",
          port: 8000,
          status: "online",
          status_source: "observed",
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
          status: "unknown",
          status_source: "modeled",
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
        schema_version: 1,
        revision: 1,
        racks: [],
        nodes: SAMPLE_NODES,
        edges: SAMPLE_EDGES,
      },
      drafts: [
        {
          draft_id: "demo-draft",
          title: "Demo Draft",
          base_revision: 1,
          source: "ui",
          created_at: 1,
          graph: {
            schema_version: 1,
            revision: 1,
            racks: [],
            nodes: SAMPLE_NODES,
            edges: SAMPLE_EDGES,
          },
        },
      ],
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
          supports_observe: true,
          supports_apply: false,
          transport: "SSH",
          sockets: [
            {
              id: "nic",
              label: "NIC",
              kind: "ethernet",
              direction: "in",
              layer: "physical",
              multi: true,
            },
            {
              id: "workloads",
              label: "Workloads",
              kind: "hosts_workload",
              direction: "out",
              layer: "apps",
              multi: true,
            },
          ],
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
      applied_count: 0,
      last_plan: {
        plan_id: "plan-demo",
        draft_id: "demo-draft",
        base_revision: 1,
        committed_revision: 1,
        generated_at: 1,
        topology_hash: "abc12345def67890",
        blocked: false,
        highest_risk: "control_plane_critical",
        cut_vertices: ["unifi-sw-1"],
        diagnostics: [
          { code: "INFO", severity: "info", message: "All clear", node_ids: [], edge_ids: [] },
          {
            code: "WARN",
            severity: "warning",
            message: "Cut vertex nearby",
            node_ids: [],
            edge_ids: [],
          },
        ],
        phases: [
          {
            phase_id: "phase-1",
            title: "Contract Host Storage",
            order: 1,
            parallel_safe: false,
            steps: [
              {
                step_id: "update-brain-1",
                node_id: "brain-1",
                node_kind: "linux_host",
                driver: "linux_host",
                operation: "update",
                risk: "control_plane_critical",
                summary: "Update linux_host Brain (.2)",
                changes: [{ field: "config", before: { ssh_port: 22 }, after: { ssh_port: 2222 } }],
                depends_on: [],
                rollback: {
                  strategy: "deadman_revert",
                  deadman_timeout_s: 120,
                  notes: "Auto revert policy",
                },
                verification: { check_kind: "reachability", target: "brain-1", timeout_s: 45 },
                requires_break_glass: false,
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
          id: "ubuntu-server-base",
          title: "Ubuntu Server Base",
          node_kind: "linux_host",
          extends: null,
          description: "Base Ubuntu",
          values: {},
        },
        {
          id: "ubuntu-t3-worker",
          title: "Ubuntu T3 Worker",
          node_kind: "linux_host",
          extends: "ubuntu-server-base",
          description: "Worker VM",
          values: {},
        },
      ],
      mixins: [
        {
          id: "mixin-10gbe-nic",
          title: "10GbE NIC",
          applies_to: ["truenas_blade"],
          description: "SFP+ card",
          values: {},
        },
      ],
    },
  },
};

describe("API client and stream patches", () => {
  test("applies hello, sequential RFC 6902 patches, detects rev gaps, and handles events", () => {
    const initial = applyStreamMessage(
      {},
      {
        kind: "hello",
        states: [{ service: "dashboard", rev: 1, state: { online_count: 2 } }],
      },
    );
    expect(initial.needsResync).toBe(false);
    expect(initial.states.dashboard?.state.online_count).toBe(2);

    const updated = applyStreamMessage(initial.states, {
      kind: "state",
      patch: {
        service: "dashboard",
        rev: 2,
        ops: [{ op: "replace", path: "/online_count", value: 3 }],
      },
    });
    expect(updated.needsResync).toBe(false);
    expect(updated.states.dashboard?.rev).toBe(2);
    expect(updated.states.dashboard?.state.online_count).toBe(3);

    // Stale/duplicate patch (rev <= current) is ignored without triggering a resync storm
    const stale = applyStreamMessage(updated.states, {
      kind: "state",
      patch: { service: "dashboard", rev: 2, ops: [] },
    });
    expect(stale.needsResync).toBe(false);

    // Revision gap triggers needsResync
    const gap = applyStreamMessage(updated.states, {
      kind: "state",
      patch: { service: "dashboard", rev: 5, ops: [] },
    });
    expect(gap.needsResync).toBe(true);

    const unknownSvc = applyStreamMessage(updated.states, {
      kind: "state",
      patch: { service: "unknown", rev: 1, ops: [] },
    });
    expect(unknownSvc.needsResync).toBe(true);

    // Malformed RFC 6902 patch throws inside applyPatch -> caught cleanly and triggers resync!
    const badPatch = applyStreamMessage(updated.states, {
      kind: "state",
      patch: {
        service: "dashboard",
        rev: 3,
        ops: [{ op: "replace", path: "/missing/deep/path", value: 1 }],
      },
    });
    expect(badPatch.needsResync).toBe(true);

    // safeHttpUrl allows http(s) and rejects javascript:/data:/malformed URLs
    expect(safeHttpUrl("https://vault.home.arpa")).toBe("https://vault.home.arpa/");
    expect(safeHttpUrl("javascript:alert(1)")).toBeNull();
    expect(safeHttpUrl("data:text/html,xss")).toBeNull();
    expect(safeHttpUrl("not-a-url")).toBeNull();

    const eventNoop = applyStreamMessage(updated.states, {
      kind: "event",
      event: {
        seq: 1,
        ts: 1,
        service: "planner",
        type: "plan.simulated",
        title: "Simulated",
        severity: "info",
        node_id: null,
        data: {},
      },
    });
    expect(eventNoop.needsResync).toBe(false);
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

    const circularRoot: JsonSchema = { $defs: { Loop: { $ref: "#/$defs/Loop" } } };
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

    expect(labelOf("host_node_id", { title: "Host Node Id" })).toBe("Host node ID");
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

  test("renders and mutates SchemaForm controls (including comma-friendly arrays) and SchemaView", () => {
    let latest: Record<string, unknown> = {
      enabled: true,
      mode: "quiet",
      port: 8000,
      tags: ["ai"],
      vlans: [1, 10],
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
    fireEvent.change(screen.getByLabelText("Secret note"), { target: { value: "updated" } });
    expect(latest.secret_note).toBe("updated");

    fireEvent.change(screen.getByLabelText("Mode"), { target: { value: "balanced" } });
    expect(latest.mode).toBe("balanced");

    fireEvent.change(screen.getByLabelText(/Port/), { target: { value: "8080" } });
    expect(latest.port).toBe(8080);

    fireEvent.change(screen.getByLabelText(/Port/), { target: { value: "" } });
    expect(latest.port).toBeNull();

    // Array input preserves trailing comma while typing and commits on blur/Enter
    const tagsInput = screen.getByLabelText("Tags") as HTMLInputElement;
    fireEvent.change(tagsInput, { target: { value: "ai, " } });
    expect(tagsInput.value).toBe("ai, ");
    fireEvent.change(tagsInput, { target: { value: "ai, local" } });
    fireEvent.blur(tagsInput);
    expect(latest.tags).toEqual(["ai", "local"]);

    const vlansInput = screen.getByLabelText("VLANs");
    fireEvent.change(vlansInput, { target: { value: "1, 20, 30" } });
    fireEvent.keyDown(vlansInput, { key: "Enter" });
    expect(latest.vlans).toEqual([1, 20, 30]);

    fireEvent.click(screen.getByLabelText("Enabled"));
    expect(latest.enabled).toBe(false);

    expect(screen.getByText("https://vault.home.arpa")).toBeTruthy();
    expect(screen.getByText('{"role":"hub"}')).toBeTruthy();
  });
});

describe("App shell, default-hidden sidebar, and interactive operator views", () => {
  test("navigates all operator views and exercises draft, approval, apply, provenance, and USB flows", async () => {
    const fetchMock = mock(async (input: string | URL | Request) => {
      const url = String(input);
      if (url.includes("/actions/toggle-service")) {
        return new Response(JSON.stringify({ detail: "Simulated denial" }), { status: 403 });
      }
      if (url.includes("/actions/create-draft")) {
        return new Response(JSON.stringify({ draft_id: "new-draft" }), { status: 200 });
      }
      if (url.includes("/actions/upsert-node")) {
        return new Response(JSON.stringify({ draft_id: "demo-draft" }), { status: 200 });
      }
      if (url.includes("/actions/upsert-edge")) {
        return new Response(JSON.stringify({ draft_id: "demo-draft" }), { status: 200 });
      }
      if (url.includes("/actions/delete-edge")) {
        return new Response(JSON.stringify({ draft_id: "demo-draft" }), { status: 200 });
      }
      if (url.includes("/actions/simulate")) {
        return new Response(
          JSON.stringify(SAMPLE_STATES.planner?.state.last_plan ?? { plan_id: "plan-demo" }),
          { status: 200 },
        );
      }
      if (url.includes("/actions/mint-approval")) {
        return new Response(
          JSON.stringify({
            approval_token: "apr_mocktoken1234567890",
            plan_id: "plan-demo",
            topology_hash: "abc12345def67890",
            issued_by: "operator",
            expires_at: 9999999999,
          }),
          { status: 200 },
        );
      }
      if (url.includes("/actions/apply")) {
        return new Response(
          JSON.stringify({
            plan_id: "plan-demo",
            new_revision: 2,
            executed_steps: 1,
            highest_risk: "control_plane_critical",
            execution_mode: "desired_state_commit_only",
          }),
          { status: 200 },
        );
      }
      if (url.includes("/actions/resolve")) {
        return new Response(
          JSON.stringify({
            profile_id: "ubuntu-server-base",
            node_kind: "linux_host",
            chain: ["ubuntu-server-base"],
            applied_mixins: [],
            values: { ssh_user: "operator" },
            provenance: [
              { path: "ssh_user", layer_kind: "profile", source_id: "ubuntu-server-base" },
            ],
          }),
          { status: 200 },
        );
      }
      if (url.includes("/actions/preview-usb-bundle")) {
        return new Response(
          JSON.stringify({
            node_id: "brain-1",
            target_os: "ubuntu",
            profile_id: "ubuntu-server-base",
            enrollment_token_id: "preview-only-token",
            files: { "user-data": "#cloud-config", SHA256SUMS: "abc" },
            sha256sums: { "user-data": "abc" },
          }),
          { status: 200 },
        );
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

    // Default view is Dashboard cards, sidebar is collapsed, theme toggle switches dark <-> light
    expect(screen.getByText("SillyTavern")).toBeTruthy();
    expect(screen.getByText("observed")).toBeTruthy();
    expect(screen.queryByLabelText("Operator navigation")).toBeNull();
    const initialTheme = document.documentElement.dataset.theme;
    const toggledTheme = initialTheme === "dark" ? "light" : "dark";
    fireEvent.click(screen.getByLabelText("Toggle color theme"));
    expect(document.documentElement.dataset.theme).toBe(toggledTheme);
    fireEvent.click(screen.getByLabelText("Toggle color theme"));
    expect(document.documentElement.dataset.theme).toBe(initialTheme);

    // Category filter & empty search state
    fireEvent.click(screen.getByRole("button", { name: "Core" }));
    expect(screen.queryByText("SillyTavern")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "All (2)" }));
    fireEvent.change(screen.getByLabelText("Filter services"), { target: { value: "no-match" } });
    expect(screen.getByText("No services match the current filter.")).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Filter services"), { target: { value: "" } });

    // Trigger Stop toggle on controllable card -> error alert
    fireEvent.click(screen.getByRole("button", { name: "Stop" }));
    await waitFor(() => expect(screen.getByRole("alert")).toBeTruthy());

    // Open/close sidebar via button, X, and '[' shortcut
    fireEvent.click(screen.getByLabelText("Toggle operator sidebar"));
    expect(screen.getByLabelText("Operator navigation")).toBeTruthy();
    fireEvent.click(screen.getByLabelText("Close sidebar"));
    expect(screen.queryByLabelText("Operator navigation")).toBeNull();
    fireEvent.keyDown(window, { key: "[" });
    expect(screen.getByLabelText("Operator navigation")).toBeTruthy();

    // Rack Map semantic ARIA lists
    fireEvent.click(screen.getByRole("button", { name: "Rack Map" }));
    expect(screen.getByText("Physical Rack Map")).toBeTruthy();
    expect(screen.getByRole("list", { name: /Blade chassis/ })).toBeTruthy();
    expect(screen.getByRole("list", { name: "UniFi switch faceplate ports" })).toBeTruthy();

    // Node Canvas: sockets rendered, switch to Draft graph, save node edit AND add typed edge
    fireEvent.click(screen.getByRole("button", { name: "Node Canvas" }));
    expect(screen.getByRole("heading", { name: "Node Canvas" })).toBeTruthy();
    expect(screen.getByText(/workloads ●/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "apps" }));
    fireEvent.change(screen.getByLabelText("Active graph source"), {
      target: { value: "demo-draft" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save node to draft" }));
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toContain("Updated brain-1"),
    );
    fireEvent.change(screen.getByLabelText("New edge ID"), {
      target: { value: "dep-brain-silly" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add edge to draft" }));
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toContain("Added edge dep-brain-silly"),
    );
    // Exercise ethernet (port + VLAN), http_upstream, auth_policy (bypass), hosts_workload, wireguard_peer, removal
    fireEvent.change(screen.getByLabelText("Edge kind"), { target: { value: "ethernet" } });
    fireEvent.change(screen.getByLabelText("Ethernet switch port"), { target: { value: "14" } });
    fireEvent.change(screen.getByLabelText("Ethernet VLAN ID"), { target: { value: "20" } });
    fireEvent.change(screen.getByLabelText("New edge ID"), { target: { value: "eth-extra" } });
    fireEvent.click(screen.getByRole("button", { name: "Add edge to draft" }));
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toContain("Added edge eth-extra"),
    );
    fireEvent.change(screen.getByLabelText("Edge kind"), { target: { value: "http_upstream" } });
    fireEvent.change(screen.getByLabelText("Edge hostname or pattern"), {
      target: { value: "demo.home.arpa" },
    });
    fireEvent.change(screen.getByLabelText("HTTP upstream port"), { target: { value: "8080" } });
    fireEvent.change(screen.getByLabelText("New edge ID"), { target: { value: "http-extra" } });
    fireEvent.click(screen.getByRole("button", { name: "Add edge to draft" }));
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toContain("Added edge http-extra"),
    );
    fireEvent.change(screen.getByLabelText("Edge kind"), { target: { value: "auth_policy" } });
    fireEvent.change(screen.getByLabelText("Auth policy level"), { target: { value: "bypass" } });
    fireEvent.change(screen.getByLabelText("Bypass justification"), {
      target: { value: "Native client auth" },
    });
    fireEvent.change(screen.getByLabelText("New edge ID"), { target: { value: "auth-extra" } });
    fireEvent.click(screen.getByRole("button", { name: "Add edge to draft" }));
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toContain("Added edge auth-extra"),
    );
    fireEvent.change(screen.getByLabelText("Edge kind"), { target: { value: "wireguard_peer" } });
    fireEvent.change(screen.getByLabelText("WireGuard allowed IPs"), {
      target: { value: "10.8.0.20/32" },
    });
    fireEvent.change(screen.getByLabelText("New edge ID"), { target: { value: "wg-extra" } });
    fireEvent.click(screen.getByRole("button", { name: "Add edge to draft" }));
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toContain("Added edge wg-extra"),
    );
    fireEvent.change(screen.getByLabelText("Edge kind"), { target: { value: "hosts_workload" } });
    fireEvent.change(screen.getByLabelText("Workload isolation"), { target: { value: "vm" } });
    fireEvent.change(screen.getByLabelText("New edge ID"), { target: { value: "host-extra" } });
    fireEvent.click(screen.getByRole("button", { name: "Add edge to draft" }));
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toContain("Added edge host-extra"),
    );
    fireEvent.click(screen.getByLabelText("Delete edge e1"));
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toContain("Deleted edge e1"),
    );
    // Submitting with blank edge ID surfaces validation alert
    fireEvent.click(screen.getByRole("button", { name: "Add edge to draft" }));
    await waitFor(() =>
      expect(screen.getByRole("alert").textContent).toContain("Edge ID and two distinct nodes"),
    );

    // Plan & Apply: create draft, simulate, mint human approval token, then apply (showing execution_mode)!
    fireEvent.click(screen.getByRole("button", { name: "Plan & Apply" }));
    fireEvent.change(screen.getByPlaceholderText("add-caddy-route"), {
      target: { value: "new-draft" },
    });
    fireEvent.change(screen.getByPlaceholderText("Describe the change..."), {
      target: { value: "New Draft" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create Draft" }));
    await waitFor(() =>
      expect((screen.getByPlaceholderText("add-caddy-route") as HTMLInputElement).value).toBe(""),
    );
    fireEvent.click(screen.getByRole("button", { name: "Run fleet plan" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Apply Plan" })).toBeTruthy());

    const applyBtn = screen.getByRole("button", { name: "Apply Plan" }) as HTMLButtonElement;
    expect(applyBtn.disabled).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Mint Approval Token" }));
    await waitFor(() => expect(applyBtn.disabled).toBe(false));
    fireEvent.click(applyBtn);
    await waitFor(() => {
      const statusText = screen.getByRole("status").textContent ?? "";
      expect(statusText).toContain("revision 2");
      expect(statusText).toContain("desired_state_commit_only");
    });

    // Profiles & USB: inspect provenance (showing resolved value) and inspect USB bundle file contents
    fireEvent.click(screen.getByRole("button", { name: "Profiles & USB" }));
    const [firstInspect] = screen.getAllByRole("button", { name: "Inspect provenance" });
    expect(firstInspect).toBeDefined();
    if (firstInspect) fireEvent.click(firstInspect);
    await waitFor(() => expect(screen.getByText(/Field Provenance/)).toBeTruthy());
    expect(screen.getByText("operator")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Preview USB Bundle" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "user-data" })).toBeTruthy());
    expect(screen.getByLabelText("Preview of user-data").textContent).toContain("#cloud-config");
    fireEvent.click(screen.getByRole("button", { name: "SHA256SUMS" }));
    expect(screen.getByLabelText("Preview of SHA256SUMS").textContent).toContain("abc");

    // Settings: save succeeds
    fireEvent.click(screen.getByRole("button", { name: "Settings" }));
    fireEvent.click(screen.getByRole("button", { name: "Save Dashboard" }));
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toContain("Saved Dashboard"),
    );

    fireEvent.keyDown(window, { key: "[" });
    expect(screen.queryByLabelText("Operator navigation")).toBeNull();
  });

  test("renders empty states and SettingsView save failure alert", async () => {
    render(
      <div>
        <NodeCanvasView nodes={[]} edges={[]} drafts={[]} drivers={[]} />
        <PlanView drafts={[]} lastPlan={null} onSimulate={async () => null} />
        <SettingsView
          descriptors={SAMPLE_DESCRIPTORS}
          configs={{ dashboard: { show_planned_cards: true } }}
          onSave={async () => {
            throw new Error("403 forbidden");
          }}
        />
      </div>,
    );
    expect(screen.getByText("Select a node to inspect its schema.")).toBeTruthy();
    expect(screen.getByText(/No staged drafts yet/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Save Dashboard" }));
    await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("403 forbidden"));
  });

  test("handles live WebSocket hello, sequential patch, rev-gap resync, reconnect badge, and PlanView errors", async () => {
    const sentFrames: string[] = [];
    let latestSocket: FakeWebSocket | null = null;
    class FakeWebSocket {
      static readonly OPEN = 1;
      readyState = FakeWebSocket.OPEN;
      onopen: (() => void) | null = null;
      onmessage: ((event: { data: string }) => void) | null = null;
      onclose: (() => void) | null = null;
      constructor(public url: string) {
        latestSocket = this;
      }
      send(data: string) {
        sentFrames.push(data);
      }
      close() {
        this.readyState = 3;
      }
    }
    globalThis.WebSocket = FakeWebSocket as unknown as typeof WebSocket;
    // External WS patch mutating a draft invalidates cached plans and reloads config on config_reloaded event!
    let configFetches = 0;
    globalThis.fetch = mock(async (input: string | URL | Request) => {
      const url = String(input);
      if (url.endsWith("/api/services")) {
        return new Response(JSON.stringify(SAMPLE_DESCRIPTORS), { status: 200 });
      }
      if (url.includes("/config")) {
        configFetches += 1;
        return new Response(JSON.stringify({ show_planned_cards: false }), { status: 200 });
      }
      return new Response(JSON.stringify(SAMPLE_STATES.planner?.state.last_plan ?? {}), {
        status: 200,
      });
    }) as unknown as typeof fetch;

    const { unmount } = render(<App />);
    await waitFor(() => expect(latestSocket).not.toBeNull());
    const ws = latestSocket as unknown as FakeWebSocket;
    act(() => {
      ws.onopen?.();
      ws.onmessage?.({
        data: JSON.stringify({
          kind: "hello",
          states: [
            { service: "dashboard", rev: 1, state: SAMPLE_STATES.dashboard?.state ?? {} },
            { service: "topology", rev: 1, state: SAMPLE_STATES.topology?.state ?? {} },
            { service: "planner", rev: 1, state: SAMPLE_STATES.planner?.state ?? {} },
          ],
        }),
      });
    });
    await waitFor(() => expect(screen.getByText("SillyTavern")).toBeTruthy());

    // Simulate external draft edit via WS patch + service.config_reloaded event
    act(() => {
      ws.onmessage?.({
        data: JSON.stringify({
          kind: "state",
          patch: {
            service: "topology",
            rev: 2,
            ops: [
              { op: "replace", path: "/drafts/0/graph/nodes/1/label", value: "Mutated Externally" },
            ],
          },
        }),
      });
      ws.onmessage?.({
        data: JSON.stringify({
          kind: "event",
          event: {
            seq: 2,
            ts: 2,
            service: "dashboard",
            type: "service.config_reloaded",
            title: "Reloaded config",
            severity: "info",
            node_id: null,
            data: {},
          },
        }),
      });
    });
    await waitFor(() => expect(configFetches).toBeGreaterThanOrEqual(2));

    // Sequential patch (rev 2) applies cleanly without resync
    act(() => {
      ws.onmessage?.({
        data: JSON.stringify({
          kind: "state",
          patch: {
            service: "dashboard",
            rev: 2,
            ops: [{ op: "replace", path: "/cards/0/title", value: "SillyTavern Live" }],
          },
        }),
      });
    });
    await waitFor(() => expect(screen.getByText("SillyTavern Live")).toBeTruthy());
    expect(sentFrames).toEqual([]);

    // Revision gap (rev 9) IMMEDIATELY sends {"kind":"resync"} synchronously
    act(() => {
      ws.onmessage?.({
        data: JSON.stringify({
          kind: "state",
          patch: { service: "dashboard", rev: 9, ops: [] },
        }),
      });
    });
    expect(sentFrames).toEqual([JSON.stringify({ kind: "resync" })]);

    // Disconnect displays reconnecting badge
    act(() => {
      ws.onclose?.();
    });
    await waitFor(() => expect(screen.getByText("reconnecting")).toBeTruthy());
    unmount();

    // PlanView surfaces rejected mint/apply promises via inline role="alert" (no unhandled rejection)
    const demoPlan = SAMPLE_STATES.planner?.state.last_plan;
    const demoDrafts = SAMPLE_STATES.topology?.state.drafts;
    render(
      <PlanView
        drafts={demoDrafts as never}
        lastPlan={demoPlan as never}
        onSimulate={async () => null}
        onMintApproval={async () => {
          throw new Error("403 approval denied");
        }}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Mint Approval Token" }));
    await waitFor(() =>
      expect(screen.getByRole("alert").textContent).toContain("403 approval denied"),
    );
    cleanup();

    // PlanView NEVER applies draft-a when user selects draft-b whose simulate call fails (Claude B5 regression)
    const appliedDraftIds: string[] = [];
    const draftList = (SAMPLE_STATES.topology?.state.drafts ?? []) as Array<
      Record<string, unknown>
    >;
    const draftA = draftList[0];
    const draftB = { ...draftA, draft_id: "draft-b", title: "Draft B" };
    render(
      <PlanView
        drafts={[draftA, draftB] as never}
        lastPlan={demoPlan as never}
        onSimulate={async (draftId) => {
          if (draftId === "draft-b") throw new Error("simulate draft-b failed");
          return demoPlan as never;
        }}
        onApply={async (draftId) => {
          appliedDraftIds.push(draftId);
          return {
            plan_id: "plan-demo",
            new_revision: 2,
            executed_steps: 1,
            highest_risk: "low",
            execution_mode: "desired_state_commit_only",
          };
        }}
      />,
    );
    const simButtons = screen.getAllByRole("button", { name: "Run fleet plan" });
    const draftBBtn = simButtons[1];
    expect(draftBBtn).toBeDefined();
    if (draftBBtn) fireEvent.click(draftBBtn);
    await waitFor(() =>
      expect(screen.getByRole("alert").textContent).toContain("simulate draft-b failed"),
    );
    // Apply button for draft-a MUST NOT be visible while draft-b is selected without a valid plan!
    expect(screen.queryByRole("button", { name: "Apply Plan" })).toBeNull();
    expect(appliedDraftIds).toEqual([]);
    cleanup();

    // PlanView shows clear alert when minted receipt mismatches active plan AND when draft is stale!
    render(
      <PlanView
        drafts={[draftA] as never}
        lastPlan={demoPlan as never}
        onSimulate={async () => demoPlan as never}
        onMintApproval={async () => ({
          approval_token: "apr_stale1234567890",
          plan_id: "plan-different",
          topology_hash: "f".repeat(64),
          issued_by: "operator",
          expires_at: 9999999999,
        })}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Mint Approval Token" }));
    await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("does not match"));
    cleanup();

    // Stale draft hides Apply Plan and prompts operator to re-run fleet plan
    render(
      <PlanView
        drafts={[draftA] as never}
        lastPlan={demoPlan as never}
        staleDraftIds={["demo-draft"]}
        onSimulate={async () => demoPlan as never}
      />,
    );
    expect(screen.queryByRole("button", { name: "Apply Plan" })).toBeNull();
    expect(screen.getByRole("alert").textContent).toContain("changed after the last plan");
    cleanup();

    // DashboardView & SchemaView refuse to render javascript: links as <a href>
    const xssSchema: JsonSchema = {
      type: "object",
      properties: { url: { type: "string", "x-ui": { format: "url" } } },
    };
    const { container } = render(
      <div>
        <SchemaView schema={xssSchema} value={{ url: "javascript:alert(1)" }} />
      </div>,
    );
    expect(container.querySelector("a")).toBeNull();
    cleanup();
  });

  test("handles real SecretRef/nullable SchemaForm fields, zero ghost Apply after apply, and committed.revision invalidation", async () => {
    // 1. Real driver-style SecretRef + nullable string SchemaForm (never [object Object] or "" for nullables)
    const driverLikeSchema: JsonSchema = {
      type: "object",
      $defs: {
        SecretRef: {
          title: "SecretRef",
          type: "object",
          properties: {
            provider: {
              type: "string",
              enum: ["bitwarden", "onepassword", "keyring", "env"],
              default: "bitwarden",
            },
            ref: { type: "string", minLength: 1 },
          },
          required: ["ref"],
        },
      },
      properties: {
        dhcp_range_start: { anyOf: [{ type: "string" }, { type: "null" }], default: null },
        api_secret: {
          anyOf: [{ $ref: "#/$defs/SecretRef" }, { type: "null" }],
          default: null,
          "x-ui": { advanced: true },
        },
      },
    };
    let formVal: Record<string, unknown> = {
      dhcp_range_start: "192.168.2.100",
      api_secret: { provider: "bitwarden", ref: "bw://homelab/unifi/api" },
    };
    const { rerender } = render(
      <SchemaForm
        schema={driverLikeSchema}
        value={formVal}
        onChange={(next) => {
          formVal = next;
        }}
      />,
    );
    // Clearing nullable string emits null, not ""
    fireEvent.change(screen.getByLabelText("DHCP range start"), { target: { value: "" } });
    expect(formVal.dhcp_range_start).toBeNull();

    // Expanding advanced reveals "API secret" (NOT "SecretRef") with real provider + ref inputs
    fireEvent.click(screen.getByText(/Show advanced/));
    expect(screen.queryByText("SecretRef")).toBeNull();
    const refInput = screen.getByLabelText("API secret ref") as HTMLInputElement;
    expect(refInput.value).toBe("bw://homelab/unifi/api");
    expect(refInput.value).not.toContain("[object Object]");
    fireEvent.change(screen.getByLabelText("API secret provider"), {
      target: { value: "onepassword" },
    });
    expect(formVal.api_secret).toEqual({ provider: "onepassword", ref: "bw://homelab/unifi/api" });
    rerender(
      <SchemaForm
        schema={driverLikeSchema}
        value={formVal}
        onChange={(next) => {
          formVal = next;
        }}
      />,
    );
    fireEvent.change(screen.getByLabelText("API secret ref"), { target: { value: "" } });
    expect(formVal.api_secret).toBeNull();
    cleanup();

    // 2. PlanView NEVER shows ghost Apply Plan when drafts=[] even if planner.last_plan references old draft
    const demoPlan = SAMPLE_STATES.planner?.state.last_plan;
    render(
      <PlanView
        drafts={[]}
        lastPlan={demoPlan as never}
        onSimulate={async () => demoPlan as never}
        onApply={async () => ({
          plan_id: "plan-demo",
          new_revision: 2,
          executed_steps: 1,
          highest_risk: "low",
          execution_mode: "desired_state_commit_only",
        })}
      />,
    );
    expect(screen.getByText("Staged Drafts (0)")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Apply Plan" })).toBeNull();
    cleanup();

    // 3. External committed.revision bump via WS invalidates open draft plan & guards malformed JSON
    let liveSocket: {
      onopen: (() => void) | null;
      onmessage: ((e: { data: string }) => void) | null;
    } | null = null;
    class MockWs {
      static readonly OPEN = 1;
      readyState = 1;
      onopen: (() => void) | null = null;
      onmessage: ((e: { data: string }) => void) | null = null;
      onclose: (() => void) | null = null;
      constructor() {
        liveSocket = this;
      }
      send() {}
      close() {
        this.readyState = 3;
      }
    }
    globalThis.WebSocket = MockWs as unknown as typeof WebSocket;
    globalThis.fetch = mock(async (input: string | URL | Request) => {
      const url = String(input);
      if (url.endsWith("/api/services")) {
        return new Response(JSON.stringify(SAMPLE_DESCRIPTORS), { status: 200 });
      }
      if (url.includes("/config")) {
        return new Response(JSON.stringify({ show_planned_cards: true }), { status: 200 });
      }
      return new Response(JSON.stringify(demoPlan), { status: 200 });
    }) as unknown as typeof fetch;

    const { unmount } = render(<App />);
    await waitFor(() => expect(liveSocket).not.toBeNull());
    act(() => {
      liveSocket?.onopen?.();
      liveSocket?.onmessage?.({ data: "{broken-json" });
      liveSocket?.onmessage?.({
        data: JSON.stringify({
          kind: "hello",
          states: [
            { service: "dashboard", rev: 1, state: SAMPLE_STATES.dashboard?.state ?? {} },
            { service: "topology", rev: 1, state: SAMPLE_STATES.topology?.state ?? {} },
            { service: "planner", rev: 1, state: SAMPLE_STATES.planner?.state ?? {} },
          ],
        }),
      });
    });
    fireEvent.click(screen.getByLabelText("Toggle operator sidebar"));
    fireEvent.click(screen.getByRole("button", { name: "Plan & Apply" }));
    fireEvent.click(screen.getByRole("button", { name: "Run fleet plan" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Apply Plan" })).toBeTruthy());

    // External commit bumps committed.revision 1 -> 2 while demo-draft stays at base_revision 1
    act(() => {
      liveSocket?.onmessage?.({
        data: JSON.stringify({
          kind: "state",
          patch: {
            service: "topology",
            rev: 2,
            ops: [{ op: "replace", path: "/committed/revision", value: 2 }],
          },
        }),
      });
    });
    await waitFor(() =>
      expect(screen.getByRole("alert").textContent).toContain("changed after the last plan"),
    );
    expect(screen.queryByRole("button", { name: "Apply Plan" })).toBeNull();
    unmount();
  });

  test("validates dev proxy origin guard, draft save merge, SecretRef reset, PlanView reuse, and dotted provenance paths", async () => {
    // 1. Dev server Origin guard enforces loopback-only HOST and exact loopback origins
    expect(isLoopbackHost("127.0.0.1")).toBe(true);
    expect(isLoopbackHost("localhost")).toBe(true);
    expect(isLoopbackHost("::1")).toBe(true);
    expect(isLoopbackHost("172.17.0.1")).toBe(false);
    expect(isLoopbackHost("0.0.0.0")).toBe(false);
    expect(() => buildAllowedDevOrigins("172.17.0.1", 5180)).toThrow(/loopback/);
    const allowed = buildAllowedDevOrigins("127.0.0.1", 5180);
    expect(isAllowedDevOrigin("http://127.0.0.1:5180", allowed)).toBe(true);
    expect(isAllowedDevOrigin("http://localhost:5180", allowed)).toBe(true);
    expect(isAllowedDevOrigin("http://[::1]:5180", allowed)).toBe(true);
    expect(isAllowedDevOrigin(null, allowed)).toBe(true);
    expect(isAllowedDevOrigin("https://evil.example", allowed)).toBe(false);
    expect(isAllowedDevOrigin("http://127.0.0.1:8188", allowed)).toBe(false);
    expect(isAllowedDevOrigin("null", allowed)).toBe(false);

    // 2. SecretRef enum_labels + key={selected.id} reset across two same-kind nodes + dns_record/http_upstream controls
    const bladeDriver = {
      node_kind: "truenas_blade",
      title: "TrueNAS Blade",
      description: "Immutable storage blade",
      category: "storage",
      supports_observe: true,
      supports_apply: false,
      transport: "API",
      sockets: [],
      config_schema: {
        type: "object",
        $defs: {
          SecretRef: {
            title: "SecretRef",
            type: "object",
            properties: {
              provider: {
                type: "string",
                enum: ["bitwarden", "env"],
                default: "bitwarden",
                "x-ui": { enum_labels: { bitwarden: "Bitwarden Vault", env: "Environment Var" } },
              },
              ref: { type: "string", minLength: 1 },
            },
            required: ["ref"],
          },
        },
        properties: {
          hostname: { type: "string" },
          api_secret: { anyOf: [{ $ref: "#/$defs/SecretRef" }, { type: "null" }], default: null },
        },
      },
    };
    const twoBlades = [
      {
        ...SAMPLE_NODES[0],
        id: "blade-1",
        label: "Blade 1",
        config: { kind: "truenas_blade", hostname: "truenas-r1-c1", api_secret: null },
        canvas_pos: { x: 40, y: 40 },
      },
      {
        ...SAMPLE_NODES[0],
        id: "blade-2",
        label: "Blade 2",
        config: { kind: "truenas_blade", hostname: "truenas-r1-c2", api_secret: null },
        canvas_pos: { x: 340, y: 40 },
      },
    ];
    const bladeDraft = {
      draft_id: "blade-draft",
      title: "Blade Draft",
      base_revision: 1,
      source: "ui",
      created_at: 10,
      graph: { schema_version: 1, revision: 1, racks: [], nodes: twoBlades, edges: [] },
    };
    const addedEdges: unknown[] = [];
    const { rerender } = render(
      <NodeCanvasView
        nodes={twoBlades as never}
        edges={[]}
        drafts={[bladeDraft] as never}
        drivers={[bladeDriver] as never}
        onSaveNodeToDraft={async () => {}}
        onSaveEdgeToDraft={async (_draftId, edge) => {
          addedEdges.push(edge);
        }}
      />,
    );
    fireEvent.change(screen.getByLabelText("Active graph source"), {
      target: { value: "blade-draft" },
    });
    // Provider dropdown honors enum_labels ("Bitwarden Vault", "Environment Var")
    const providerSelect = screen.getByLabelText("API secret provider") as HTMLSelectElement;
    expect(providerSelect.options[0]?.text).toBe("Bitwarden Vault");
    fireEvent.change(providerSelect, { target: { value: "env" } });
    expect(providerSelect.value).toBe("env");
    // Switching to another truenas_blade node resets SecretRef provider state via key
    fireEvent.click(screen.getByText("Blade 2"));
    expect((screen.getByLabelText("API secret provider") as HTMLSelectElement).value).toBe(
      "bitwarden",
    );
    // Switching between two drafts with the SAME node selected also resets SecretRef provider state
    const secondBladeDraft = { ...bladeDraft, draft_id: "blade-draft-2", title: "Blade Draft 2" };
    rerender(
      <NodeCanvasView
        nodes={twoBlades as never}
        edges={[]}
        drafts={[bladeDraft, secondBladeDraft] as never}
        drivers={[bladeDriver] as never}
        onSaveNodeToDraft={async () => {}}
        onSaveEdgeToDraft={async (_draftId, edge) => {
          addedEdges.push(edge);
        }}
      />,
    );
    fireEvent.change(screen.getByLabelText("API secret provider"), { target: { value: "env" } });
    expect((screen.getByLabelText("API secret provider") as HTMLSelectElement).value).toBe("env");
    fireEvent.change(screen.getByLabelText("Active graph source"), {
      target: { value: "blade-draft-2" },
    });
    expect((screen.getByLabelText("API secret provider") as HTMLSelectElement).value).toBe(
      "bitwarden",
    );
    // Exercise dns_record record_type/target_ip and http_upstream checkboxes
    fireEvent.change(screen.getByLabelText("Edge kind"), { target: { value: "dns_record" } });
    fireEvent.change(screen.getByLabelText("DNS record type"), { target: { value: "AAAA" } });
    fireEvent.change(screen.getByLabelText("DNS target IP"), { target: { value: "fd00::10" } });
    fireEvent.change(screen.getByLabelText("New edge ID"), { target: { value: "dns-v6" } });
    fireEvent.click(screen.getByRole("button", { name: "Add edge to draft" }));
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toContain("Added edge dns-v6"),
    );
    fireEvent.change(screen.getByLabelText("Edge kind"), { target: { value: "http_upstream" } });
    fireEvent.click(screen.getByLabelText("Auth"));
    fireEvent.click(screen.getByLabelText("WebSocket"));
    fireEvent.click(screen.getByLabelText("TLS"));
    fireEvent.change(screen.getByLabelText("New edge ID"), { target: { value: "http-flags" } });
    fireEvent.click(screen.getByRole("button", { name: "Add edge to draft" }));
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toContain("Added edge http-flags"),
    );
    expect(addedEdges.length).toBe(2);
    // When selected draft disappears (e.g. applied/deleted), graph selector resets to committed
    rerender(
      <NodeCanvasView
        nodes={twoBlades as never}
        edges={[]}
        drafts={[]}
        drivers={[bladeDriver] as never}
      />,
    );
    expect((screen.getByLabelText("Active graph source") as HTMLSelectElement).value).toBe(
      "committed",
    );
    cleanup();

    // 3. App immediately merges returned Draft on save so NodeCanvas inputs never snap back before WS flush
    let currentNodes = structuredClone(SAMPLE_NODES);
    globalThis.fetch = mock(async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      if (url.includes("/actions/upsert-node") && init?.body) {
        const payload = JSON.parse(String(init.body)) as {
          draft_id: string;
          node: (typeof SAMPLE_NODES)[number];
        };
        currentNodes = currentNodes.map((n) => (n.id === payload.node.id ? payload.node : n));
        return new Response(
          JSON.stringify({
            draft_id: payload.draft_id,
            title: "Demo Draft",
            base_revision: 1,
            source: "ui",
            created_at: 1,
            graph: {
              schema_version: 1,
              revision: 1,
              racks: [],
              nodes: currentNodes,
              edges: SAMPLE_EDGES,
            },
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({}), { status: 200 });
    }) as unknown as typeof fetch;
    render(
      <App
        initialStates={SAMPLE_STATES}
        initialDescriptors={SAMPLE_DESCRIPTORS}
        initialConfigs={{ dashboard: { show_planned_cards: true } }}
        disableLiveFetch
      />,
    );
    fireEvent.click(screen.getByLabelText("Toggle operator sidebar"));
    fireEvent.click(screen.getByRole("button", { name: "Node Canvas" }));
    fireEvent.change(screen.getByLabelText("Active graph source"), {
      target: { value: "demo-draft" },
    });
    const ipInput = screen.getByLabelText("Management IP") as HTMLInputElement;
    fireEvent.change(ipInput, { target: { value: "192.168.2.25" } });
    fireEvent.click(screen.getByRole("button", { name: "Save node to draft" }));
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toContain("Updated brain-1"),
    );
    expect((screen.getByLabelText("Management IP") as HTMLInputElement).value).toBe("192.168.2.25");
    cleanup();

    // 4. PlanView refuses stale lastPlan when draft topology_hash mismatches (e.g. external edit + reload)
    const oldPlan = SAMPLE_STATES.planner?.state.last_plan;
    const baseDraft = (
      (SAMPLE_STATES.topology?.state.drafts ?? []) as Array<Record<string, unknown>>
    )[0];
    const reusedDraft = {
      ...baseDraft,
      base_revision: 2,
      created_at: 500,
    };
    render(
      <PlanView
        drafts={[reusedDraft] as never}
        committedRevision={2}
        lastPlan={oldPlan as never}
        onSimulate={async () => oldPlan as never}
      />,
    );
    expect(screen.queryByRole("button", { name: "Apply Plan" })).toBeNull();
    cleanup();

    const editedSameRevDraft = {
      ...baseDraft,
      topology_hash: "f".repeat(64),
    };
    render(
      <PlanView
        drafts={[editedSameRevDraft] as never}
        committedRevision={1}
        lastPlan={oldPlan as never}
        onSimulate={async () => oldPlan as never}
      />,
    );
    expect(screen.queryByRole("button", { name: "Apply Plan" })).toBeNull();
    cleanup();

    // PlanView renders clear empty-diff message when phases=[] and SchemaForm renders (s) for widget="duration"
    const emptyDiffPlan = { ...(oldPlan as Record<string, unknown>), phases: [] };
    render(
      <div>
        <PlanView
          drafts={[baseDraft] as never}
          committedRevision={1}
          lastPlan={emptyDiffPlan as never}
          onSimulate={async () => emptyDiffPlan as never}
        />
        <SchemaForm
          schema={{
            type: "object",
            properties: {
              approval_ttl_s: {
                type: "integer",
                "x-ui": { widget: "duration" },
              },
            },
          }}
          value={{ approval_ttl_s: 900 }}
          onChange={() => {}}
        />
      </div>,
    );
    expect(screen.getByText(/No changes relative to committed revision/)).toBeTruthy();
    expect(screen.getByText("(s)")).toBeTruthy();
    cleanup();

    // 5. Optimistic draft save + subsequent live WS RFC 6902 patch NEVER duplicates drafts or corrupts nodes
    let wsLive: {
      onopen: (() => void) | null;
      onmessage: ((event: { data: string }) => void) | null;
    } | null = null;
    class LivePatchWs {
      static readonly OPEN = 1;
      readyState = 1;
      onopen: (() => void) | null = null;
      onmessage: ((event: { data: string }) => void) | null = null;
      onclose: (() => void) | null = null;
      constructor() {
        wsLive = this;
      }
      send() {}
      close() {
        this.readyState = 3;
      }
    }
    globalThis.WebSocket = LivePatchWs as unknown as typeof WebSocket;
    const createdDraftObj = {
      draft_id: "ws-fresh-draft",
      title: "WS Fresh",
      base_revision: 1,
      source: "ui",
      created_at: 200,
      topology_hash: "1".repeat(64),
      graph: {
        schema_version: 1,
        revision: 1,
        racks: [],
        nodes: SAMPLE_NODES,
        edges: SAMPLE_EDGES,
      },
    };
    globalThis.fetch = mock(async (input: string | URL | Request) => {
      const url = String(input);
      if (url.endsWith("/api/services")) {
        return new Response(JSON.stringify(SAMPLE_DESCRIPTORS), { status: 200 });
      }
      if (url.includes("/config")) {
        return new Response(JSON.stringify({ show_planned_cards: true }), { status: 200 });
      }
      if (url.includes("/actions/create-draft")) {
        return new Response(JSON.stringify(createdDraftObj), { status: 200 });
      }
      return new Response(JSON.stringify({}), { status: 200 });
    }) as unknown as typeof fetch;

    const { unmount: unmountWs } = render(<App />);
    await waitFor(() => expect(wsLive).not.toBeNull());
    act(() => {
      wsLive?.onopen?.();
      wsLive?.onmessage?.({
        data: JSON.stringify({
          kind: "hello",
          states: [
            { service: "dashboard", rev: 1, state: SAMPLE_STATES.dashboard?.state ?? {} },
            {
              service: "topology",
              rev: 1,
              state: {
                committed: ((SAMPLE_STATES.topology?.state ?? {}) as Record<string, unknown>)
                  .committed,
                drafts: [],
              },
            },
            { service: "planner", rev: 1, state: { applied_count: 0, last_plan: null } },
          ],
        }),
      });
    });
    fireEvent.click(screen.getByLabelText("Toggle operator sidebar"));
    fireEvent.click(screen.getByRole("button", { name: "Plan & Apply" }));
    fireEvent.change(screen.getByPlaceholderText("add-caddy-route"), {
      target: { value: "ws-fresh-draft" },
    });
    fireEvent.change(screen.getByPlaceholderText("Describe the change..."), {
      target: { value: "WS Fresh" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create Draft" }));
    await waitFor(() => expect(screen.getByText("Staged Drafts (1)")).toBeTruthy());
    // Now deliver the delayed server RFC 6902 rev 2 patch adding the same draft — MUST stay 1, never 2!
    act(() => {
      wsLive?.onmessage?.({
        data: JSON.stringify({
          kind: "state",
          patch: {
            service: "topology",
            rev: 2,
            ops: [{ op: "add", path: "/drafts/0", value: createdDraftObj }],
          },
        }),
      });
    });
    expect(screen.getByText("Staged Drafts (1)")).toBeTruthy();
    expect(screen.getAllByText(/ws-fresh-draft/).length).toBe(1);
    unmountWs();
    cleanup();

    // 6. ProfilesView resolves keyed provenance paths with dots (e.g. hardware.nics[eth0.10].speed_mbps)
    render(
      <ProfilesView
        profiles={SAMPLE_STATES.profiles?.state.profiles as never}
        mixins={SAMPLE_STATES.profiles?.state.mixins as never}
        nodes={SAMPLE_NODES as never}
        onResolveProfile={async () => ({
          profile_id: "ubuntu-server-base",
          node_kind: "linux_host",
          chain: ["ubuntu-server-base"],
          applied_mixins: [],
          values: { hardware: { nics: [{ id: "eth0.10", speed_mbps: 2500 }] } },
          provenance: [
            {
              path: "hardware.nics[eth0.10].speed_mbps",
              layer_kind: "mixin",
              source_id: "mixin-10gbe-nic",
            },
          ],
        })}
        onPreviewUsb={async () => ({
          node_id: "brain-1",
          target_os: "ubuntu",
          profile_id: "ubuntu-server-base",
          enrollment_token_id: "preview",
          files: {},
          sha256sums: {},
        })}
      />,
    );
    const [inspectBtn] = screen.getAllByRole("button", { name: "Inspect provenance" });
    expect(inspectBtn).toBeDefined();
    if (inspectBtn) fireEvent.click(inspectBtn);
    await waitFor(() => expect(screen.getByText("2500")).toBeTruthy());
  });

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
    await waitFor(() => expect(screen.queryByText("Draft ghost-draft")).toBeNull(), {
      timeout: 1500,
    });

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

  test("App deduplicates mount metadata fetches, ProfilesView picks nodes per profile with distinct tones, and decommissioned badges use neutral tone", async () => {
    // 1. Metadata fetch deduplication when WS onopen races initial mount fetch
    let servicesFetchCount = 0;
    let resolveServices: ((resp: Response) => void) | null = null;
    let wsDedup: {
      readyState: number;
      onopen: (() => void) | null;
      onmessage: ((ev: { data: string }) => void) | null;
      onclose: (() => void) | null;
      send: (data: string) => void;
      close: () => void;
    } | null = null;
    globalThis.WebSocket = class FakeWsDedup {
      static readonly OPEN = 1;
      readyState = 1;
      onopen: (() => void) | null = null;
      onmessage: ((ev: { data: string }) => void) | null = null;
      onclose: (() => void) | null = null;
      send = () => {};
      close = () => {};
      constructor(_url: string) {
        wsDedup = this;
      }
    } as unknown as typeof WebSocket;
    globalThis.fetch = (async (input: string | URL) => {
      const url = String(input);
      if (url.endsWith("/api/services")) {
        servicesFetchCount += 1;
        return await new Promise<Response>((resolve) => {
          resolveServices = resolve;
        });
      }
      return new Response(JSON.stringify({}), { status: 200 });
    }) as unknown as typeof fetch;

    render(<App />);
    await waitFor(() => expect(wsDedup).not.toBeNull());
    act(() => {
      wsDedup?.onopen?.();
    });
    expect(servicesFetchCount).toBe(1);
    await act(async () => {
      resolveServices?.(new Response(JSON.stringify(SAMPLE_DESCRIPTORS), { status: 200 }));
      await Bun.sleep(10);
    });
    cleanup();

    // 2. ProfilesView selects among multiple nodes sharing one profile and renders distinct provenance tones
    const resolvedCalls: Array<{ profileId: string; nodeId: string | null }> = [];
    const twoBlades: FleetNode[] = [
      {
        id: "truenas-r1-c1",
        label: "Blade R1-C1",
        lifecycle: "live",
        control_plane_role: "workload",
        profile_id: "blade-truenas-scale",
        mixins: ["mixin-quiet-fans"],
        overrides: {},
        params: { row: 1, col: 1 },
        rack_placement: null,
        canvas_pos: { x: 0, y: 0 },
        tags: [],
        config: {
          kind: "truenas_blade",
          hostname: "truenas-r1-c1",
          custom_hostname: false,
          management_ip: "192.168.2.4",
          api_url: "https://192.168.2.4",
          bmc_node_id: null,
          zfs_pools: ["tank"],
          api_secret: null,
        },
      },
      {
        id: "truenas-r1-c2",
        label: "Blade R1-C2",
        lifecycle: "planned",
        control_plane_role: "workload",
        profile_id: "blade-truenas-scale",
        mixins: ["mixin-quiet-fans"],
        overrides: {},
        params: { row: 1, col: 2 },
        rack_placement: null,
        canvas_pos: { x: 0, y: 0 },
        tags: [],
        config: {
          kind: "truenas_blade",
          hostname: "truenas-r1-c2",
          custom_hostname: false,
          management_ip: "192.168.2.6",
          api_url: "https://192.168.2.6",
          bmc_node_id: null,
          zfs_pools: ["tank"],
          api_secret: null,
        },
      },
    ];
    render(
      <ProfilesView
        profiles={[
          {
            id: "blade-truenas-scale",
            title: "TrueNAS SCALE Blade",
            node_kind: "truenas_blade",
            extends: null,
            description: "Blade profile",
            values: { zfs_pools: ["tank"] },
          },
        ]}
        mixins={[]}
        nodes={twoBlades}
        onResolveProfile={async (profileId, node) => {
          resolvedCalls.push({ profileId, nodeId: node?.id ?? null });
          return {
            profile_id: profileId,
            node_kind: "truenas_blade",
            chain: [profileId],
            applied_mixins: ["mixin-quiet-fans"],
            values: {
              custom_hostname: false,
              hostname: node?.id ?? "truenas-r1-c1",
              zfs_pools: ["tank"],
              hardware: { fan_policy: "quiet" },
            },
            provenance: [
              { path: "custom_hostname", layer_kind: "default", source_id: "schema" },
              { path: "hostname", layer_kind: "profile", source_id: "blade-truenas-scale" },
              { path: "hardware.fan_policy", layer_kind: "mixin", source_id: "mixin-quiet-fans" },
              { path: "zfs_pools", layer_kind: "override", source_id: node?.id ?? "truenas-r1-c1" },
            ],
          };
        }}
      />,
    );
    const nodeSelect = screen.getByLabelText("Node for blade-truenas-scale provenance");
    fireEvent.change(nodeSelect, { target: { value: "truenas-r1-c2" } });
    fireEvent.click(screen.getByRole("button", { name: "Inspect provenance" }));
    await waitFor(() => expect(resolvedCalls[0]?.nodeId).toBe("truenas-r1-c2"));
    expect(screen.getByText(/\(truenas-r1-c2\)/)).toBeTruthy();
    expect(screen.getByText("default:schema").parentElement?.className).toContain(
      "--fleet-neutral",
    );
    expect(screen.getByText("profile:blade-truenas-scale").parentElement?.className).toContain(
      "--fleet-info",
    );
    expect(screen.getByText("mixin:mixin-quiet-fans").parentElement?.className).toContain(
      "--fleet-good",
    );
    expect(screen.getByText("override:truenas-r1-c2").parentElement?.className).toContain(
      "--fleet-warn",
    );
    cleanup();

    // 3. Decommissioned U-unit and canvas inspector badges use neutral tone
    render(
      <RackMapView
        snapshot={{
          racks: [
            {
              rack: {
                id: "rack-main",
                name: "Home Rack 1",
                total_u: 12,
                chassis_id: null,
                blade_rows: 0,
                blade_cols: 0,
              },
              u_units: [
                {
                  node_id: "old-host",
                  label: "Old Host",
                  kind: "linux_host",
                  u_start: 2,
                  u_height: 1,
                  lifecycle: "decommissioned",
                  management_ip: "192.168.2.99",
                },
              ],
              blade_cells: [],
              switch_ports: [],
            },
          ],
          off_rack_nodes: [],
        }}
      />,
    );
    expect(
      screen
        .getAllByText("decommissioned")
        .some((el) => el.parentElement?.className.includes("--fleet-neutral")),
    ).toBe(true);
    cleanup();

    const firstBlade = twoBlades[0];
    expect(firstBlade).toBeDefined();
    if (!firstBlade) return;
    render(
      <NodeCanvasView
        nodes={[{ ...firstBlade, id: "retired-blade", lifecycle: "decommissioned" }]}
        edges={[]}
        drafts={[]}
        drivers={[]}
      />,
    );
    expect(
      screen
        .getAllByText("decommissioned")
        .some((el) => el.parentElement?.className.includes("--fleet-neutral")),
    ).toBe(true);
  });

  test("AuditView renders live audit rows, NodeCanvasView zooms with descriptive edge labels and advanced edge options, RackMapView disambiguates ports with h2 off-rack heading, and SchemaForm warns on invalid numeric array items", async () => {
    // 1. AuditView empty and populated states
    render(<AuditView entries={[]} />);
    expect(screen.getByText(/No audit events recorded yet/i)).toBeTruthy();
    cleanup();

    render(
      <AuditView
        entries={[
          {
            id: 1,
            ts: 1732300000,
            actor: "operator",
            channel: "ui",
            tier: "full_operator",
            action: "planner.apply",
            summary: "Applied rev 2",
            outcome: "ok",
          },
          {
            id: 2,
            ts: 1732300010,
            actor: "agent-1",
            channel: "mcp",
            tier: "plan_only",
            action: "planner.apply",
            summary: "Denied apply",
            outcome: "denied:403",
          },
        ]}
      />,
    );
    expect(screen.getByText("Applied rev 2")).toBeTruthy();
    expect(screen.getByText("ok").parentElement?.className).toContain("--fleet-good");
    expect(screen.getByText("denied:403").parentElement?.className).toContain("--fleet-bad");
    cleanup();

    // 2. RackMapView uses h2 for Off-Rack Nodes and disambiguates truenas-r1-c1 vs truenas-r1-c1-ipmi
    render(
      <RackMapView
        snapshot={{
          racks: [
            {
              rack: {
                id: "rack-main",
                name: "Home Rack 1",
                total_u: 12,
                chassis_id: null,
                blade_rows: 0,
                blade_cols: 0,
              },
              u_units: [],
              blade_cells: [],
              switch_ports: [
                {
                  switch_id: "unifi-sw-1",
                  port: 4,
                  vlan_id: 1,
                  trunk_vlans: [],
                  poe: false,
                  speed_mbps: 1000,
                  target_node_id: "truenas-r1-c1",
                  target_label: "Blade R1-C1",
                },
                {
                  switch_id: "unifi-sw-1",
                  port: 5,
                  vlan_id: 1,
                  trunk_vlans: [],
                  poe: false,
                  speed_mbps: 1000,
                  target_node_id: "truenas-r1-c1-ipmi",
                  target_label: "Blade R1-C1 IPMI",
                },
              ],
            },
          ],
          off_rack_nodes: ["workstation-1"],
        }}
      />,
    );
    expect(screen.getByRole("heading", { level: 2, name: "Off-Rack Nodes" })).toBeTruthy();
    expect(screen.getByText("r1-c1")).toBeTruthy();
    expect(screen.getByText("r1-c1-ipmi")).toBeTruthy();
    cleanup();

    // 3. SchemaForm numeric ArrayFieldControl preserves inline warning inside a real controlled parent
    render(<ControlledVlanForm />);
    const vlanInput = screen.getByLabelText("VLANs") as HTMLInputElement;
    fireEvent.change(vlanInput, { target: { value: "1, abc, 20" } });
    fireEvent.blur(vlanInput);
    expect(screen.getByTestId("controlled-vlans").textContent).toBe("[1,20]");
    expect(vlanInput.value).toBe("1, 20");
    expect(screen.getByRole("status").textContent).toContain("abc");
    // All-invalid replacement also preserves inline warning
    fireEvent.change(vlanInput, { target: { value: "notanumber" } });
    fireEvent.blur(vlanInput);
    expect(screen.getByTestId("controlled-vlans").textContent).toBe("[]");
    expect(screen.getByRole("status").textContent).toContain("notanumber");
    // Empty -> valid + bad also preserves inline warning
    fireEvent.change(vlanInput, { target: { value: "10, bad" } });
    fireEvent.keyDown(vlanInput, { key: "Enter" });
    expect(screen.getByTestId("controlled-vlans").textContent).toBe("[10]");
    expect(screen.getByRole("status").textContent).toContain("bad");
    cleanup();

    // 4. NodeCanvasView zoom presets, descriptive edge labels, and advanced edge options
    let savedEdge: unknown = null;
    const swNode: FleetNode = {
      id: "unifi-sw-1",
      label: "UniFi Switch",
      lifecycle: "live",
      control_plane_role: "critical_path",
      profile_id: null,
      mixins: [],
      overrides: {},
      params: {},
      rack_placement: null,
      canvas_pos: { x: 40, y: 40 },
      tags: [],
      config: {
        kind: "unifi_switch",
        management_ip: "192.168.2.20",
        controller_url: "https://192.168.2.2:8443",
        site: "default",
        port_count: 24,
        vlans: [1, 10, 20],
        api_secret: null,
      },
    };
    const hostNode: FleetNode = {
      id: "brain-1",
      label: "Brain (.2)",
      lifecycle: "live",
      control_plane_role: "hub",
      profile_id: null,
      mixins: [],
      overrides: {},
      params: {},
      rack_placement: null,
      canvas_pos: { x: 440, y: 40 },
      tags: [],
      config: {
        kind: "linux_host",
        hostname: "brain-1",
        host_node_id: null,
        os_family: "ubuntu",
        management_ip: "192.168.2.2",
        ssh_user: "operator",
        ssh_port: 22,
        arcus_profile: "server-brain",
        keep_lightweight: true,
      },
    };
    render(
      <NodeCanvasView
        nodes={[swNode, hostNode]}
        edges={[
          {
            id: "eth-p2",
            source_node: "unifi-sw-1",
            source_socket: "ports",
            target_node: "brain-1",
            target_socket: "nic",
            data: {
              kind: "ethernet",
              switch_port: 2,
              vlan_id: 10,
              trunk_vlans: [],
              poe: false,
              speed_mbps: 1000,
            },
          },
        ]}
        drafts={[
          {
            draft_id: "adv-edge-draft",
            title: "Edge options",
            base_revision: 1,
            source: "ui",
            created_at: 1,
            topology_hash: "a".repeat(64),
            graph: {
              schema_version: 1,
              revision: 1,
              racks: [],
              nodes: [swNode, hostNode],
              edges: [],
            },
          },
        ]}
        drivers={[]}
        onSaveEdgeToDraft={async (_draftId, edge) => {
          savedEdge = edge;
        }}
      />,
    );
    expect(screen.getByText("P2 · V10")).toBeTruthy();
    const fitBtn = screen.getByRole("button", { name: "Fit" });
    fireEvent.click(fitBtn);
    expect(fitBtn.getAttribute("aria-pressed")).toBe("true");
    fireEvent.change(screen.getByLabelText("Active graph source"), {
      target: { value: "adv-edge-draft" },
    });
    fireEvent.change(screen.getByLabelText("New edge ID"), { target: { value: "eth-trunk" } });
    fireEvent.change(screen.getByLabelText("Edge kind"), { target: { value: "ethernet" } });
    fireEvent.change(screen.getByLabelText("Ethernet trunk VLANs"), {
      target: { value: "10, 20" },
    });
    fireEvent.change(screen.getByLabelText("Ethernet speed Mbps"), { target: { value: "10000" } });
    fireEvent.click(screen.getByLabelText("PoE"));
    fireEvent.click(screen.getByRole("button", { name: "Add edge to draft" }));
    await waitFor(() => expect(savedEdge).not.toBeNull());
    expect(savedEdge).toMatchObject({
      id: "eth-trunk",
      data: { kind: "ethernet", trunk_vlans: [10, 20], poe: true, speed_mbps: 10000 },
    });
  });
});
