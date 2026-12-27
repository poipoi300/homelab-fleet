import { afterEach, describe, expect, mock, test } from "bun:test";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { App } from "@/App";
import type { FleetNode, MetricsQueryResult } from "@/api/client";
import { isLoopbackHostname, reachableFromViewer } from "@/api/client";
import { buildAllowedDevOrigins, isAllowedDevOrigin, isLoopbackHost } from "@/api/devOrigin";
import { SchemaForm } from "@/schema/SchemaForm";
import { SchemaView } from "@/schema/SchemaView";
import type { JsonSchema } from "@/schema/schema";
import { AuditView } from "@/views/AuditView";
import { DashboardView } from "@/views/DashboardView";
import { computeDomain, formatMetricValue, formatSpecDate, MetricsView } from "@/views/MetricsView";
import { clearStaleDnsTarget, NodeCanvasView, syncProfileBackedNode } from "@/views/NodeCanvasView";
import { lineDiff, PlanView } from "@/views/PlanView";
import { ProfilesView } from "@/views/ProfilesView";
import { RackMapView } from "@/views/RackMapView";
import { SettingsView } from "@/views/SettingsView";

import {
  ControlledVlanForm,
  ORIGINAL_FETCH,
  ORIGINAL_WS,
  SAMPLE_DESCRIPTORS,
  SAMPLE_EDGES,
  SAMPLE_NODES,
  SAMPLE_STATES,
} from "./fixtures";

afterEach(() => {
  cleanup();
  globalThis.fetch = ORIGINAL_FETCH;
  globalThis.WebSocket = ORIGINAL_WS;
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
    // Exercise schema-driven ethernet (port + VLAN), http_upstream, auth_policy (bypass), wireguard_peer, hosts_workload, removal
    fireEvent.change(screen.getByLabelText("Edge kind"), { target: { value: "ethernet" } });
    fireEvent.change(screen.getByLabelText("Switch port"), { target: { value: "14" } });
    fireEvent.change(screen.getByLabelText("VLAN ID"), { target: { value: "20" } });
    fireEvent.change(screen.getByLabelText("New edge ID"), { target: { value: "eth-extra" } });
    fireEvent.click(screen.getByRole("button", { name: "Add edge to draft" }));
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toContain("Added edge eth-extra"),
    );
    fireEvent.change(screen.getByLabelText("Edge kind"), { target: { value: "http_upstream" } });
    fireEvent.change(screen.getByLabelText("Hostname"), {
      target: { value: "demo.home.arpa" },
    });
    fireEvent.change(screen.getByLabelText("Upstream port"), { target: { value: "8080" } });
    fireEvent.change(screen.getByLabelText("New edge ID"), { target: { value: "http-extra" } });
    fireEvent.click(screen.getByRole("button", { name: "Add edge to draft" }));
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toContain("Added edge http-extra"),
    );
    fireEvent.change(screen.getByLabelText("Edge kind"), { target: { value: "auth_policy" } });
    fireEvent.change(screen.getByLabelText("Policy"), { target: { value: "bypass" } });
    fireEvent.change(screen.getByLabelText("Justification"), {
      target: { value: "Native client auth" },
    });
    fireEvent.change(screen.getByLabelText("New edge ID"), { target: { value: "auth-extra" } });
    fireEvent.click(screen.getByRole("button", { name: "Add edge to draft" }));
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toContain("Added edge auth-extra"),
    );
    fireEvent.change(screen.getByLabelText("Edge kind"), { target: { value: "wireguard_peer" } });
    const wgInput = screen.getByLabelText("Allowed IPs");
    fireEvent.change(wgInput, { target: { value: "10.8.0.20/32" } });
    fireEvent.blur(wgInput);
    fireEvent.change(screen.getByLabelText("New edge ID"), { target: { value: "wg-extra" } });
    fireEvent.click(screen.getByRole("button", { name: "Add edge to draft" }));
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toContain("Added edge wg-extra"),
    );
    fireEvent.change(screen.getByLabelText("Edge kind"), { target: { value: "hosts_workload" } });
    fireEvent.change(screen.getByLabelText("Isolation"), { target: { value: "vm" } });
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
            run_id: null,
            status: "completed",
            dead_man_deadline: null,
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
          run_id: null,
          status: "completed",
          dead_man_deadline: null,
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

  test.each([
    ["monitoring_rolled_back", "Monitoring failed and was rolled back; see run run-abc123."],
    ["failed", "Monitoring failed and its rollback FAILED; see run run-abc123."],
  ] as const)(
    "PlanView reports a %s monitoring rollback after an otherwise applied plan",
    async (status, banner) => {
      const demoPlan = SAMPLE_STATES.planner?.state.last_plan as
        | { plan_id: string; topology_hash: string }
        | undefined;
      const drafts = (SAMPLE_STATES.topology?.state.drafts ?? []) as unknown[];
      render(
        <PlanView
          drafts={drafts.slice(0, 1) as never}
          lastPlan={demoPlan as never}
          onSimulate={async () => demoPlan as never}
          onMintApproval={async () => ({
            approval_token: "apr_monitoring1234567890",
            plan_id: demoPlan?.plan_id ?? "",
            topology_hash: demoPlan?.topology_hash ?? "",
            issued_by: "operator",
            expires_at: 9999999999,
          })}
          onApply={async () => ({
            plan_id: "plan-demo",
            new_revision: 2,
            executed_steps: 3,
            highest_risk: "high",
            execution_mode: "live_driver_apply",
            run_id: "run-abc123",
            status,
            dead_man_deadline: null,
          })}
        />,
      );
      fireEvent.click(screen.getByRole("button", { name: "Run fleet plan" }));
      await waitFor(() => expect(screen.getByRole("button", { name: "Apply Plan" })).toBeTruthy());
      fireEvent.click(screen.getByRole("button", { name: "Mint Approval Token" }));
      const applyBtn = screen.getByRole("button", { name: "Apply Plan" }) as HTMLButtonElement;
      await waitFor(() => expect(applyBtn.disabled).toBe(false));
      fireEvent.click(applyBtn);
      await waitFor(() => expect(screen.getByRole("status").textContent).toContain(banner));
      cleanup();
    },
  );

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
    // Exercise schema-driven dns_record record_type/target_ip and http_upstream checkboxes
    fireEvent.change(screen.getByLabelText("Edge kind"), { target: { value: "dns_record" } });
    fireEvent.change(screen.getByLabelText("Record type"), { target: { value: "AAAA" } });
    fireEvent.change(screen.getByLabelText("Target IP"), { target: { value: "fd00::10" } });
    fireEvent.change(screen.getByLabelText("New edge ID"), { target: { value: "dns-v6" } });
    fireEvent.click(screen.getByRole("button", { name: "Add edge to draft" }));
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toContain("Added edge dns-v6"),
    );
    fireEvent.change(screen.getByLabelText("Edge kind"), { target: { value: "http_upstream" } });
    fireEvent.click(screen.getByLabelText("Auth required"));
    fireEvent.click(screen.getByLabelText("Websocket"));
    fireEvent.click(screen.getByLabelText("TLS upstream"));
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
    expect(await screen.findByText(/\(truenas-r1-c2\)/)).toBeTruthy();
    expect(resolvedCalls[0]?.nodeId).toBe("truenas-r1-c2");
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
                  speed_mbps: 10000,
                  target_node_id: "truenas-r1-c1",
                  target_label: "Blade R1-C1",
                  shared_bmc_id: "truenas-r1-c1-ipmi",
                  shared_bmc_label: "Blade R1-C1 IPMI",
                  shared_bmc_ip: "192.168.2.5",
                  shared_bmc_mode: "shared_ncsi",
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
                  shared_bmc_id: null,
                  shared_bmc_label: null,
                  shared_bmc_ip: null,
                  shared_bmc_mode: null,
                },
                {
                  switch_id: "unifi-sw-1",
                  port: 6,
                  vlan_id: 1,
                  trunk_vlans: [],
                  poe: false,
                  speed_mbps: 10000,
                  target_node_id: "truenas-r1-c2",
                  target_label: "Blade R1-C2",
                  shared_bmc_id: "truenas-r1-c2-ipmi",
                  shared_bmc_label: "Blade R1-C2 IPMI",
                  shared_bmc_ip: "192.168.2.7",
                  shared_bmc_mode: "failover",
                },
              ],
            },
          ],
          off_rack_nodes: ["workstation-1"],
        }}
      />,
    );
    expect(screen.getByRole("heading", { level: 2, name: "Off-Rack Nodes" })).toBeTruthy();
    expect(screen.getByText("r1c1")).toBeTruthy();
    expect(screen.getByText("+ BMC (shared)")).toBeTruthy();
    expect(
      screen.getByRole("listitem", {
        name: /Port 4: Blade R1-C1 \+ BMC 192\.168\.2\.5 \(shared NC-SI\)/,
      }),
    ).toBeTruthy();
    expect(screen.getByText("+ BMC (failover)")).toBeTruthy();
    expect(
      screen.getByRole("listitem", {
        name: /Port 6: Blade R1-C2 \+ BMC 192\.168\.2\.7 \(failover NC-SI\)/,
      }),
    ).toBeTruthy();
    expect(screen.getByText("r1c1-bmc")).toBeTruthy();
    cleanup();

    // 3. SchemaForm numeric ArrayFieldControl preserves inline warning inside a real controlled parent
    render(<ControlledVlanForm />);
    const vlanInput = screen.getByLabelText("VLANs") as HTMLInputElement;
    fireEvent.change(vlanInput, { target: { value: "1, abc, 20" } });
    fireEvent.blur(vlanInput);
    expect(screen.getByTestId("controlled-vlans").textContent).toBe("[1,20]");
    expect(vlanInput.value).toBe("1, 20");
    expect(screen.getByRole("status").textContent).toContain("abc");
    // Blurring again when draft === serialized preserves the warning without layout shift
    fireEvent.blur(vlanInput);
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
        controller_flavor: "none",
        standalone_auth_mode: "api_key",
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
        node_exporter: false,
        node_exporter_port: 9100,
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
    fireEvent.click(screen.getByRole("button", { name: /Show advanced/ }));
    const trunkInput = screen.getByLabelText("Trunk VLANs");
    fireEvent.change(trunkInput, { target: { value: "10, 20" } });
    fireEvent.blur(trunkInput);
    fireEvent.change(screen.getByLabelText(/Speed/i), { target: { value: "10000" } });
    fireEvent.click(screen.getByLabelText("PoE"));
    fireEvent.click(screen.getByRole("button", { name: "Add edge to draft" }));
    await waitFor(() => expect(savedEdge).not.toBeNull());
    expect(savedEdge).toMatchObject({
      id: "eth-trunk",
      data: { kind: "ethernet", trunk_vlans: [10, 20], poe: true, speed_mbps: 10000 },
    });
  });

  test("Phase 2 UI: canvas drag-and-drop, socket wiring, dead-man confirm/rollback, blade clone, USB mint/revoke/reset, and live fleet probe", async () => {
    // 1. NodeCanvasView drag-and-drop node repositioning + socket-to-socket click-to-wire + Escape cancel
    const savedNodes: FleetNode[] = [];
    const savedEdges: unknown[] = [];
    const wireDrivers = [
      {
        ...((
          SAMPLE_STATES.drivers?.state.drivers as Array<Record<string, unknown>> | undefined
        )?.[0] ?? {}),
      },
      {
        node_kind: "app_service",
        title: "App Service",
        description: "App",
        category: "apps",
        supports_observe: true,
        supports_apply: true,
        transport: "HTTP",
        sockets: [
          {
            id: "hosted-on",
            label: "Hosted On",
            kind: "hosts_workload",
            direction: "in",
            layer: "apps",
            multi: false,
          },
        ],
        config_schema: { type: "object", properties: {} },
      },
    ];
    render(
      <NodeCanvasView
        nodes={SAMPLE_NODES as never}
        edges={[]}
        drafts={SAMPLE_STATES.topology?.state.drafts as never}
        drivers={wireDrivers as never}
        onSaveNodeToDraft={async (_draftId, node) => {
          savedNodes.push(node);
        }}
        onSaveEdgeToDraft={async (_draftId, edge) => {
          savedEdges.push(edge);
        }}
      />,
    );
    fireEvent.change(screen.getByLabelText("Active graph source"), {
      target: { value: "demo-draft" },
    });
    // Drag brain-1 by (+75, +45) at 75% scale -> snaps to 20px grid, stays at dropped coords while saving (R5), and doesn't swallow clicks on another node
    let resolveDragSave: (() => void) | null = null;
    const deferredSavedNodes: FleetNode[] = [];
    const brainCard = document.querySelector("[data-node-id='brain-1']") as HTMLElement;
    expect(brainCard).toBeTruthy();
    fireEvent.pointerDown(brainCard, { button: 0, clientX: 100, clientY: 100 });
    fireEvent.pointerMove(window, { clientX: 175, clientY: 145 });
    fireEvent.pointerUp(window);
    await waitFor(() => expect(savedNodes.length).toBe(1));
    expect(savedNodes[0]?.canvas_pos).toEqual({ x: 140, y: 100 });
    // Dropping brain-1 must NOT swallow a click selecting sillytavern-app
    fireEvent.click(screen.getByText("SillyTavern"));
    expect(screen.getByRole("heading", { name: "SillyTavern" })).toBeTruthy();

    // Start wire from brain-1.workloads, cancel with Escape, then wire to sillytavern-app.hosted-on
    fireEvent.click(screen.getByLabelText("Start wire from workloads on brain-1"));
    expect(screen.getByText(/Wiring/)).toBeTruthy();
    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("button", { name: "Cancel wire" })).toBeNull();

    fireEvent.click(screen.getByLabelText("Start wire from workloads on brain-1"));
    fireEvent.click(screen.getByLabelText("Connect input hosted-on on sillytavern-app"));
    expect((screen.getByLabelText("New edge ID") as HTMLInputElement).value).toBe(
      "hosts-brain-1-sillytavern-app",
    );
    fireEvent.click(screen.getByRole("button", { name: "Add edge to draft" }));
    await waitFor(() => expect(savedEdges.length).toBe(1));
    expect(savedEdges[0]).toMatchObject({
      source_node: "brain-1",
      source_socket: "workloads",
      target_node: "sillytavern-app",
      target_socket: "hosted-on",
      data: { kind: "hosts_workload" },
    });
    cleanup();

    // R5 & R9 regression: deferred drag stays at dropped coords until save settles; wiring collision picks -2 suffix
    const sampleDrafts = (SAMPLE_STATES.topology?.state.drafts ?? []) as Array<
      Record<string, unknown> & { graph?: Record<string, unknown> }
    >;
    const baseDraft = sampleDrafts[0];
    const draftWithExistingWire = {
      ...(baseDraft ?? {}),
      graph: {
        ...(baseDraft?.graph ?? {}),
        edges: [
          {
            id: "hosts-brain-1-sillytavern-app",
            source_node: "brain-1",
            source_socket: "workloads",
            target_node: "sillytavern-app",
            target_socket: "hosted-on",
            data: { kind: "hosts_workload", isolation: "compose" },
          },
        ],
      },
    };
    render(
      <NodeCanvasView
        nodes={SAMPLE_NODES as never}
        edges={[]}
        drafts={[draftWithExistingWire] as never}
        drivers={wireDrivers as never}
        onSaveNodeToDraft={(_draftId, node) =>
          new Promise<void>((resolve) => {
            deferredSavedNodes.push(node);
            resolveDragSave = resolve;
          })
        }
        onSaveEdgeToDraft={async () => {}}
      />,
    );
    fireEvent.change(screen.getByLabelText("Active graph source"), {
      target: { value: "demo-draft" },
    });
    const brainCardDeferred = document.querySelector("[data-node-id='brain-1']") as HTMLElement;
    fireEvent.pointerDown(brainCardDeferred, { button: 0, clientX: 100, clientY: 100 });
    fireEvent.pointerMove(window, { clientX: 175, clientY: 145 });
    fireEvent.pointerUp(window);
    expect(deferredSavedNodes.length).toBe(1);
    expect(brainCardDeferred.style.left).toBe("140px");
    expect(brainCardDeferred.style.top).toBe("100px");
    await act(async () => {
      resolveDragSave?.();
    });
    // R9: wiring when hosts-brain-1-sillytavern-app already exists auto-generates -2 suffix
    fireEvent.click(screen.getByLabelText("Start wire from workloads on brain-1"));
    fireEvent.click(screen.getByLabelText("Connect input hosted-on on sillytavern-app"));
    expect((screen.getByLabelText("New edge ID") as HTMLInputElement).value).toBe(
      "hosts-brain-1-sillytavern-app-2",
    );
    cleanup();

    // 2. PlanView dead-man live execution run countdown, confirm, rollback, and recent runs
    const armedRun = {
      run_id: "run-deadman1",
      plan_id: "plan-demo",
      draft_id: "demo-draft",
      execution_mode: "live_driver_apply" as const,
      status: "awaiting_dead_man_confirm" as const,
      started_at: 1000,
      finished_at: null,
      dead_man_deadline: Date.now() / 1000 + 60,
      dead_man_confirmed_at: null,
      rollback_reason: null,
      step_results: [
        {
          step_id: "step-1",
          node_id: "pihole-1",
          status: "ok" as const,
          detail: "Reconciled DNS records",
          duration_ms: 42,
          changes: ["+A app.home.arpa"],
        },
      ],
    };
    const confirmedIds: string[] = [];
    const rolledBackIds: string[] = [];
    let resolveConfirm: (() => void) | null = null;
    render(
      <PlanView
        drafts={[]}
        lastPlan={null}
        activeRun={armedRun}
        recentRuns={[
          {
            ...armedRun,
            run_id: "run-prev1",
            status: "rolled_back",
            rollback_reason: "dead-man timer expired",
          },
        ]}
        onSimulate={async () => null}
        onConfirmRun={async (runId) => {
          confirmedIds.push(runId);
          await new Promise<void>((resolve) => {
            resolveConfirm = resolve;
          });
          return {
            plan_id: "plan-demo",
            new_revision: 3,
            executed_steps: 1,
            highest_risk: "control_plane_critical",
            execution_mode: "live_driver_apply" as const,
            run_id: runId,
            status: "completed",
            dead_man_deadline: null,
          };
        }}
        onRollbackRun={async (runId) => {
          rolledBackIds.push(runId);
          return { ...armedRun, status: "rolled_back", rollback_reason: "manual rollback" };
        }}
      />,
    );
    expect(screen.getByText(/auto-rollback in/)).toBeTruthy();
    expect(screen.getByText("Recent Live Execution Runs (1)")).toBeTruthy();
    const confirmBtn = screen.getByRole("button", {
      name: "Confirm Reachability & Commit",
    }) as HTMLButtonElement;
    const rollbackBtn = screen.getByRole("button", { name: "Rollback Now" }) as HTMLButtonElement;
    fireEvent.click(confirmBtn);
    // R10: Both confirm and rollback buttons disable while in flight to prevent race
    expect(confirmBtn.disabled).toBe(true);
    expect(rollbackBtn.disabled).toBe(true);
    await act(async () => {
      resolveConfirm?.();
    });
    await waitFor(() => expect(confirmedIds).toEqual(["run-deadman1"]));
    expect(screen.getByRole("status").textContent).toContain("revision 3");
    fireEvent.click(rollbackBtn);
    await waitFor(() => expect(rolledBackIds).toEqual(["run-deadman1"]));
    expect(screen.getByRole("status").textContent).toContain("Rolled back live run");
    cleanup();

    // 3. RackMapView blade clone + Plan shortcut, ProfilesView USB mint/revoke/reset, and DashboardView Probe fleet
    let openedPlan = false;
    render(
      <RackMapView
        snapshot={SAMPLE_STATES.rack?.state as never}
        onCloneBlade={async (source) => ({
          draft_id: "clone-blade-1",
          source_node_id: source,
          cloned_node_ids: ["truenas-r1-c2", "truenas-r2-c1"],
          topology_hash: "a".repeat(64),
        })}
        onOpenPlan={() => {
          openedPlan = true;
        }}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Clone live blade to planned bays" }));
    await waitFor(() => expect(screen.getByRole("status").textContent).toContain("clone-blade-1"));
    fireEvent.click(screen.getByRole("button", { name: "Review in Plan & Apply" }));
    expect(openedPlan).toBe(true);
    cleanup();

    const mintedCalls: string[] = [];
    const revokedTokens: string[] = [];
    const resetNodes: string[] = [];
    render(
      <ProfilesView
        profiles={SAMPLE_STATES.profiles?.state.profiles as never}
        mixins={SAMPLE_STATES.profiles?.state.mixins as never}
        nodes={SAMPLE_NODES as never}
        onPreviewUsb={async () => ({
          node_id: "brain-1",
          target_os: "ubuntu",
          profile_id: "ubuntu-server-base",
          enrollment_token_id: "preview-only-token",
          files: { "user-data": "#cloud-config" },
          sha256sums: { "user-data": "abc" },
        })}
        onBuildUsb={async (nodeId, _key, hubUrl, _cert, arcusVer, arcusSha) => {
          mintedCalls.push(`${nodeId}@${hubUrl}|${arcusVer ?? ""}|${arcusSha ?? ""}`);
          return {
            node_id: nodeId,
            target_os: "ubuntu",
            profile_id: "ubuntu-server-base",
            enrollment_token_id: "enr_live_12345",
            files: { "user-data": "#cloud-config", "enrollment.json": "{}" },
            sha256sums: { "user-data": "abc" },
          };
        }}
        onRevokeEnrollment={async (tokenId) => {
          revokedTokens.push(tokenId);
          return { ok: true, message: `Revoked ${tokenId}` };
        }}
        onResetEnrollment={async (nodeId) => {
          resetNodes.push(nodeId);
          return { ok: true, message: `Reset enrollment for ${nodeId}` };
        }}
      />,
    );
    fireEvent.change(screen.getByLabelText("USB arcus version"), { target: { value: "0.9.0" } });
    fireEvent.change(screen.getByLabelText("USB arcus SHA-256"), {
      target: { value: "c".repeat(64) },
    });
    fireEvent.click(screen.getByRole("button", { name: "Mint Live USB Bundle" }));
    await waitFor(() =>
      expect(mintedCalls).toEqual([`brain-1@http://192.168.2.2:8780|0.9.0|${"c".repeat(64)}`]),
    );
    expect(screen.getByRole("status").textContent).toContain("enr_live_12345");
    fireEvent.click(screen.getByRole("button", { name: "Revoke Token" }));
    await waitFor(() => expect(revokedTokens).toEqual(["enr_live_12345"]));
    fireEvent.click(screen.getByRole("button", { name: "Reset Enrollment (brain-1)" }));
    await waitFor(() => expect(resetNodes).toEqual(["brain-1"]));
    cleanup();

    // 4. App end-to-end Phase 2 callbacks: Probe fleet, RackMap clone-blade, Plan confirm/rollback, Profiles mint/revoke/reset
    const calledPaths: string[] = [];
    let buildUsbPayload: Record<string, unknown> | null = null;
    globalThis.fetch = mock(async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      calledPaths.push(url);
      if (url.includes("/inventory/actions/probe-fleet")) {
        return new Response(JSON.stringify({ node_observations: {} }), { status: 200 });
      }
      if (url.includes("/profiles/actions/clone-blade")) {
        return new Response(
          JSON.stringify({
            draft_id: "clone-app-1",
            source_node_id: "truenas-r1-c1",
            cloned_node_ids: ["truenas-r1-c2"],
            topology_hash: "a".repeat(64),
          }),
          { status: 200 },
        );
      }
      if (url.includes("/planner/actions/confirm-run")) {
        return new Response(
          JSON.stringify({
            plan_id: "plan-demo",
            new_revision: 4,
            executed_steps: 1,
            highest_risk: "control_plane_critical",
            execution_mode: "live_driver_apply",
            run_id: "run-deadman1",
            status: "completed",
            dead_man_deadline: null,
          }),
          { status: 200 },
        );
      }
      if (url.includes("/planner/actions/rollback-run")) {
        return new Response(
          JSON.stringify({ ...armedRun, status: "rolled_back", rollback_reason: "manual" }),
          { status: 200 },
        );
      }
      if (url.includes("/profiles/actions/build-usb-bundle")) {
        buildUsbPayload = init?.body
          ? (JSON.parse(String(init.body)) as Record<string, unknown>)
          : null;
        return new Response(
          JSON.stringify({
            node_id: "brain-1",
            target_os: "ubuntu",
            profile_id: "ubuntu-server-base",
            enrollment_token_id: "enr_app_tok1",
            files: { "user-data": "#cloud-config" },
            sha256sums: { "user-data": "abc" },
          }),
          { status: 200 },
        );
      }
      if (url.includes("/profiles/actions/revoke-enrollment")) {
        return new Response(JSON.stringify({ ok: true, message: "Revoked enr_app_tok1" }), {
          status: 200,
        });
      }
      if (url.includes("/profiles/actions/reset-enrollment")) {
        return new Response(JSON.stringify({ ok: true, message: "Reset brain-1" }), {
          status: 200,
        });
      }
      return new Response(JSON.stringify({}), { status: 200 });
    }) as unknown as typeof fetch;
    const statesWithActiveRun = {
      ...SAMPLE_STATES,
      planner: {
        rev: 1,
        state: {
          ...(SAMPLE_STATES.planner?.state ?? {}),
          active_run: armedRun,
          recent_runs: [],
        },
      },
    };
    render(
      <App
        initialStates={statesWithActiveRun}
        initialDescriptors={SAMPLE_DESCRIPTORS}
        initialConfigs={{}}
        disableLiveFetch
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Probe fleet" }));
    await waitFor(() =>
      expect(calledPaths.some((p) => p.includes("/inventory/actions/probe-fleet"))).toBe(true),
    );
    fireEvent.click(screen.getByLabelText("Toggle operator sidebar"));
    fireEvent.click(screen.getByRole("button", { name: "Rack Map" }));
    fireEvent.click(screen.getByRole("button", { name: "Clone live blade to planned bays" }));
    await waitFor(() =>
      expect(calledPaths.some((p) => p.includes("/profiles/actions/clone-blade"))).toBe(true),
    );
    fireEvent.click(screen.getByRole("button", { name: "Review in Plan & Apply" }));
    fireEvent.click(screen.getByRole("button", { name: "Confirm Reachability & Commit" }));
    await waitFor(() =>
      expect(calledPaths.some((p) => p.includes("/planner/actions/confirm-run"))).toBe(true),
    );
    fireEvent.click(screen.getByRole("button", { name: "Rollback Now" }));
    await waitFor(() =>
      expect(calledPaths.some((p) => p.includes("/planner/actions/rollback-run"))).toBe(true),
    );
    fireEvent.click(screen.getByRole("button", { name: "Profiles & USB" }));
    fireEvent.change(screen.getByLabelText("USB hub TLS cert SHA-256"), {
      target: { value: "b".repeat(64) },
    });
    fireEvent.change(screen.getByLabelText("USB arcus version"), {
      target: { value: "0.9.1" },
    });
    fireEvent.change(screen.getByLabelText("USB arcus SHA-256"), {
      target: { value: "d".repeat(64) },
    });
    fireEvent.click(screen.getByRole("button", { name: "Mint Live USB Bundle" }));
    await waitFor(() =>
      expect(calledPaths.some((p) => p.includes("/profiles/actions/build-usb-bundle"))).toBe(true),
    );
    expect(buildUsbPayload).toMatchObject({
      node_id: "brain-1",
      bundle: {
        arcus_version: "0.9.1",
        arcus_sha256: "d".repeat(64),
        hub_cert_sha256: "b".repeat(64),
      },
    });
    fireEvent.click(screen.getByRole("button", { name: "Revoke Token" }));
    await waitFor(() =>
      expect(calledPaths.some((p) => p.includes("/profiles/actions/revoke-enrollment"))).toBe(true),
    );
    fireEvent.click(screen.getByRole("button", { name: "Reset Enrollment (brain-1)" }));
    await waitFor(() =>
      expect(calledPaths.some((p) => p.includes("/profiles/actions/reset-enrollment"))).toBe(true),
    );
  });

  test("clearStaleDnsTarget drops the target field the new dns_record type rejects", () => {
    const cname = {
      kind: "dns_record",
      fqdn: "sillytavern.internal",
      record_type: "CNAME",
      target_ip: null,
      target_host: "brain-1.home.arpa",
    };
    expect(clearStaleDnsTarget(cname, { ...cname, record_type: "A" })).toEqual({
      ...cname,
      record_type: "A",
      target_host: null,
    });
    const aRecord = { ...cname, record_type: "AAAA", target_ip: "fd00::2", target_host: null };
    expect(clearStaleDnsTarget(aRecord, { ...aRecord, record_type: "CNAME" })).toEqual({
      ...aRecord,
      record_type: "CNAME",
      target_ip: null,
    });
    const typing = { ...cname, target_host: "brain-1.home" };
    expect(clearStaleDnsTarget(cname, typing)).toBe(typing);
    const other = { kind: "depends_on", hard: false };
    expect(clearStaleDnsTarget({ kind: "depends_on", hard: true }, other)).toBe(other);
  });

  test("NodeCanvasView hides target_ip for CNAME dns_record edges and restores it for A/AAAA", async () => {
    const draft = {
      draft_id: "cname15-dom-draft",
      title: "CNAME DOM Draft",
      base_revision: 1,
      source: "ui",
      created_at: 10,
      graph: { schema_version: 1, revision: 1, racks: [], nodes: SAMPLE_NODES, edges: [] },
    };
    const submitted: Array<{ id: string; data: Record<string, unknown> }> = [];
    const { container } = render(
      <NodeCanvasView
        nodes={SAMPLE_NODES as never}
        edges={[]}
        drafts={[draft] as never}
        drivers={[]}
        onSaveEdgeToDraft={async (_draftId, edge) => {
          submitted.push({
            id: edge.id,
            data: edge.data as unknown as Record<string, unknown>,
          });
        }}
      />,
    );

    fireEvent.change(screen.getByLabelText("Active graph source"), {
      target: { value: "cname15-dom-draft" },
    });
    fireEvent.change(screen.getByLabelText("Edge kind"), { target: { value: "dns_record" } });

    // Default record_type is A: target_ip shown, target_host hidden
    expect(container.querySelectorAll('[data-field="target_ip"] input').length).toBe(1);
    expect(container.querySelectorAll('[data-field="target_host"] input').length).toBe(0);
    fireEvent.change(
      container.querySelector('[data-field="target_ip"] input') as HTMLInputElement,
      { target: { value: "192.168.2.50" } },
    );

    // Switching to CNAME omits target_ip, shows target_host, and clears stale target_ip
    fireEvent.change(screen.getByLabelText("Record type"), { target: { value: "CNAME" } });
    expect(container.querySelectorAll('[data-field="target_ip"] input').length).toBe(0);
    expect(container.querySelectorAll('[data-field="target_host"] input').length).toBe(1);
    fireEvent.change(container.querySelector('[data-field="fqdn"] input') as HTMLInputElement, {
      target: { value: "sillytavern.internal" },
    });
    fireEvent.change(
      container.querySelector('[data-field="target_host"] input') as HTMLInputElement,
      { target: { value: "brain-1.home.arpa" } },
    );
    fireEvent.change(screen.getByLabelText("New edge ID"), { target: { value: "cname15-edge" } });
    fireEvent.click(screen.getByRole("button", { name: "Add edge to draft" }));
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toContain("Added edge cname15-edge"),
    );
    expect(submitted[0]).toEqual({
      id: "cname15-edge",
      data: {
        kind: "dns_record",
        fqdn: "sillytavern.internal",
        record_type: "CNAME",
        target_ip: null,
        target_host: "brain-1.home.arpa",
      },
    });

    // Switching back to A restores target_ip (cleared) and hides target_host (cleared on submit)
    fireEvent.change(screen.getByLabelText("Record type"), { target: { value: "A" } });
    expect(container.querySelectorAll('[data-field="target_ip"] input').length).toBe(1);
    expect(container.querySelectorAll('[data-field="target_host"] input').length).toBe(0);
    const restoredIpInput = container.querySelector(
      '[data-field="target_ip"] input',
    ) as HTMLInputElement;
    expect(restoredIpInput.value).toBe("");
    fireEvent.change(restoredIpInput, { target: { value: "192.168.2.60" } });
    fireEvent.change(screen.getByLabelText("New edge ID"), { target: { value: "cname15-a-edge" } });
    fireEvent.click(screen.getByRole("button", { name: "Add edge to draft" }));
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toContain("Added edge cname15-a-edge"),
    );
    expect(submitted[1]).toEqual({
      id: "cname15-a-edge",
      data: {
        kind: "dns_record",
        fqdn: "sillytavern.internal",
        record_type: "A",
        target_ip: "192.168.2.60",
        target_host: null,
      },
    });

    // Switching to AAAA keeps target_ip visible without target_host and submits cleanly
    fireEvent.change(screen.getByLabelText("Record type"), { target: { value: "AAAA" } });
    expect(container.querySelectorAll('[data-field="target_ip"] input').length).toBe(1);
    expect(container.querySelectorAll('[data-field="target_host"] input').length).toBe(0);
    fireEvent.change(
      container.querySelector('[data-field="target_ip"] input') as HTMLInputElement,
      { target: { value: "fd00::15" } },
    );
    fireEvent.change(screen.getByLabelText("New edge ID"), {
      target: { value: "cname15-aaaa-edge" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add edge to draft" }));
    await waitFor(() =>
      expect(screen.getByRole("status").textContent).toContain("Added edge cname15-aaaa-edge"),
    );
    expect(submitted[2]).toEqual({
      id: "cname15-aaaa-edge",
      data: {
        kind: "dns_record",
        fqdn: "sillytavern.internal",
        record_type: "AAAA",
        target_ip: "fd00::15",
        target_host: null,
      },
    });

    // Switching from AAAA back to CNAME hides target_ip and clears target_host to empty
    fireEvent.change(screen.getByLabelText("Record type"), { target: { value: "CNAME" } });
    expect(container.querySelectorAll('[data-field="target_ip"] input').length).toBe(0);
    expect(container.querySelectorAll('[data-field="target_host"] input').length).toBe(1);
    expect(
      (container.querySelector('[data-field="target_host"] input') as HTMLInputElement).value,
    ).toBe("");
  });

  test("syncProfileBackedNode keeps profile overrides and templated mgmt_ip params consistent", () => {
    const brainCfg: Extract<FleetNode["config"], { kind: "linux_host" }> = {
      kind: "linux_host",
      hostname: "brain-1",
      host_node_id: null,
      os_family: "ubuntu",
      management_ip: "192.168.2.2",
      ssh_user: "operator",
      ssh_port: 22,
      arcus_profile: "server-brain",
      keep_lightweight: true,
      node_exporter: false,
      node_exporter_port: 9100,
    };
    const brainNode: FleetNode = {
      id: "brain-1",
      label: "Brain 1",
      lifecycle: "live",
      control_plane_role: "hub",
      profile_id: "ubuntu-server-base",
      mixins: [],
      overrides: { arcus_profile: "server-brain", keep_lightweight: true },
      params: {},
      rack_placement: null,
      canvas_pos: { x: 40, y: 40 },
      tags: [],
      config: brainCfg,
    };
    const updatedBrain = syncProfileBackedNode(brainNode, {
      ...brainCfg,
      ssh_user: "ubuntu",
      arcus_profile: "server-base",
    });
    expect(updatedBrain.overrides).toMatchObject({
      ssh_user: "ubuntu",
      arcus_profile: "server-base",
      keep_lightweight: true,
    });

    const bladeCfg: Extract<FleetNode["config"], { kind: "truenas_blade" }> = {
      kind: "truenas_blade",
      hostname: "truenas-r1-c2",
      custom_hostname: false,
      management_ip: "192.168.2.6",
      api_url: "https://192.168.2.6",
      bmc_node_id: "truenas-r1-c2-ipmi",
      zfs_pools: ["tank", "nvme-fast"],
      api_secret: { provider: "bitwarden", ref: "truenas-r1-c2-api-key" },
    };
    const bladeNode: FleetNode = {
      id: "truenas-r1-c2",
      label: "TrueNAS R1-C2",
      lifecycle: "planned",
      control_plane_role: "workload",
      profile_id: "blade-truenas-scale",
      mixins: ["mixin-10gbe-nic", "mixin-nvme-cache"],
      overrides: {},
      params: { row: 1, col: 2, mgmt_ip: "192.168.2.6" },
      rack_placement: null,
      canvas_pos: { x: 40, y: 240 },
      tags: [],
      config: bladeCfg,
    };
    const updatedBlade = syncProfileBackedNode(bladeNode, {
      ...bladeCfg,
      management_ip: "192.168.2.16",
      zfs_pools: ["tank", "nvme-fast", "scratch"],
      api_secret: { provider: "bitwarden", ref: "truenas-r1-c2-api-key-v2" },
    });
    expect(updatedBlade.params).toMatchObject({ row: 1, col: 2, mgmt_ip: "192.168.2.16" });
    expect(updatedBlade.config.kind === "truenas_blade" ? updatedBlade.config.api_url : "").toBe(
      "https://192.168.2.16",
    );
    expect(updatedBlade.overrides).toEqual({ zfs_pools: ["tank", "nvme-fast", "scratch"] });
    expect("api_secret" in (updatedBlade.overrides ?? {})).toBe(false);
  });

  test("DashboardView renders on-demand transitions and interactive Capabilities drawer (pin, SchemaForm exposure, actions)", async () => {
    const toggled: Array<[string, boolean]> = [];
    const pinned: Array<[string, string]> = [];
    const exposed: Array<[string, Record<string, unknown>]> = [];
    const actionsInvoked: Array<[string, string]> = [];
    let openedPlan = false;
    const baseDraft = {
      draft_id: "exp-st-1",
      title: "Exposure",
      base_revision: 1,
      source: "ui" as const,
      created_at: 1,
      topology_hash: "a".repeat(64),
      graph: { schema_version: 1 as const, revision: 1, racks: [], nodes: [], edges: [] },
    };
    render(
      <DashboardView
        categories={["AI & Creative"]}
        cards={[
          {
            node_id: "st-ondemand",
            title: "SillyTavern",
            category: "AI & Creative",
            host_label: "workstation-1.home.arpa",
            launch_url: "http://127.0.0.1:8000",
            launch_note: null,
            public_url: null,
            port: 8000,
            status: "offline",
            status_source: "observed",
            drift: false,
            controllable: true,
            enabled: true,
            lifecycle_policy: "on_demand",
            has_capabilities: true,
            runtime: "systemd",
            tags: [],
            deployed_revision: null,
          },
          {
            node_id: "st-starting",
            title: "Booting App",
            category: "AI & Creative",
            host_label: "workstation-1.home.arpa",
            launch_url: "http://127.0.0.1:8002",
            launch_note: null,
            public_url: null,
            port: 8002,
            status: "starting",
            status_source: "observed",
            drift: false,
            controllable: true,
            enabled: true,
            lifecycle_policy: "on_demand",
            has_capabilities: false,
            runtime: "systemd",
            tags: [],
            deployed_revision: null,
          },
          {
            node_id: "st-unpinned",
            title: "Unpinned App",
            category: "AI & Creative",
            host_label: "workstation-1.home.arpa",
            launch_url: "http://127.0.0.1:8003",
            launch_note: null,
            public_url: null,
            port: 8003,
            status: "stopping",
            status_source: "observed",
            drift: false,
            controllable: true,
            enabled: false,
            lifecycle_policy: "on_demand",
            has_capabilities: true,
            runtime: "systemd",
            tags: [],
            deployed_revision: null,
          },
        ]}
        capabilities={[
          {
            node_id: "st-ondemand",
            contract_id: "sillytavern",
            name: "SillyTavern",
            verification: "verified",
            pinned_sha256: "a".repeat(64),
            observed_sha256: "a".repeat(64),
            source_path: "/home/operator/src/SillyTavern-local/fleet.service.json",
            current_exposure_mode: "loopback",
            exposure_form_schema: {
              type: "object",
              properties: {
                mode: {
                  type: "string",
                  title: "Exposure Mode",
                  enum: ["loopback", "lan", "reverse_proxy"],
                  default: "loopback",
                  "x-ui": {
                    widget: "select",
                    enum_labels: {
                      loopback: "Loopback only",
                      lan: "LAN accessible",
                      reverse_proxy: "Reverse proxy",
                    },
                  },
                },
              },
              required: ["mode"],
            },
            descriptor: {
              schema_version: 1,
              id: "sillytavern",
              name: "SillyTavern",
              summary: "Local LLM UI",
              category: "AI & Creative",
              port: 8000,
              protocol: "tcp",
              bind_host: "127.0.0.1",
              open_path: "/",
              health_path: "/",
              capabilities: {
                lifecycle: {
                  enabled: true,
                  policy: "on_demand",
                  supervisor: { kind: "systemd-user", unit: "sillytavern.service" },
                  startup_timeout_s: 180,
                },
                exposure: {
                  enabled: true,
                  supported_modes: ["loopback", "lan", "reverse_proxy"],
                  default_mode: "loopback",
                  lan_bind_host: "0.0.0.0",
                  reverse_proxy_hostname: "tavern.home.arpa",
                  auth_required: false,
                },
                actions: [
                  {
                    id: "restart",
                    title: "Restart SillyTavern",
                    description: "Restart service",
                    kind: "systemctl_restart",
                    confirm: true,
                  },
                ],
              },
            },
          },
          {
            node_id: "st-unpinned",
            contract_id: "unpinned-svc",
            name: "Unpinned App",
            verification: "unpinned",
            pinned_sha256: null,
            observed_sha256: "b".repeat(64),
            source_path: "/tmp/unpinned/fleet.service.json",
            current_exposure_mode: "loopback",
            exposure_form_schema: null,
            descriptor: null,
          },
        ]}
        onToggle={(id, next) => toggled.push([id, next])}
        onStagePin={async (id, cid) => {
          pinned.push([id, cid]);
          return baseDraft;
        }}
        onStageExposure={async (id, payload) => {
          exposed.push([id, payload]);
          return baseDraft;
        }}
        onInvokeServiceAction={async (id, act) => {
          actionsInvoked.push([id, act]);
          return {
            step_id: "act-1",
            node_id: id,
            status: "ok",
            detail: "Restarted sillytavern.service",
            duration_ms: 10,
            changes: ["contract:restart:sillytavern.service"],
          };
        }}
        onOpenPlan={() => {
          openedPlan = true;
        }}
      />,
    );
    expect(
      (screen.getByRole("button", { name: "Starting..." }) as HTMLButtonElement).disabled,
    ).toBe(true);
    expect(
      (screen.getByRole("button", { name: "Stopping..." }) as HTMLButtonElement).disabled,
    ).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Start" }));
    expect(toggled).toEqual([["st-ondemand", true]]);

    // Open verified SillyTavern Capabilities drawer, submit exposure form, invoke restart action, and jump to Plan
    const [firstCapBtn, secondCapBtn] = screen.getAllByRole("button", { name: "Capabilities" });
    if (!firstCapBtn || !secondCapBtn) throw new Error("Expected two Capabilities buttons");
    fireEvent.click(firstCapBtn);
    expect(screen.getByText("sillytavern.service")).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Exposure Mode"), { target: { value: "lan" } });
    fireEvent.click(screen.getByRole("button", { name: "Stage exposure draft" }));
    await waitFor(() => expect(exposed.length).toBe(1));
    expect(exposed[0]?.[1]).toMatchObject({ mode: "lan" });
    fireEvent.click(screen.getByRole("button", { name: "Review in Plan & Apply" }));
    expect(openedPlan).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Restart SillyTavern" }));
    await waitFor(() => expect(actionsInvoked).toEqual([["st-ondemand", "restart"]]));

    // Open unpinned service drawer and stage contract pin
    fireEvent.click(secondCapBtn);
    fireEvent.click(screen.getByRole("button", { name: "Stage contract pin" }));
    await waitFor(() => expect(pinned).toEqual([["st-unpinned", "unpinned-svc"]]));

    // R5: Degraded or unknown on-demand service offers BOTH Start and Stop buttons!
    cleanup();
    const dualToggled: Array<[string, boolean]> = [];
    render(
      <DashboardView
        categories={["AI & Creative"]}
        cards={[
          {
            node_id: "st-degraded",
            title: "Degraded On-Demand",
            category: "AI & Creative",
            host_label: "workstation-1.home.arpa",
            launch_url: "http://127.0.0.1:8000",
            launch_note: null,
            public_url: null,
            port: 8000,
            status: "degraded",
            status_source: "observed",
            drift: false,
            controllable: true,
            enabled: true,
            lifecycle_policy: "on_demand",
            has_capabilities: false,
            runtime: "systemd",
            tags: [],
            deployed_revision: null,
          },
        ]}
        onToggle={(id, next) => dualToggled.push([id, next])}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Start" }));
    fireEvent.click(screen.getByRole("button", { name: "Stop" }));
    expect(dualToggled).toEqual([
      ["st-degraded", true],
      ["st-degraded", false],
    ]);
  });

  test("DashboardView renders offline and drift badges and derives Start/Stop from enabled state", () => {
    const toggled: Array<[string, boolean]> = [];
    render(
      <DashboardView
        categories={["AI & Creative"]}
        cards={[
          {
            node_id: "st-down",
            title: "SillyTavern",
            category: "AI & Creative",
            host_label: "workstation-1.home.arpa",
            launch_url: "http://127.0.0.1:8000",
            launch_note: null,
            public_url: "https://vault.homelab.example",
            port: 8000,
            status: "offline",
            status_source: "observed",
            drift: false,
            controllable: true,
            enabled: true,
            lifecycle_policy: "desired_state",
            has_capabilities: false,
            runtime: "systemd",
            tags: [],
            deployed_revision: null,
          },
          {
            node_id: "st-drift",
            title: "Drifted App",
            category: "AI & Creative",
            host_label: "workstation-1.home.arpa",
            launch_url: "http://127.0.0.1:8001",
            launch_note: null,
            public_url: "javascript:alert(1)",
            port: 8001,
            status: "online",
            status_source: "observed",
            drift: true,
            controllable: true,
            enabled: false,
            lifecycle_policy: "desired_state",
            has_capabilities: false,
            runtime: "systemd",
            tags: [],
            deployed_revision: null,
          },
        ]}
        onToggle={(id, next) => toggled.push([id, next])}
      />,
    );
    expect(screen.getByText("offline")).toBeTruthy();
    expect(screen.getByText("drift")).toBeTruthy();
    // Dual Local + Public links when both valid; unsafe javascript: public_url falls back to single Open link
    const localLink = screen.getByRole("link", { name: "Local" }) as HTMLAnchorElement;
    const publicLink = screen.getByRole("link", { name: "Public" }) as HTMLAnchorElement;
    expect(localLink.getAttribute("href")).toBe("http://127.0.0.1:8000/");
    expect(publicLink.getAttribute("href")).toBe("https://vault.homelab.example/");
    expect(screen.getAllByRole("link", { name: "Open" }).length).toBe(1);
    // Offline+enabled offers Stop -> enabled=false; drifted (online+disabled) offers Start -> enabled=true
    fireEvent.click(screen.getByRole("button", { name: "Stop" }));
    fireEvent.click(screen.getByRole("button", { name: "Start" }));
    expect(toggled).toEqual([
      ["st-down", false],
      ["st-drift", true],
    ]);
  });

  test("App wires capabilities stage-pin, stage-exposure, and invoke-action to backend actions", async () => {
    const called: Array<{ url: string; body: Record<string, unknown> }> = [];
    const mockDraft = {
      draft_id: "draft-cap-1",
      title: "Capability Draft",
      base_revision: 1,
      source: "ui",
      created_at: 1,
      topology_hash: "c".repeat(64),
      graph: { schema_version: 1, revision: 1, racks: [], nodes: [], edges: [] },
    };
    let failAction = false;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
      called.push({ url, body });
      if (url.includes("/capabilities/actions/stage-pin")) {
        return new Response(JSON.stringify(mockDraft), { status: 200 });
      }
      if (url.includes("/capabilities/actions/stage-exposure")) {
        return new Response(JSON.stringify(mockDraft), { status: 200 });
      }
      if (url.includes("/capabilities/actions/invoke-action")) {
        if (failAction) {
          return new Response(JSON.stringify({ detail: "action refused" }), { status: 409 });
        }
        return new Response(
          JSON.stringify({
            step_id: "act-1",
            node_id: "sillytavern-app",
            status: "ok",
            detail: "Restarted sillytavern.service",
            duration_ms: 8,
            changes: ["contract:restart:sillytavern.service"],
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({}), { status: 200 });
    }) as unknown as typeof fetch;

    const capStates = {
      ...SAMPLE_STATES,
      dashboard: {
        rev: 1,
        state: {
          categories: ["AI & Creative"],
          cards: [
            {
              node_id: "sillytavern-app",
              title: "SillyTavern",
              category: "AI & Creative",
              host_label: "workstation-1.home.arpa",
              launch_url: "http://127.0.0.1:8000",
              launch_note: null,
              public_url: null,
              port: 8000,
              status: "offline",
              status_source: "observed",
              drift: false,
              controllable: true,
              enabled: true,
              lifecycle_policy: "on_demand",
              has_capabilities: true,
              runtime: "systemd",
              tags: [],
              deployed_revision: null,
            },
            {
              node_id: "unpinned-app",
              title: "Unpinned App",
              category: "AI & Creative",
              host_label: "workstation-1.home.arpa",
              launch_url: "http://127.0.0.1:8004",
              launch_note: null,
              public_url: null,
              port: 8004,
              status: "offline",
              status_source: "observed",
              drift: false,
              controllable: false,
              enabled: false,
              lifecycle_policy: "on_demand",
              has_capabilities: true,
              runtime: "systemd",
              tags: [],
              deployed_revision: null,
            },
          ],
        },
      },
      capabilities: {
        rev: 1,
        state: {
          scan_roots: ["/tmp"],
          warnings: [],
          services: [
            {
              node_id: "sillytavern-app",
              contract_id: "sillytavern",
              name: "SillyTavern",
              verification: "verified",
              pinned_sha256: "a".repeat(64),
              observed_sha256: "a".repeat(64),
              source_path: "/tmp/SillyTavern/fleet.service.json",
              current_exposure_mode: "loopback",
              exposure_form_schema: {
                type: "object",
                properties: {
                  mode: {
                    type: "string",
                    title: "Exposure Mode",
                    enum: ["loopback", "lan", "caddy_https"],
                    default: "loopback",
                  },
                  hostname: { type: "string", title: "Reverse-Proxy Hostname" },
                  auth_required: { type: "boolean", title: "Require Authelia SSO" },
                },
              },
              descriptor: {
                schema_version: 1,
                id: "sillytavern",
                name: "SillyTavern",
                summary: "Local LLM chat UI",
                port: 8000,
                capabilities: {
                  lifecycle: {
                    policy: "on_demand",
                    supervisor: { kind: "systemd_user", unit: "sillytavern.service" },
                  },
                  exposure: {
                    supported_modes: ["loopback", "lan", "caddy_https"],
                    supports_auth_gate: true,
                  },
                  actions: [
                    {
                      id: "restart",
                      title: "Restart SillyTavern",
                      description: "Restart service",
                      kind: "systemctl_restart",
                      confirm: true,
                    },
                  ],
                },
              },
            },
            {
              node_id: "unpinned-app",
              contract_id: "unpinned",
              name: "Unpinned App",
              verification: "unpinned",
              pinned_sha256: null,
              observed_sha256: "b".repeat(64),
              source_path: "/tmp/unpinned/fleet.service.json",
              current_exposure_mode: "loopback",
              exposure_form_schema: null,
              descriptor: null,
            },
          ],
        },
      },
    };

    render(
      <App
        initialStates={capStates}
        initialDescriptors={SAMPLE_DESCRIPTORS}
        initialConfigs={{}}
        disableLiveFetch
      />,
    );
    const [verifiedCapBtn, unpinnedCapBtn] = screen.getAllByRole("button", {
      name: "Capabilities",
    });
    if (!verifiedCapBtn || !unpinnedCapBtn) throw new Error("Expected two Capabilities buttons");

    fireEvent.click(verifiedCapBtn);
    fireEvent.change(screen.getByLabelText("Exposure Mode"), { target: { value: "caddy_https" } });
    fireEvent.change(screen.getByLabelText("Reverse-Proxy Hostname"), {
      target: { value: "st.home.arpa" },
    });
    fireEvent.click(screen.getByLabelText("Require Authelia SSO"));
    fireEvent.click(screen.getByRole("button", { name: "Stage exposure draft" }));
    await waitFor(() =>
      expect(called.some((c) => c.url.includes("/capabilities/actions/stage-exposure"))).toBe(true),
    );
    const expCall = called.find((c) => c.url.includes("/capabilities/actions/stage-exposure"));
    expect(expCall?.body).toMatchObject({
      node_id: "sillytavern-app",
      mode: "caddy_https",
      hostname: "st.home.arpa",
      auth_required: false,
    });
    expect(String(expCall?.body.draft_id ?? "").length).toBeLessThanOrEqual(63);

    fireEvent.click(screen.getByRole("button", { name: "Restart SillyTavern" }));
    await waitFor(() =>
      expect(called.some((c) => c.url.includes("/capabilities/actions/invoke-action"))).toBe(true),
    );

    failAction = true;
    fireEvent.click(screen.getByRole("button", { name: "Restart SillyTavern" }));
    await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("action refused"));

    fireEvent.click(unpinnedCapBtn);
    fireEvent.click(screen.getByRole("button", { name: "Stage contract pin" }));
    await waitFor(() =>
      expect(called.some((c) => c.url.includes("/capabilities/actions/stage-pin"))).toBe(true),
    );
  });

  test("deduplicates identical local/public URLs and falls back to a safe public URL", () => {
    render(
      <DashboardView
        cards={[
          {
            node_id: "same-url",
            title: "Same URL App",
            category: "Apps",
            host_label: "brain-1",
            launch_url: "https://vault.homelab.example",
            launch_note: null,
            public_url: "https://vault.homelab.example/",
            status: "online",
            status_source: "observed",
            drift: false,
            controllable: false,
            enabled: true,
            lifecycle_policy: "desired_state",
            has_capabilities: false,
            port: 443,
            runtime: "docker",
            tags: [],
            deployed_revision: null,
          },
          {
            node_id: "public-only",
            title: "Public Fallback App",
            category: "Apps",
            host_label: "brain-1",
            launch_url: "javascript:alert(1)",
            launch_note: null,
            public_url: "https://auth.homelab.example",
            status: "online",
            status_source: "observed",
            drift: false,
            controllable: false,
            enabled: true,
            lifecycle_policy: "desired_state",
            has_capabilities: false,
            port: 443,
            runtime: "docker",
            tags: [],
            deployed_revision: null,
          },
        ]}
        categories={["Apps"]}
        onToggle={() => {}}
      />,
    );
    expect(screen.queryByRole("link", { name: "Local" })).toBeNull();
    expect(screen.getByRole("link", { name: "Open" }).getAttribute("href")).toBe(
      "https://vault.homelab.example/",
    );
    expect(screen.getByRole("link", { name: "Public" }).getAttribute("href")).toBe(
      "https://auth.homelab.example/",
    );
  });

  test("shows why a card has no launch link instead of an invalid one", () => {
    const note =
      "Listens on loopback 127.0.0.1 on host-a, which is not this control plane's host. Add an http_upstream route from Caddy to open it from here.";
    const card = {
      category: "Monitoring",
      host_label: "host-a",
      launch_url: null,
      launch_note: note,
      status: "online" as const,
      status_source: "observed" as const,
      drift: false,
      controllable: false,
      enabled: true,
      lifecycle_policy: "desired_state" as const,
      has_capabilities: false,
      port: 9090,
      runtime: "prometheus",
      tags: [],
      deployed_revision: null,
    };
    render(
      <DashboardView
        cards={[
          { ...card, node_id: "prometheus-1", title: "Prometheus", public_url: null },
          {
            ...card,
            node_id: "prometheus-2",
            title: "Public Prometheus",
            public_url: "https://metrics.homelab.example",
          },
        ]}
        categories={["Monitoring"]}
        onToggle={() => {}}
      />,
    );
    expect(screen.queryByRole("link", { name: "Prometheus" })).toBeNull();
    expect(screen.getAllByText(note)).toHaveLength(1);
    expect(screen.getByText("No link")).toBeTruthy();
    expect(screen.queryByText("Invalid URL")).toBeNull();
    // A public route still wins, and the note about the missing local link is not shown for it.
    expect(screen.getByRole("link", { name: "Public" }).getAttribute("href")).toBe(
      "https://metrics.homelab.example/",
    );
  });

  test("links a loopback launch URL only when the dashboard itself is opened over loopback", () => {
    for (const host of [
      "localhost",
      "app.localhost",
      "127.0.0.1",
      "127.8.9.10",
      "[::1]",
      "[::ffff:7f00:1]",
    ]) {
      expect(isLoopbackHostname(host)).toBe(true);
    }
    for (const host of [
      "fleet.home.arpa",
      "192.0.2.10",
      "[fd00::1]",
      "[::ffff:c000:20a]",
      "127.example",
    ]) {
      expect(isLoopbackHostname(host)).toBe(false);
    }
    expect(reachableFromViewer("http://127.0.0.1:9090/", "")).toBe(true);
    expect(reachableFromViewer("http://127.0.0.1:9090/", "localhost")).toBe(true);
    expect(reachableFromViewer("http://192.0.2.10:9090/", "fleet.home.arpa")).toBe(true);
    expect(reachableFromViewer("http://[::1]:9090/", "fleet.home.arpa")).toBe(false);

    const card = {
      node_id: "prometheus-1",
      title: "Prometheus",
      category: "Monitoring",
      host_label: "workstation-1",
      launch_url: "http://127.0.0.1:9090/",
      launch_note: null,
      public_url: null,
      status: "online" as const,
      status_source: "observed" as const,
      drift: false,
      controllable: false,
      enabled: true,
      lifecycle_policy: "desired_state" as const,
      has_capabilities: false,
      port: 9090,
      runtime: "prometheus",
      tags: [],
      deployed_revision: null,
    };
    const view = () => (
      <DashboardView cards={[card]} categories={["Monitoring"]} onToggle={() => {}} />
    );
    const happyDOM = (window as unknown as { happyDOM: { setURL(url: string): void } }).happyDOM;
    try {
      happyDOM.setURL("http://127.0.0.1:8780/");
      const local = render(view());
      expect(screen.getByRole("link", { name: "Open" }).getAttribute("href")).toBe(
        "http://127.0.0.1:9090/",
      );
      local.unmount();

      happyDOM.setURL("https://fleet.home.arpa/");
      render(view());
      expect(screen.queryByRole("link", { name: "Open" })).toBeNull();
      expect(screen.queryByRole("link", { name: "Prometheus" })).toBeNull();
      expect(screen.getByText("No link")).toBeTruthy();
      expect(
        screen.getByText(
          "http://127.0.0.1:9090/ is a loopback address on the control plane's machine, so it cannot open from this browser.",
        ),
      ).toBeTruthy();
    } finally {
      happyDOM.setURL("about:blank");
    }
  });

  test("MetricsView renders Grafana-style SVG panels, hover crosshair, filters, and DashboardView sparklines", async () => {
    expect(formatMetricValue(42.5, "%")).toBe("42.5%");
    expect(formatMetricValue(4.2, "ms")).toBe("4.2 ms");
    expect(formatMetricValue(18.6, "ms")).toBe("19 ms");
    expect(formatMetricValue(62.3, "W")).toBe("62.3 W");
    expect(formatMetricValue(48.4, "°C")).toBe("48.4 °C");
    expect(formatMetricValue(1, "status")).toBe("online");
    expect(formatMetricValue(0, "status")).toBe("down");
    expect(formatMetricValue(1.23, "load")).toBe("1.23");
    expect(formatMetricValue(2 * 1024 ** 3, "bytes")).toBe("2.0 GiB");
    expect(formatMetricValue(512 * 1024 ** 2, "bytes")).toBe("512.0 MiB");
    expect(formatMetricValue(4096, "bytes")).toBe("4.0 KiB");
    expect(formatMetricValue(512, "bytes")).toBe("512 B");
    expect(formatMetricValue(1400, "RPM")).toBe("1400 RPM");
    expect(formatMetricValue(420, "queries")).toBe("420");
    expect(formatMetricValue(3.25, "ops")).toBe("3.25 ops");
    expect(formatMetricValue(Number.NaN, "%")).toBe("—");
    expect(formatSpecDate(0)).toBe("—");
    expect(formatSpecDate(Number.NaN)).toBe("—");
    expect(formatSpecDate(1_800_000_000)).toMatch(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$/);

    // Negative domain values stay non-inverted (R9)
    const [negMin, negMax] = computeDomain({
      node_id: "sensor-1",
      metric: "rssi_dbm",
      label: "RSSI",
      kind: "gauge",
      unit: "dBm",
      last: -65,
      avg: -62,
      min: -70,
      max: -55,
      sample_count: 2,
      points: [
        { ts: 1_799_999_940, value: -70, min_value: -70, max_value: -70 },
        { ts: 1_800_000_000, value: -55, min_value: -55, max_value: -55 },
      ],
    });
    expect(negMin).toBeLessThan(-70);
    expect(negMax).toBeGreaterThan(-55);
    const [flatNegMin, flatNegMax] = computeDomain({
      node_id: "sensor-1",
      metric: "temp_c",
      label: "Freezer",
      kind: "gauge",
      unit: "°C",
      last: -18,
      avg: -18,
      min: -18,
      max: -18,
      sample_count: 1,
      points: [{ ts: 1_800_000_000, value: -18, min_value: -18, max_value: -18 }],
    });
    expect(flatNegMin).toBeLessThan(-18);
    expect(flatNegMax).toBeGreaterThan(-18);

    const sampleResult: MetricsQueryResult = {
      window: "1h" as const,
      generated_at: 1_800_000_000,
      bucket_seconds: 30,
      available_nodes: ["pihole-1", "workstation-1"],
      available_metrics: ["cpu_percent", "dns_latency_ms", "up"],
      node_specs: [
        {
          node_id: "workstation-1",
          revision: 2,
          recorded_at: 1_799_999_000,
          spec_hash: "a1b2c3d4e5f60718293a4b5c6d7e8f90",
          specs: {
            os: "Arch Linux",
            kernel: "Linux 7.3.4-zen2-2-zen",
            hostname: "workstation-1.home.arpa",
            arch: "x86_64",
            cpu: "AMD Ryzen 9 workstation-cpu (16C / 32T)",
            gpu: "NVIDIA GeForce RTX 5090; AMD Radeon 610M",
            memory: "91.9 GiB",
            disk: "308.6 GiB (/)",
            bios_mode: "UEFI",
          },
          live: {
            uptime: "2d 4h 12m",
            memory_used: "24.0 GiB / 91.9 GiB (26.1%)",
            disk_used: "172.1 GiB / 308.6 GiB (55.8%)",
            load: "1.42",
          },
          history: [
            {
              revision: 2,
              recorded_at: 1_799_999_000,
              spec_hash: "a1b2c3d4e5f60718293a4b5c6d7e8f90",
              specs: {
                os: "Arch Linux",
                kernel: "Linux 7.3.4-zen2-2-zen",
                hostname: "workstation-1.home.arpa",
                arch: "x86_64",
                cpu: "AMD Ryzen 9 workstation-cpu (16C / 32T)",
                gpu: "NVIDIA GeForce RTX 5090; AMD Radeon 610M",
                memory: "91.9 GiB",
                disk: "308.6 GiB (/)",
                bios_mode: "UEFI",
              },
              changes: [
                {
                  field: "gpu",
                  before: "NVIDIA GeForce RTX 4090",
                  after: "NVIDIA GeForce RTX 5090; AMD Radeon 610M",
                },
                { field: "memory", before: "64.0 GiB", after: "91.9 GiB" },
                { field: "bios_mode", before: null, after: "UEFI" },
                { field: "old_nic", before: "1GbE", after: null },
              ],
            },
            {
              revision: 1,
              recorded_at: 1_799_000_000,
              spec_hash: "11223344556677889900aabbccddeeff",
              specs: {
                os: "Arch Linux",
                kernel: "Linux 7.3.4-zen2-2-zen",
                hostname: "workstation-1.home.arpa",
                arch: "x86_64",
                cpu: "AMD Ryzen 9 workstation-cpu (16C / 32T)",
                gpu: "NVIDIA GeForce RTX 4090",
                memory: "64.0 GiB",
                disk: "308.6 GiB (/)",
                old_nic: "1GbE",
              },
              changes: [],
            },
          ],
        },
      ],
      series: [
        {
          node_id: "workstation-1",
          metric: "cpu_percent",
          label: "CPU Usage",
          kind: "gauge" as const,
          unit: "%",
          last: 34.2,
          avg: 28.5,
          min: 18.0,
          max: 42.0,
          sample_count: 4,
          points: [
            { ts: 1_799_999_400, value: 18.0, min_value: 18.0, max_value: 18.0 },
            // Gap > 2.5*bucket_seconds breaks polyline cleanly (R5)
            { ts: 1_799_999_940, value: 42.0, min_value: 42.0, max_value: 42.0 },
            { ts: 1_799_999_970, value: 36.0, min_value: 36.0, max_value: 36.0 },
            { ts: 1_800_000_000, value: 34.2, min_value: 34.2, max_value: 34.2 },
          ],
        },
        {
          node_id: "cf-edge",
          metric: "records_observed",
          label: "Cloudflare Records",
          kind: "gauge" as const,
          unit: "records",
          last: 8,
          avg: 8,
          min: 8,
          max: 8,
          sample_count: 4,
          // N1: 300s low-cadence points in a 30s-bucket 1h window stay connected via cadence-aware threshold!
          points: [
            { ts: 1_799_999_100, value: 8, min_value: 8, max_value: 8 },
            { ts: 1_799_999_400, value: 8, min_value: 8, max_value: 8 },
            { ts: 1_799_999_700, value: 8, min_value: 8, max_value: 8 },
            { ts: 1_800_000_000, value: 8, min_value: 8, max_value: 8 },
          ],
        },
        {
          node_id: "pihole-1",
          metric: "dns_latency_ms",
          label: "DNS Latency",
          kind: "gauge" as const,
          unit: "ms",
          last: 3.4,
          avg: 3.4,
          min: 3.4,
          max: 3.4,
          sample_count: 1,
          points: [{ ts: 1_800_000_000, value: 3.4, min_value: 3.4, max_value: 3.4 }],
        },
        {
          node_id: "pihole-1",
          metric: "up",
          label: "Availability",
          kind: "gauge" as const,
          unit: "status",
          last: 1,
          avg: 1,
          min: 1,
          max: 1,
          sample_count: 2,
          points: [
            { ts: 1_799_999_970, value: 1, min_value: 1, max_value: 1 },
            { ts: 1_800_000_000, value: 1, min_value: 1, max_value: 1 },
          ],
        },
      ],
    };

    const queries: Array<Record<string, unknown>> = [];
    let shouldFail = false;
    const onQuery = async (params: { window: "15m" | "1h" | "6h" | "24h"; node_id?: string }) => {
      queries.push(params);
      if (shouldFail) throw new Error("metrics unavailable");
      const nodes = params.window === "15m" ? ["workstation-1"] : sampleResult.available_nodes;
      const series =
        params.window === "15m"
          ? sampleResult.series.filter((s) => s.node_id === "workstation-1")
          : sampleResult.series;
      return { ...sampleResult, window: params.window, available_nodes: nodes, series };
    };

    render(<MetricsView onQueryMetrics={onQuery} />);
    await waitFor(() => expect(screen.getByText("CPU Usage")).toBeTruthy());
    // Neofetch-style versioned specs card renders latest hardware + live readouts + expandable dated history
    expect(screen.getByLabelText("Hardware specs for workstation-1")).toBeTruthy();
    expect(screen.getByText("Arch Linux")).toBeTruthy();
    expect(screen.getByText("NVIDIA GeForce RTX 5090; AMD Radeon 610M")).toBeTruthy();
    expect(screen.getByText("24.0 GiB / 91.9 GiB (26.1%)")).toBeTruthy();
    expect(screen.getByText("2d 4h 12m")).toBeTruthy();
    expect(screen.getByText("v2")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "History (2)" }));
    expect(screen.getByText("Revision History")).toBeTruthy();
    expect(screen.getByText("Initial hardware baseline")).toBeTruthy();
    expect(screen.getByText("+ UEFI")).toBeTruthy();
    expect(screen.getByText("- 1GbE")).toBeTruthy();
    // Click v1 to inspect historical snapshot -> shows old GPU & static RAM, then return to latest (R8 focus moves off body)
    const v1Btn = screen.getByRole("button", { name: /v1.*Initial hardware baseline/i });
    fireEvent.click(v1Btn);
    expect(screen.getByText(/Viewing historical snapshot/)).toBeTruthy();
    expect(screen.queryByText("2d 4h 12m")).toBeNull();
    const returnLatestBtn = screen.getByRole("button", { name: "Return to latest (v2)" });
    returnLatestBtn.focus();
    fireEvent.click(returnLatestBtn);
    expect(screen.getByText("2d 4h 12m")).toBeTruthy();
    expect(document.activeElement).not.toBe(document.body);
    // Also verify focus returns to History toggle when History drawer is collapsed before clicking Return to latest
    fireEvent.click(v1Btn);
    fireEvent.click(screen.getByRole("button", { name: "History (2)" }));
    const returnBtnClosed = screen.getByRole("button", { name: "Return to latest (v2)" });
    returnBtnClosed.focus();
    fireEvent.click(returnBtnClosed);
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "History (2)" }));

    // Search filters specs cards by hardware value too
    fireEvent.change(screen.getByLabelText("Filter metrics"), { target: { value: "5090" } });
    expect(screen.getByLabelText("Hardware specs for workstation-1")).toBeTruthy();
    expect(screen.queryByRole("figure", { name: "CPU Usage on workstation-1" })).toBeNull();
    fireEvent.change(screen.getByLabelText("Filter metrics"), { target: { value: "" } });

    expect(screen.getByRole("figure", { name: "CPU Usage on workstation-1" })).toBeTruthy();
    expect(screen.getByRole("figure", { name: "DNS Latency on pihole-1" })).toBeTruthy();
    // N1: 300s Cloudflare series in 30s-bucket 1h window renders a connected polyline, not isolated dots
    const cfFigure = screen.getByRole("figure", { name: "Cloudflare Records on cf-edge" });
    expect(cfFigure.querySelector("polyline")).toBeTruthy();

    // Pointer + keyboard slider inspection exposed in accessibility tree (R6 + R11)
    const overlay = screen.getByRole("slider", {
      name: "Inspect CPU Usage samples on workstation-1",
    });
    expect(overlay.getAttribute("aria-valuetext")).toContain("34.2%");
    fireEvent.pointerDown(overlay, { clientX: 0 });
    fireEvent.pointerMove(overlay, { clientX: 0 });
    fireEvent.keyDown(overlay, { key: "Home" });
    fireEvent.keyDown(overlay, { key: "End" });
    fireEvent.keyDown(overlay, { key: "ArrowLeft" });
    fireEvent.keyDown(overlay, { key: "ArrowRight" });
    fireEvent.pointerLeave(overlay);
    fireEvent.blur(overlay);

    // Window switching + node filter + R7 missing-node preservation + search filter + empty state
    fireEvent.click(screen.getByRole("button", { name: "24h" }));
    await waitFor(() => expect(queries.some((q) => q.window === "24h")).toBe(true));
    fireEvent.change(screen.getByLabelText("Filter metrics by node"), {
      target: { value: "pihole-1" },
    });
    await waitFor(() => expect(queries.some((q) => q.node_id === "pihole-1")).toBe(true));
    fireEvent.click(screen.getByRole("button", { name: "15m" }));
    await waitFor(() => expect(screen.getByText("pihole-1 (no samples in 15m)")).toBeTruthy());
    fireEvent.change(screen.getByLabelText("Filter metrics"), {
      target: { value: "no-such-metric" },
    });
    expect(screen.getByText(/No metric samples recorded in the last 15m/)).toBeTruthy();

    // Refresh failure renders alert and hides empty-state box (R11)
    shouldFail = true;
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() =>
      expect(screen.getByRole("alert").textContent).toContain("metrics unavailable"),
    );
    expect(screen.queryByText(/No metric samples recorded/)).toBeNull();

    cleanup();

    // DashboardView renders compact sparklines for cards with matching node metrics
    render(
      <DashboardView
        cards={[
          {
            node_id: "pihole-1",
            title: "Pi-hole",
            category: "Infrastructure",
            host_label: "192.168.2.3",
            launch_url: "http://192.168.2.3:8080/admin",
            launch_note: null,
            public_url: null,
            status: "online",
            status_source: "observed",
            drift: false,
            controllable: false,
            enabled: true,
            lifecycle_policy: "desired_state",
            has_capabilities: false,
            port: 8080,
            runtime: "external",
            tags: [],
            deployed_revision: null,
          },
          {
            node_id: "workstation-1",
            title: "Workstation",
            category: "Hosts",
            host_label: "workstation-1.home.arpa",
            launch_url: "http://192.168.2.10:8780",
            launch_note: null,
            public_url: null,
            status: "online",
            status_source: "observed",
            drift: false,
            controllable: false,
            enabled: true,
            lifecycle_policy: "desired_state",
            has_capabilities: false,
            port: 8780,
            runtime: "systemd",
            tags: [],
            deployed_revision: null,
          },
        ]}
        categories={["Infrastructure", "Hosts"]}
        onQueryMetrics={async () => sampleResult}
        onProbeFleet={async () => {}}
        onToggle={() => {}}
      />,
    );
    await waitFor(() => expect(screen.getByText("DNS Latency")).toBeTruthy());
    expect(screen.getByText("3.4 ms")).toBeTruthy();
    expect(screen.getByText("34.2%")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Probe fleet" }));
    await waitFor(() => expect(screen.getByRole("status")).toBeTruthy());
    cleanup();

    // App shell navigates to Metrics view and wires inventory.query-metrics
    const origFetch = globalThis.fetch;
    globalThis.fetch = (async (input: string | URL) => {
      const url = String(input);
      if (url.includes("/inventory/actions/query-metrics")) {
        return new Response(JSON.stringify(sampleResult), { status: 200 });
      }
      return new Response(JSON.stringify({}), { status: 200 });
    }) as unknown as typeof fetch;
    try {
      render(
        <App
          initialStates={SAMPLE_STATES}
          initialDescriptors={SAMPLE_DESCRIPTORS}
          disableLiveFetch
        />,
      );
      fireEvent.click(screen.getByLabelText("Toggle operator sidebar"));
      fireEvent.click(screen.getByRole("button", { name: "Metrics" }));
      await waitFor(() => expect(screen.getByRole("heading", { name: "Metrics" })).toBeTruthy());
      await waitFor(() => expect(screen.getByText("CPU Usage")).toBeTruthy());
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});

describe("Plan generated-artifact diffs", () => {
  test("lineDiff marks kept, removed, and added lines", () => {
    expect(
      lineDiff("a: 1\nb: 2\n", "a: 1\nb: 3\nc: 4\n").map((line) => `${line.op}${line.text}`),
    ).toEqual([" a: 1", "-b: 2", "+b: 3", "+c: 4"]);
    expect(lineDiff("", "x\n").map((line) => line.op)).toEqual(["+"]);
    expect(lineDiff("x\n", "").map((line) => line.op)).toEqual(["-"]);
  });

  test("PlanView renders rendered:prometheus.yml changes as a line diff", () => {
    const plan = structuredClone(SAMPLE_STATES.planner?.state.last_plan) as Record<string, unknown>;
    const phases = plan.phases as { steps: { changes: unknown[] }[] }[];
    const step = phases[0]?.steps[0];
    expect(step).toBeTruthy();
    step?.changes.push({
      field: "rendered:prometheus.yml",
      before: "scrape_configs:\n- job_name: node\n",
      after: "scrape_configs:\n- job_name: homelab-fleet\n",
    });
    render(
      <PlanView
        drafts={SAMPLE_STATES.topology?.state.drafts as never}
        lastPlan={plan as never}
        onSimulate={async () => null}
      />,
    );
    expect(screen.getByText("- - job_name: node")).toBeTruthy();
    expect(screen.getByText("+ - job_name: homelab-fleet")).toBeTruthy();
    expect(screen.getByText("scrape_configs:", { exact: false })).toBeTruthy();
  });
});

describe("DashboardView deployed revisions", () => {
  test("surfaces healthy-but-stale, current, build-failed, and offline+current independently of HTTP health", () => {
    const baseCard = {
      category: "AI & Creative",
      host_label: "Brain & Interconnect",
      launch_note: null,
      public_url: null,
      port: 8000,
      status_source: "observed" as const,
      drift: false,
      controllable: false,
      enabled: true,
      lifecycle_policy: "desired_state" as const,
      has_capabilities: false,
      runtime: "docker",
      tags: ["ai", "docker"],
    };
    render(
      <DashboardView
        categories={["AI & Creative"]}
        cards={[
          {
            ...baseCard,
            node_id: "sillytavern-stale",
            title: "SillyTavern",
            launch_url: "http://sillytavern.internal",
            status: "online",
            deployed_revision: {
              node_id: "sillytavern-stale",
              compose_service: "sillytavern",
              deployed_sha: "1111111aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              built_at: 1765886280,
              branch: "main",
              target_sha: "2222222bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
              commits_behind: 3,
              status: "stale",
              last_checked_at: 1765886400,
              last_build_ok: true,
              repo: "SillyTavern/SillyTavern",
            },
          },
          {
            ...baseCard,
            node_id: "sillytavern-current",
            title: "Current App",
            launch_url: "http://current.internal",
            status: "offline",
            deployed_revision: {
              node_id: "sillytavern-current",
              compose_service: "current",
              deployed_sha: "3333333ccccccccccccccccccccccccccccccccc",
              built_at: 1765886280,
              branch: null,
              target_sha: "3333333ccccccccccccccccccccccccccccccccc",
              commits_behind: 0,
              status: "current",
              last_checked_at: null,
              last_build_ok: true,
              repo: null,
            },
          },
          {
            ...baseCard,
            node_id: "sillytavern-failed-build",
            title: "Failed Build App",
            launch_url: "http://failed-build.internal",
            status: "online",
            deployed_revision: {
              node_id: "sillytavern-failed-build",
              compose_service: "failed-build",
              deployed_sha: "4444444ddddddddddddddddddddddddddddddddd",
              built_at: Number.NaN,
              branch: "release",
              target_sha: "5555555eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
              commits_behind: null,
              status: "stale",
              last_checked_at: null,
              last_build_ok: false,
              repo: null,
            },
          },
          {
            ...baseCard,
            node_id: "no-rev-app",
            title: "Static App",
            launch_url: "http://static.internal",
            status: "online",
            deployed_revision: null,
          },
        ]}
        onToggle={() => {}}
      />,
    );

    const rows = screen.getAllByTestId("deployed-revision");
    // Static App with deployed_revision=null emits no revision container.
    expect(rows).toHaveLength(3);
    // Healthy-but-stale shows online AND stale badge, SHA lag arrow, commits behind, branch, and UTC timestamp.
    expect(screen.getAllByText("online").length).toBeGreaterThanOrEqual(2);
    expect(screen.getAllByText("stale")).toHaveLength(2);
    expect(screen.getByText("1111111")).toBeTruthy();
    expect(screen.getByText("2222222")).toBeTruthy();
    expect(screen.getByText("(3 behind)")).toBeTruthy();
    expect(screen.getByText("main")).toBeTruthy();
    expect(screen.getAllByText("2025-12-16 11:58 UTC").length).toBeGreaterThanOrEqual(1);
    // Offline-but-current shows offline health badge with quiet SHA chip and omits "(0 behind)".
    expect(screen.getByText("offline")).toBeTruthy();
    expect(screen.getByText("3333333")).toBeTruthy();
    expect(screen.queryByText("(0 behind)")).toBeNull();
    // Failed build surfaces explicit build failed badge and tolerates non-finite built_at without throwing.
    expect(screen.getByText("build failed")).toBeTruthy();
    expect(screen.getByText("4444444")).toBeTruthy();
    expect(screen.getByText("5555555")).toBeTruthy();
  });
});
