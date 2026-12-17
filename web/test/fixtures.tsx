import { useState } from "react";
import type { FleetStates, ServiceDescriptor } from "@/api/client";
import { SchemaForm } from "@/schema/SchemaForm";
import type { JsonSchema } from "@/schema/schema";

export const ORIGINAL_FETCH = globalThis.fetch;
export const ORIGINAL_WS = globalThis.WebSocket;

export function ControlledVlanForm() {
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

export const SAMPLE_SCHEMA: JsonSchema = {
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

export const SAMPLE_DESCRIPTORS: ServiceDescriptor[] = [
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

export const SAMPLE_NODES = [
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

export const SAMPLE_EDGES = [
  {
    id: "e1",
    source_node: "brain-1",
    source_socket: "workloads",
    target_node: "sillytavern-app",
    target_socket: "hosted-on",
    data: { kind: "hosts_workload", isolation: "native" },
  },
];

export const SAMPLE_STATES: FleetStates = {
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
          public_url: null,
          port: 8000,
          status: "online",
          status_source: "observed",
          drift: false,
          controllable: true,
          enabled: true,
          lifecycle_policy: "desired_state",
          has_capabilities: false,
          runtime: "external",
          tags: ["ai"],
          deployed_revision: null,
        },
        {
          node_id: "bitwarden-app",
          title: "Bitwarden",
          category: "Core",
          host_label: "Brain (.2)",
          launch_url: "https://vault.home.arpa",
          public_url: "https://vault.homelab.example",
          port: 8222,
          status: "unknown",
          status_source: "modeled",
          drift: false,
          controllable: false,
          enabled: true,
          lifecycle_policy: "desired_state",
          has_capabilities: false,
          runtime: "docker",
          tags: ["secrets"],
          deployed_revision: null,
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
              shared_bmc_id: null,
              shared_bmc_label: null,
              shared_bmc_ip: null,
              shared_bmc_mode: null,
            },
            {
              switch_id: "unifi-sw-1",
              port: 2,
              vlan_id: 1,
              poe: false,
              speed_mbps: null,
              target_node_id: null,
              target_label: null,
              shared_bmc_id: null,
              shared_bmc_label: null,
              shared_bmc_ip: null,
              shared_bmc_mode: null,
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
