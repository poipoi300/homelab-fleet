import { applyPatch, type Operation } from "fast-json-patch";
import type { components } from "./schema.d";

export type ActionDescriptor = components["schemas"]["ActionDescriptor"];
export type ServiceDescriptor = components["schemas"]["ServiceDescriptor"];
export type StateSnapshot = components["schemas"]["StateSnapshot"];
export type StatePatch = components["schemas"]["StatePatch"];
export type HelloMessage = components["schemas"]["HelloMessage"];
export type StateMessage = components["schemas"]["StateMessage"];
export type EventMessage = components["schemas"]["EventMessage"];
export type ServiceCard = components["schemas"]["ServiceCard"];
export type DashboardState = components["schemas"]["DashboardState"];
export type FleetRackSnapshot = components["schemas"]["FleetRackSnapshot"];
export type FleetNode = components["schemas"]["FleetNode"];
export type TopologyEdge = components["schemas"]["TopologyEdge"];
export type Draft = components["schemas"]["Draft"];
export type TopologyState = components["schemas"]["TopologyState"];
export type DriverDescriptor = components["schemas"]["DriverDescriptor"];
export type SocketSpec = components["schemas"]["SocketSpec"];
export type ExecutionPlan = components["schemas"]["ExecutionPlan"];
export type PlanStep = components["schemas"]["PlanStep"];
export type ApprovalReceipt = components["schemas"]["ApprovalReceipt"];
export type ApplyResult = components["schemas"]["ApplyResult"];
export type NodeProfile = components["schemas"]["NodeProfile"];
export type HardwareMixin = components["schemas"]["HardwareMixin"];
export type ResolvedProfile = components["schemas"]["ResolvedProfile"];
export type ProvisioningBundle = components["schemas"]["ProvisioningBundle"];

export type StreamMessage = HelloMessage | StateMessage | EventMessage;
export type FleetStates = Record<string, { rev: number; state: Record<string, unknown> }>;

export interface StreamUpdateResult {
  states: FleetStates;
  needsResync: boolean;
}

export class ApiError extends Error {
  readonly status: number;
  readonly detail: string;

  constructor(status: number, detail: string) {
    super(detail);
    this.status = status;
    this.detail = detail;
  }
}

export function safeHttpUrl(raw: string): string | null {
  try {
    const parsed = new URL(raw);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.href;
    }
  } catch {
    // Reject malformed URLs.
  }
  return null;
}

export function applyStreamMessage(
  current: FleetStates,
  message: StreamMessage,
): StreamUpdateResult {
  if (message.kind === "hello") {
    const next: FleetStates = {};
    for (const snap of message.states) {
      next[snap.service] = { rev: snap.rev, state: structuredClone(snap.state) };
    }
    return { states: next, needsResync: false };
  }
  if (message.kind === "state") {
    const existing = current[message.patch.service];
    if (!existing) return { states: current, needsResync: true };
    if (message.patch.rev <= existing.rev) {
      return { states: current, needsResync: false };
    }
    if (message.patch.rev !== existing.rev + 1) {
      return { states: current, needsResync: true };
    }
    try {
      const patched = applyPatch(
        structuredClone(existing.state),
        message.patch.ops as unknown as Operation[],
        false,
        false,
      ).newDocument;
      return {
        states: {
          ...current,
          [message.patch.service]: { rev: message.patch.rev, state: patched },
        },
        needsResync: false,
      };
    } catch {
      return { states: current, needsResync: true };
    }
  }
  return { states: current, needsResync: false };
}

export async function fetchDescriptors(baseUrl = ""): Promise<ServiceDescriptor[]> {
  const response = await fetch(`${baseUrl}/api/services`);
  if (!response.ok) throw new ApiError(response.status, await response.text());
  return (await response.json()) as ServiceDescriptor[];
}

export async function fetchServiceState(
  serviceId: string,
  baseUrl = "",
): Promise<{ rev: number; state: Record<string, unknown> }> {
  const response = await fetch(`${baseUrl}/api/services/${serviceId}/state`);
  if (!response.ok) throw new ApiError(response.status, await response.text());
  return (await response.json()) as { rev: number; state: Record<string, unknown> };
}

export async function fetchServiceConfig(
  serviceId: string,
  baseUrl = "",
): Promise<Record<string, unknown>> {
  const response = await fetch(`${baseUrl}/api/services/${serviceId}/config`);
  if (!response.ok) throw new ApiError(response.status, await response.text());
  return (await response.json()) as Record<string, unknown>;
}

export async function updateServiceConfig(
  serviceId: string,
  config: Record<string, unknown>,
  baseUrl = "",
): Promise<Record<string, unknown>> {
  const response = await fetch(`${baseUrl}/api/services/${serviceId}/config`, {
    method: "PUT",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(config),
  });
  if (!response.ok) {
    const body = (await response.json().catch(() => ({ detail: response.statusText }))) as {
      detail?: string;
    };
    throw new ApiError(response.status, body.detail ?? response.statusText);
  }
  return (await response.json()) as Record<string, unknown>;
}

export async function callServiceAction<T = unknown>(
  serviceId: string,
  actionId: string,
  payload: Record<string, unknown> = {},
  baseUrl = "",
): Promise<T> {
  const response = await fetch(`${baseUrl}/api/services/${serviceId}/actions/${actionId}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!response.ok) {
    const body = (await response.json().catch(() => ({ detail: response.statusText }))) as {
      detail?: string;
    };
    throw new ApiError(response.status, body.detail ?? response.statusText);
  }
  return (await response.json()) as T;
}
