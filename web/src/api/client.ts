import { applyPatch, type Operation } from "fast-json-patch";

export interface ActionDescriptor {
  id: string;
  title: string;
  description: string | null;
  input_schema: Record<string, unknown>;
  output_schema: Record<string, unknown>;
  danger: boolean;
  confirm: boolean;
  query: boolean;
  min_tier: "read_only" | "plan_only" | "apply_safe" | "full_operator";
}

export interface ServiceDescriptor {
  id: string;
  title: string;
  description: string;
  config_schema: Record<string, unknown>;
  state_schema: Record<string, unknown>;
  actions: ActionDescriptor[];
  events: { type: string; schema: Record<string, unknown> }[];
}

export interface StateSnapshot {
  service: string;
  rev: number;
  state: Record<string, unknown>;
}

export interface StatePatch {
  service: string;
  rev: number;
  ops: Operation[];
}

export type StreamMessage =
  | { kind: "hello"; states: StateSnapshot[] }
  | { kind: "state"; patch: StatePatch }
  | { kind: "event"; event: Record<string, unknown> };

export type FleetStates = Record<string, { rev: number; state: Record<string, unknown> }>;

export class ApiError extends Error {
  readonly status: number;
  readonly detail: string;

  constructor(status: number, detail: string) {
    super(detail);
    this.status = status;
    this.detail = detail;
  }
}

export function applyStreamMessage(current: FleetStates, message: StreamMessage): FleetStates {
  if (message.kind === "hello") {
    const next: FleetStates = {};
    for (const snap of message.states) {
      next[snap.service] = { rev: snap.rev, state: structuredClone(snap.state) };
    }
    return next;
  }
  if (message.kind === "state") {
    const existing = current[message.patch.service];
    if (!existing) return current;
    const patched = applyPatch(
      structuredClone(existing.state),
      message.patch.ops,
      false,
      false,
    ).newDocument;
    return {
      ...current,
      [message.patch.service]: { rev: message.patch.rev, state: patched },
    };
  }
  return current;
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

export async function callServiceAction(
  serviceId: string,
  actionId: string,
  payload: Record<string, unknown> = {},
  baseUrl = "",
): Promise<unknown> {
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
  return await response.json();
}
