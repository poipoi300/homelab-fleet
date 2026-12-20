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
export type DeployedRevisionSummary = components["schemas"]["DeployedRevisionSummary"];
export type DashboardState = components["schemas"]["DashboardState"];
export type ManagedServiceCapabilities = components["schemas"]["ManagedServiceCapabilities"];
export type CapabilitiesState = components["schemas"]["CapabilitiesState"];
export type FleetRackSnapshot = components["schemas"]["FleetRackSnapshot"];
export type FleetNode = components["schemas"]["FleetNode"];
export type TopologyEdge = components["schemas"]["TopologyEdge"];
export type Draft = components["schemas"]["Draft"];
export type TopologyState = components["schemas"]["TopologyState"];
export type DriverDescriptor = components["schemas"]["DriverDescriptor"];
export type DriversState = components["schemas"]["DriversState"];
export type SocketSpec = components["schemas"]["SocketSpec"];
export type ExecutionPlan = components["schemas"]["ExecutionPlan"];
export type ExecutionRun = components["schemas"]["ExecutionRun"];
export type StepOutcome = components["schemas"]["StepOutcome"];
export type PlannerState = components["schemas"]["PlannerState"];
export type PlanStep = components["schemas"]["PlanStep"];
export type ApprovalReceipt = components["schemas"]["ApprovalReceipt"];
export type ApplyResult = components["schemas"]["ApplyResult"];
export type NodeProfile = components["schemas"]["NodeProfile"];
export type HardwareMixin = components["schemas"]["HardwareMixin"];
export type ResolvedProfile = components["schemas"]["ResolvedProfile"];
export type ProvisioningBundle = components["schemas"]["ProvisioningBundle"];
export type CloneBladeResult = components["schemas"]["CloneBladeResult"];
export type Done = components["schemas"]["Done"];
export type InventoryState = components["schemas"]["InventoryState"];
export type NodeObservation = components["schemas"]["NodeObservation"];
export type MetricPoint = components["schemas"]["MetricPoint"];
export type MetricSeries = components["schemas"]["MetricSeries"];
export type SpecFieldChange = components["schemas"]["SpecFieldChange"];
export type SpecRevisionEntry = components["schemas"]["SpecRevisionEntry"];
export type NodeSpecsCard = components["schemas"]["NodeSpecsCard"];
export type MetricsQueryResult = components["schemas"]["MetricsQueryResult"];
export type MetricWindow = MetricsQueryResult["window"];
export type AuditEntry = components["schemas"]["AuditEntry"];
export type AuditState = components["schemas"]["AuditState"];
export type WorkerAccess = components["schemas"]["WorkerAccess"];
export type WorkerAccessReport = components["schemas"]["WorkerAccessReport"];
export type GitHubDevicePrompt = components["schemas"]["GitHubDevicePrompt"];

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

/** Whether a URL hostname names the machine resolving it: localhost, 127.0.0.0/8, ::1, or IPv4-mapped loopback. */
export function isLoopbackHostname(hostname: string): boolean {
  const host = hostname
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.$/, "");
  return (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    /^127(\.\d{1,3}){3}$/.test(host) ||
    host === "::1" ||
    /^::ffff:(127\.|7f[0-9a-f]{2}:)/.test(host)
  );
}

/** A loopback launch URL opens the viewer's own machine unless this page was itself opened over loopback. */
export function reachableFromViewer(href: string, viewerHostname: string): boolean {
  if (viewerHostname === "" || isLoopbackHostname(viewerHostname)) return true;
  return !isLoopbackHostname(new URL(href).hostname);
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

function formatApiErrorDetail(detail: unknown, fallback: string): string {
  if (typeof detail === "string" && detail.trim()) return detail;
  if (Array.isArray(detail)) {
    const parts = detail
      .map((entry) => {
        if (typeof entry === "string") return entry;
        if (entry && typeof entry === "object") {
          const rec = entry as { loc?: unknown; msg?: unknown };
          const loc = Array.isArray(rec.loc)
            ? rec.loc
                .filter((seg) => seg !== "body")
                .map((seg) => String(seg))
                .join(".")
            : "";
          const msg = typeof rec.msg === "string" ? rec.msg : JSON.stringify(entry);
          return loc ? `${loc}: ${msg}` : msg;
        }
        return String(entry);
      })
      .filter(Boolean);
    if (parts.length > 0) return parts.join("; ");
  }
  if (detail && typeof detail === "object") return JSON.stringify(detail);
  return fallback;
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
      detail?: unknown;
    };
    throw new ApiError(response.status, formatApiErrorDetail(body.detail, response.statusText));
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
      detail?: unknown;
    };
    throw new ApiError(response.status, formatApiErrorDetail(body.detail, response.statusText));
  }
  return (await response.json()) as T;
}

const WORKER_ACCESS_PATH = "/api/services/monitoring/worker-access";

export async function fetchWorkerAccess(
  signal: AbortSignal,
  fresh: boolean,
): Promise<WorkerAccessReport> {
  const response = await fetch(fresh ? `${WORKER_ACCESS_PATH}?refresh=true` : WORKER_ACCESS_PATH, {
    cache: "no-store",
    signal,
  });
  if (!response.ok) throw new ApiError(response.status, "Cannot check worker access.");
  const report = (await response.json()) as WorkerAccessReport;
  if (!Array.isArray(report.workers)) throw new Error("Invalid worker access report.");
  return report;
}

async function githubLoginRequest(
  nodeId: string,
  action: { method: "POST" } | { method: "DELETE"; attemptId: string },
) {
  const response = await fetch(`${WORKER_ACCESS_PATH}/${encodeURIComponent(nodeId)}/github`, {
    method: action.method,
    cache: "no-store",
    headers: {
      "X-Fleet-Action": "github-login",
      ...(action.method === "DELETE" ? { "X-Fleet-Attempt": action.attemptId } : {}),
    },
  });
  if (!response.ok) throw new ApiError(response.status, "GitHub sign-in request failed.");
  return response;
}

export async function startGitHubLogin(nodeId: string): Promise<GitHubDevicePrompt> {
  const response = await githubLoginRequest(nodeId, { method: "POST" });
  return (await response.json()) as GitHubDevicePrompt;
}

export async function cancelGitHubLogin(nodeId: string, attemptId: string): Promise<void> {
  await githubLoginRequest(nodeId, { method: "DELETE", attemptId });
}
