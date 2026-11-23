import { afterEach, describe, expect, mock, test } from "bun:test";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import {
  ApiError,
  applyStreamMessage,
  callServiceAction,
  fetchDescriptors,
  fetchServiceConfig,
  fetchServiceState,
  safeHttpUrl,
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

import { ORIGINAL_FETCH, ORIGINAL_WS, SAMPLE_DESCRIPTORS, SAMPLE_SCHEMA } from "./fixtures";

afterEach(() => {
  cleanup();
  globalThis.fetch = ORIGINAL_FETCH;
  globalThis.WebSocket = ORIGINAL_WS;
});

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

  test("deduplicates trailing duration 's' in SchemaForm and formats relative-time in SchemaView", () => {
    const schema: JsonSchema = {
      type: "object",
      properties: {
        enrollment_ttl_s: { type: "integer", "x-ui": { widget: "duration" } },
        approval_ttl_s: { type: "integer", "x-ui": { widget: "duration" } },
        last_scanned_at: { type: "number", "x-ui": { format: "relative-time" } },
      },
    };
    const { container } = render(
      <div>
        <SchemaForm
          schema={schema}
          value={{ enrollment_ttl_s: 86400, approval_ttl_s: 900 }}
          onChange={() => {}}
        />
        <SchemaView schema={schema} value={{ last_scanned_at: 1795360800 }} />
      </div>,
    );
    const labels = Array.from(container.querySelectorAll("label")).map((el) =>
      el.textContent?.trim(),
    );
    expect(labels).toContain("Enrollment TTL(s)");
    expect(labels).toContain("Approval TTL(s)");
    expect(labels.some((t) => t?.includes("TTL s"))).toBe(false);
    const timeEl = container.querySelector("time");
    expect(timeEl?.textContent).toContain("UTC");
  });
});
