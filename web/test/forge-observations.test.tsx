import { afterEach, expect, test } from "bun:test";
import { cleanup, render, screen, within } from "@testing-library/react";
import { App } from "@/App";
import type { DashboardState } from "@/api/client";
import { SAMPLE_DESCRIPTORS, SAMPLE_STATES } from "./fixtures";

afterEach(cleanup);

test("Dashboard shows observed Forge checkouts and expires a worker without dropping its rows", async () => {
  const now = Date.now() / 1000;
  const unobserved = { machine: null, observed_at: null, generated_at: null, stale_at: null };
  const forge: DashboardState["forge"] = {
    workers: [
      {
        worker_id: "worker-a",
        machine: "worker-synth",
        observed_at: now,
        generated_at: now,
        stale_at: now + 0.2,
        error: null,
      },
      { ...unobserved, worker_id: "worker-b", error: "timeout" },
      { ...unobserved, worker_id: "worker-c", error: null },
    ],
    projects: [
      {
        canonical_origin: "github.com/example/demo",
        checkouts: [
          {
            worker_id: "worker-a",
            project: {
              id: "demo",
              git: {
                canonical_origin: "github.com/example/demo",
                branch: "main",
                head_sha: "0123456789abcdef0123456789abcdef01234567",
              },
              gates: { checks_result: "passing", checks_passed: 1, checks_total: 1 },
              services: [{ id: "api", state: "running", owner: "dashboard", port: 41234 }],
              deployments: [{ id: "sso-app", health: "down", status_code: 302 }],
            },
          },
        ],
      },
      {
        canonical_origin: null,
        checkouts: [
          {
            worker_id: "worker-a",
            project: {
              id: "local-demo",
              git: null,
              gates: { checks_result: null, checks_passed: null, checks_total: null },
              services: [],
              deployments: [],
            },
          },
        ],
      },
    ],
  };

  render(
    <App
      initialDescriptors={SAMPLE_DESCRIPTORS}
      initialStates={{
        ...SAMPLE_STATES,
        dashboard: { rev: 2, state: { ...SAMPLE_STATES.dashboard?.state, forge } },
      }}
      disableLiveFetch
    />,
  );
  const view = within(screen.getByRole("region", { name: "Forge worker observations" }));
  expect(view.getByText("Fresh")).toBeTruthy();
  expect(view.getByText("Unavailable")).toBeTruthy();
  expect(view.getByText("Pending")).toBeTruthy();
  expect(view.getByText("Poll timed out")).toBeTruthy();
  expect(view.getByRole("heading", { name: "github.com/example/demo" })).toBeTruthy();
  expect(view.getByRole("heading", { name: "local-demo" })).toBeTruthy();
  expect(view.getByText("Checks passing")).toBeTruthy();
  expect(view.getByText("0123456")).toBeTruthy();
  expect(view.getByText("302")).toBeTruthy();
  expect(view.queryByRole("button")).toBeNull();
  expect(await view.findByText("Stale")).toBeTruthy();
  expect(view.getByText(":41234")).toBeTruthy();
  expect(screen.getByText("SillyTavern")).toBeTruthy();
});
