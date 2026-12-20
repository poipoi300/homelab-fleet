import { afterEach, expect, test } from "bun:test";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { App } from "@/App";
import type { WorkerAccess, WorkerAccessReport } from "@/api/client";
import { ORIGINAL_FETCH, ORIGINAL_WS } from "./fixtures";

const path = "/api/services/monitoring/worker-access";
const code = "ABCD-EFGH";

afterEach(() => {
  cleanup();
  globalThis.fetch = ORIGINAL_FETCH;
  globalThis.WebSocket = ORIGINAL_WS;
});

function worker(status: WorkerAccess["status"], id = "blade-1"): WorkerAccess {
  return {
    node_id: id,
    label: id === "blade-1" ? "Blade One" : id,
    status,
    attempt_id: status === "pending" ? `sign-in-${id}` : null,
  };
}

function setup(workers = [worker("sign_in_required")], can_login = true) {
  const report: WorkerAccessReport = { can_login, workers };
  const calls: { url: string; options: RequestInit }[] = [];
  const api = {
    report,
    calls,
    status: async () => Response.json(report),
    start: async () => {
      report.workers = [worker("pending")];
      return Response.json({
        attempt_id: "sign-in-blade-1",
        user_code: code,
        expires_at: Date.now() / 1000 + 600,
      });
    },
    cancel: async () => {
      report.workers = [worker("sign_in_required")];
      return new Response(null, { status: 204 });
    },
  };
  globalThis.WebSocket = class {
    close() {}
  } as unknown as typeof WebSocket;
  globalThis.fetch = (async (input: string | Request | URL, options: RequestInit = {}) => {
    const url = String(input);
    if (!url.startsWith(path)) return Response.json(url === "/api/services" ? [] : {});
    calls.push({ url, options });
    if (options.method === "DELETE") return await api.cancel();
    if (options.method === "POST") return await api.start();
    return await api.status();
  }) as typeof fetch;
  return api;
}

function click(name: string | RegExp) {
  fireEvent.click(screen.getByRole("button", { name }));
}

async function openAccess() {
  render(<App />);
  fireEvent.click(await screen.findByRole("button", { name: /Review GitHub access/ }));
}

test("dashboard warning and sidebar count cover each worker that needs attention", async () => {
  const api = setup([
    worker("ready"),
    worker("sign_in_required", "A"),
    worker("failed", "B"),
    worker("not_configured", "C"),
    worker("unavailable", "D"),
    worker("missing_cli", "E"),
    { ...worker("pending", "F"), attempt_id: null },
  ]);
  render(<App />);
  expect(await screen.findByText("Review GitHub access for 6 workers")).toBeTruthy();
  expect(screen.queryByText("Worker access")).toBeNull();
  click("Toggle operator sidebar");
  click(/Worker access 6 needing attention/);
  for (const text of [
    "Signed in",
    "Sign-in required",
    "Sign-in failed",
    "Worker SSH not configured",
    "Check unavailable",
    "GitHub CLI missing",
    "Awaiting approval",
  ]) {
    expect(screen.getByText(text)).toBeTruthy();
  }
  expect(screen.getAllByRole("button", { name: /Sign in to GitHub on/ })).toHaveLength(2);
  expect(screen.queryByRole("button", { name: /Cancel sign-in/ })).toBeNull();
  expect(api.calls).toHaveLength(1);
  expect(api.calls[0]?.options.cache).toBe("no-store");
  api.report.workers = [worker("ready")];
  await act(async () => click("Check again"));
  expect(api.calls.at(-1)?.url).toBe(`${path}?refresh=true`);
  expect(screen.queryByText("Sign-in required")).toBeNull();
  await act(async () => click("Dashboard"));
  expect(screen.queryByText(/Review GitHub access/)).toBeNull();
});

test("only the requesting operator sees a one-time code, and cancel clears it immediately", async () => {
  const api = setup();
  await openAccess();
  expect(api.calls).toHaveLength(1);
  click("Sign in to GitHub on Blade One");
  expect(await screen.findByText(code)).toBeTruthy();
  const link = screen.getByRole("link", { name: "Open GitHub" });
  expect(link.getAttribute("href")).toBe("https://github.com/login/device");
  expect(link.getAttribute("target")).toBe("_blank");
  expect(link.getAttribute("rel")).toContain("noreferrer");
  expect(JSON.stringify(window.localStorage)).not.toContain(code);
  expect(JSON.stringify(window.sessionStorage)).not.toContain(code);
  click("Cancel sign-in for Blade One");
  expect(screen.queryByText(code)).toBeNull();
  expect(await screen.findByText("Sign-in required")).toBeTruthy();
  const actions = api.calls.filter(({ options }) => options.method);
  expect(actions.map(({ options }) => options.method)).toEqual(["POST", "DELETE"]);
  for (const action of actions) {
    expect(action.url).toBe(`${path}/blade-1/github`);
    expect(action.options.headers).toEqual({
      "X-Fleet-Action": "github-login",
      ...(action.options.method === "DELETE" ? { "X-Fleet-Attempt": "sign-in-blade-1" } : {}),
    });
    expect(action.options.body).toBeUndefined();
  }
  expect(JSON.stringify(api.calls)).not.toContain(code);
});

test("leaving the view drops the prompt and a fresh sign-in clears when permission changes", async () => {
  const api = setup();
  await openAccess();
  click(/Sign in to GitHub on/);
  await screen.findByText(code);
  click("Toggle operator sidebar");
  click("Dashboard");
  click("Review GitHub access for 1 worker");
  expect(screen.queryByText(code)).toBeNull();
  expect(screen.getByText(/If you lost it/)).toBeTruthy();
  click(/Cancel sign-in/);
  await screen.findByText("Sign-in required");
  click(/Sign in to GitHub on/);
  await screen.findByText(code);
  api.report.can_login = false;
  click("Check again");
  await screen.findByText(/Only operators/);
  expect(screen.queryByText(code)).toBeNull();
  expect(screen.queryByRole("button", { name: /Cancel sign-in/ })).toBeNull();
  api.report.workers = [worker("sign_in_required")];
  click("Check again");
  await screen.findByText("Sign-in required");
  expect(screen.queryByRole("button", { name: /Sign in to GitHub/ })).toBeNull();
});

test("a status change clears the prompt even if a later attempt is pending", async () => {
  const api = setup();
  await openAccess();
  click(/Sign in to GitHub on/);
  await screen.findByText(code);
  api.report.workers = [worker("failed")];
  click("Check again");
  await screen.findByText("Sign-in failed");
  expect(screen.queryByText(code)).toBeNull();
  api.report.workers = [worker("pending")];
  click("Check again");
  await screen.findByText("Awaiting approval");
  expect(screen.queryByText(code)).toBeNull();
});

test("device codes expire locally without waiting for a status poll", async () => {
  const api = setup();
  api.start = async () => {
    api.report.workers = [worker("pending")];
    return Response.json({
      attempt_id: "sign-in-blade-1",
      user_code: code,
      expires_at: Date.now() / 1000 + 0.3,
    });
  };
  await openAccess();
  click(/Sign in to GitHub on/);
  await screen.findByText(code);
  await screen.findByText(/This code expired/);
  expect(screen.queryByText(code)).toBeNull();
  api.report.workers = [worker("failed")];
  click("Check again");
  await screen.findByText("Sign-in failed");
  expect(screen.queryAllByText(/This code expired/)).toHaveLength(0);
});

test("failed checks and actions show safe errors and recover", async () => {
  const api = setup([]);
  const fail = async () => new Response("private details", { status: 403 });
  api.status = fail;
  render(<App />);
  click("Toggle operator sidebar");
  click("Worker access");
  await screen.findByText(/couldn’t check worker access/);
  api.status = async () => Response.json({});
  click("Check again");
  await screen.findByRole("button", { name: "Check again" });
  expect(screen.getByText(/couldn’t check worker access/)).toBeTruthy();
  api.status = async () => Response.json(api.report);
  click("Check again");
  await screen.findByText("No live workers found.");
  api.report.workers = [worker("failed")];
  click("Check again");
  await screen.findByText("Sign-in failed");
  api.start = fail;
  click(/Sign in to GitHub on/);
  await screen.findByText(/Couldn’t start sign-in/);
  api.report.workers = [worker("pending")];
  click("Check again");
  await screen.findByText("Awaiting approval");
  api.cancel = fail;
  click(/Cancel sign-in/);
  await screen.findByText(/Couldn’t cancel sign-in/);
  expect(document.body.textContent).not.toContain("private details");
});

test("a late response cannot reveal a code after the operator leaves", async () => {
  const api = setup();
  let resolve!: (response: Response) => void;
  api.start = () =>
    new Promise((done) => {
      resolve = done;
    });
  await openAccess();
  click(/Sign in to GitHub on/);
  click("Toggle operator sidebar");
  click("Dashboard");
  click("Review GitHub access for 1 worker");
  api.report.workers = [worker("pending")];
  await act(async () => {
    resolve(
      Response.json({
        attempt_id: "sign-in-blade-1",
        user_code: code,
        expires_at: Date.now() / 1000 + 600,
      }),
    );
  });
  await screen.findByText("Awaiting approval");
  expect(screen.queryByText(code)).toBeNull();
});

test("a late sign-in response cannot restart polling after the app closes", async () => {
  const api = setup();
  let resolve!: (response: Response) => void;
  api.start = () =>
    new Promise((done) => {
      resolve = done;
    });
  await openAccess();
  click(/Sign in to GitHub on/);
  cleanup();
  await act(async () => {
    resolve(
      Response.json({
        attempt_id: "sign-in-blade-1",
        user_code: code,
        expires_at: Date.now() / 1000 + 600,
      }),
    );
  });
  expect(api.calls).toHaveLength(2);
});

test("disabled live fetching also applies inside the worker access view", () => {
  const api = setup();
  render(<App disableLiveFetch />);
  click("Toggle operator sidebar");
  click("Worker access");
  screen.queryByRole("button", { name: "Check again" })?.click();
  expect(api.calls).toHaveLength(0);
});

test("overlapping sign-ins keep both codes with their own worker", async () => {
  const api = setup([worker("sign_in_required"), worker("sign_in_required", "blade-2")]);
  await openAccess();
  let endPreviousCheck!: (response: Response) => void;
  api.status = () =>
    new Promise((resolve) => {
      endPreviousCheck = resolve;
    });
  await act(async () => click("Sign in to GitHub on Blade One"));
  api.status = async () => Response.json(api.report);
  api.start = async () => {
    api.report.workers.push(worker("pending", "blade-2"));
    return Response.json({
      attempt_id: "sign-in-blade-2",
      user_code: "WXYZ-IJKL",
      expires_at: Date.now() / 1000 + 600,
    });
  };
  await act(async () => click("Sign in to GitHub on blade-2"));
  await act(async () => {
    endPreviousCheck(Response.json({ can_login: false, workers: [] }));
  });
  expect(screen.queryByText(code)?.closest("li")?.textContent).toContain("Blade One");
  expect(screen.queryByText("WXYZ-IJKL")?.closest("li")?.textContent).toContain("blade-2");
});

test("replacing a pending attempt in another tab retires the old code, timer and cancel button", async () => {
  const api = setup();
  api.start = async () => {
    api.report.workers = [{ ...worker("pending"), attempt_id: "attempt-1" }];
    return Response.json({
      attempt_id: "attempt-1",
      user_code: code,
      expires_at: Date.now() / 1000 + 0.4,
    });
  };
  await openAccess();
  click(/Sign in to GitHub on/);
  await screen.findByText(code);
  const oldCancel = screen.getByRole("button", { name: /Cancel sign-in/ });
  api.report.workers = [{ ...worker("pending"), attempt_id: "attempt-2" }];
  await act(async () => click("Check again"));
  expect(screen.queryAllByText(code)).toHaveLength(0);
  expect(oldCancel.isConnected).toBe(false);
  await act(async () => {
    await new Promise((done) => setTimeout(done, 450));
  });
  expect(screen.queryAllByText(/This code expired/)).toHaveLength(0);
  expect(screen.getByText(/If you lost it/)).toBeTruthy();
  await act(async () => click(/Cancel sign-in/));
  expect(api.calls.find(({ options }) => options.method === "DELETE")?.options.headers).toEqual({
    "X-Fleet-Action": "github-login",
    "X-Fleet-Attempt": "attempt-2",
  });
});

test("a delayed device prompt cannot attach to a newer attempt on the same worker", async () => {
  const api = setup();
  api.start = async () => {
    api.report.workers = [{ ...worker("pending"), attempt_id: "another-tab" }];
    return Response.json({
      attempt_id: "original-tab",
      user_code: code,
      expires_at: Date.now() / 1000 + 600,
    });
  };
  await openAccess();
  await act(async () => click(/Sign in to GitHub on/));
  expect(screen.queryByText(code)).toBeNull();
  expect(screen.getByText(/If you lost it/)).toBeTruthy();
});

test("an unconfirmed code survives a temporary outage but never lost authorization", async () => {
  const api = setup();
  await openAccess();
  const healthy = api.status;
  api.status = async () => new Response(null, { status: 502 });
  await act(async () => click(/Sign in to GitHub on/));
  expect(screen.getByText(/couldn’t check worker access/)).toBeTruthy();
  expect(screen.queryByText(code)).toBeNull();
  expect(screen.queryByRole("button", { name: /Sign in to GitHub on/ })).toBeNull();
  api.status = healthy;
  await act(async () => click("Check again"));
  expect(screen.queryAllByText(code)).toHaveLength(1);
  api.status = async () => {
    throw new TypeError("network unavailable");
  };
  await act(async () => click("Check again"));
  expect(screen.queryByText(code)).toBeNull();
  api.status = healthy;
  await act(async () => click("Check again"));
  expect(screen.queryAllByText(code)).toHaveLength(1);
  api.status = async () => new Response(null, { status: 401 });
  await act(async () => click("Check again"));
  expect(screen.queryByText(code)).toBeNull();
  api.status = healthy;
  await act(async () => click("Check again"));
  expect(screen.queryByText(code)).toBeNull();
  expect(screen.getByText(/If you lost it/)).toBeTruthy();
});
