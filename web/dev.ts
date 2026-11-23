import {
  buildAllowedDevHosts,
  buildAllowedDevOrigins,
  isAllowedDevHost,
  isAllowedDevOrigin,
  isLoopbackHost,
} from "./src/api/devOrigin";
import index from "./src/index.html";

const apiUrl = process.env.API_URL ?? "http://127.0.0.1:8780";
const api = new URL(apiUrl);
const devHost = process.env.HOST ?? "127.0.0.1";
const devPort = Number(process.env.PORT ?? 5180);
if (!isLoopbackHost(devHost)) {
  console.error(
    `Refusing non-loopback dev proxy HOST=${devHost}; run behind Caddy + Authelia with --trusted-proxy instead.`,
  );
  process.exit(1);
}
const allowedHosts = buildAllowedDevHosts(devHost, devPort);
const allowedOrigins = buildAllowedDevOrigins(devHost, devPort);

function stripClientProxyHeaders(headers: Headers): void {
  const toDelete: string[] = [];
  for (const key of headers.keys()) {
    const lower = key.toLowerCase();
    if (lower.startsWith("remote-") || lower.startsWith("x-forwarded-") || lower === "forwarded") {
      toDelete.push(key);
    }
  }
  for (const key of toDelete) headers.delete(key);
}

type Upstream = { upstream: WebSocket | null; pending: (string | Uint8Array)[] };

const server = Bun.serve<Upstream>({
  hostname: devHost,
  port: devPort,
  development: { hmr: true, console: true },
  routes: {
    "/api/events": (request: Request, bunServer: Bun.Server<Upstream>) => {
      if (!isAllowedDevHost(request.headers.get("host"), allowedHosts)) {
        return new Response("Invalid host header", { status: 400 });
      }
      if (!isAllowedDevOrigin(request.headers.get("origin"), allowedOrigins)) {
        return new Response("Forbidden origin", { status: 403 });
      }
      if (bunServer.upgrade(request, { data: { upstream: null, pending: [] } })) return undefined;
      return new Response("expected a WebSocket upgrade", { status: 426 });
    },
    "/api/*": async (request: Request) => {
      if (!isAllowedDevHost(request.headers.get("host"), allowedHosts)) {
        return new Response("Invalid host header", { status: 400 });
      }
      if (!isAllowedDevOrigin(request.headers.get("origin"), allowedOrigins)) {
        return new Response("Forbidden origin", { status: 403 });
      }
      const url = new URL(request.url);
      const target = new URL(url.pathname + url.search, api);
      const headers = new Headers(request.headers);
      stripClientProxyHeaders(headers);
      headers.set("host", api.host);
      if (headers.has("origin")) headers.set("origin", api.origin);
      try {
        return await fetch(target, {
          method: request.method,
          headers,
          body: request.body,
        });
      } catch {
        return Response.json(
          { detail: `Upstream API unavailable at ${api.origin}` },
          { status: 502 },
        );
      }
    },
    "/*": index,
  },
  websocket: {
    open(socket) {
      const target = new URL("/api/events", api);
      target.protocol = api.protocol === "https:" ? "wss:" : "ws:";
      const upstream = new WebSocket(target);
      upstream.binaryType = "arraybuffer";
      socket.data.upstream = upstream;
      upstream.onopen = () => {
        for (const message of socket.data.pending) upstream.send(message);
        socket.data.pending = [];
      };
      upstream.onmessage = (event) => {
        if (event.data instanceof ArrayBuffer) {
          socket.send(new Uint8Array(event.data));
        } else if (ArrayBuffer.isView(event.data)) {
          socket.send(
            new Uint8Array(event.data.buffer, event.data.byteOffset, event.data.byteLength),
          );
        } else {
          socket.send(String(event.data));
        }
      };
      upstream.onerror = () => socket.close();
      upstream.onclose = (event) => {
        const code =
          event.code >= 1000 && event.code !== 1005 && event.code !== 1006 && event.code !== 1015
            ? event.code
            : 1000;
        socket.close(code, event.reason);
      };
    },
    message(socket, message) {
      const upstream = socket.data.upstream;
      const payload = message instanceof Uint8Array ? new Uint8Array(message) : String(message);
      if (upstream?.readyState === WebSocket.OPEN) upstream.send(payload);
      else socket.data.pending.push(payload);
    },
    close(socket) {
      socket.data.upstream?.close();
    },
  },
});

console.log(`dev server on ${server.url} (API ${api.origin})`);
