// Loopback-only host and Origin validation helpers for the Bun local development proxy (dev.ts).

const LOOPBACK_HOSTS = new Set<string>(["127.0.0.1", "localhost", "::1", "[::1]"]);

export function isLoopbackHost(hostname: string): boolean {
  return LOOPBACK_HOSTS.has(hostname.trim().toLowerCase());
}

export function buildAllowedDevOrigins(hostname: string, port: number): Set<string> {
  const trimmed = hostname.trim().toLowerCase();
  if (!isLoopbackHost(trimmed)) {
    throw new Error(
      `web/dev.ts only permits loopback HOST bindings (127.0.0.1, localhost, ::1), got ${JSON.stringify(hostname)}`,
    );
  }
  const origins = new Set<string>();
  for (const host of ["127.0.0.1", "localhost", "[::1]"]) {
    origins.add(`http://${host}:${port}`);
    if (port === 80) origins.add(`http://${host}`);
  }
  return origins;
}

export function buildAllowedDevHosts(hostname: string, port: number): Set<string> {
  const trimmed = hostname.trim().toLowerCase();
  if (!isLoopbackHost(trimmed)) {
    throw new Error(
      `web/dev.ts only permits loopback HOST bindings (127.0.0.1, localhost, ::1), got ${JSON.stringify(hostname)}`,
    );
  }
  const hosts = new Set<string>();
  for (const host of ["127.0.0.1", "localhost", "[::1]"]) {
    hosts.add(`${host}:${port}`);
    if (port === 80) hosts.add(host);
  }
  return hosts;
}

export function isAllowedDevHost(hostHeader: string | null, allowedHosts: Set<string>): boolean {
  if (hostHeader === null) return false;
  return allowedHosts.has(hostHeader.trim().toLowerCase());
}

export function isAllowedDevOrigin(
  originHeader: string | null,
  allowedOrigins: Set<string>,
): boolean {
  if (originHeader === null) return true;
  return allowedOrigins.has(originHeader.trim().toLowerCase());
}
