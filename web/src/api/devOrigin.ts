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
  }
  return origins;
}

export function isAllowedDevOrigin(
  originHeader: string | null,
  allowedOrigins: Set<string>,
): boolean {
  if (originHeader === null) return true;
  return allowedOrigins.has(originHeader.trim().toLowerCase());
}
