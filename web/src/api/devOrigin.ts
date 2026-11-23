// Origin validation helper for the Bun local development proxy (dev.ts).

export function buildAllowedDevOrigins(hostname: string, port: number): Set<string> {
  const hosts = new Set<string>(["127.0.0.1", "localhost", "[::1]"]);
  const trimmed = hostname.trim().toLowerCase();
  if (trimmed && trimmed !== "0.0.0.0" && trimmed !== "::") {
    hosts.add(trimmed.includes(":") && !trimmed.startsWith("[") ? `[${trimmed}]` : trimmed);
  }
  const origins = new Set<string>();
  for (const host of hosts) {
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
