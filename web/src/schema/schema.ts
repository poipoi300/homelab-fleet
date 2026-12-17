// JSON Schema + `x-ui` resolution helpers powering SchemaForm and SchemaView.

export type Tone = "good" | "warn" | "bad" | "info" | "neutral";

export interface UiHints {
  widget?: string;
  group?: string;
  order?: number;
  advanced?: boolean;
  hidden?: boolean;
  unit?: string;
  placeholder?: string;
  help?: string;
  format?: string;
  visible_if?: { field: string; equals: unknown };
  enum_labels?: Record<string, string>;
  columns?: string[];
  bind?: "node" | "draft" | "rack";
  tones?: Record<string, Tone>;
  short_label?: string;
}

export interface JsonSchema {
  type?: string | string[];
  title?: string;
  description?: string;
  properties?: Record<string, JsonSchema>;
  required?: string[];
  items?: JsonSchema;
  enum?: unknown[];
  const?: unknown;
  anyOf?: JsonSchema[];
  oneOf?: JsonSchema[];
  allOf?: JsonSchema[];
  $ref?: string;
  $defs?: Record<string, JsonSchema>;
  default?: unknown;
  minimum?: number;
  maximum?: number;
  minLength?: number;
  maxLength?: number;
  "x-ui"?: UiHints;
}

export interface ResolvedField {
  name: string;
  schema: JsonSchema;
  nullable: boolean;
  required: boolean;
  ui: UiHints;
}

export function deref(schema: JsonSchema, root: JsonSchema): JsonSchema {
  let current = schema;
  const seen = new Set<string>();
  while (current.$ref) {
    const ref = current.$ref;
    if (seen.has(ref)) throw new Error(`circular $ref ${ref}`);
    seen.add(ref);
    const name = ref.replace(/^#\/(\$defs|definitions|components\/schemas)\//, "");
    const target = root.$defs?.[name];
    if (!target) return current;
    const { $ref: _ignored, ...siblings } = current;
    const { title: _targetTitle, ...targetRest } = target;
    current = {
      ...targetRest,
      ...siblings,
      ...(target["x-ui"] || siblings["x-ui"]
        ? { "x-ui": { ...target["x-ui"], ...siblings["x-ui"] } }
        : {}),
    };
  }
  return current;
}

export function resolve(
  schema: JsonSchema,
  root: JsonSchema,
): { schema: JsonSchema; nullable: boolean } {
  let current = deref(schema, root);
  let nullable = false;
  if (current.allOf?.length === 1 && current.allOf[0]) {
    const { title: _innerTitle, ...inner } = deref(current.allOf[0], root);
    current = {
      ...inner,
      ...current,
      allOf: undefined,
      ...(inner["x-ui"] || current["x-ui"]
        ? { "x-ui": { ...inner["x-ui"], ...current["x-ui"] } }
        : {}),
    };
  }
  const branches = current.anyOf ?? current.oneOf;
  if (branches) {
    const nonNull = branches.filter((branch) => branch.type !== "null");
    nullable = nonNull.length < branches.length;
    if (nonNull.length === 1 && nonNull[0]) {
      const { title: _innerTitle, ...inner } = resolve(nonNull[0], root).schema;
      current = {
        ...inner,
        ...current,
        anyOf: undefined,
        oneOf: undefined,
        ...(inner["x-ui"] || current["x-ui"]
          ? { "x-ui": { ...inner["x-ui"], ...current["x-ui"] } }
          : {}),
      };
    }
  }
  return { schema: current, nullable };
}

const ACRONYMS: Record<string, string> = {
  api: "API",
  bmc: "BMC",
  cidr: "CIDR",
  dhcp: "DHCP",
  dns: "DNS",
  fqdn: "FQDN",
  http: "HTTP",
  https: "HTTPS",
  id: "ID",
  ids: "IDs",
  ip: "IP",
  ipmi: "IPMI",
  ips: "IPs",
  lan: "LAN",
  mcp: "MCP",
  os: "OS",
  poe: "PoE",
  sha: "SHA",
  sha256: "SHA256",
  ssh: "SSH",
  sso: "SSO",
  t3: "T3",
  tcp: "TCP",
  tls: "TLS",
  ttl: "TTL",
  udp: "UDP",
  url: "URL",
  usb: "USB",
  vlan: "VLAN",
  vlans: "VLANs",
  vpn: "VPN",
  zfs: "ZFS",
};

export function humanize(name: string): string {
  const spaced = name
    .replace(/_/g, " ")
    .replace(/([a-z])([A-Z])/g, "$1 $2")
    .trim();
  const words = spaced.split(/\s+/).filter(Boolean);
  return words
    .map((word, index) => {
      const lower = word.toLowerCase();
      const acronym = ACRONYMS[lower];
      if (acronym) return acronym;
      if (index === 0) return lower.charAt(0).toUpperCase() + lower.slice(1);
      return lower;
    })
    .join(" ");
}

export function labelOf(name: string, schema: JsonSchema): string {
  const autoTitle = name
    .split("_")
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
  if (schema.title && schema.title !== autoTitle) return schema.title;
  return humanize(name);
}

export function fieldsOf(schema: JsonSchema, root: JsonSchema): ResolvedField[] {
  const resolvedRoot = resolve(schema, root).schema;
  const required = new Set(resolvedRoot.required ?? []);
  return Object.entries(resolvedRoot.properties ?? {})
    .map(([name, raw], index) => {
      const { schema: resolved, nullable } = resolve(raw, root);
      return {
        name,
        schema: resolved,
        nullable,
        required: required.has(name),
        ui: resolved["x-ui"] ?? {},
        index,
      };
    })
    .sort((a, b) => (a.ui.order ?? 1000) - (b.ui.order ?? 1000) || a.index - b.index)
    .map(({ index: _idx, ...rest }) => rest);
}

export function isVisible(field: ResolvedField, siblings: Record<string, unknown>): boolean {
  const cond = field.ui.visible_if;
  if (!cond) return true;
  return siblings[cond.field] === cond.equals;
}

export function toneFor(schema: JsonSchema, value: unknown): Tone {
  const tones = schema["x-ui"]?.tones;
  if (!tones) return "neutral";
  return tones[String(value)] ?? "neutral";
}
