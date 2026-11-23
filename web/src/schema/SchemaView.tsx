import { AlertTriangle, CheckCircle2, Circle, Info, XCircle } from "lucide-react";
import { safeHttpUrl } from "@/api/client";
import { fieldsOf, isVisible, type JsonSchema, labelOf, type Tone, toneFor } from "./schema";

const TONE_STYLES: Record<Tone, string> = {
  good: "border-[var(--fleet-good-border)] bg-[var(--fleet-good-bg)] text-[var(--fleet-good-text)]",
  warn: "border-[var(--fleet-warn-border)] bg-[var(--fleet-warn-bg)] text-[var(--fleet-warn-text)]",
  bad: "border-[var(--fleet-bad-border)] bg-[var(--fleet-bad-bg)] text-[var(--fleet-bad-text)]",
  info: "border-[var(--fleet-info-border)] bg-[var(--fleet-info-bg)] text-[var(--fleet-info-text)]",
  neutral:
    "border-[var(--fleet-neutral-border)] bg-[var(--fleet-neutral-bg)] text-[var(--fleet-neutral-text)]",
};

export function StatusBadge({ label, tone }: { label: string; tone: Tone }) {
  const Icon =
    tone === "good"
      ? CheckCircle2
      : tone === "bad"
        ? XCircle
        : tone === "warn"
          ? AlertTriangle
          : tone === "info"
            ? Info
            : Circle;
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-medium ${TONE_STYLES[tone]}`}
    >
      <Icon aria-hidden className="h-3 w-3 shrink-0" />
      <span>{label}</span>
    </span>
  );
}

export function SchemaView({
  schema,
  value,
}: {
  schema: JsonSchema;
  value: Record<string, unknown>;
}) {
  const entries = fieldsOf(schema, schema).filter(
    (field) => !field.ui.hidden && field.schema.const === undefined && isVisible(field, value),
  );
  return (
    <dl className="grid grid-cols-[minmax(7rem,auto)_1fr] gap-x-4 gap-y-2 text-xs">
      {entries.map((field) => {
        const raw = value[field.name];
        const formatted = formatScalar(field.schema, raw);
        return (
          <div key={field.name} className="contents">
            <dt className="text-[var(--fleet-muted)]">{labelOf(field.name, field.schema)}</dt>
            <dd className="min-w-0 break-all text-[var(--fleet-text)]">{formatted}</dd>
          </div>
        );
      })}
    </dl>
  );
}

function formatScalar(schema: JsonSchema, value: unknown) {
  if (value === null || value === undefined) {
    return <span className="text-[var(--fleet-muted)]">—</span>;
  }
  const format = schema["x-ui"]?.format;
  if (format === "badge") {
    return <StatusBadge label={String(value)} tone={toneFor(schema, value)} />;
  }
  if (format === "code" || format === "path") {
    return <code className="figures font-mono text-[var(--fleet-text)]">{String(value)}</code>;
  }
  if (format === "relative-time" && typeof value === "number" && Number.isFinite(value)) {
    const dt = new Date(value * 1000);
    const iso = dt.toISOString().replace("T", " ").slice(0, 19);
    return (
      <time dateTime={dt.toISOString()} className="figures font-mono text-[var(--fleet-text)]">
        {iso} UTC
      </time>
    );
  }
  if (format === "url") {
    const rawHref = String(value);
    const safeHref = safeHttpUrl(rawHref);
    if (!safeHref) {
      return <code className="font-mono text-[var(--fleet-bad-text)]">{rawHref}</code>;
    }
    return (
      <a
        href={safeHref}
        target="_blank"
        rel="noreferrer"
        className="text-[var(--fleet-accent)] underline-offset-2 hover:underline"
      >
        {rawHref}
      </a>
    );
  }
  if (typeof value === "boolean") return value ? "yes" : "no";
  if (Array.isArray(value)) return value.length ? value.join(", ") : "—";
  if (typeof value === "object") {
    return <code className="font-mono text-[var(--fleet-text)]">{JSON.stringify(value)}</code>;
  }
  return <span className="figures">{String(value)}</span>;
}
