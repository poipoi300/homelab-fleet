import { AlertTriangle, CheckCircle2, Circle, Info, XCircle } from "lucide-react";
import { safeHttpUrl } from "@/api/client";
import { fieldsOf, type JsonSchema, labelOf, type Tone, toneFor } from "./schema";

const TONE_STYLES: Record<Tone, string> = {
  good: "border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-700/60 dark:bg-emerald-950/60 dark:text-emerald-300",
  warn: "border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-700/60 dark:bg-amber-950/60 dark:text-amber-300",
  bad: "border-rose-300 bg-rose-50 text-rose-800 dark:border-rose-700/70 dark:bg-rose-950/70 dark:text-rose-300",
  info: "border-sky-300 bg-sky-50 text-sky-800 dark:border-sky-700/60 dark:bg-sky-950/60 dark:text-sky-300",
  neutral:
    "border-slate-300 bg-slate-100 text-slate-700 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-300",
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
    (field) => !field.ui.hidden && field.schema.const === undefined,
  );
  return (
    <dl className="grid grid-cols-[minmax(7rem,auto)_1fr] gap-x-4 gap-y-2 text-xs">
      {entries.map((field) => {
        const raw = value[field.name];
        const formatted = formatScalar(field.schema, raw);
        return (
          <div key={field.name} className="contents">
            <dt className="text-slate-500 dark:text-zinc-400">
              {labelOf(field.name, field.schema)}
            </dt>
            <dd className="min-w-0 break-all text-slate-900 dark:text-zinc-100">{formatted}</dd>
          </div>
        );
      })}
    </dl>
  );
}

function formatScalar(schema: JsonSchema, value: unknown) {
  if (value === null || value === undefined) {
    return <span className="text-slate-400 dark:text-zinc-500">—</span>;
  }
  const format = schema["x-ui"]?.format;
  if (format === "badge") {
    return <StatusBadge label={String(value)} tone={toneFor(schema, value)} />;
  }
  if (format === "code" || format === "path") {
    return (
      <code className="figures font-mono text-slate-800 dark:text-zinc-200">{String(value)}</code>
    );
  }
  if (format === "url") {
    const rawHref = String(value);
    const safeHref = safeHttpUrl(rawHref);
    if (!safeHref) {
      return <code className="font-mono text-rose-700 dark:text-rose-300">{rawHref}</code>;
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
    return (
      <code className="font-mono text-slate-700 dark:text-zinc-300">{JSON.stringify(value)}</code>
    );
  }
  return <span className="figures">{String(value)}</span>;
}
