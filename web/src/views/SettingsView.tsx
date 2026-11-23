import { useEffect, useRef, useState } from "react";
import type { ServiceDescriptor } from "@/api/client";
import { SchemaForm } from "@/schema/SchemaForm";
import type { JsonSchema } from "@/schema/schema";

export function SettingsView({
  descriptors,
  configs,
  onSave,
}: {
  descriptors: ServiceDescriptor[];
  configs: Record<string, Record<string, unknown>>;
  onSave: (serviceId: string, config: Record<string, unknown>) => Promise<void>;
}) {
  const configurable = descriptors.filter((desc) => {
    const props = (desc.config_schema as JsonSchema).properties;
    return props && Object.keys(props).length > 0;
  });
  const [drafts, setDrafts] = useState<Record<string, Record<string, unknown>>>(configs);
  const draftsRef = useRef<Record<string, Record<string, unknown>>>(configs);
  const dirtyRef = useRef<Set<string>>(new Set());
  const [status, setStatus] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    draftsRef.current = drafts;
  }, [drafts]);

  useEffect(() => {
    setDrafts((prev) => {
      const next = { ...prev };
      for (const [serviceId, value] of Object.entries(configs)) {
        if (!dirtyRef.current.has(serviceId)) {
          next[serviceId] = value;
        }
      }
      return next;
    });
  }, [configs]);

  return (
    <section className="mx-auto flex w-full max-w-3xl flex-col gap-6">
      <div>
        <h1 className="text-xl font-semibold text-[var(--fleet-text)]">Settings</h1>
        <p className="text-sm text-[var(--fleet-muted)]">
          Every form below is generated directly from each backend service&apos;s JSON Schema.
        </p>
      </div>
      {status ? (
        <div
          role="status"
          className="rounded-md border border-[var(--fleet-good-border)] bg-[var(--fleet-good-bg)] px-3 py-2 text-xs text-[var(--fleet-good-text)]"
        >
          {status}
        </div>
      ) : null}
      {error ? (
        <div
          role="alert"
          className="rounded-md border border-[var(--fleet-bad-border)] bg-[var(--fleet-bad-bg)] px-3 py-2 text-xs text-[var(--fleet-bad-text)]"
        >
          {error}
        </div>
      ) : null}
      {configurable.map((desc) => {
        const current = drafts[desc.id] ?? configs[desc.id] ?? {};
        return (
          <form
            key={desc.id}
            onSubmit={(event) => {
              event.preventDefault();
              setError(null);
              const submitted = current;
              void onSave(desc.id, submitted)
                .then(() => {
                  if (draftsRef.current[desc.id] === submitted) {
                    dirtyRef.current.delete(desc.id);
                  }
                  setStatus(`Saved ${desc.title} settings.`);
                })
                .catch((err: unknown) => {
                  setStatus(null);
                  setError(`Failed to save ${desc.title}: ${String(err)}`);
                });
            }}
            className="flex flex-col gap-4 rounded-xl border border-[var(--fleet-border)] bg-[var(--fleet-surface)] p-5"
          >
            <div>
              <h2 className="text-sm font-semibold text-[var(--fleet-text)]">{desc.title}</h2>
              <p className="text-xs text-[var(--fleet-muted)]">{desc.description}</p>
            </div>
            <SchemaForm
              schema={desc.config_schema as JsonSchema}
              value={current}
              onChange={(next) => {
                dirtyRef.current.add(desc.id);
                setDrafts((prev) => ({ ...prev, [desc.id]: next }));
              }}
            />
            <button
              type="submit"
              className="self-start rounded-md bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 dark:bg-zinc-100 dark:text-zinc-950 dark:hover:bg-zinc-200"
            >
              Save {desc.title}
            </button>
          </form>
        );
      })}
    </section>
  );
}
