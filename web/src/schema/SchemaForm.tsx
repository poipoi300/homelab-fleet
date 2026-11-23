import { useEffect, useId, useState } from "react";
import { fieldsOf, isVisible, type JsonSchema, labelOf, type ResolvedField } from "./schema";

export interface SchemaFormProps {
  schema: JsonSchema;
  value: Record<string, unknown>;
  onChange: (next: Record<string, unknown>) => void;
  omit?: string[];
}

const INPUT_CLASS =
  "w-full rounded-md border border-slate-300 bg-slate-50 px-2.5 py-1.5 text-sm text-slate-900 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-100";

function ArrayFieldControl({
  id,
  field,
  value,
  onChange,
}: {
  id: string;
  field: ResolvedField;
  value: unknown;
  onChange: (next: unknown) => void;
}) {
  const serialized = Array.isArray(value) ? value.map(String).join(", ") : "";
  const [draft, setDraft] = useState(serialized);

  useEffect(() => {
    setDraft(serialized);
  }, [serialized]);

  const commit = (text: string) => {
    const itemType = field.schema.items?.type;
    const rawParts = text
      .split(",")
      .map((part) => part.trim())
      .filter(Boolean);
    if (itemType === "integer") {
      const nums = rawParts
        .map((part) => Number.parseInt(part, 10))
        .filter((num) => !Number.isNaN(num));
      onChange(nums);
      return;
    }
    if (itemType === "number") {
      const nums = rawParts.map(Number).filter((num) => !Number.isNaN(num));
      onChange(nums);
      return;
    }
    onChange(rawParts);
  };

  return (
    <input
      id={id}
      type="text"
      value={draft}
      placeholder={field.ui.placeholder ?? "comma-separated values"}
      onChange={(event) => setDraft(event.target.value)}
      onBlur={(event) => commit(event.target.value)}
      onKeyDown={(event) => {
        if (event.key === "Enter") {
          event.preventDefault();
          commit(draft);
        }
      }}
      className={INPUT_CLASS}
    />
  );
}

function renderControl(
  field: ResolvedField,
  id: string,
  value: unknown,
  onChange: (next: unknown) => void,
) {
  const type = Array.isArray(field.schema.type) ? field.schema.type[0] : field.schema.type;

  if (field.schema.enum && field.schema.enum.length > 0) {
    const labels = field.ui.enum_labels ?? {};
    return (
      <select
        id={id}
        value={String(value ?? field.schema.enum[0] ?? "")}
        onChange={(event) => onChange(event.target.value)}
        className={INPUT_CLASS}
      >
        {field.schema.enum.map((option) => {
          const text = String(option);
          return (
            <option key={text} value={text}>
              {labels[text] ?? text}
            </option>
          );
        })}
      </select>
    );
  }

  if (type === "boolean") {
    return (
      <input
        id={id}
        type="checkbox"
        checked={Boolean(value)}
        onChange={(event) => onChange(event.target.checked)}
        className="h-4 w-4 accent-emerald-600 dark:accent-emerald-500"
      />
    );
  }

  if (type === "integer" || type === "number") {
    return (
      <input
        id={id}
        type="number"
        value={value === null || value === undefined ? "" : Number(value)}
        min={field.schema.minimum}
        max={field.schema.maximum}
        onChange={(event) =>
          onChange(
            event.target.value === ""
              ? null
              : type === "integer"
                ? Number.parseInt(event.target.value, 10)
                : Number(event.target.value),
          )
        }
        className={`figures ${INPUT_CLASS}`}
      />
    );
  }

  if (type === "array") {
    return <ArrayFieldControl id={id} field={field} value={value} onChange={onChange} />;
  }

  return (
    <input
      id={id}
      type={field.ui.widget === "secret" ? "password" : "text"}
      value={value === null || value === undefined ? "" : String(value)}
      placeholder={field.ui.placeholder}
      onChange={(event) => onChange(event.target.value)}
      className={INPUT_CLASS}
    />
  );
}

function FieldRow({
  field,
  value,
  onChange,
}: {
  field: ResolvedField;
  value: unknown;
  onChange: (next: unknown) => void;
}) {
  const id = useId();
  const label = labelOf(field.name, field.schema);
  const help = field.ui.help ?? field.schema.description;
  const isBool = field.schema.type === "boolean";

  return (
    <div
      data-field={field.name}
      className={
        isBool
          ? "flex items-center justify-between gap-4 rounded-md border border-slate-200 bg-slate-50 px-3 py-2 dark:border-zinc-800/80 dark:bg-zinc-900/50"
          : "flex flex-col gap-1"
      }
    >
      <div className="flex flex-col gap-0.5">
        <label htmlFor={id} className="text-xs font-medium text-slate-800 dark:text-zinc-200">
          {label}
          {field.ui.unit ? (
            <span className="ml-1 text-slate-500 dark:text-zinc-400">({field.ui.unit})</span>
          ) : null}
        </label>
        {help ? <p className="text-xs text-slate-500 dark:text-zinc-400">{help}</p> : null}
      </div>
      {renderControl(field, id, value, onChange)}
    </div>
  );
}

export function SchemaForm({ schema, value, onChange, omit = [] }: SchemaFormProps) {
  const [showAdvanced, setShowAdvanced] = useState(false);
  const all = fieldsOf(schema, schema).filter(
    (field) =>
      !field.ui.hidden &&
      !field.ui.bind &&
      !omit.includes(field.name) &&
      field.schema.const === undefined &&
      isVisible(field, value),
  );
  const regular = all.filter((field) => !field.ui.advanced);
  const advanced = all.filter((field) => field.ui.advanced);

  const setField = (name: string, next: unknown) => onChange({ ...value, [name]: next });

  return (
    <div className="flex flex-col gap-3">
      {regular.map((field) => (
        <FieldRow
          key={field.name}
          field={field}
          value={value[field.name]}
          onChange={(next) => setField(field.name, next)}
        />
      ))}
      {advanced.length > 0 ? (
        <div className="flex flex-col gap-2 pt-1">
          <button
            type="button"
            aria-expanded={showAdvanced}
            onClick={() => setShowAdvanced((open) => !open)}
            className="self-start text-xs font-medium text-slate-600 hover:text-slate-900 dark:text-zinc-400 dark:hover:text-zinc-200"
          >
            {showAdvanced ? "Hide advanced" : `Show advanced (${advanced.length})`}
          </button>
          {showAdvanced
            ? advanced.map((field) => (
                <FieldRow
                  key={field.name}
                  field={field}
                  value={value[field.name]}
                  onChange={(next) => setField(field.name, next)}
                />
              ))
            : null}
        </div>
      ) : null}
    </div>
  );
}
