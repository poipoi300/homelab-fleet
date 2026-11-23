import { useEffect, useId, useRef, useState } from "react";
import { fieldsOf, isVisible, type JsonSchema, labelOf, type ResolvedField } from "./schema";

export interface SchemaFormProps {
  schema: JsonSchema;
  value: Record<string, unknown>;
  onChange: (next: Record<string, unknown>) => void;
  omit?: string[];
}

const INPUT_CLASS =
  "w-full rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2.5 py-1.5 text-sm text-[var(--fleet-text)] placeholder:text-[var(--fleet-muted)]";

function SecretRefFieldControl({
  id,
  label,
  field,
  value,
  onChange,
}: {
  id: string;
  label: string;
  field: ResolvedField;
  value: unknown;
  onChange: (next: unknown) => void;
}) {
  const providerSchema = field.schema.properties?.provider;
  const refSchema = field.schema.properties?.ref;
  const providerLabels = providerSchema?.["x-ui"]?.enum_labels ?? {};
  const providers =
    providerSchema?.enum && providerSchema.enum.length > 0
      ? providerSchema.enum.map(String)
      : ["bitwarden", "onepassword", "keyring", "env"];
  const obj =
    value && typeof value === "object" && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : null;
  const [selectedProvider, setSelectedProvider] = useState<string>(
    typeof obj?.provider === "string"
      ? obj.provider
      : String(providerSchema?.default ?? providers[0] ?? "bitwarden"),
  );
  const activeProvider = typeof obj?.provider === "string" ? obj.provider : selectedProvider;
  const activeRef = typeof obj?.ref === "string" ? obj.ref : "";

  return (
    <div className="grid grid-cols-[8.5rem_1fr] gap-2">
      <select
        aria-label={`${label} provider`}
        value={activeProvider}
        onChange={(event) => {
          const nextProvider = event.target.value;
          setSelectedProvider(nextProvider);
          if (activeRef.trim() !== "") {
            onChange({ provider: nextProvider, ref: activeRef });
          }
        }}
        className={INPUT_CLASS}
      >
        {providers.map((option) => (
          <option key={option} value={option}>
            {providerLabels[option] ?? option}
          </option>
        ))}
      </select>
      <input
        id={id}
        type="text"
        aria-label={`${label} ref`}
        value={activeRef}
        placeholder={refSchema?.["x-ui"]?.placeholder ?? "bw://homelab/service/token"}
        onChange={(event) => {
          const nextRef = event.target.value;
          if (nextRef === "" && field.nullable) {
            onChange(null);
          } else {
            onChange({ provider: activeProvider, ref: nextRef });
          }
        }}
        className={`font-mono ${INPUT_CLASS}`}
      />
    </div>
  );
}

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
  const [invalidNote, setInvalidNote] = useState<string | null>(null);
  const lastCommittedRef = useRef<string | null>(null);

  useEffect(() => {
    setDraft(serialized);
    if (lastCommittedRef.current === serialized) {
      lastCommittedRef.current = null;
      return;
    }
    lastCommittedRef.current = null;
    setInvalidNote(null);
  }, [serialized]);

  const commit = (text: string) => {
    const itemType = field.schema.items?.type;
    const rawParts = text
      .split(",")
      .map((part) => part.trim())
      .filter(Boolean);
    if (itemType === "integer") {
      const invalid = rawParts.filter((part) => !/^-?\d+$/.test(part));
      const nums = rawParts
        .filter((part) => /^-?\d+$/.test(part))
        .map((part) => Number.parseInt(part, 10));
      const nextSerialized = nums.join(", ");
      lastCommittedRef.current = nextSerialized;
      setInvalidNote(
        invalid.length > 0 ? `Ignored non-integer values: ${invalid.join(", ")}` : null,
      );
      setDraft(nextSerialized);
      onChange(nums);
      return;
    }
    if (itemType === "number") {
      const invalid = rawParts.filter((part) => Number.isNaN(Number(part)));
      const nums = rawParts.map(Number).filter((num) => !Number.isNaN(num));
      const nextSerialized = nums.join(", ");
      lastCommittedRef.current = nextSerialized;
      setInvalidNote(
        invalid.length > 0 ? `Ignored non-numeric values: ${invalid.join(", ")}` : null,
      );
      setDraft(nextSerialized);
      onChange(nums);
      return;
    }
    const nextSerialized = rawParts.join(", ");
    lastCommittedRef.current = nextSerialized;
    setInvalidNote(null);
    setDraft(nextSerialized);
    onChange(rawParts);
  };

  return (
    <div className="flex flex-col gap-1">
      <input
        id={id}
        type="text"
        value={draft}
        placeholder={field.ui.placeholder ?? "comma-separated values"}
        onChange={(event) => {
          setDraft(event.target.value);
          if (invalidNote) setInvalidNote(null);
        }}
        onBlur={(event) => {
          if (event.target.value !== serialized) {
            commit(event.target.value);
          }
        }}
        onKeyDown={(event) => {
          if (event.key === "Enter") {
            event.preventDefault();
            commit(draft);
          }
        }}
        className={INPUT_CLASS}
      />
      <div className="min-h-4">
        {invalidNote ? (
          <span role="status" className="block text-xs leading-4 text-[var(--fleet-warn-text)]">
            {invalidNote}
          </span>
        ) : null}
      </div>
    </div>
  );
}

function renderControl(
  field: ResolvedField,
  id: string,
  label: string,
  rootSchema: JsonSchema,
  value: unknown,
  onChange: (next: unknown) => void,
) {
  const type = Array.isArray(field.schema.type) ? field.schema.type[0] : field.schema.type;

  if (type === "object" && field.schema.properties) {
    if (field.schema.properties.provider && field.schema.properties.ref) {
      return (
        <SecretRefFieldControl
          id={id}
          label={label}
          field={field}
          value={value}
          onChange={onChange}
        />
      );
    }
    const objValue =
      value && typeof value === "object" && !Array.isArray(value)
        ? (value as Record<string, unknown>)
        : {};
    const nestedSchema: JsonSchema = { ...field.schema, $defs: rootSchema.$defs };
    return (
      <div className="border-l-2 border-[var(--fleet-border)] pl-3">
        <SchemaForm schema={nestedSchema} value={objValue} onChange={onChange} />
      </div>
    );
  }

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
        required={!field.nullable}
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
      onChange={(event) =>
        onChange(event.target.value === "" && field.nullable ? null : event.target.value)
      }
      className={INPUT_CLASS}
    />
  );
}

function FieldRow({
  field,
  rootSchema,
  value,
  onChange,
}: {
  field: ResolvedField;
  rootSchema: JsonSchema;
  value: unknown;
  onChange: (next: unknown) => void;
}) {
  const id = useId();
  const unit = field.ui.unit ?? (field.ui.widget === "duration" ? "s" : undefined);
  const rawLabel = labelOf(field.name, field.schema);
  const label = unit === "s" && rawLabel.endsWith(" s") ? rawLabel.slice(0, -2) : rawLabel;
  const help = field.ui.help ?? field.schema.description;
  const isBool = field.schema.type === "boolean";

  return (
    <div
      data-field={field.name}
      className={
        isBool
          ? "flex items-center justify-between gap-4 border-t border-[var(--fleet-border)] pt-3"
          : "flex flex-col gap-1"
      }
    >
      <div className="flex flex-col gap-0.5">
        <label htmlFor={id} className="text-xs font-medium text-[var(--fleet-text)]">
          {label}
          {unit ? <span className="ml-1 text-[var(--fleet-muted)]">({unit})</span> : null}
        </label>
        {help ? <p className="text-xs text-[var(--fleet-muted)]">{help}</p> : null}
      </div>
      {renderControl(field, id, label, rootSchema, value, onChange)}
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

  const hasGroups = regular.some((field) => Boolean(field.ui.group));
  const groupedRegular: { group: string | null; fields: ResolvedField[] }[] = [];
  if (hasGroups) {
    const byGroup = new Map<string, ResolvedField[]>();
    for (const field of regular) {
      const groupName = field.ui.group ?? "General";
      const list = byGroup.get(groupName) ?? [];
      list.push(field);
      byGroup.set(groupName, list);
    }
    for (const [group, fields] of byGroup) {
      groupedRegular.push({ group, fields });
    }
  } else {
    groupedRegular.push({ group: null, fields: regular });
  }

  return (
    <div className="flex flex-col gap-3">
      {groupedRegular.map((section, idx) => (
        <div
          key={section.group ?? "__default"}
          className={
            section.group && idx > 0
              ? "flex flex-col gap-3 border-t border-[var(--fleet-border)] pt-3"
              : "flex flex-col gap-3"
          }
        >
          {section.group ? (
            <h3 className="text-xs font-semibold tracking-wide text-[var(--fleet-muted)] uppercase">
              {section.group}
            </h3>
          ) : null}
          {section.fields.map((field) => (
            <FieldRow
              key={field.name}
              field={field}
              rootSchema={schema}
              value={value[field.name]}
              onChange={(next) => setField(field.name, next)}
            />
          ))}
        </div>
      ))}
      {advanced.length > 0 ? (
        <div className="flex flex-col gap-2 pt-1">
          <button
            type="button"
            aria-expanded={showAdvanced}
            onClick={() => setShowAdvanced((open) => !open)}
            className="self-start text-xs font-medium text-[var(--fleet-muted)] hover:text-[var(--fleet-text)]"
          >
            {showAdvanced ? "Hide advanced" : `Show advanced (${advanced.length})`}
          </button>
          {showAdvanced
            ? advanced.map((field) => (
                <FieldRow
                  key={field.name}
                  field={field}
                  rootSchema={schema}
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
