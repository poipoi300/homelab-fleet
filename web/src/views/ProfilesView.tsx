import { useState } from "react";
import type {
  Done,
  FleetNode,
  HardwareMixin,
  NodeProfile,
  ProvisioningBundle,
  ResolvedProfile,
} from "@/api/client";
import { StatusBadge } from "@/schema/SchemaView";

function splitProvenancePath(path: string): string[] {
  const segments: string[] = [];
  let current = "";
  let bracketDepth = 0;
  for (const ch of path) {
    if (ch === "[") {
      bracketDepth += 1;
      current += ch;
    } else if (ch === "]") {
      bracketDepth = Math.max(0, bracketDepth - 1);
      current += ch;
    } else if (ch === "." && bracketDepth === 0) {
      if (current) segments.push(current);
      current = "";
    } else {
      current += ch;
    }
  }
  if (current) segments.push(current);
  return segments;
}

function lookupResolvedValue(values: Record<string, unknown>, path: string): unknown {
  const segments = splitProvenancePath(path);
  let current: unknown = values;
  for (const segment of segments) {
    if (current === null || current === undefined) return undefined;
    const keyed = /^([^[]+)\[([^\]]+)\]$/.exec(segment);
    if (keyed?.[1] && keyed[2]) {
      const container = (current as Record<string, unknown>)[keyed[1]];
      if (!Array.isArray(container)) return undefined;
      current = container.find(
        (item) =>
          item !== null &&
          typeof item === "object" &&
          String((item as Record<string, unknown>).id) === keyed[2],
      );
    } else if (typeof current === "object" && !Array.isArray(current)) {
      current = (current as Record<string, unknown>)[segment];
    } else {
      return undefined;
    }
  }
  return current;
}

function formatResolvedValue(value: unknown): string {
  if (value === undefined) return "—";
  if (typeof value === "string") return value;
  return JSON.stringify(value);
}

export function ProfilesView({
  profiles,
  mixins,
  nodes = [],
  onResolveProfile,
  onPreviewUsb,
  onBuildUsb,
  onRevokeEnrollment,
  onResetEnrollment,
}: {
  profiles: NodeProfile[];
  mixins: HardwareMixin[];
  nodes?: FleetNode[];
  onResolveProfile?: (profileId: string, node: FleetNode | null) => Promise<ResolvedProfile>;
  onPreviewUsb?: (nodeId: string, sshPublicKey: string) => Promise<ProvisioningBundle>;
  onBuildUsb?: (
    nodeId: string,
    sshPublicKey: string,
    hubUrl: string,
    hubCertSha256: string,
    arcusVersion?: string,
    arcusSha256?: string,
  ) => Promise<ProvisioningBundle>;
  onRevokeEnrollment?: (tokenId: string) => Promise<Done>;
  onResetEnrollment?: (nodeId: string) => Promise<Done>;
}) {
  const [resolved, setResolved] = useState<ResolvedProfile | null>(null);
  const [bundle, setBundle] = useState<ProvisioningBundle | null>(null);
  const [selectedFile, setSelectedFile] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionStatus, setActionStatus] = useState<string | null>(null);
  const [sshKey, setSshKey] = useState(
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPreviewPlaceholderKeyOnlyForDryRun operator@homelab",
  );
  const [hubUrl, setHubUrl] = useState("http://192.168.2.2:8780");
  const [hubCertSha256, setHubCertSha256] = useState("");
  const [arcusVersion, setArcusVersion] = useState("v0.14.0");
  const [arcusSha256, setArcusSha256] = useState("");
  const [revokeTokenId, setRevokeTokenId] = useState("");
  const profileNodes = nodes.filter((node) => node.profile_id !== null);
  const [selectedNodeId, setSelectedNodeId] = useState<string>(profileNodes[0]?.id ?? "");
  const [inspectNodeByProfile, setInspectNodeByProfile] = useState<Record<string, string>>({});
  const [inspectedNodeId, setInspectedNodeId] = useState<string | null>(null);

  const selectedNode = profileNodes.find((node) => node.id === selectedNodeId) ?? profileNodes[0];
  const bundleFiles = bundle ? Object.keys(bundle.files) : [];
  const activeBundleFile =
    selectedFile && bundle?.files[selectedFile] !== undefined
      ? selectedFile
      : (bundleFiles.find((name) => name === "user-data" || name === "truenas-seed.json") ??
        bundleFiles[0] ??
        null);

  return (
    <section className="mx-auto flex w-full max-w-5xl flex-col gap-6">
      <div>
        <h1 className="text-xl font-semibold text-[var(--fleet-text)]">
          Profiles, Mixins &amp; USB Provisioning
        </h1>
        <p className="text-sm text-[var(--fleet-muted)]">
          Layered inheritance and hardware overlays compile cleanly into zero-secret USB bootstrap
          bundles with field-level provenance.
        </p>
      </div>

      {actionError ? (
        <div
          role="alert"
          className="rounded-md border border-[var(--fleet-bad-border)] bg-[var(--fleet-bad-bg)] px-3 py-2 text-xs text-[var(--fleet-bad-text)]"
        >
          {actionError}
        </div>
      ) : null}
      {actionStatus ? (
        <div
          role="status"
          className="rounded-md border border-[var(--fleet-good-border)] bg-[var(--fleet-good-bg)] px-3 py-2 text-xs text-[var(--fleet-good-text)]"
        >
          {actionStatus}
        </div>
      ) : null}

      <div className="grid gap-4 md:grid-cols-2">
        <div className="rounded-xl border border-[var(--fleet-border)] bg-[var(--fleet-surface)] p-4">
          <h2 className="text-sm font-semibold text-[var(--fleet-text)]">
            Base Profiles ({profiles.length})
          </h2>
          <ul className="mt-3 divide-y divide-[var(--fleet-border)]">
            {profiles.map((profile) => {
              const matchingNodes = profileNodes.filter((node) => node.profile_id === profile.id);
              const chosenId = inspectNodeByProfile[profile.id] ?? matchingNodes[0]?.id ?? "";
              const chosenNode =
                matchingNodes.find((node) => node.id === chosenId) ?? matchingNodes[0] ?? null;
              return (
                <li key={profile.id} className="py-3 text-xs first:pt-0 last:pb-0">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-[var(--fleet-text)]">{profile.title}</span>
                    <code className="font-mono text-[var(--fleet-muted)]">{profile.node_kind}</code>
                  </div>
                  {profile.extends ? (
                    <p className="mt-0.5 font-mono text-[var(--fleet-accent)]">
                      extends {profile.extends}
                    </p>
                  ) : null}
                  <p className="mt-1 text-[var(--fleet-muted)]">{profile.description}</p>
                  {onResolveProfile ? (
                    <div className="mt-2 flex flex-wrap items-center gap-2">
                      {matchingNodes.length > 1 ? (
                        <select
                          aria-label={`Node for ${profile.id} provenance`}
                          value={chosenNode?.id ?? ""}
                          onChange={(event) =>
                            setInspectNodeByProfile((prev) => ({
                              ...prev,
                              [profile.id]: event.target.value,
                            }))
                          }
                          className="rounded border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2 py-1 font-mono text-xs text-[var(--fleet-text)]"
                        >
                          {matchingNodes.map((node) => (
                            <option key={node.id} value={node.id}>
                              {node.id}
                            </option>
                          ))}
                        </select>
                      ) : null}
                      <button
                        type="button"
                        onClick={() => {
                          setActionError(null);
                          void onResolveProfile(profile.id, chosenNode)
                            .then((result) => {
                              setResolved(result);
                              setInspectedNodeId(chosenNode?.id ?? null);
                            })
                            .catch((err: unknown) => setActionError(String(err)));
                        }}
                        className="rounded border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2.5 py-1 text-xs font-medium text-[var(--fleet-text)] hover:border-slate-400 dark:hover:border-zinc-500"
                      >
                        Inspect provenance
                      </button>
                    </div>
                  ) : null}
                </li>
              );
            })}
          </ul>
        </div>

        <div className="rounded-xl border border-[var(--fleet-border)] bg-[var(--fleet-surface)] p-4">
          <h2 className="text-sm font-semibold text-[var(--fleet-text)]">
            Hardware Mixins ({mixins.length})
          </h2>
          <ul className="mt-3 divide-y divide-[var(--fleet-border)]">
            {mixins.map((mixin) => (
              <li key={mixin.id} className="py-3 text-xs first:pt-0 last:pb-0">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-[var(--fleet-text)]">{mixin.title}</span>
                  <code className="font-mono text-[var(--fleet-muted)]">
                    {mixin.applies_to.join(", ")}
                  </code>
                </div>
                <p className="mt-1 text-[var(--fleet-muted)]">{mixin.description}</p>
              </li>
            ))}
          </ul>
        </div>
      </div>

      {resolved ? (
        <div className="min-w-0 rounded-xl border border-[var(--fleet-border)] bg-[var(--fleet-surface)] p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="min-w-0 break-all text-sm font-semibold text-[var(--fleet-text)]">
              Field Provenance: <code className="font-mono">{resolved.profile_id}</code>
              {inspectedNodeId ? (
                <span className="ml-1.5 font-normal text-[var(--fleet-muted)]">
                  ({inspectedNodeId})
                </span>
              ) : null}
            </h2>
            <span className="min-w-0 break-words font-mono text-xs text-[var(--fleet-muted)]">
              chain: {resolved.chain.join(" -> ")}
            </span>
          </div>
          <ul className="mt-3 grid grid-cols-1 gap-x-4 gap-y-2 sm:grid-cols-2">
            {resolved.provenance.map((entry) => {
              const resolvedValue = formatResolvedValue(
                lookupResolvedValue(resolved.values as Record<string, unknown>, entry.path),
              );
              return (
                <li
                  key={entry.path}
                  className="flex min-w-0 flex-wrap items-center justify-between gap-2 border-t border-[var(--fleet-border)] pt-2 text-xs"
                >
                  <div className="min-w-0 flex-1">
                    <code className="block break-all font-mono text-[var(--fleet-text)]">
                      {entry.path}
                    </code>
                    <div className="truncate font-mono text-xs text-[var(--fleet-muted)]">
                      {resolvedValue}
                    </div>
                  </div>
                  <StatusBadge
                    label={`${entry.layer_kind}:${entry.source_id}`}
                    tone={
                      entry.layer_kind === "override"
                        ? "warn"
                        : entry.layer_kind === "mixin"
                          ? "good"
                          : entry.layer_kind === "default"
                            ? "neutral"
                            : "info"
                    }
                  />
                </li>
              );
            })}
          </ul>
        </div>
      ) : null}

      {onPreviewUsb && profileNodes.length > 0 ? (
        <div className="rounded-xl border border-[var(--fleet-border)] bg-[var(--fleet-surface)] p-4">
          <h2 className="text-sm font-semibold text-[var(--fleet-text)]">
            USB Provisioning Bundle Preview
          </h2>
          <div className="mt-3 flex flex-wrap items-end gap-3">
            <label className="flex flex-col gap-1 text-xs text-[var(--fleet-muted)]">
              <span>Target node</span>
              <select
                aria-label="USB target node"
                value={selectedNode?.id ?? ""}
                onChange={(event) => setSelectedNodeId(event.target.value)}
                className="rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2.5 py-1.5 text-xs text-[var(--fleet-text)]"
              >
                {profileNodes.map((node) => (
                  <option key={node.id} value={node.id}>
                    {node.label} ({node.id})
                  </option>
                ))}
              </select>
            </label>
            <label className="flex min-w-0 flex-1 flex-col gap-1 text-xs text-[var(--fleet-muted)]">
              <span>SSH public key</span>
              <input
                type="text"
                aria-label="USB SSH public key"
                value={sshKey}
                onChange={(event) => setSshKey(event.target.value)}
                className="w-full min-w-0 rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2.5 py-1.5 font-mono text-xs text-[var(--fleet-text)] placeholder:text-[var(--fleet-muted)] sm:min-w-64"
              />
            </label>
            <button
              type="button"
              onClick={() => {
                if (!selectedNode) return;
                setActionError(null);
                setActionStatus(null);
                void onPreviewUsb(selectedNode.id, sshKey)
                  .then((nextBundle) => {
                    setBundle(nextBundle);
                    setSelectedFile(null);
                  })
                  .catch((err: unknown) => setActionError(String(err)));
              }}
              className="rounded-md bg-sky-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-800"
            >
              Preview USB Bundle
            </button>
          </div>
          {onBuildUsb || onRevokeEnrollment || onResetEnrollment ? (
            <details className="mt-4 border-t border-[var(--fleet-border)] pt-3 text-xs">
              <summary className="cursor-pointer font-medium text-[var(--fleet-text)]">
                Live USB Enrollment Minting, Revocation &amp; Reinstall Reset
              </summary>
              <div className="mt-3 flex flex-col gap-3">
                {onBuildUsb ? (
                  <div className="flex flex-wrap items-end gap-2">
                    <label className="flex min-w-0 flex-1 flex-col gap-1 text-[var(--fleet-muted)]">
                      <span>Hub URL</span>
                      <input
                        type="text"
                        aria-label="USB enrollment hub URL"
                        value={hubUrl}
                        onChange={(event) => setHubUrl(event.target.value)}
                        className="rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2.5 py-1.5 font-mono text-xs text-[var(--fleet-text)]"
                      />
                    </label>
                    <label className="flex min-w-0 flex-1 flex-col gap-1 text-[var(--fleet-muted)]">
                      <span>Hub TLS Cert SHA-256 (required for HTTPS)</span>
                      <input
                        type="text"
                        aria-label="USB hub TLS cert SHA-256"
                        placeholder="64-hex SHA-256 fingerprint"
                        value={hubCertSha256}
                        onChange={(event) => setHubCertSha256(event.target.value)}
                        className="rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2.5 py-1.5 font-mono text-xs text-[var(--fleet-text)] placeholder:text-[var(--fleet-muted)]"
                      />
                    </label>
                    {selectedNode?.config.kind === "linux_host" ? (
                      <>
                        <label className="flex w-28 flex-col gap-1 text-[var(--fleet-muted)]">
                          <span>arcus version</span>
                          <input
                            type="text"
                            aria-label="USB arcus version"
                            value={arcusVersion}
                            onChange={(event) => setArcusVersion(event.target.value)}
                            className="rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2.5 py-1.5 font-mono text-xs text-[var(--fleet-text)]"
                          />
                        </label>
                        <label className="flex min-w-0 flex-1 flex-col gap-1 text-[var(--fleet-muted)]">
                          <span>arcus binary SHA-256 (64-hex)</span>
                          <input
                            type="text"
                            aria-label="USB arcus SHA-256"
                            placeholder="Pinned 64-hex arcus release SHA-256"
                            value={arcusSha256}
                            onChange={(event) => setArcusSha256(event.target.value)}
                            className="rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2.5 py-1.5 font-mono text-xs text-[var(--fleet-text)] placeholder:text-[var(--fleet-muted)]"
                          />
                        </label>
                      </>
                    ) : null}
                    <button
                      type="button"
                      onClick={() => {
                        if (!selectedNode) return;
                        setActionError(null);
                        setActionStatus(null);
                        void onBuildUsb(
                          selectedNode.id,
                          sshKey,
                          hubUrl,
                          hubCertSha256,
                          selectedNode.config.kind === "linux_host" ? arcusVersion : undefined,
                          selectedNode.config.kind === "linux_host" ? arcusSha256 : undefined,
                        )
                          .then((minted) => {
                            setBundle(minted);
                            setSelectedFile(null);
                            setRevokeTokenId(minted.enrollment_token_id);
                            setActionStatus(
                              `Minted single-use USB enrollment bundle for ${minted.node_id} (token ${minted.enrollment_token_id}).`,
                            );
                          })
                          .catch((err: unknown) => setActionError(String(err)));
                      }}
                      className="rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800"
                    >
                      Mint Live USB Bundle
                    </button>
                  </div>
                ) : null}

                <div className="flex flex-wrap items-end justify-between gap-2 border-t border-[var(--fleet-border)] pt-3">
                  {onRevokeEnrollment ? (
                    <div className="flex flex-wrap items-end gap-2">
                      <label className="flex flex-col gap-1 text-[var(--fleet-muted)]">
                        <span>Enrollment token ID to revoke</span>
                        <input
                          type="text"
                          aria-label="Enrollment token ID to revoke"
                          placeholder="enr_..."
                          value={revokeTokenId}
                          onChange={(event) => setRevokeTokenId(event.target.value)}
                          className="w-56 rounded-md border border-[var(--fleet-border)] bg-[var(--fleet-surface-subtle)] px-2.5 py-1.5 font-mono text-xs text-[var(--fleet-text)] placeholder:text-[var(--fleet-muted)]"
                        />
                      </label>
                      <button
                        type="button"
                        disabled={!revokeTokenId.trim()}
                        onClick={() => {
                          const targetToken = revokeTokenId.trim();
                          if (!targetToken) return;
                          setActionError(null);
                          setActionStatus(null);
                          void onRevokeEnrollment(targetToken)
                            .then((res) => {
                              setActionStatus(res.message);
                              setRevokeTokenId("");
                            })
                            .catch((err: unknown) => setActionError(String(err)));
                        }}
                        className="rounded-md border border-[var(--fleet-warn-border)] bg-[var(--fleet-warn-bg)] px-3 py-1.5 text-xs font-medium text-[var(--fleet-warn-text)] hover:brightness-95 disabled:cursor-not-allowed disabled:opacity-50"
                      >
                        Revoke Token
                      </button>
                    </div>
                  ) : null}
                  {onResetEnrollment && selectedNode ? (
                    <button
                      type="button"
                      onClick={() => {
                        setActionError(null);
                        setActionStatus(null);
                        void onResetEnrollment(selectedNode.id)
                          .then((res) => setActionStatus(res.message))
                          .catch((err: unknown) => setActionError(String(err)));
                      }}
                      className="rounded-md border border-[var(--fleet-bad-border)] bg-[var(--fleet-bad-bg)] px-3 py-1.5 text-xs font-medium text-[var(--fleet-bad-text)] hover:brightness-95"
                    >
                      Reset Enrollment ({selectedNode.id})
                    </button>
                  ) : null}
                </div>
              </div>
            </details>
          ) : null}
          {bundle ? (
            <div className="mt-4 flex flex-col gap-3 border-t border-[var(--fleet-border)] pt-4 text-xs">
              <div className="font-mono text-[var(--fleet-good-text)]">
                {bundle.node_id} ({bundle.target_os}) · token: {bundle.enrollment_token_id}
              </div>
              <fieldset
                className="m-0 flex flex-wrap gap-2 border-0 p-0"
                aria-label="USB bundle files"
              >
                {bundleFiles.map((file) => {
                  const selected = file === activeBundleFile;
                  return (
                    <button
                      key={file}
                      type="button"
                      aria-pressed={selected}
                      onClick={() => setSelectedFile(file)}
                      className={
                        selected
                          ? "rounded border border-sky-600 bg-sky-50 px-2.5 py-1 font-mono text-xs font-medium text-sky-900 dark:border-sky-500 dark:bg-sky-950/60 dark:text-sky-200"
                          : "rounded border border-[var(--fleet-border)] bg-[var(--fleet-surface)] px-2.5 py-1 font-mono text-xs text-[var(--fleet-text)] hover:border-slate-400 dark:hover:border-zinc-600"
                      }
                    >
                      {file}
                    </button>
                  );
                })}
              </fieldset>
              {activeBundleFile ? (
                <section aria-label={`Preview of ${activeBundleFile}`}>
                  <pre className="max-h-72 overflow-auto rounded-md bg-[var(--fleet-surface-subtle)] p-3 font-mono text-xs leading-relaxed text-[var(--fleet-text)]">
                    {bundle.files[activeBundleFile]}
                  </pre>
                </section>
              ) : null}
            </div>
          ) : null}
        </div>
      ) : null}
    </section>
  );
}
