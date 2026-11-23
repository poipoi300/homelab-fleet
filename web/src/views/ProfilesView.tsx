import { useState } from "react";
import type {
  FleetNode,
  HardwareMixin,
  NodeProfile,
  ProvisioningBundle,
  ResolvedProfile,
} from "@/api/client";
import { StatusBadge } from "@/schema/SchemaView";

export function ProfilesView({
  profiles,
  mixins,
  nodes = [],
  onResolveProfile,
  onPreviewUsb,
}: {
  profiles: NodeProfile[];
  mixins: HardwareMixin[];
  nodes?: FleetNode[];
  onResolveProfile?: (profileId: string, node: FleetNode | null) => Promise<ResolvedProfile>;
  onPreviewUsb?: (nodeId: string, sshPublicKey: string) => Promise<ProvisioningBundle>;
}) {
  const [resolved, setResolved] = useState<ResolvedProfile | null>(null);
  const [bundle, setBundle] = useState<ProvisioningBundle | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [sshKey, setSshKey] = useState(
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPreviewPlaceholderKeyOnlyForDryRun operator@homelab",
  );
  const profileNodes = nodes.filter((node) => node.profile_id !== null);
  const [selectedNodeId, setSelectedNodeId] = useState<string>(profileNodes[0]?.id ?? "");

  const selectedNode = profileNodes.find((node) => node.id === selectedNodeId) ?? profileNodes[0];

  return (
    <section className="mx-auto flex w-full max-w-5xl flex-col gap-6">
      <div>
        <h1 className="text-xl font-semibold text-slate-900 dark:text-zinc-50">
          Profiles, Mixins &amp; USB Provisioning
        </h1>
        <p className="text-sm text-slate-600 dark:text-zinc-400">
          Layered inheritance and hardware overlays compile cleanly into zero-secret USB bootstrap
          bundles with field-level provenance.
        </p>
      </div>

      {actionError ? (
        <div
          role="alert"
          className="rounded-md border border-rose-300 bg-rose-50 px-3 py-2 text-xs text-rose-800 dark:border-rose-700/70 dark:bg-rose-950/60 dark:text-rose-200"
        >
          {actionError}
        </div>
      ) : null}

      <div className="grid gap-4 md:grid-cols-2">
        <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900/50">
          <h2 className="text-sm font-semibold text-slate-800 dark:text-zinc-200">
            Base Profiles ({profiles.length})
          </h2>
          <ul className="mt-3 flex flex-col gap-2">
            {profiles.map((profile) => (
              <li
                key={profile.id}
                className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs dark:border-zinc-800 dark:bg-zinc-950"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-slate-900 dark:text-zinc-100">
                    {profile.title}
                  </span>
                  <code className="font-mono text-slate-500 dark:text-zinc-400">
                    {profile.node_kind}
                  </code>
                </div>
                {profile.extends ? (
                  <p className="mt-0.5 font-mono text-sky-700 dark:text-sky-400">
                    extends {profile.extends}
                  </p>
                ) : null}
                <p className="mt-1 text-slate-600 dark:text-zinc-400">{profile.description}</p>
                {onResolveProfile ? (
                  <button
                    type="button"
                    onClick={() => {
                      setActionError(null);
                      const matchingNode =
                        profileNodes.find((node) => node.profile_id === profile.id) ?? null;
                      void onResolveProfile(profile.id, matchingNode)
                        .then(setResolved)
                        .catch((err: unknown) => setActionError(String(err)));
                    }}
                    className="mt-2 rounded border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-800 hover:border-slate-400 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-200 dark:hover:border-zinc-500"
                  >
                    Inspect provenance
                  </button>
                ) : null}
              </li>
            ))}
          </ul>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900/50">
          <h2 className="text-sm font-semibold text-slate-800 dark:text-zinc-200">
            Hardware Mixins ({mixins.length})
          </h2>
          <ul className="mt-3 flex flex-col gap-2">
            {mixins.map((mixin) => (
              <li
                key={mixin.id}
                className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs dark:border-zinc-800 dark:bg-zinc-950"
              >
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-slate-900 dark:text-zinc-100">
                    {mixin.title}
                  </span>
                  <code className="font-mono text-slate-500 dark:text-zinc-400">
                    {mixin.applies_to.join(", ")}
                  </code>
                </div>
                <p className="mt-1 text-slate-600 dark:text-zinc-400">{mixin.description}</p>
              </li>
            ))}
          </ul>
        </div>
      </div>

      {resolved ? (
        <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900/50">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-zinc-100">
              Field Provenance: <code className="font-mono">{resolved.profile_id}</code>
            </h2>
            <span className="font-mono text-xs text-slate-500 dark:text-zinc-400">
              chain: {resolved.chain.join(" -> ")}
            </span>
          </div>
          <ul className="mt-3 grid gap-1.5 sm:grid-cols-2">
            {resolved.provenance.map((entry) => (
              <li
                key={entry.path}
                className="flex items-center justify-between rounded border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs dark:border-zinc-800 dark:bg-zinc-950"
              >
                <code className="font-mono text-slate-800 dark:text-zinc-200">{entry.path}</code>
                <StatusBadge
                  label={`${entry.layer_kind}:${entry.source_id}`}
                  tone={entry.layer_kind === "override" ? "warn" : "info"}
                />
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {onPreviewUsb && profileNodes.length > 0 ? (
        <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-zinc-800 dark:bg-zinc-900/50">
          <h2 className="text-sm font-semibold text-slate-800 dark:text-zinc-200">
            USB Provisioning Bundle Preview
          </h2>
          <div className="mt-3 flex flex-wrap items-end gap-3">
            <label className="flex flex-col gap-1 text-xs text-slate-600 dark:text-zinc-400">
              <span>Target node</span>
              <select
                aria-label="USB target node"
                value={selectedNode?.id ?? ""}
                onChange={(event) => setSelectedNodeId(event.target.value)}
                className="rounded-md border border-slate-300 bg-slate-50 px-2.5 py-1.5 text-xs text-slate-900 dark:border-zinc-700 dark:bg-zinc-950 dark:text-zinc-100"
              >
                {profileNodes.map((node) => (
                  <option key={node.id} value={node.id}>
                    {node.label} ({node.id})
                  </option>
                ))}
              </select>
            </label>
            <label className="flex flex-1 flex-col gap-1 text-xs text-slate-600 dark:text-zinc-400">
              <span>SSH public key</span>
              <input
                type="text"
                aria-label="USB SSH public key"
                value={sshKey}
                onChange={(event) => setSshKey(event.target.value)}
                className="min-w-64 rounded-md border border-slate-300 bg-slate-50 px-2.5 py-1.5 font-mono text-xs text-slate-900 dark:border-zinc-700 dark:bg-zinc-950 dark:text-zinc-100"
              />
            </label>
            <button
              type="button"
              onClick={() => {
                if (!selectedNode) return;
                setActionError(null);
                void onPreviewUsb(selectedNode.id, sshKey)
                  .then(setBundle)
                  .catch((err: unknown) => setActionError(String(err)));
              }}
              className="rounded-md bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500"
            >
              Preview USB Bundle
            </button>
          </div>
          {bundle ? (
            <div className="mt-3 rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs dark:border-zinc-800 dark:bg-zinc-950">
              <div className="font-mono text-emerald-700 dark:text-emerald-300">
                {bundle.node_id} ({bundle.target_os}) · token: {bundle.enrollment_token_id}
              </div>
              <div className="mt-2 flex flex-wrap gap-2">
                {Object.keys(bundle.files).map((file) => (
                  <code
                    key={file}
                    className="rounded border border-slate-300 bg-white px-2 py-0.5 font-mono text-[11px] text-slate-800 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-200"
                  >
                    {file}
                  </code>
                ))}
              </div>
            </div>
          ) : null}
        </div>
      ) : null}
    </section>
  );
}
