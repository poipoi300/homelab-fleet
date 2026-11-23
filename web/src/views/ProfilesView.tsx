export interface ProfileItem {
  id: string;
  title: string;
  node_kind: string;
  extends: string | null;
  description: string;
}

export interface MixinItem {
  id: string;
  title: string;
  applies_to: string[];
  description: string;
}

export function ProfilesView({
  profiles,
  mixins,
}: {
  profiles: ProfileItem[];
  mixins: MixinItem[];
}) {
  return (
    <section className="mx-auto flex w-full max-w-5xl flex-col gap-6">
      <div>
        <h1 className="text-xl font-semibold text-zinc-50">
          Profiles, Mixins &amp; USB Provisioning
        </h1>
        <p className="text-sm text-zinc-400">
          Layered inheritance and hardware overlays compile cleanly into zero-secret USB bootstrap
          bundles.
        </p>
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-4">
          <h2 className="text-sm font-semibold text-zinc-200">Base Profiles ({profiles.length})</h2>
          <ul className="mt-3 flex flex-col gap-2">
            {profiles.map((profile) => (
              <li
                key={profile.id}
                className="rounded-lg border border-zinc-800 bg-zinc-950 p-3 text-xs"
              >
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-zinc-100">{profile.title}</span>
                  <code className="font-mono text-zinc-400">{profile.node_kind}</code>
                </div>
                {profile.extends ? (
                  <p className="mt-0.5 font-mono text-sky-400">extends {profile.extends}</p>
                ) : null}
                <p className="mt-1 text-zinc-400">{profile.description}</p>
              </li>
            ))}
          </ul>
        </div>

        <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-4">
          <h2 className="text-sm font-semibold text-zinc-200">Hardware Mixins ({mixins.length})</h2>
          <ul className="mt-3 flex flex-col gap-2">
            {mixins.map((mixin) => (
              <li
                key={mixin.id}
                className="rounded-lg border border-zinc-800 bg-zinc-950 p-3 text-xs"
              >
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-zinc-100">{mixin.title}</span>
                  <code className="font-mono text-zinc-400">{mixin.applies_to.join(", ")}</code>
                </div>
                <p className="mt-1 text-zinc-400">{mixin.description}</p>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </section>
  );
}
