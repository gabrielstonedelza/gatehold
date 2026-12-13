import { getHealth } from "@/lib/health";

export const dynamic = "force-dynamic";

/** Placeholder until the console is built in Phase 7: shows that the API is reachable. */
export default async function Home() {
  const health = await getHealth();
  const rows = health
    ? Object.entries(health.components).map(([name, state]) => ({ name, ok: state === "ok" }))
    : [{ name: "server", ok: false }];

  return (
    <main className="mx-auto flex min-h-dvh max-w-md flex-col justify-center gap-6 p-6">
      <header>
        <h1 className="text-2xl font-semibold text-primary">Gatehold</h1>
        <p>See what your AI agents do. Stop what they shouldn&apos;t.</p>
      </header>
      <section className="rounded-[10px] border border-subtle bg-surface p-4">
        <h2 className="font-medium text-primary">
          {health ? `Server ${health.version}` : "Server not reachable"}
        </h2>
        <ul className="mt-3 space-y-2">
          {rows.map(({ name, ok }) => (
            <li key={name} className="flex justify-between">
              <span className="capitalize">{name}</span>
              <span className={ok ? "text-success" : "text-primary"}>
                {ok ? "Healthy" : "Unavailable"}
              </span>
            </li>
          ))}
        </ul>
      </section>
    </main>
  );
}
