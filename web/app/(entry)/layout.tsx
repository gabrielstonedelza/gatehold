import Link from "next/link";
import type { ReactNode } from "react";

import { Logo } from "@/components/logo";

export default function EntryLayout({ children }: { children: ReactNode }) {
  return (
    <main className="mx-auto flex min-h-dvh w-full max-w-xl flex-col justify-center gap-8 px-6 py-16">
      <header className="flex items-center gap-4">
        <Link href="/welcome" aria-label="About Gatehold" className="rounded-control"><Logo size={40} alive /></Link>
        <div>
          <p className="text-lg font-semibold text-primary">Gatehold</p>
          <p>See what your AI agents do. Stop what they shouldn&apos;t.</p>
        </div>
      </header>
      {children}
    </main>
  );
}
