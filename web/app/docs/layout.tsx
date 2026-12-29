import Link from "next/link";
import type { ReactNode } from "react";

import { DocsMenu } from "@/components/docs/menu";
import { Logo } from "@/components/logo";
import { ShadeButton } from "@/components/shade-button";
import { Button } from "@/components/ui/button";
import { GROUPS, hrefOf } from "@/lib/docs";
import { SITE } from "@/lib/site";

export default function DocsLayout({ children }: { children: ReactNode }) {
  const groups = GROUPS.map(({ name, pages }) => ({ name, pages: pages.map((page) => ({ name: page.name, href: hrefOf(page), headings: page.headings })) }));
  return (
    <>
      <header className="no-print sticky top-0 z-20 border-b border-subtle bg-base/90 backdrop-blur">
        <div className="mx-auto flex h-14 max-w-[1440px] items-center gap-4 px-6">
          <Link href="/" className="flex items-center gap-3 rounded-control text-primary"><Logo alive /> <span className="wordmark">Gatehold</span></Link>
          <span className="text-muted max-sm:hidden">Documentation</span>
          <span className="ml-auto"><ShadeButton /></span>
          <Button asChild size="sm"><Link href={SITE ? "/#get" : "/overview"}>{SITE ? "Get Gatehold" : "Open the console"}</Link></Button>
        </div>
      </header>
      <div className="mx-auto flex max-w-[1440px]">
        <aside className="no-print sticky top-14 h-[calc(100dvh-56px)] w-64 shrink-0 overflow-y-auto border-r border-subtle px-4 py-6 max-md:hidden"><DocsMenu groups={groups} /></aside>
        <div className="min-w-0 flex-1">
          <details className="no-print border-b border-subtle px-6 py-3 md:hidden">
            <summary className="cursor-pointer rounded-control font-medium text-primary">All topics</summary>
            <div className="pt-4"><DocsMenu groups={groups} /></div>
          </details>
          {children}
        </div>
      </div>
    </>
  );
}
