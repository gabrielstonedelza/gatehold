import { ArrowUpRight } from "lucide-react";
import Link from "next/link";

import { CopyButton } from "@/components/layout";
import { Button } from "@/components/ui/button";
import { INSTALL, REPOSITORY } from "@/lib/site";

/** Only on the website: how to get what the page is about. */
export function Get() {
  return (
    <div className="w-full max-w-3xl space-y-7 text-center">
      <div className="overflow-hidden rounded-card border border-strong bg-base text-left shadow-overlay">
        <div className="flex items-center gap-2 border-b border-subtle px-4 py-2.5">
          <span className="text-xs text-muted">Terminal, on macOS or Linux with Docker</span>
          <span className="ml-auto"><CopyButton text={INSTALL} /></span>
        </div>
        <p className="px-5 py-6 font-mono text-sm break-all text-primary"><span aria-hidden className="mr-3 text-accent">$</span>{INSTALL}</p>
      </div>
      <div className="flex flex-wrap justify-center gap-3">
        <Button asChild variant="primary" className="h-12 px-6"><a href={REPOSITORY}>See it on GitHub <ArrowUpRight size={16} aria-hidden /></a></Button>
        <Button asChild className="h-12 px-6"><Link href="/docs/start">Read the quick start</Link></Button>
      </div>
    </div>
  );
}
