"use client";

import { ArrowRight } from "lucide-react";
import Link from "next/link";

import { Button } from "@/components/ui/button";
import { useApi } from "@/lib/api";
import { SITE } from "@/lib/site";
import type { AuthState } from "@/lib/types";

/** Leads to the setup of a new server, and otherwise to the console, which asks for a login if needed. */
function EnterConsole({ className }: { className?: string }) {
  const fresh = useApi<AuthState>("auth/state").data?.setup_needed;
  return <Lead href={fresh ? "/setup" : "/overview"} text={fresh ? "Set up Gatehold" : "Open the console"} className={className} />;
}

/** On the website there is no console, but a way to get one. */
export function Enter({ className }: { className?: string }) {
  return SITE ? <Lead href="/#get" text="Get Gatehold" className={className} /> : <EnterConsole className={className} />;
}

function Lead({ href, text, className }: { href: string; text: string; className?: string }) {
  return (
    <Button asChild variant="primary" className={className}>
      <Link href={href}>
        {text}
        <ArrowRight size={16} aria-hidden className="transition-transform group-hover:translate-x-1" />
      </Link>
    </Button>
  );
}
