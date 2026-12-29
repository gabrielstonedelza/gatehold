import { Ban, Check } from "lucide-react";

import { Logo } from "@/components/logo";
import { cn } from "@/lib/cn";

const CALLS = [
  { tool: "read_file" },
  { tool: "run_tests" },
  { tool: "delete_db", blocked: true },
  // On a phone, it would run into the refused one.
  { tool: "search_docs", wide: true },
];
/** All of them, one after the other. As in globals.css. */
const ROUND_S = 14;

/** Calls on their way through the gate, one of which does not get through. Only an illustration. */
export function Passing() {
  return (
    <div aria-hidden className="relative h-44 overflow-hidden max-sm:h-36">
      <div className="absolute inset-x-0 top-1/2 h-px bg-[linear-gradient(90deg,transparent,var(--border-strong)_20%,var(--accent)_50%,var(--border-strong)_80%,transparent)]" />
      {CALLS.map(({ tool, blocked, wide }, index) => (
        <div key={tool} className={cn("passing absolute inset-x-0 top-1/2", blocked && "passing-blocked", wide && "max-sm:hidden")} style={{ animationDelay: `${(index * ROUND_S) / CALLS.length}s` }}>
          <span className="absolute -translate-x-1/2 -translate-y-1/2 rounded-control border border-strong bg-base px-3 py-1.5 font-mono text-xs whitespace-nowrap text-primary">
            {tool}
            <span className={cn("passing-verdict absolute inset-0 flex items-center justify-center gap-1.5 rounded-control border bg-base", blocked ? "border-decision-block text-decision-block" : "border-decision-allow text-decision-allow")} style={{ animationDelay: `${(index * ROUND_S) / CALLS.length}s` }}>
              {blocked ? <Ban size={14} /> : <Check size={14} />} {blocked ? "Blocked" : "Allowed"}
            </span>
          </span>
        </div>
      ))}
      <div className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2"><Logo size={104} alive /></div>
      <svg viewBox="-80 -60 160 120" fill="none" className="passing-shield absolute top-1/2 left-1/2 -mt-[60px] -ml-[80px] h-[120px] w-40" style={{ animationDelay: `${(CALLS.findIndex((one) => one.blocked) * ROUND_S) / CALLS.length}s` }}>
        <path d="M0 -40C11 -31 22 -27 34 -26V0C34 20 20 34 0 43C-20 34 -34 20 -34 0V-26C-22 -27 -11 -31 0 -40Z" fill="var(--bg-base)" fillOpacity="0.88" stroke="currentColor" strokeWidth="3" strokeLinejoin="round" />
        <path d="M-12 -10L12 14M12 -10L-12 14" stroke="currentColor" strokeWidth="5" strokeLinecap="round" className="passing-refuses" style={{ animationDelay: "inherit" }} />
        <path d="M-50 -34Q-64 0 -50 34" stroke="currentColor" strokeWidth="3" strokeLinecap="round" className="passing-refuses" style={{ animationDelay: "inherit" }} />
      </svg>
    </div>
  );
}
