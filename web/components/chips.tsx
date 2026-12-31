import {
  Ban,
  Bell,
  CircleCheck,
  CircleDashed,
  CircleDot,
  CircleHelp,
  CircleX,
  Hand,
  Eye,
  GraduationCap,
  KeyRound,
  type LucideIcon,
  RefreshCw,
  ShieldCheck,
  ShieldHalf,
} from "lucide-react";
import type { ReactNode } from "react";

import { cn } from "@/lib/cn";
import { words } from "@/lib/format";
import type {
  CaseStatus,
  CodeDecision,
  CodeMode,
  Decision,
  DetectionStatus,
  Mode,
  ProfileMode,
  ServerStatus,
  Severity,
  ToolState,
} from "@/lib/types";

const CHIP =
  "inline-flex h-6 shrink-0 items-center gap-1.5 rounded-chip px-2 text-xs font-medium whitespace-nowrap";
const PLAIN = "border border-strong text-secondary";

function Chip({ icon: Icon, className, children }: { icon: LucideIcon; className: string; children: ReactNode }) {
  return (
    <span className={cn(CHIP, className)}>
      <Icon size={14} strokeWidth={1.75} aria-hidden />
      {children}
    </span>
  );
}

const SEVERITY: Record<Severity, [string, string]> = {
  critical: ["▲ CRIT", "text-severity-critical"],
  high: ["↑ HIGH", "text-severity-high"],
  medium: ["● MED", "text-severity-medium"],
  low: ["↓ LOW", "text-severity-low"],
  info: ["○ INFO", "text-severity-info"],
};

/** Short for the eye, and the whole word for those who listen. */
export function SeverityChip({ severity }: { severity: Severity }) {
  const [short, className] = SEVERITY[severity];
  return (
    <span className={cn("relative inline-flex h-5.5 shrink-0 items-center rounded-chip border border-current px-1.5 font-mono text-[11px] font-bold whitespace-nowrap", className)}>
      <span className="sr-only">{words(severity)}</span>
      <span aria-hidden>{short}</span>
    </span>
  );
}

const DECISION: Record<Decision, [LucideIcon, string, string]> = {
  allow: [CircleCheck, "text-decision-allow", "Allowed"],
  alert: [Bell, "text-decision-alert", "Alert"],
  block: [Ban, "text-decision-block", "Blocked"],
};

export function DecisionChip({ decision }: { decision: Decision }) {
  const [icon, className, text] = DECISION[decision];
  return <Chip icon={icon} className={cn("border border-strong", className)}>{text}</Chip>;
}

type Status = DetectionStatus | CaseStatus | ServerStatus | ToolState;
const STATUS: Record<Status, [LucideIcon, string?]> = {
  open: [CircleDot],
  false_positive: [CircleX],
  resolved: [CircleCheck, "text-success"],
  new: [CircleDashed],
  triage: [CircleHelp],
  investigating: [CircleDot],
  contained: [ShieldCheck],
  closed: [CircleCheck],
  approved: [ShieldCheck, "text-success"],
  unapproved: [CircleHelp],
  blocked: [Ban, "text-decision-block"],
  changed: [RefreshCw],
};

export function StatusChip({ status }: { status: Status }) {
  const [icon, className] = STATUS[status];
  return <Chip icon={icon} className={cn(PLAIN, className)}>{words(status)}</Chip>;
}

/** ``partly``: enforced, but not for everything that is connected. */
export function ModeChip({ mode, partly }: { mode: Mode; partly?: boolean }) {
  return (
    <span
      className={cn(
        CHIP,
        "border border-current font-mono tracking-wide",
        mode === "enforce" && !partly ? "lit text-accent" : "text-severity-medium",
      )}
    >
      <span aria-hidden className="size-1.5 rounded-full bg-current shadow-[0_0_8px_currentColor]" />
      {mode === "enforce" && partly ? "NOT EVERYWHERE YET" : mode.toUpperCase()}
    </span>
  );
}

/** Framework ids, sensitivity tags and the like. */
export function Tag({ children }: { children: ReactNode }) {
  return (
    <span className="inline-block max-w-full truncate rounded-control border border-subtle bg-base px-1.5 py-0.5 align-middle font-mono text-xs text-secondary">
      {children}
    </span>
  );
}

export function Tags({ tags, most }: { tags: string[]; most?: number }) {
  const shown = tags.slice(0, most);
  return (
    <span className="flex min-w-0 flex-wrap gap-1">
      {shown.map((tag) => (
        <Tag key={tag}>{tag}</Tag>
      ))}
      {tags.length > shown.length && (
        <span className="text-xs text-muted" title={tags.slice(most).join(", ")}>
          +{tags.length - shown.length}
        </span>
      )}
    </span>
  );
}

const PROFILE_MODE: Record<ProfileMode, [LucideIcon, string, string]> = {
  learning: [GraduationCap, "border border-info text-info", "Learning"],
  monitor: [Eye, "bg-severity-medium-chip text-severity-medium", "Monitor"],
  enforce: [ShieldCheck, "border border-success text-success", "Enforce"],
};

/** What an agent's profile does (addendum 01, §8). */
export function ProfileModeChip({ mode }: { mode: ProfileMode }) {
  const [icon, className, text] = PROFILE_MODE[mode];
  return <Chip icon={icon} className={className}>{text}</Chip>;
}

const CODE_DECISION: Record<CodeDecision, [LucideIcon, string, string]> = {
  allowed: [CircleCheck, "border border-strong text-decision-allow", "Allowed"],
  approved: [ShieldCheck, "border border-success text-success", "Approved"],
  waiting: [Hand, "bg-severity-medium-chip text-severity-medium", "Approval"],
  blocked: [Ban, "bg-severity-critical-chip text-severity-critical", "Blocked"],
  overridden: [KeyRound, "border border-strong text-decision-alert", "Overridden"],
};

/** What became of a change to code (addendum 02, section 9). */
export function CodeDecisionChip({ decision }: { decision: CodeDecision }) {
  const [icon, className, text] = CODE_DECISION[decision];
  return <Chip icon={icon} className={className}>{text}</Chip>;
}

const CODE_MODE: Record<CodeMode, [LucideIcon, string]> = {
  strict: [ShieldCheck, "border border-success text-success"],
  balanced: [ShieldHalf, "border border-info text-info"],
  monitor: [Eye, "bg-severity-medium-chip text-severity-medium"],
};

export function CodeModeChip({ mode }: { mode: CodeMode }) {
  const [icon, className] = CODE_MODE[mode];
  return <Chip icon={icon} className={className}>{words(mode)}</Chip>;
}
