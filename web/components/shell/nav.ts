import {
  Activity,
  Bot,
  Boxes,
  FileCheck,
  FlaskConical,
  Hand,
  FolderKanban,
  LayoutDashboard,
  type LucideIcon,
  Plug,
  LockKeyhole,
  ScrollText,
  Settings,
  ShieldAlert,
} from "lucide-react";

/** ``key`` is pressed after g. */
export const PAGES: { href: string; name: string; icon: LucideIcon; key: string }[] = [
  { href: "/overview", name: "Overview", icon: LayoutDashboard, key: "o" },
  { href: "/activity", name: "Live activity", icon: Activity, key: "a" },
  { href: "/detections", name: "Detections", icon: ShieldAlert, key: "d" },
  { href: "/approvals", name: "Approvals", icon: Hand, key: "r" },
  { href: "/cases", name: "Cases", icon: FolderKanban, key: "c" },
  { href: "/agents", name: "Agents", icon: Bot, key: "e" },
  { href: "/inventory", name: "Inventory", icon: Boxes, key: "i" },
  { href: "/policies", name: "Policies", icon: ScrollText, key: "p" },
  { href: "/simulation", name: "Simulation", icon: FlaskConical, key: "m" },
  { href: "/compliance", name: "Compliance", icon: FileCheck, key: "l" },
  { href: "/integrations", name: "Integrations", icon: Plug, key: "n" },
  { href: "/privacy", name: "Privacy", icon: LockKeyhole, key: "v" },
  { href: "/settings", name: "Settings", icon: Settings, key: "s" },
];
