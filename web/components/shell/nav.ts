import {
  Activity,
  Bot,
  Boxes,
  FileCheck,
  FileCode2,
  FlaskConical,
  Hand,
  FolderKanban,
  LayoutDashboard,
  type LucideIcon,
  Plug,
  LockKeyhole,
  Radar,
  ScrollText,
  Settings,
  ShieldAlert,
} from "lucide-react";

/** ``key`` is pressed after g. */
type Entry = { href: string; name: string; icon: LucideIcon; key: string };

/** In the order of the work: see it, settle it, prevent it, prove it. */
export const GROUPS: { name: string; pages: Entry[] }[] = [
  {
    name: "Watch",
    pages: [
      { href: "/overview", name: "Overview", icon: LayoutDashboard, key: "o" },
      { href: "/floor", name: "Agent floor", icon: Radar, key: "f" },
      { href: "/activity", name: "Live activity", icon: Activity, key: "a" },
    ],
  },
  {
    name: "Respond",
    pages: [
      { href: "/detections", name: "Detections", icon: ShieldAlert, key: "d" },
      { href: "/approvals", name: "Approvals", icon: Hand, key: "r" },
      { href: "/cases", name: "Cases", icon: FolderKanban, key: "c" },
    ],
  },
  {
    name: "Control",
    pages: [
      { href: "/agents", name: "Agents", icon: Bot, key: "e" },
      { href: "/code", name: "Code", icon: FileCode2, key: "k" },
      { href: "/inventory", name: "Inventory", icon: Boxes, key: "i" },
      { href: "/policies", name: "Policies", icon: ScrollText, key: "p" },
      { href: "/simulation", name: "Simulation", icon: FlaskConical, key: "m" },
    ],
  },
  {
    name: "Assure",
    pages: [
      { href: "/compliance", name: "Compliance", icon: FileCheck, key: "l" },
      { href: "/privacy", name: "Privacy", icon: LockKeyhole, key: "v" },
      { href: "/integrations", name: "Integrations", icon: Plug, key: "n" },
      { href: "/settings", name: "Settings", icon: Settings, key: "s" },
    ],
  },
];

export const PAGES = GROUPS.flatMap(({ pages }) => pages);
