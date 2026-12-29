"use client";

import { Search } from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState } from "react";

import { Input } from "@/components/ui/field";
import { cn } from "@/lib/cn";

type Entry = { name: string; href: string; headings: { id: string; text: string }[] };

export function DocsMenu({ groups }: { groups: { name: string; pages: Entry[] }[] }) {
  // Of the website, addresses end with a slash.
  const path = usePathname().replace(/(.)\/$/, "$1");
  const [words, setWords] = useState("");
  const wanted = words.trim().toLowerCase();
  const has = (text: string) => text.toLowerCase().includes(wanted);
  const found = groups
    .map(({ name, pages }) => ({
      name,
      pages: pages
        .map((page) => ({ ...page, headings: wanted ? page.headings.filter((one) => has(one.text)) : [] }))
        .filter((page) => !wanted || has(page.name) || page.headings.length > 0),
    }))
    .filter((group) => group.pages.length > 0);
  return (
    <nav aria-label="Documentation" className="space-y-6">
      <label className="relative block">
        <span className="sr-only">Find in the headings</span>
        <Search size={16} strokeWidth={1.75} aria-hidden className="absolute top-2.5 left-3 text-muted" />
        <Input type="search" placeholder="Find a topic" className="pl-9" value={words} onChange={(event) => setWords(event.target.value)} />
      </label>
      {found.length === 0 && <p role="status">No heading has these words.</p>}
      {found.map((group) => (
        <div key={group.name}>
          <h2 className="mb-1 px-2.5 text-xs font-medium text-muted">{group.name}</h2>
          <ul className="space-y-0.5">
            {group.pages.map(({ name, href, headings }) => (
              <li key={href}>
                <Link
                  href={href}
                  aria-current={path === href ? "page" : undefined}
                  className={cn("block rounded-control px-2.5 py-1.5 transition-colors", path === href ? "bg-accent-subtle font-medium text-primary" : "hover:bg-hover hover:text-primary")}
                >
                  {name}
                </Link>
                {headings.map(({ id, text }) => (
                  <Link key={id} href={`${href}#${id}`} className="block truncate rounded-control py-1 pr-2.5 pl-6 text-table text-secondary transition-colors hover:bg-hover hover:text-primary">{text}</Link>
                ))}
              </li>
            ))}
          </ul>
        </div>
      ))}
    </nav>
  );
}
