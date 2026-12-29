"use client";

import { BASE } from "@/lib/site";

/** The guides come from this repository, and from nowhere else. */
export function DocBody({ html }: { html: string }) {
  return (
    <div
      className="doc"
      onClick={async (event) => {
        const button = (event.target as HTMLElement).closest<HTMLButtonElement>("[data-copy]");
        if (!button) return;
        await navigator.clipboard.writeText(button.parentElement?.querySelector("code")?.textContent ?? "");
        button.textContent = "Copied";
        setTimeout(() => (button.textContent = "Copy"), 2000);
      }}
      dangerouslySetInnerHTML={{ __html: html.replaceAll('="/docs', `="${BASE}/docs`) }}
    />
  );
}
