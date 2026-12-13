import "server-only";

import groups from "./docs.json";

export type DocPage = { slug: string; name: string; title: string; headings: { id: string; text: string }[]; html: string };

export const GROUPS: { name: string; pages: DocPage[] }[] = groups;
export const DOCS: DocPage[] = GROUPS.flatMap((group) => group.pages);
export const hrefOf = (page: { slug: string }) => (page.slug ? `/docs/${page.slug}` : "/docs");
