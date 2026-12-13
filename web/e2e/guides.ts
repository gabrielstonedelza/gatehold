import { readFileSync } from "node:fs";
import { join } from "node:path";

const groups = JSON.parse(readFileSync(join(__dirname, "../lib/docs.json"), "utf8")) as { pages: { slug: string }[] }[];
export const DOCS = groups.flatMap((group) => group.pages.map(({ slug }) => (slug ? `/docs/${slug}` : "/docs")));
