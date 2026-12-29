/**
 * Builds the landing page and the guides as a website of plain files, without the console:
 *   node scripts/site.mjs https://owner.github.io/gatehold
 * They end up in .site/out. Works on a copy, so nothing in this folder changes.
 */
import { execFileSync } from "node:child_process";
import { appendFileSync, copyFileSync, cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

const address = new URL(process.argv[2] ?? "https://gabrielstonedelza.github.io/gatehold");
const BASE = address.pathname.replace(/\/$/, "");
const WEB = join(import.meta.dirname, "..");
// Inside of this folder, it finds node_modules.
const SITE = join(WEB, ".site");
const CONSOLE = /^(app\/(\(console\)|\(entry\)|api|welcome)\/|e2e\/|proxy\.ts$|[^/]*\.config\.ts$|scripts\/)/;

rmSync(SITE, { recursive: true, force: true });
const files = execFileSync("git", ["ls-files", "--cached", "--others", "--exclude-standard", "."], { cwd: WEB, encoding: "utf8" }).trim().split("\n");
for (const file of files.filter((one) => !CONSOLE.test(one))) {
  mkdirSync(dirname(join(SITE, file)), { recursive: true });
  cpSync(join(WEB, file), join(SITE, file));
}

const edit = (file, from, to) => {
  const text = readFileSync(join(SITE, file), "utf8");
  if (!text.includes(from)) throw new Error(`${file} no longer has: ${from}`);
  writeFileSync(join(SITE, file), text.replace(from, () => to));
};
writeFileSync(join(SITE, "next.config.ts"), `import type { NextConfig } from "next";
const config: NextConfig = {
  output: "export", basePath: ${JSON.stringify(BASE)}, trailingSlash: true, images: { unoptimized: true },
  outputFileTracingRoot: ${JSON.stringify(WEB)}, turbopack: { root: ${JSON.stringify(WEB)} },
};
export default config;
`);
// Tailwind skips folders that git ignores, unless it is told.
edit("app/globals.css", '@import "tailwindcss";', '@import "tailwindcss" source(none);\n@source "../app";\n@source "../components";\n@source "../lib";');
appendFileSync(join(SITE, "app/docs/[[...slug]]/page.tsx"), `
export const dynamicParams = false;
export const generateStaticParams = () => DOCS.map(({ slug }) => ({ slug: slug ? slug.split("/") : [] }));
`);
// What a link to the website shows on LinkedIn and elsewhere.
copyFileSync(join(WEB, "../marketing/images/x-1600x900.png"), join(SITE, "public/card.png"));
edit("app/layout.tsx", "export const metadata: Metadata = {", `export const metadata: Metadata = {
  metadataBase: new URL(${JSON.stringify(address.origin)}),
  openGraph: { type: "website", siteName: "Gatehold", images: [{ url: ${JSON.stringify(`${BASE}/card.png`)}, width: 1600, height: 900, alt: "Gatehold: see what your AI agents do" }] },
  twitter: { card: "summary_large_image" },`);
execFileSync("npx", ["next", "build"], { cwd: SITE, stdio: "inherit", env: { ...process.env, NEXT_PUBLIC_SITE: "1", NEXT_PUBLIC_BASE: BASE } });

// Every link and picture has to be there: a website has no server that could help out.
const OUT = join(SITE, "out");
const missing = new Set();
for (const file of readdirSync(OUT, { recursive: true }).filter((one) => one.endsWith(".html"))) {
  for (const [, link] of readFileSync(join(OUT, file), "utf8").replaceAll(/<link rel="preconnect"[^>]*>/g, "").matchAll(/(?:href|src)="(\/[^"]*)"/g)) {
    const [path, anchor] = link.split("#");
    const target = join(OUT, decodeURIComponent(path.split("?")[0].slice(BASE.length)));
    const page = existsSync(target) && statSync(target).isDirectory() ? join(target, "index.html") : target;
    if (!path.startsWith(`${BASE}/`) || !existsSync(page)) missing.add(`${file}: ${link}`);
    else if (anchor && page.endsWith(".html") && !readFileSync(page, "utf8").includes(`id="${anchor}"`)) missing.add(`${file}: ${link}`);
  }
}
if (missing.size) throw new Error(`These lead nowhere:\n${[...missing].join("\n")}`);
console.log(`The website is in ${OUT}`);
