// Pictures for the posts: node thumbs.mjs -> ../images/*.png
import { createReadStream, existsSync, mkdirSync } from "node:fs"; import { createServer } from "node:http"; import { createRequire } from "node:module"; import { join, normalize } from "node:path";
const { chromium } = createRequire(new URL("../../web/package.json", import.meta.url))("@playwright/test");
const ROOT = new URL(".", import.meta.url).pathname.replaceAll("%20", " "); const T = { html: "text/html", jpg: "image/jpeg", woff2: "font/woff2" };
const s = createServer((q, r) => { const f = normalize(join(ROOT, decodeURIComponent(new URL(q.url, "http://x").pathname))); if (!f.startsWith(ROOT) || !existsSync(f)) { r.writeHead(404); return r.end(); } r.writeHead(200, { "content-type": T[f.split(".").at(-1)] ?? "application/octet-stream" }); createReadStream(f).pipe(r); });
await new Promise((d) => s.listen(0, "127.0.0.1", d)); const b = await chromium.launch({ channel: "chrome" }); mkdirSync("../images", { recursive: true });
for (const [kind, w, h] of [["youtube", 1280, 720], ["linkedin", 1200, 1200], ["wide", 1600, 900], ["portrait", 1080, 1350]]) {
  const p = await b.newPage({ viewport: { width: w, height: h }, deviceScaleFactor: 1 }); await p.goto(`http://127.0.0.1:${s.address().port}/thumb.html?kind=${kind}`); await p.waitForFunction(() => window.ready); await p.evaluate(() => document.fonts.ready); await p.waitForTimeout(300);
  await p.screenshot({ path: `../images/${kind === "youtube" ? "youtube-thumbnail" : kind === "linkedin" ? "linkedin-1200x1200" : kind === "wide" ? "x-1600x900" : "instagram-1080x1350"}.png` }); await p.close(); }
await b.close(); s.close(); console.log("ok");
