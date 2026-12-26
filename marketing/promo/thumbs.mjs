// Pictures for the posts: node thumbs.mjs -> ../images/*.png
// The robots come from the front page of a running console: CONSOLE=http://localhost:7471 node thumbs.mjs
import { createReadStream, existsSync, mkdirSync } from "node:fs"; import { createServer } from "node:http"; import { createRequire } from "node:module"; import { join, normalize } from "node:path";
const { chromium } = createRequire(new URL("../../web/package.json", import.meta.url))("@playwright/test");
const ROOT = new URL(".", import.meta.url).pathname.replaceAll("%20", " "); const T = { html: "text/html", jpg: "image/jpeg", woff2: "font/woff2" };
const s = createServer((q, r) => { const f = normalize(join(ROOT, decodeURIComponent(new URL(q.url, "http://x").pathname))); if (!f.startsWith(ROOT) || !existsSync(f)) { r.writeHead(404); return r.end(); } r.writeHead(200, { "content-type": T[f.split(".").at(-1)] ?? "application/octet-stream" }); createReadStream(f).pipe(r); });
await new Promise((d) => s.listen(0, "127.0.0.1", d)); const b = await chromium.launch({ channel: "chrome", args: ["--use-angle=metal", "--enable-gpu", "--ignore-gpu-blocklist"] });
if (process.env.CONSOLE) { const c = await b.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2, colorScheme: "dark" }); await c.addInitScript(() => localStorage.setItem("gatehold.theme", "neon")); const p = await c.newPage(); await p.clock.install(); await p.goto(process.env.CONSOLE); const f = p.locator("main figure").first(); await f.scrollIntoViewIfNeeded(); await p.waitForTimeout(2500); await p.clock.pauseAt(new Date(await p.evaluate(() => Date.now() + 100)));
  // Until the gate has just closed.
  for (let i = 0; i < 400 && !(await f.locator("li").filter({ hasText: "Blocked: send_email" }).count()); i++) await p.clock.runFor(50); await p.clock.runFor(100);
  await p.evaluate(() => { document.querySelector("header").style.display = "none"; }); await f.locator("canvas").locator("..").screenshot({ path: "build/still-gate.jpg", type: "jpeg", quality: 95 }); await c.close(); } mkdirSync("../images", { recursive: true });
for (const [kind, w, h] of [["youtube", 1280, 720], ["linkedin", 1200, 1200], ["wide", 1600, 900], ["portrait", 1080, 1350]]) {
  const p = await b.newPage({ viewport: { width: w, height: h }, deviceScaleFactor: 1 }); await p.goto(`http://127.0.0.1:${s.address().port}/thumb.html?kind=${kind}`); await p.waitForFunction(() => window.ready); await p.evaluate(() => document.fonts.ready); await p.waitForTimeout(300);
  await p.screenshot({ path: `../images/${kind === "youtube" ? "youtube-thumbnail" : kind === "linkedin" ? "linkedin-1200x1200" : kind === "wide" ? "x-1600x900" : "instagram-1080x1350"}.png` }); await p.close(); }
await b.close(); s.close(); console.log("ok");
