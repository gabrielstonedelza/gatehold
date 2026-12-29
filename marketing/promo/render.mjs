// node render.mjs <cut> still 3 12 40   pictures of these seconds, in build/<cut>/stills
// node render.mjs <cut> film            the whole cut, build/<cut>/silent.mp4
import { spawn, execFileSync } from "node:child_process"; import { createReadStream, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"; import { createServer } from "node:http"; import { createRequire } from "node:module"; import { join, normalize } from "node:path";
const { chromium } = createRequire(new URL("../../web/package.json", import.meta.url))("@playwright/test");
const ROOT = new URL(".", import.meta.url).pathname.replaceAll("%20", " "); const FPS = 30; const [cut, mode, ...rest] = process.argv.slice(2);
const TYPES = { html: "text/html", js: "text/javascript", mjs: "text/javascript", json: "application/json", jpg: "image/jpeg", woff2: "font/woff2" };
const { format } = JSON.parse(readFileSync(`build/${cut}/timeline.json`));
async function serve(sink) { const s = createServer(async (q, r) => { if (q.method === "POST") { const b = []; for await (const ch of q) b.push(ch); if (!sink.write(Buffer.concat(b))) await new Promise((d) => sink.once("drain", d)); return r.end(); }
  const f = normalize(join(ROOT, decodeURIComponent(new URL(q.url, "http://x").pathname))); if (!f.startsWith(ROOT) || !existsSync(f)) { r.writeHead(404); return r.end(); } r.writeHead(200, { "content-type": TYPES[f.split(".").at(-1)] ?? "application/octet-stream" }); createReadStream(f).pipe(r); });
  await new Promise((d) => s.listen(0, "127.0.0.1", d)); return s; }
async function open(sink) { const s = await serve(sink); const b = await chromium.launch({ channel: "chrome" }); const p = await b.newPage({ viewport: { width: format.width, height: format.height } });
  p.on("pageerror", (e) => console.error("page:", e.message)); p.on("console", (m) => m.type() === "error" && console.error("console:", m.text()));
  await p.goto(`http://127.0.0.1:${s.address().port}/film.html?cut=${cut}`); await p.waitForFunction(() => window.ready, null, { timeout: 60000 }); return { p, close: async () => { await b.close(); s.close(); } }; }
if (mode === "still") { const { p, close } = await open(null); mkdirSync(`build/${cut}/stills`, { recursive: true });
  for (const t of rest) { const u = await p.evaluate(async (t) => { await draw(t); const b = await blob(0.9); return new Promise((r) => { const f = new FileReader(); f.onload = () => r(f.result); f.readAsDataURL(b); }); }, +t); writeFileSync(`build/${cut}/stills/${t}.jpg`, Buffer.from(u.split(",")[1], "base64")); }
  await close(); }
else { const N = 3, total = Math.ceil(JSON.parse(readFileSync(`build/${cut}/timeline.json`)).total * FPS); const begun = Date.now();
  await Promise.all(Array.from({ length: N }, async (_, i) => { const a = Math.floor((total * i) / N), z = Math.floor((total * (i + 1)) / N);
    const f = spawn("ffmpeg", ["-y", "-v", "error", "-f", "image2pipe", "-c:v", "mjpeg", "-framerate", `${FPS}`, "-i", "-", "-c:v", "libx264", "-preset", "medium", "-crf", "17", "-pix_fmt", "yuv420p", "-vf", "scale=out_color_matrix=bt709:out_range=tv", "-colorspace", "bt709", "-color_primaries", "bt709", "-color_trc", "bt709", `build/${cut}/part${i}.mp4`], { stdio: ["pipe", "inherit", "inherit"] });
    const { p, close } = await open(f.stdin); p.setDefaultTimeout(0); for (let k = a; k < z; k += 150) { await p.evaluate(([k, y, fps]) => run(k, y, fps), [k, Math.min(z, k + 150), FPS]); console.log(`${cut} part ${i}: ${Math.round(((Math.min(z, k + 150) - a) / (z - a)) * 100)}% after ${Math.round((Date.now() - begun) / 1000)} s`); }
    await close(); f.stdin.end(); await new Promise((d) => f.on("close", d)); }));
  writeFileSync(`build/${cut}/parts.txt`, Array.from({ length: N }, (_, i) => `file part${i}.mp4`).join("\n")); execFileSync("ffmpeg", ["-y", "-v", "error", "-f", "concat", "-i", `build/${cut}/parts.txt`, "-c", "copy", `build/${cut}/silent.mp4`]); console.log("done", cut); }
