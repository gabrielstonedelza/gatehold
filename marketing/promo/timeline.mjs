// node timeline.mjs y|l|s : when each scene of that cut plays, with its captions. Writes build/<name>/timeline.json.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs"; import { FORMATS, SCENES } from "./script.mjs";
const cut = process.argv[2]; const F = FORMATS[cut]; const voice = JSON.parse(readFileSync("build/voice.json"));
const LEAD = 0.35, TAIL = 0.55; let t = 0.6; const scenes = [];
for (const s of SCENES.filter((s) => s.in.includes(cut))) {
  const d = Math.max(s.min ?? 0, LEAD + voice[s.id] + TAIL);
  const words = s.say.split(" "); const lines = []; const max = cut === "y" ? 52 : 30;
  for (const w of words) { const l = lines.at(-1); if (l && (l + " " + w).length <= max && !/[.?!:]$/.test(l)) lines[lines.length - 1] = l + " " + w; else lines.push(w); }
  // Two lines at a time.
  const pairs = []; for (let i = 0; i < lines.length; i += cut === "y" ? 1 : 2) pairs.push(lines.slice(i, i + (cut === "y" ? 1 : 2)).join("\n"));
  const total = pairs.join("").length; let at = t + LEAD;
  const captions = pairs.map((text) => { const len = (voice[s.id] * text.length) / total; const c = { t: at, end: at + len, text }; at += len; return c; });
  scenes.push({ ...s, t, end: t + d, voice: t + LEAD, captions }); t += d;
}
mkdirSync(`build/${F.name}`, { recursive: true });
const clips = Object.fromEntries([...new Set(scenes.filter((s) => s.clip).map((s) => s.clip))].map((c) => [c, JSON.parse(readFileSync(`build/clips/${c}/frames.json`))]));
writeFileSync(`build/${F.name}/timeline.json`, JSON.stringify({ format: F, total: t + 0.4, scenes, clips }));
console.log(F.name, "seconds", (t + 0.4).toFixed(1));
