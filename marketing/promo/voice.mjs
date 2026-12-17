// Speaks each scene. Writes build/voice/<id>.wav and build/voice.json with their lengths.
import { execFileSync } from "node:child_process"; import { mkdirSync, writeFileSync } from "node:fs"; import { SCENES } from "./script.mjs";
mkdirSync("build/voice", { recursive: true }); const out = {};
for (const { id, say } of SCENES) {
  const f = `build/voice/${id}.wav`;
  execFileSync("say", ["-v", "Zoe (Premium)", "-r", "178", "-o", f, "--data-format=LEI16@22050", say.replace("Gatehold wrap", "gate hold wrap").replaceAll("Gatehold", "Gate hold")]);
  out[id] = +execFileSync("ffprobe", ["-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", f]).toString();
}
writeFileSync("build/voice.json", JSON.stringify(out, null, 1)); console.log(out, "total", Object.values(out).reduce((a, b) => a + b, 0).toFixed(1));
