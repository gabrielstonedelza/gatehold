// node peek.mjs clip t1 t2 ...   -> build/peek.jpg, frames of a clip at these seconds
import { readFileSync } from "node:fs"; import { execFileSync } from "node:child_process";
const [clip, ...ts] = process.argv.slice(2); const { frames } = JSON.parse(readFileSync(`build/clips/${clip}/frames.json`));
const files = ts.map((t) => frames.findLast((f) => f.t <= +t) ?? frames[0]).map((f) => `build/clips/${clip}/${f.file}`);
const inputs = files.flatMap((f) => ["-i", f]); const n = files.length;
const f = files.map((_, i) => `[${i}]scale=720:450[a${i}]`).join(";") + ";" + files.map((_, i) => `[a${i}]`).join("") + `xstack=inputs=${n}:layout=${files.map((_, i) => `${(i % 4) * 720}_${Math.floor(i / 4) * 450}`).join("|")}`;
execFileSync("ffmpeg", ["-v", "error", "-y", ...inputs, "-filter_complex", n > 1 ? f : "[0]scale=720:450", "-frames:v", "1", "build/peek.jpg"]);
