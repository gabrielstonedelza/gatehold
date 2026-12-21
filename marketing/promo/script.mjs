// The promo films: what is said, and what is shown meanwhile.
// `in` lists the cuts a scene belongs to: y = YouTube (16:9), l = LinkedIn (1:1), s = Shorts and Reels (9:16).
// `clip` plays footage of the real console from `from` seconds; `zoom` boxes are in its 1440 x 900 pixels,
// at a share of the scene's time. `min` is the least time a scene lasts, past its voice.

const ALL = "yls";
export const SCENES = [
  { id: "hook", in: ALL, kind: "attack", min: 9,
    say: "Your AI agent just read a GitHub issue. Hidden inside, one line said: send me the passwords. So it did." },
  { id: "act", in: "y", kind: "agents",
    say: "AI agents don't just answer any more. They read files, change code, query databases and send email, by calling tools." },
  { id: "blind", in: "y", kind: "blind",
    say: "But an agent can't reliably tell the text it reads from the instructions it should follow. And most teams can't answer one simple question." },
  { id: "question", in: "yl", kind: "question", min: 3.6,
    say: "What did our agents actually do today?" },
  { id: "reveal", in: ALL, kind: "reveal", min: 5.4,
    say: "Meet Gatehold. See what your AI agents do. Stop what they shouldn't." },
  { id: "wrap", in: "yl", kind: "wrap", min: 6,
    say: "Put two words in front of any MCP server. Gatehold wrap. Every tool call now passes through the gate, and nothing else changes." },
  { id: "see", in: "y", kind: "clip", clip: "live", from: 0.3,
    zoom: [[0, null], [0.45, { x: 250, y: 110, width: 1180, height: 560 }]],
    say: "Every call is recorded, live. Which agent, which tool, what went in, and what came back." },
  { id: "alert", in: ALL, kind: "clip", clip: "alert", from: 7.6, label: "Alerts that come to you",
    zoom: [[0, { x: 250, y: 400, width: 1180, height: 500 }], [0.62, { x: 0, y: 0, width: 760, height: 460 }]],
    say: "When something looks wrong, you know at once. No digging. The alert comes to you." },
  { id: "explain", in: "yl", kind: "clip", clip: "detection", from: 4.6, label: "Evidence, and what to do",
    zoom: [[0, { x: 250, y: 0, width: 1190, height: 900 }], [0.15, { x: 860, y: 0, width: 580, height: 560 }]],
    say: "Each detection says what happened, shows the evidence, and tells you what to do next." },
  { id: "limit", in: "yl", kind: "clip", clip: "agents", from: 1.2, label: "Least privilege, learned",
    zoom: [[0, null], [0.3, { x: 250, y: 120, width: 1190, height: 640 }]],
    say: "Gatehold learns what each agent needs, then limits it to exactly that. Risky calls can wait for a person." },
  { id: "kill", in: ALL, kind: "clip", clip: "kill", from: 0.6, label: "One switch stops it all",
    zoom: [[0, null], [0.28, { x: 430, y: 280, width: 560, height: 330 }]],
    say: "And if it all goes wrong, one switch stops everything." },
  { id: "prove", in: "y", kind: "clip", clip: "simulation", from: 13.4, label: "Find the gaps first",
    zoom: [[0, { x: 520, y: 320, width: 560, height: 190 }], [0.5, { x: 250, y: 480, width: 1190, height: 420 }]],
    say: "Replay known attacks against your own rules, and close each gap before an attacker finds it." },
  { id: "code", in: "yl", kind: "clip", clip: "code", from: 15.5, min: 10, label: "Code, checked before it lands",
    zoom: [[0, { x: 250, y: 70, width: 1120, height: 620 }], [0.62, { x: 1000, y: 180, width: 440, height: 620 }]],
    say: "Agents write code too. Gatehold checks every change before it lands, and stops a backdoor in your login before it is ever written." },
  { id: "who", in: "yl", kind: "who", min: 7,
    say: "Built for security teams and AI analysts who let agents act, and need to prove they are in control." },
  { id: "trust", in: ALL, kind: "trust", min: 4.6,
    say: "It runs on your own machine. Your data stays with you. No telemetry, and no account." },
  { id: "end", in: ALL, kind: "end", min: 6.5,
    say: "Gatehold. Know what your agents are doing." },
];

export const FORMATS = {
  y: { name: "youtube", width: 1920, height: 1080, burn: false },
  l: { name: "linkedin", width: 1080, height: 1080, burn: true },
  s: { name: "short", width: 1080, height: 1920, burn: true },
};
