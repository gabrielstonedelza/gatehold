/** The four themes, light or dark, and how much moves and glows: GATEHOLD_THEMES.md. */
export const THEMES = [
  { id: "ultraviolet", name: "Ultraviolet", about: "Electric violet and cyan" },
  { id: "phantom", name: "Phantom", about: "Phosphor-green terminal ops" },
  { id: "icegrid", name: "Ice Grid", about: "Arctic cyan HUD" },
  { id: "venom", name: "Venom", about: "Acid green on deep violet" },
] as const;
export const SHADES = [
  { id: "dark", name: "Dark", about: "Easy on the eyes in a dark room" },
  { id: "light", name: "Light", about: "Easy to read in daylight" },
  { id: "system", name: "Match my computer", about: "Changes when your computer does" },
] as const;
export const EFFECTS = [
  { id: "full", name: "Full", about: "Glows, grid and animations" },
  { id: "reduced", name: "Reduced", about: "A faint grid. Nothing glows or moves" },
  { id: "off", name: "Off", about: "Plain. Best for projectors and sharing your screen" },
] as const;

export type Look = { theme: (typeof THEMES)[number]["id"]; shade: (typeof SHADES)[number]["id"]; effects: (typeof EFFECTS)[number]["id"] };
export type LookView = { mine: Look | null; default: Look };
export const BUILT_IN: Look = { theme: "ultraviolet", shade: "dark", effects: "full" };

/** What the themes from before are called now. */
export const BEFORE: Record<string, Look["theme"]> = { nightwatch: "ultraviolet", neon: "icegrid", synth: "ultraviolet", aurora: "phantom" };

const known = <T extends { id: string }>(all: readonly T[], id: unknown, other: T["id"]): T["id"] => all.find((one) => one.id === id)?.id ?? other;

/** From what a browser has kept, which may be anything. */
export function lookOf(text: string): Look {
  let kept: Partial<Look> = {};
  try {
    kept = (JSON.parse(text) as Partial<Look> | null) ?? {};
  } catch {
    // As if there were none.
  }
  return {
    theme: known(THEMES, kept.theme, BUILT_IN.theme),
    shade: known(SHADES, kept.shade, BUILT_IN.shade),
    effects: known(EFFECTS, kept.effects, BUILT_IN.effects),
  };
}

/**
 * Runs before anything is drawn, so that no page shows itself in another look first. React sets the
 * same attributes later, which also checks what was kept.
 */
export const FIRST_LOOK = `(function(){var d=document.documentElement.dataset,l={};try{l=JSON.parse(localStorage.getItem("gatehold.look"))||{};l.theme=l.theme||${JSON.stringify(BEFORE)}[localStorage.getItem("gatehold.theme")]}catch(e){}
d.theme=l.theme||"${BUILT_IN.theme}";d.effects=l.effects||"${BUILT_IN.effects}";d.shade=l.shade==="light"||l.shade==="system"&&matchMedia("(prefers-color-scheme: light)").matches?"light":"dark"})()`;
