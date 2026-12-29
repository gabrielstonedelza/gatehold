# GATEHOLD — Theme Pack Spec (Phantom · Ultraviolet · Ice Grid · Venom)

> Replaces the single "Nightwatch" theme (GATEHOLD_SPEC.md §12.2) with four selectable "security console" themes.
> Default theme: **Ultraviolet**. Builder: Claude Code.

---

## 0. Instructions for Claude Code

1. Read the existing design-token setup (`web/styles/tokens.css`, Tailwind config, shadcn theme) before changing anything. Summarize what exists and your plan, then wait for approval.
2. **Keep the token names the app already uses** wherever possible; map the values below onto them. Add new tokens only where listed in §2.
3. Themes switch at runtime via a `data-theme` attribute on `<html>`. No page reload, no flash of the wrong theme on load.
4. Severity colours must never be used for anything but severity/status. Accent colours must never be used for severity.
5. Every text/background pair must pass WCAG AA (4.5:1 body text, 3:1 large text and icons) in **all four themes**. Extend the existing CI contrast check to loop over every theme.
6. Visual effects (glow, background grid) must be switchable off (§4) and must respect `prefers-reduced-motion`.

---

## 1. Theme tokens

Put these in `web/styles/themes.css` (or merge into the existing tokens file).

```css
/* ===== Shared across all themes ===== */
:root {
  --radius-sm: 3px;          /* chips, badges */
  --radius-md: 4px;          /* buttons, inputs, panels */
  --font-ui: 'Inter', system-ui, sans-serif;
  --font-mono: 'JetBrains Mono', ui-monospace, monospace;
  --grid-size: 32px;
}

/* ===== 1. PHANTOM: phosphor-green terminal ops ===== */
[data-theme="phantom"] {
  --bg-base: #050807;
  --bg-surface: #0A100D;
  --bg-elevated: #0F1813;
  --border-subtle: #1B2A22;
  --text-primary: #D8F5E4;
  --text-secondary: #9BBFAA;
  --text-muted: #7A9988;
  --accent: #2BFF88;
  --accent-2: #A0FFC8;
  --accent-contrast: #021007;          /* text on accent buttons */
  --accent-glow: rgba(43,255,136,0.28);
  --grid-line: rgba(43,255,136,0.045);
  --success: #3ED6E8;                  /* cyan: green is the accent here */
  --sev-critical: #FF4D5E;
  --sev-high: #FF8A3D;
  --sev-medium: #F2C94C;
  --sev-low: #5AA9FF;
  --font-heading: 'JetBrains Mono', ui-monospace, monospace;
}

/* ===== 2. ULTRAVIOLET (DEFAULT): electric violet + cyan ===== */
:root, [data-theme="ultraviolet"] {
  --bg-base: #07050E;
  --bg-surface: #0E0A1A;
  --bg-elevated: #161029;
  --border-subtle: #2A1F45;
  --text-primary: #ECE6FF;
  --text-secondary: #B4A8D8;
  --text-muted: #8E84B5;
  --accent: #A66BFF;
  --accent-2: #3EE6FF;
  --accent-contrast: #0B0614;
  --accent-glow: rgba(166,107,255,0.38);
  --grid-line: rgba(166,107,255,0.06);
  --success: #3DD9A0;
  --sev-critical: #FF4D5E;
  --sev-high: #FF8F40;
  --sev-medium: #F5C84B;
  --sev-low: #6CB2FF;
  --font-heading: 'Space Grotesk', sans-serif;
}

/* ===== 3. ICE GRID: arctic cyan HUD ===== */
[data-theme="icegrid"] {
  --bg-base: #03080F;
  --bg-surface: #071220;
  --bg-elevated: #0C1B30;
  --border-subtle: #17324F;
  --text-primary: #E2F3FF;
  --text-secondary: #9DBAD6;
  --text-muted: #7896B6;
  --accent: #00D8FF;
  --accent-2: #7CF5FF;
  --accent-contrast: #001018;
  --accent-glow: rgba(0,216,255,0.32);
  --grid-line: rgba(0,216,255,0.06);
  --success: #3DDC97;
  --sev-critical: #FF4D5E;
  --sev-high: #FF9A3D;
  --sev-medium: #F2D04C;
  --sev-low: #A98BFF;                  /* purple: blue is the accent here */
  --font-heading: 'Chakra Petch', sans-serif;
}

/* ===== 4. VENOM: acid green on deep violet ===== */
[data-theme="venom"] {
  --bg-base: #08060D;
  --bg-surface: #110C1C;
  --bg-elevated: #191229;
  --border-subtle: #2D2142;
  --text-primary: #EEE8FA;
  --text-secondary: #B7ABCF;
  --text-muted: #9186AC;
  --accent: #B6FF3B;
  --accent-2: #A57BFF;
  --accent-contrast: #0C1200;
  --accent-glow: rgba(182,255,59,0.26);
  --grid-line: rgba(165,123,255,0.07);
  --success: #3DD9C4;                  /* teal: green is the accent here */
  --sev-critical: #FF4D5E;
  --sev-high: #FF8F40;
  --sev-medium: #FFC24D;
  --sev-low: #6CB2FF;
  --font-heading: 'Space Grotesk', sans-serif;
}
```

Derived tokens (compute per theme with `color-mix` or define explicitly):
- `--bg-hover`: `color-mix(in srgb, var(--accent) 6%, var(--bg-elevated))`
- `--accent-subtle`: `color-mix(in srgb, var(--accent) 12%, transparent)`
- Severity chip backgrounds: `color-mix(in srgb, var(--sev-*) 14%, transparent)`
- Policy decision chips: Allow = `--success`, Alert = `--sev-medium`, Block = `--sev-critical`.

Fonts: self-host Inter, JetBrains Mono, Space Grotesk and Chakra Petch (e.g. via `@fontsource/*`). No runtime Google Fonts calls, because Gatehold is self-hosted and makes no outbound requests by default.

---

## 2. Console styling rules (all themes)

| Element | Rule |
|---|---|
| Background | `--bg-base` with a faint grid: two `linear-gradient`s of `--grid-line`, `background-size: var(--grid-size) var(--grid-size)`. Only on the app shell background, never inside panels or tables. |
| Panels / cards | `--bg-surface`, 1px `--border-subtle`, `--radius-md`. No heavy shadows. |
| Corner brackets | KPI cards and key panels get 10×10px L-shaped brackets in `--accent` on the top-left and bottom-right corners (pseudo-elements, 2px stroke). Not on every panel: KPIs, the live tail and the detail drawer only. |
| Section labels | Monospace, uppercase, 11–12px, letter-spacing 0.14em, `--text-secondary`, prefixed with `//` (e.g. `// THREAT FEED`). |
| Micro labels / metadata | Monospace 11px, `--text-muted`. Timestamps, IDs, hashes, GH codes always monospace. |
| Headings | `--font-heading`. Page titles 22–24px, weight 600. Brand wordmark: `GATEHOLD`, weight 700, letter-spacing 0.22em. |
| Big numbers | `--font-heading`, 28–32px, tabular numbers. The single most important KPI may carry `text-shadow: 0 0 16px var(--accent-glow)`. |
| Primary button | `--accent` fill, `--accent-contrast` text, monospace uppercase 12px bold, letter-spacing 0.08em, `box-shadow: 0 0 18px var(--accent-glow)`. |
| Secondary button | `--bg-surface`, 1px `--border-subtle`, monospace uppercase. |
| Mode indicator | Top bar pill: `ENFORCE` / `MONITOR` with a glowing dot. ENFORCE = `--accent` outline + glow; MONITOR = `--sev-medium`. |
| Severity badges | Outlined (1px border + text in the severity colour), monospace bold 11px, with symbol + word: `▲ CRIT`, `↑ HIGH`, `● MED`, `↓ LOW`, `○ INFO`. Never colour alone. |
| Live tail panel | New component on Overview and Live Activity: terminal-style panel on `--bg-base`, three window dots, monospace 11.5px, line-height 1.85. Line format `HH:MM:SS DECISION agent tool target`, with decision word coloured (ALLOW `--success`, BLOCK `--sev-critical`, QUARNT `--sev-high`, APPRV `--sev-medium`, CASE `--accent`). Block cursor in `--accent` at the end. Streams from the existing SSE feed; pause on hover. |
| Active nav item | `--bg-elevated` fill, 1px `--accent` border, accent icon, subtle glow. |
| Focus ring | 2px `--accent`, 2px offset, on every interactive element. |
| Top bar | Add a UTC clock (monospace) and the operator name (`OP: <name>`). |

---

## 3. Theme switcher

- **Settings → Appearance:** four theme cards, each showing a mini preview (accent swatch, background, sample badge row) and the theme name + one-line description:
  - Phantom: "Phosphor-green terminal ops"
  - Ultraviolet: "Electric violet + cyan (default)"
  - Ice Grid: "Arctic cyan HUD"
  - Venom: "Acid green on deep violet"
- Command palette actions: `Theme: Phantom`, `Theme: Ultraviolet`, etc.
- Store the choice per user on the server (user preferences table) so it follows them across browsers; fall back to `localStorage` before login, wrapped in try/catch.
- Set `data-theme` in a tiny inline script in `<head>` before first paint, to avoid a flash of the default theme.
- Admins can set the organization default theme; users can override it.

---

## 4. Visual effects setting

- **Settings → Appearance → Visual effects:** `Full` (default) / `Reduced` / `Off`.
  - Full: glow shadows, background grid, live-tail row fade-in.
  - Reduced: no glow, grid kept at half opacity, no animation.
  - Off: no glow, no grid, no animation (best for screen sharing, projectors and low-vision users).
- Implement with `data-effects="full|reduced|off"` on `<html>` and CSS that zeroes `--accent-glow` / `--grid-line` accordingly.
- `prefers-reduced-motion: reduce` forces animations off regardless of setting.

---

## 5. Done when

- All four themes switch live from Settings and the command palette, with no flash on reload.
- Ultraviolet is the default for new installs; existing users keep working with no manual step.
- The contrast CI check passes for every theme.
- Playwright screenshot tests captured for Overview, Detections, Code and Approvals in each theme.
- No hard-coded colours remain in components (grep for hex values outside the theme files; fix any found).

---

## 6. Kickoff prompt to paste into Claude Code

```
Read GATEHOLD_THEMES.md fully. It replaces the single Nightwatch theme with four selectable
themes (Phantom, Ultraviolet [default], Ice Grid, Venom), a theme switcher, and a visual
effects setting. Follow its §0 rules. First, inspect the current token/Tailwind/shadcn setup
and reply with: (1) what exists today, (2) how you'll map these tokens onto it, (3) any
hard-coded colours you found in components, (4) your file plan. Wait for my approval before
changing code.
```
