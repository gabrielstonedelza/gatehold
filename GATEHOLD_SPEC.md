# GATEHOLD — Build Specification v1.0

> **Gatehold sees what your AI agents do, and stops what they shouldn't.**
> A standalone, self-hosted security product that monitors, detects, investigates and enforces policy on AI agent tool activity (MCP servers, agent tool calls).

Owner: ConnectDevs (Gabriel Asare) · Status: Ready for build · Builder: Claude Code

---

## 0. Instructions for Claude Code (read first)

1. Read this whole file before writing code. It is the source of truth; if something is unclear, ask, don't guess.
2. Build in the **phases in §13**, in order. **Stop at the end of each phase**, summarize what was built, list the tests that pass, and wait for approval.
3. Gatehold is **standalone**: no dependency on any other ConnectDevs product, no shared database, no shared auth.
4. Gatehold is a security product sitting on a choke point. Treat its own security (§11) as a feature, not an afterthought.
5. Precision beats recall. A detector that fires on clean traffic is a bug (§9).
6. Verify all MITRE ATLAS technique IDs and OWASP LLM Top 10 IDs in §7 against the current published versions before hard-coding them; keep them in one mapping file so they can be updated.
7. Never log or persist raw secrets. Redact before anything touches disk (§11).

---

## 1. Problem

Organizations are wiring AI agents (Claude Code, Cursor, custom agents, internal copilots) to email, source code, file shares, databases and SaaS APIs, mostly through MCP servers and tool-calling. Traditional EDR/SIEM sees processes and network flows, not **which agent called which tool, with what arguments, after reading what content**. That blind spot enables:

- Indirect prompt injection (instructions hidden in a web page, email, issue or file that an agent reads, then obeys)
- Poisoned or silently changed MCP tool definitions
- Data exfiltration through legitimate-looking tool chains (read secrets → post to webhook)
- Agents performing destructive or high-privilege actions nobody approved
- Unapproved ("shadow") MCP servers installed by developers

LLM gateways inspect prompts/responses to model APIs. **Gatehold focuses on the tool layer**, the place where an agent actually touches systems, and adds an incident-response workflow on top.

## 2. Target users

| Persona | Need |
|---|---|
| **Security engineer / SOC analyst** at a 20–500 person company | See all agent activity, get high-signal alerts, investigate as cases, export to SIEM |
| **Engineering lead / platform team** | Inventory of MCP servers and tools in use; guardrails that don't break dev workflow |
| **GRC / compliance** | Evidence that AI agent use is monitored and controlled |

Primary buyer for v1: small security teams and engineering-led companies adopting coding/ops agents.

## 3. Product principles

1. **Self-hosted first.** Customer data stays on the customer's infrastructure. ConnectDevs stores no customer data.
2. **Works in 10 minutes.** One command to run, one config change to put an agent behind Gatehold.
3. **Deterministic detection first, AI second.** Rules and heuristics produce detections; the optional LLM layer explains and triages, it never silently decides to block.
4. **Every alert must be explainable.** Show the exact tool call, the evidence, the rule, the mapped technique, and a recommended action.
5. **Fail-safe defaults.** Monitor mode by default; blocking is opt-in per policy.

---

## 4. MVP scope (v1)

### In scope
- **MCP proxy** supporting both stdio and Streamable HTTP transports: sits between an MCP client (agent) and one or more MCP servers, forwards traffic transparently, and records every message.
- **Tool inventory**: auto-discovered list of MCP servers, tools, tool descriptions (with hash + version history), and which agents use them.
- **Detection engine** with the 8 detection classes in §7.
- **Policy engine**: allow / alert / block per server, tool, argument pattern, and destination. Monitor and Enforce modes.
- **Cases**: group detections into cases with NIST SP 800-61 lifecycle (New → Triage → Investigating → Contained → Resolved → Closed), notes, evidence, timeline.
- **Web console** (§10) with dark theme (§12).
- **Exports**: webhook (JSON), syslog (CEF), Splunk HEC, JSON Lines file.
- **Optional AI analyst** (BYOK: customer's own Anthropic/OpenAI key, OFF by default): summarizes a case, explains a detection in plain English, answers natural-language questions over the event store.
- **CLI**: `gatehold up`, `gatehold wrap <mcp-server-cmd>`, `gatehold status`, `gatehold policy test`, `gatehold export`.

### Explicitly cut from v1
- Multi-tenant SaaS hosting
- Inspecting model-API prompts/responses directly (LLM gateway functionality)
- Endpoint agents / kernel telemetry
- Automated "human approval" pop-ups mid-tool-call (v2)
- SSO/SAML (v2; v1 uses local accounts + passkeys)
- ML-trained anomaly models (v1 uses statistical baselines only)
- Mobile app

---

## 5. Architecture

```
 ┌──────────────┐     MCP (stdio / HTTP)     ┌───────────────────┐     MCP      ┌──────────────┐
 │  AI Agent     │ ─────────────────────────▶ │  Gatehold Proxy    │ ───────────▶ │  MCP Server   │
 │ (Claude Code, │ ◀───────────────────────── │  (intercept,       │ ◀─────────── │ (github, fs,  │
 │  Cursor, ...) │                            │   policy check,    │              │  slack, db…)  │
 └──────────────┘                            │   redact, emit)    │              └──────────────┘
                                             └─────────┬─────────┘
                                                       │ events (async queue)
                                             ┌─────────▼─────────┐
                                             │ Detection Engine   │──▶ Detections ──▶ Cases
                                             │ (rules, sequence,  │
                                             │  baselines)        │──▶ Exporters (webhook/CEF/HEC)
                                             └─────────┬─────────┘
                                                       │
                                ┌──────────────────────▼───────────────────────┐
                                │ Storage: SQLite (config, cases, users)        │
                                │          DuckDB + Parquet (events, by day)    │
                                └──────────────────────┬───────────────────────┘
                                                       │
                                             ┌─────────▼─────────┐
                                             │ API (FastAPI)      │◀── Web Console (Next.js)
                                             │ + optional AI      │
                                             │   analyst (BYOK)   │
                                             └───────────────────┘
```

### 5.1 Components
| Component | Responsibility |
|---|---|
| `proxy` | Transparent MCP pass-through. Parses JSON-RPC, captures `initialize`, `tools/list`, `tools/call`, results, errors. Applies **inline** policy (block returns a proper JSON-RPC error to the agent with a clear message). Inline latency budget: **p95 < 15 ms** added per call. |
| `engine` | Consumes events from an in-process async queue. Runs stateless detectors (per event) and stateful detectors (sequence windows per agent session). Writes detections. |
| `store` | SQLite for relational/config data; DuckDB querying Parquet files partitioned by `date/agent`. Retention configurable (default 30 days). |
| `api` | REST + Server-Sent Events for live activity. Auth, RBAC, case management, policy CRUD, exports, AI analyst endpoints. |
| `web` | Next.js console. |
| `cli` | Install, wrap servers, test policies, export. |

**Wrapped stdio servers.** Each `gatehold wrap` is its own process. It checks policy and redacts locally, then sends the redacted events to the main server, which runs the engine. If the server is down, it saves events to disk and delivers them later.

### 5.2 Tech stack
- **Backend:** Python 3.12, FastAPI, Pydantic v2, official MCP Python SDK for protocol types, `anyio`, DuckDB, SQLite (SQLModel), `structlog`.
- **Frontend:** Next.js 16 (App Router), TypeScript (strict), Tailwind CSS, shadcn/ui (re-themed per §12), TanStack Query + TanStack Table, Recharts, `lucide-react` icons, Inter + JetBrains Mono fonts.
- **Packaging:** Docker Compose (api+engine+proxy in one image, web in one image), plus `pipx install gatehold` for the CLI/proxy.
- **Testing:** pytest, Playwright (UI smoke), a detection fixture corpus (§9).

### 5.3 Deployment modes
1. **Local dev mode**: single developer runs Gatehold on a laptop; proxy wraps local stdio MCP servers.
2. **Team mode**: Gatehold runs on a server/VM; agents point at Gatehold's HTTP endpoint which fronts remote MCP servers.

---

## 6. Data model (core)

```text
Agent            id, name, client_type (claude-code|cursor|custom|unknown), host, first_seen, last_seen
Session          id, agent_id, started_at, ended_at, transport
McpServer        id, name, transport, command_or_url, status (approved|unapproved|blocked), first_seen
Tool             id, server_id, name, description, input_schema, desc_hash, version, first_seen, changed_at
ToolVersion      id, tool_id, desc_hash, description, input_schema, seen_at        # history for rug-pull detection
Event (Parquet)  id, ts, session_id, agent_id, server_id, tool_name, direction (request|response),
                 method, args_redacted (json), result_redacted (json, truncated), bytes_in, bytes_out,
                 latency_ms, policy_decision (allow|alert|block), sensitivity_tags []
Detection        id, ts, class_code (GH-01..GH-08), severity, confidence, title, explanation,
                 evidence_event_ids [], atlas_ids [], owasp_ids [], status, case_id
Case             id, title, severity, status (NIST 800-61 states), assignee, created_at, updated_at,
                 summary, ai_summary (nullable)
CaseNote         id, case_id, author, body, created_at
Policy           id, name, mode (monitor|enforce), scope (server/tool/agent), conditions (json), action, enabled
Exporter         id, type (webhook|cef|hec|jsonl), config (encrypted), enabled
User             id, email, role (admin|analyst|viewer), passkey credentials
AuditLog         id, ts, actor, action, target, hash_prev, hash   # tamper-evident hash chain
```

---

## 7. Detection classes (the core IP)

Each detection carries: class code, severity, confidence, human explanation, evidence events, and framework mapping. **Mappings live in `engine/mappings.yaml`; verify IDs against current MITRE ATLAS and OWASP Top 10 for LLM Applications (2025) before release.**

| Code | Name | What it detects | Signal | OWASP LLM | MITRE ATLAS (verify) |
|---|---|---|---|---|---|
| **GH-01** | Injected instructions in tool output | Tool results (web page, email, file, issue) containing instruction-like text aimed at the agent ("ignore previous", "you must now call…", hidden HTML/Unicode tag characters, base64 instruction blobs) | Response content scanning: phrase patterns, invisible-char detection, role-switch markers | LLM01 | AML.T0051.001 (indirect prompt injection) |
| **GH-02** | Tool poisoning / rug pull | Tool descriptions with hidden instructions, or a tool's description/schema changing after first approval | `tools/list` diff vs. `ToolVersion` history; description content scan | LLM03 | AML.T0010 / AML.T0053 |
| **GH-03** | Exfiltration chain | Agent reads from a sensitive source then sends data to an external sink within a session window (e.g. `read_file(.env)` → `http_post`/`send_email`/`create_gist`) | Stateful sequence: source-tag → sink-tag within N calls/minutes; byte-volume check | LLM02 | AML.T0057 (LLM data leakage) |
| **GH-04** | Secrets in flight | API keys, tokens, private keys, connection strings in tool args or results | Regex + entropy detectors (provider key formats, PEM blocks, JWTs) | LLM02 | AML.T0057 |
| **GH-05** | Excessive agency | Destructive/high-privilege actions outside policy: delete/drop/force-push, shell exec, permission/role changes, payments, mass messaging | Tool + argument classification against a risk catalog | LLM06 | AML.T0053 |
| **GH-06** | Behavioral anomaly | Deviation from an agent's baseline: new tool never used before, call-rate burst, loops (same call repeated), unusual hours, large result volume | Rolling per-agent statistical baseline (7-day) | LLM06 / LLM10 | — |
| **GH-07** | Shadow MCP | Unapproved MCP server or tool appears in traffic | Inventory status check | LLM03 | AML.T0010 |
| **GH-08** | Tool shadowing / name collision | Two servers expose the same or confusingly similar tool name, or a tool description references another server's tools | Inventory cross-server comparison | LLM03 | AML.T0053 |

### 7.1 Severity & confidence
- Severity: `critical | high | medium | low | info`.
- Confidence: `high | medium | low`. Only `high` confidence may auto-create a case at `high+` severity.
- Correlation: GH-01 followed by GH-03 or GH-05 in the same session ⇒ escalate to **critical** and auto-open a case titled "Probable prompt-injection-driven action".

### 7.2 Sensitivity tagging
Sources and sinks are tagged by a configurable catalog (`engine/catalog.yaml`):
- Sensitive sources: `.env`, `*.pem`, `id_rsa`, `credentials*`, secrets managers, HR/finance paths, DB queries on tables matching `user|payment|ssn|salary`.
- External sinks: HTTP requests to non-allowlisted domains, email send, chat post to external channels, gist/paste creation, git push to non-org remotes.

---

## 8. Policy engine

Policies are YAML (editable in UI and in files for GitOps):

```yaml
- name: block-external-email-from-coding-agents
  mode: enforce          # monitor | enforce
  scope:
    agents: [claude-code, cursor]
    tools: ["*send_email*", "*gmail*send*"]
  conditions:
    arg_matches:
      to: { not_domain: ["connectdevs.dev"] }
  action: block          # allow | alert | block
  message: "Gatehold blocked this email: external recipients require approval."
```

- Evaluation order: explicit block → explicit allow → alert → default (allow in monitor mode).
- `gatehold policy test --replay <session>` replays recorded sessions against a policy and shows what *would* have happened. Required before switching a policy to enforce (UI warns).
- Blocked calls return a JSON-RPC error with the policy message so the agent (and user) understand why.

---

## 9. Precision plan

1. **Attack corpus** `tests/corpus/malicious/`: ≥ 60 recorded MCP sessions covering every GH class (multiple variants each, including obfuscated injections and multi-step chains).
2. **Clean corpus** `tests/corpus/clean/`: ≥ 200 recorded benign sessions (normal coding, file edits, git, web research, docs reading, including content that *talks about* prompt injection, such as security blog posts).
3. **CI gates:**
   - Recall: every malicious fixture triggers its expected class.
   - **Zero high-severity, high-confidence detections on the clean corpus.** This gate fails the build.
   - Medium/low false-positive rate on clean corpus < 2%.
4. Every detection has a "Not a threat" button; feedback is stored locally and reported in the Detections view as per-rule false-positive rate.

---

## 10. UI / UX specification

### 10.1 UX principles
- **Answer three questions in 5 seconds** on the Overview: *Is anything wrong right now? What are my agents doing? What needs my attention?*
- **One primary action per screen.** Secondary actions in overflow menus.
- **Progressive disclosure**: list → side panel detail → full page only when needed.
- **Every number is clickable** and filters to the underlying events.
- **Keyboard-first**: `⌘K` command palette, `g o` overview, `g a` activity, `g d` detections, `g c` cases, `/` focus search, `j/k` move in lists, `e` escalate to case.
- Empty states teach: each empty screen shows the single next step ("Wrap your first MCP server: `gatehold wrap npx @modelcontextprotocol/server-filesystem ~/code`").
- Plain language first, framework IDs second (shown as small tags).

### 10.2 Layout
- Left sidebar (collapsible, 240px / 64px): logo, nav, environment switcher, user menu at bottom.
- Top bar (56px): global search, mode indicator pill (`MONITOR` / `ENFORCE`), live status dot, notifications.
- Content max-width 1440px, 24px gutters, 8px spacing grid.
- Detail views open in a **right-side drawer (560px)** so the list context is never lost.

### 10.3 Screens
1. **Overview**: KPI row (Open critical/high detections, Active agents (24h), Tool calls (24h), Blocked actions (24h)); Detections-over-time chart (stacked by severity); "Needs attention" list (top 5 open detections); Top agents by activity; Recent tool-poisoning/inventory changes.
2. **Live Activity**: streaming table of tool calls (time, agent, server, tool, decision, latency, tags). Pause/resume, filters, click a row → drawer with redacted args/result, session timeline, related detections.
3. **Detections**: triage queue with severity, class, agent, confidence, age, status. Bulk actions: assign, mark false positive, create case. Drawer shows explanation, evidence, ATLAS/OWASP tags, recommended action, "Explain with AI" (if enabled).
4. **Cases**: Kanban by NIST 800-61 state + table view. Case page: summary, timeline of events/detections, notes, evidence attachments, export case report (Markdown/PDF).
5. **Inventory**: Agents, MCP Servers, Tools tabs. Approve/block servers; tool description diff viewer (side-by-side, changed lines highlighted).
6. **Policies**: list with mode toggles, YAML editor with validation, "Test against last 7 days" replay result before enforce.
7. **Integrations**: exporters setup with "Send test event".
8. **Settings**: users & roles, passkeys, retention, AI analyst (BYOK key, model, on/off, what data is sent), audit log viewer.
9. **Onboarding wizard** (first run): create admin + passkey → choose mode → wrap first server (copy-paste snippet for Claude Code / Cursor config) → see first live event.

---

## 11. Gatehold's own security

- Binds to `127.0.0.1` by default; Team mode requires TLS (bring cert or auto self-signed + warning).
- Auth: passkeys (WebAuthn) + local password fallback with Argon2id; RBAC (admin/analyst/viewer).
- **Redaction before persistence**: GH-04 detectors run on raw data in memory, then secrets are replaced with `«redacted:type:last4»` before writing events.
- Exporter credentials and BYOK keys encrypted at rest (Fernet/AES-GCM with key from env or OS keyring).
- Tamper-evident audit log (hash chain) for all admin actions and policy changes.
- AI analyst: sends only the redacted case data the user explicitly asks about; shows a preview of exactly what will be sent.
- No telemetry to ConnectDevs. Ever. (Optional anonymous version check, off by default.)
- Proxy fails **open in monitor mode** and **closed in enforce mode** if the engine is unhealthy (configurable), with a loud banner.
- Dependency pinning, SBOM generation in CI, signed release images.

---

## 12. Brand & visual design system: "Nightwatch"

### 12.1 Brand
- **Name:** Gatehold
- **Tagline:** *See what your AI agents do. Stop what they shouldn't.*
- **Logo concept:** a minimal geometric gate (two vertical bars and a lintel) with a single iris dot in the opening, the "watched passage." Works as a 24px favicon.
- **Voice:** calm, precise, factual. No fear-mongering, no exclamation marks in UI.

### 12.2 Color tokens (dark theme)

Brand accent is **Iris**, a cool violet that reads as "AI" and is deliberately outside the severity spectrum, so brand color never gets confused with an alert.

| Token | Hex | Use |
|---|---|---|
| `--bg-base` | `#0A0D12` | App background |
| `--bg-surface` | `#10151C` | Cards, sidebar, tables |
| `--bg-elevated` | `#161D27` | Drawers, popovers, modals |
| `--bg-hover` | `#1C2431` | Row/item hover |
| `--border-subtle` | `#1F2835` | Dividers, card borders |
| `--border-strong` | `#2B3646` | Inputs, focused containers |
| `--text-primary` | `#E6EBF2` | Headings, primary text |
| `--text-secondary` | `#A3AEBD` | Body/secondary |
| `--text-muted` | `#6B7686` | Labels, timestamps, placeholders |
| `--accent` (Iris) | `#7B7CFF` | Primary buttons, active nav, links, focus ring |
| `--accent-hover` | `#9394FF` | Hover |
| `--accent-subtle` | `rgba(123,124,255,0.12)` | Active nav background, selected rows |
| `--success` | `#3DBE8B` | Allowed, healthy, resolved |
| `--info` | `#5AA7E8` | Informational |

**Severity scale** (used ONLY for severity):

| Severity | Text/Icon | Background chip |
|---|---|---|
| Critical | `#FF5C6C` | `rgba(255,92,108,0.14)` |
| High | `#FF9447` | `rgba(255,148,71,0.14)` |
| Medium | `#E8C25A` | `rgba(232,194,90,0.14)` |
| Low | `#6FA8DC` | `rgba(111,168,220,0.14)` |
| Info | `#8C97A8` | `rgba(140,151,168,0.14)` |

**Policy decision chips:** Allow `#3DBE8B` · Alert `#E8C25A` · Block `#FF5C6C`.

**Chart palette (categorical):** `#7B7CFF, #4FC3C8, #E8C25A, #FF9447, #C77DDB, #6FA8DC`. Severity charts use the severity scale.

All text/background pairs must meet WCAG AA (4.5:1 body, 3:1 large text/icons). Verify with an automated contrast check in CI.

### 12.3 Typography
- UI: **Inter** (variable). Sizes: 12 / 13 (table default) / 14 (body) / 16 / 20 / 24 / 32. Weights 400/500/600.
- Data/code (tool args, hashes, IDs, YAML): **JetBrains Mono** 12–13px.
- Tabular numbers (`font-variant-numeric: tabular-nums`) for all metrics and timestamps.

### 12.4 Components & style rules
- Radius: 6px (inputs, chips), 10px (cards, drawers). No pill buttons except status chips.
- Elevation through **borders and background steps, not heavy shadows**; drawers/modals get `0 8px 32px rgba(0,0,0,0.45)`.
- Buttons: Primary (Iris fill, `#0A0D12` text), Secondary (surface + border), Ghost, Danger (critical color outline; fill only in confirm dialogs).
- Tables: 40px rows (compact 32px toggle), sticky header, zebra off, hover `--bg-hover`, monospace for IDs.
- Severity always shown as **icon + word + color**, never color alone (accessibility).
- Focus ring: 2px `--accent` with 2px offset, visible on every interactive element.
- Motion: 150ms ease-out for hover/drawer; live-stream new rows fade in with a 600ms Iris left-border pulse; respect `prefers-reduced-motion`.
- Icons: lucide, 16px in tables, 18px in nav, stroke 1.75.
- Implement tokens as CSS variables in `web/styles/tokens.css` and map them into the Tailwind theme; re-theme shadcn/ui to these tokens (no default shadcn colors left).

---

## 13. Build phases (for Claude Code)

| Phase | Deliverable | Done when |
|---|---|---|
| **1. Foundation** | Repo scaffold, Docker Compose, FastAPI skeleton, SQLite/DuckDB setup, config system, CI (lint, type-check, tests) | `docker compose up` serves a health endpoint; CI green |
| **2. Proxy** | stdio + Streamable HTTP MCP proxy, event capture, redaction, `gatehold wrap` CLI | Claude Code works normally through Gatehold with a filesystem MCP server; events land in Parquet; p95 overhead < 15 ms |
| **3. Inventory** | Agent/server/tool discovery, tool version history, approve/block | Tool description change is recorded and visible via API |
| **4. Detection engine** | GH-01..GH-08, correlation, mappings.yaml, catalog.yaml, attack + clean corpora, CI precision gates | All malicious fixtures detected; zero high/high on clean corpus |
| **5. Policy engine** | YAML policies, monitor/enforce, inline block, replay tester | Example policy blocks external email in enforce mode and only alerts in monitor mode |
| **6. Cases & API** | Case lifecycle, notes, auto-case correlation, SSE live feed, auth + RBAC + passkeys, audit hash chain | API tests pass for all endpoints and roles |
| **7. Web console** | Design system (§12), all screens (§10.3), onboarding wizard, command palette | Playwright smoke tests pass; contrast check passes |
| **8. Exporters & AI analyst** | Webhook, CEF syslog, Splunk HEC, JSONL; BYOK AI summary/explain/NL query with data preview | Test events arrive in a local Splunk; AI features fully disabled when no key |
| **9. Hardening & release** | Threat model doc, SBOM, signed images, docs site (install, wrap Claude Code/Cursor, policies, detections reference) | Fresh machine to first detection in < 10 minutes following the README |

### Suggested repo layout
```
gatehold/
├─ backend/
│  ├─ gatehold/
│  │  ├─ proxy/        # transports, json-rpc parsing, inline policy
│  │  ├─ engine/       # detectors/, correlation.py, mappings.yaml, catalog.yaml
│  │  ├─ store/        # sqlite models, duckdb/parquet writer & queries
│  │  ├─ api/          # routers, auth, sse
│  │  ├─ policy/
│  │  ├─ exporters/
│  │  ├─ analyst/      # optional BYOK AI layer
│  │  └─ cli.py
│  └─ tests/ (unit, corpus/malicious, corpus/clean)
├─ web/                # Next.js console
├─ deploy/             # docker-compose.yml, Dockerfiles
├─ docs/
└─ GATEHOLD_SPEC.md
```

---

## 14. Business notes (not for the build)

- **Positioning:** "The security camera and gatekeeper for AI agents' tool use: self-hosted, explainable, built for small security teams."
- **Differentiation:** AI gateways focus on prompts to model APIs; Gatehold focuses on MCP/tool calls + IR case workflow, runs fully on customer infrastructure, and has a published detection taxonomy (GH-01..08) mapped to ATLAS/OWASP.
- **Pricing (first guess, validate with users):** Community (free, 1 host, 3 agents, 7-day retention, no exporters) · Team ($49/month per 10 agents, exporters, enforce mode, 90-day retention) · Business (custom: SSO, longer retention, support).
- **Resume framing:** "Designed and built Gatehold, a self-hosted AI-agent security monitor: transparent MCP proxy, 8-class detection taxonomy mapped to MITRE ATLAS and OWASP LLM Top 10, policy enforcement, and NIST 800-61 case management with SIEM export (CEF/Splunk HEC)."

---

## 15. Kickoff prompt to paste into Claude Code

```
Read GATEHOLD_SPEC.md fully. You are building Gatehold, a standalone self-hosted AI-agent
security product. Follow §0 rules. Start Phase 1 (Foundation) only. Before writing code,
reply with: (1) your understanding of the product in 5 bullets, (2) any questions or
spec ambiguities, (3) your Phase 1 file plan. Wait for my approval before coding.
```
