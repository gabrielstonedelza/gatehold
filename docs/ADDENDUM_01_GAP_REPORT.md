# Addendum 01: gap report

Phase 10 of `GATEHOLD_SPEC_ADDENDUM_01.md`. This report compares the addendum with the code on `main` at
`5642544` (version 0.1.0). It changes no application code. Paths are relative to the repository root.

**Status words:** *exists* (done as the addendum asks), *partial* (something is there, the rest is
missing), *missing* (nothing yet).

## Summary

| | Exists | Partial | Missing |
|---|---|---|---|
| §3–§5 features (A1–A14) | 0 | 4 | 10 |
| §6 identity (L1–L8) | 0 | 6 | 2 |

Most of the control layer is new. The building blocks it needs are there: one place where every call is
decided before it is passed on, a tool history with approvals, policy replay, detections with framework
mappings, a tamper-evident audit log, and roles.

Two pieces of the current design matter most for what follows:

1. **Neither proxy changes what a server answers.** `gatehold wrap` passes the server's lines through
   (`backend/gatehold/proxy/stdio.py:101`), and the HTTP proxy streams the answer as it arrives
   (`backend/gatehold/proxy/http.py:252`). Quarantine (A4) and hiding tools from `tools/list` (A2) both
   need answers to be read and rewritten before the agent gets them.
2. **A call cannot wait.** `gatehold wrap` handles the agent's messages one by one on one thread
   (`stdio.py:81`), and gets its rules by asking the server every 3 seconds
   (`backend/gatehold/policy/remote.py`). Approvals (A3) need a held call that does not stop the others,
   and a way for the wrapper to learn the decision quickly.

Six questions needed a decision. All six recommendations were approved on 2026-12-14: see
[Decisions needed](#decisions-needed).

## §3.0 Decision pipeline

**Partial.** All decisions happen in `Guard.check` (`backend/gatehold/policy/guard.py:136`), for both
`gatehold wrap` and the HTTP proxy. It already covers parts of steps 1, 4 and 6:

| Step | Today |
|---|---|
| 1 Kill switch | A server set to *blocked* refuses everything (`guard.py:173`). No agent, session or global scope |
| 2 Enrollment | Missing (L7) |
| 3 Pins | Missing (A6) |
| 4 Tool approval | Only as a policy condition, `tool_state: [new, changed]` (`policy/model.py:162`). Nothing blocks by default |
| 5 Profiles, grants | Missing (A1, A8) |
| 6 v1 policies | Exists: `decide()` in `backend/gatehold/policy/model.py:299` |
| 7 Caps | Missing (A5). GH-06 measures bursts afterwards, in the engine |
| 8 Hold for approval | Missing (A3) |
| 10 Response scans | GH-01 and GH-04 look at answers, but only to report (`backend/gatehold/proxy/recorder.py`). Nothing changes the answer |

Blocked calls already return a JSON-RPC error with a readable message (`guard.py:105`). They have **no
reference id** yet: add `ref` to `error.data`, the id of the recorded event, which the console can find.

**Plan:** keep `Guard` as the single entry point and add the steps in front of and behind `decide()`.
`Snapshot`, which wrappers already receive, grows by the profile, approvals, pins, caps and switches of
its server. Each step records its outcome in the new event fields.

## §3 Securing AI systems

### A1 Agent permission profiles: missing

Nothing per agent exists beyond policy scopes (`Scope.agents`, `policy/model.py:95`). Much can be reused:

- Argument tests: `Match` (`policy/model.py:104`) already has regex (RE2), equality and domains. Profile
  rules add path prefix, enum and maximum length.
- Destinations: `policy/destinations.py`.
- Replay before enforcing: `backend/gatehold/policy/replay.py`, as used by `gatehold policy test`.
- YAML loading and validation: `policy/model.py:322`, and loading a file at start: `settings.policies`.

Learning mode builds its suggestion from `ToolUse` (`backend/gatehold/store/models.py`), which already
records which agent called which tool on which server.

**Data scopes.** The addendum names `secrets, hr, finance` "from the sensitivity catalog". The catalog
(`backend/gatehold/engine/catalog.yaml`) has other names: `env_file`, `private_key`, `credentials`,
`key_directory`, `personnel_finance`, `secrets_manager`, and sensitive tables. **Recommendation:** add a
small map from scope names to catalog entries (`secrets` → the first four and `secrets_manager`, `hr` and
`finance` → `personnel_finance` and tables), kept in the catalog file so it can be changed.

### A2 Default-deny for new or changed tools: partial

- Exists: every tool version is kept (`ToolVersion`), changes are found (`backend/gatehold/store/inventory.py`),
  a person approves the current definition (`Tool.approved_hash`, `PUT /api/inventory/tools/{id}/approval`
  in `backend/gatehold/api/inventory.py:232`), and the console shows the difference.
- Missing: `ToolApproval` records with a state, the `tool_approval_mode` setting, blocking pending tools,
  and removing them from `tools/list`. GH-02 does not link to an approval.
- Naming: `api/inventory.py` already has a request model called `ToolApproval`. It will be renamed.

**Upgrade:** every tool whose `approved_hash` equals its current hash gets an *approved* record; every
other tool gets a *pending* one. With the mode at `monitor`, nothing is blocked.

**Conflict:** the addendum wants `enforce` on new installs. See [decision 1](#decisions-needed).

### A3 Human approval gate: missing

New: the `ApprovalRequest` table, an Approvals inbox, holding a call, and the retry path. Notes:

- The audit log (`backend/gatehold/store/audit.py`) and roles (`backend/gatehold/api/auth.py`) cover
  "every decision goes in the audit log" and "viewers cannot decide".
- **Holding a call in `gatehold wrap`** needs the agent's messages handled so that one waiting call does
  not stop pings, cancellations or other calls. The wrapper also needs to learn the decision within about
  a second: a new endpoint where it waits for the answer (long polling), with its token.
- **HTTP:** the proxy can hold the request while the client waits. Clients that give up early get the
  addendum's "Waiting for approval (ref APR-…)" error and the 10-minute retry.
- **Slack or Teams, and the weekly digest (A7):** these go to another computer, which `GATEHOLD_LOCAL_ONLY`
  forbids by default (`backend/gatehold/local.py`). **Recommendation:** send them as a new subject through
  the existing exporters (`backend/gatehold/exporters/`), so the lock applies as it does now. The desktop
  notification uses the browser's own notifications, which stay on this computer.

### A4 Quarantine for tool results: missing

GH-01 already finds instructions in answers and knows where (`backend/gatehold/engine/injection.py`), on
the redacted text. Missing: changing the answer, the `QuarantineEvent` table and per-server settings.

- Both proxies have to read an answer completely before passing it on, but only answers to `tools/call`,
  and only when quarantine is on for that server. Streams (`text/event-stream`) are rewritten message by
  message.
- The span has to be found in the **original** text, not the redacted copy, because only the original
  goes to the agent. The scan runs on the original in memory; only a hash of it is kept, as the addendum
  asks.
- The clean corpus (`backend/tests/corpus/clean`) already includes text that discusses prompt injection.
  A test will require zero changes to it.

### A5 Kill switch and usage caps: missing

- Kill switch: the nearest thing is blocking a server (`ServerStatus.BLOCKED`). Missing: the table, agent,
  session and global scopes, `gatehold kill`, the banner, and step-up for release. Wrappers learn of
  switches through their rules; the 3-second interval becomes the delay before a switch takes effect,
  unless the long-polling endpoint from A3 also carries switches. **Recommendation:** it does.
- Caps: missing. GH-06 (`backend/gatehold/engine/engine.py`) counts bursts per agent and hour in
  `Activity`, after the fact. Caps that block must be counted in the proxy, per window.
- **`est_cost_usd`:** MCP messages carry no token counts, so Gatehold cannot see what a model costs.
  **Recommendation:** leave this metric out, and say so in the docs.

### A6 MCP server pinning: missing

The server's command or URL is known (`McpServer.command_or_url`), nothing more.

**Conflict:** checking an npm or PyPI integrity hash usually means asking the registry, and Gatehold makes
no outside requests of its own (privacy page, threat model). **Recommendation:** check only what is on
this computer: the version written in the command (`pkg@1.2.3`), the hash of a local file or binary, the
integrity value in a lock file, and for remote servers the certificate that the proxy sees anyway. A pin
type that would need the internet is not offered.

`gatehold wrap` creates the unenforced pin when it starts a server. It cannot ask the user, because its
input and output belong to the agent; the console asks instead ("New pin, confirm").

### A7 Agent register: missing

`Agent` has name, client type, host and times (`store/models.py`). Owner, purpose, business unit, risk,
data categories and review dates are new. "Needs owner" on Overview, the digest and the overdue-review
detection are new.

### A8 Temporary access: missing (v1.2)

Builds on A1 and A3.

### A9 AI inventory export: partial (v1.2)

`gatehold export` (`backend/gatehold/cli.py:233`) and `exporters/formats.py` export records, not an
inventory. CycloneDX is new. **Note:** validating against the CycloneDX 1.6 schema needs the schema in the
repository, because tests must run without the internet.

## §4 AI-assisted security

### A10 AI-suggested profiles: missing (v1.2)

Builds on the AI analyst (`backend/gatehold/analyst/`), which already shows the whole request before
anything is sent and obeys the lock.

### A11 Evidence-linked AI answers: partial

- Exists: answers name the model and are stored with it (`Case.ai_summary_model`); the evidence comes
  from known events (`backend/gatehold/analyst/evidence.py`); questions become a search, so their answers
  are records (`analyst/question.py`).
- Missing: summaries and explanations do not cite event or detection ids, uncited claims are shown, and
  the "Generated by AI, verify before acting" label is not consistent.

### A12 Attack simulation: missing (v1.2)

The malicious corpus (`backend/tests/corpus/malicious`) and its replay (`backend/tests/corpus/replay.py`)
are the starting point. They live under `tests/`, so they are not installed with Gatehold. The scenarios
and fixtures move into the package.

## §5 Governance, risk and compliance

### A13 Compliance evidence reports: partial (v1.2)

`backend/gatehold/engine/mappings.yaml` maps every detection class to OWASP LLM 2026 and MITRE ATLAS
2026.11, checked on 2026-12-12. NIST AI RMF and ISO/IEC 42001 are not mapped. The addendum wants the
mapping in `compliance/mappings.yaml`. **Recommendation:** keep one file, extended, so that the two cannot
disagree.

**PDF:** see [decision 6](#decisions-needed).

### A14 Profile templates: missing (v1.2)

Builds on A1.

## §6 Login and identity (L1–L8)

| ID | Status | What exists | Gap |
|---|---|---|---|
| L1 | Partial | No default credentials. Setup asks for the administrator token, which `gatehold up` creates and keeps in the data directory (`api/accounts.py:188`, `config.py`) | The token does not expire and is not single-use. It also serves the command line and recovery. Other routes do not return 503 before setup. See [decision 3](#decisions-needed) |
| L2 | Partial | Passkeys and Argon2id passwords (`store/accounts.py`, `api/passkeys.py`) | No TOTP, no recovery codes. Password-only accounts are allowed, and setup offers "Use only a password" (`web/app/(entry)/setup/page.tsx:127`). See [decision 2](#decisions-needed) |
| L3 | Partial | Server-side sessions, only a hash kept; `HttpOnly`, `SameSite=Strict`, `Secure` on HTTPS (`api/auth.py:108`) | Idle 12 h and longest 7 days instead of 30 min and 12 h. No "sign out all sessions". CSRF uses a required header instead of tokens: see [decision 4](#decisions-needed) |
| L4 | Partial | Changing a password and some account changes need a login younger than 15 minutes (`api/accounts.py:173`) | No real step-up (passkey or TOTP, 5 minutes) and none of the listed routes use it |
| L5 | Partial | An administrator creates an account with a role and gets a one-time link, without email (`store/accounts.py`) | Links last 7 days instead of 24 hours |
| L6 | Missing | Only the administrator token works as a bearer token (`api/auth.py:59`) | Named, scoped, expiring tokens. Scopes map to roles: `read` → viewer, `write` → analyst, `admin` → admin |
| L7 | Missing | All wrappers share one ingest token (`api/ingest.py:20`). Agent identity comes from the client's name and host (`proxy/conversation.py:126`) | Enrollment tokens, identity from the token, unknown clients refused or tagged |
| L8 | Partial | 10 wrong passwords per address in 15 minutes (`store/accounts.py:26`). Successful logins are in the audit log | No limit per network address, no growing lockout, failures are only in the server's log, no `gatehold admin reset` |

The warning that passkeys are bound to the host name is missing from the docs (`docs/people.md`).

## §7 Detections

| Code | Today | Gap |
|---|---|---|
| GH-02 | Reports changed tool definitions | Create and link `ToolApproval` |
| GH-06 | Bursts and large results (`engine/engine.py`) | Cap breaches |
| GH-07 | Unapproved servers and tools, blocked server use | `pin_violation`, unenrolled clients |
| GH-09 | Free. GH-08 is taken (tool-name collisions) | New class, mapping, fixtures in both corpora |

The precision gate exists (`backend/tests/corpus/test_corpus.py`, `known_misses.yaml`).

## §8 Interface

- **Muted text colour: conflict.** The addendum asks to change `--text-muted` from `#6B7686` to
  `#808B9B`. It was already changed, to `#8793a5` (`web/styles/tokens.css:12`), for the same reason.
  Measured on the four dark backgrounds, `#8793a5` reaches 5.0 to 6.3:1 and `#808B9B` 4.5 to 5.6:1.
  **Recommendation:** keep `#8793a5`, which reads better. See [decision 5](#decisions-needed).
- **Navigation:** the console has a **Privacy** page (`web/components/shell/nav.ts:23`) that the
  addendum's list does not name. **Recommendation:** keep it, between Integrations and Settings.
  Keyboard shortcuts `g a` (Live activity) and `a` (approve, in Approvals) do not collide: one is a
  sequence, the other works only in its page.
- **Agents page** replaces the Agents tab of Inventory. The address of that tab will lead to the new page.
- The contrast test (`web/e2e/contrast.spec.ts`) already checks every text colour on every background.

## Migrations

The database uses Alembic, migrating on start inside one transaction (`backend/gatehold/store/database.py`).
Six migrations exist (`backend/gatehold/store/migrations/versions/0001` to `0006`). Proposed:

**0007_identity** (phase 11)

- `user`: `totp_secret_encrypted`, `totp_confirmed_at`, `locked_until`, `failures`.
- New `recoverycode` (user, hash, used_at), `apitoken`, `enrollmenttoken`.
- `loginsession`: `stepped_up_at`.
- No data changes. Existing logins keep working until they expire under the new limits.

**0008_access_control** (phases 12–13)

- New tables `agentprofile`, `profilerule`, `toolapproval`, `approvalrequest`, `usagecap`, `killswitch`,
  `serverpin`, `agentregister`, `quarantineevent`.
- Data: a `learning` profile with no rules for every existing agent; an `agentregister` row with no owner
  for every agent; `toolapproval` rows from `tool.approved_hash` as described under A2.
- `tool.approved_hash` stays, so that `tool_state` in existing policies keeps working.

**0009_governance** (phase 15): `grant`, `simulationrun`, `report`.

**Event fields.** Events are Parquet files, not database rows (`backend/gatehold/store/events.py`). The six
new fields are optional, so old wrappers keep working. Older files lack the columns, so reading switches to
`union_by_name`, and a test reads a mix of old and new files.

**Upgrade test.** A database and event files written by 0.1.0, with realistic data, are migrated in a
test. It then checks that no agent is blocked: every profile is learning, tool approval is at `monitor`.

**New settings** (all off or permissive on upgrade): `tool_approval_mode`, `quarantine_action` and
per-server overrides, `unenrolled_clients` (`allow`, `tag`, `block`), `approval_timeout_seconds`,
`session_idle_minutes`, `session_longest_hours`, `step_up_minutes`, `probing_denials`.

## Other conflicts

1. **Who may change what.** Today administrators decide what agents may do: policies, server and tool
   approval. **Recommendation:** profiles, pins, caps and tool approval are for administrators; approvals
   and engaging a kill switch are also for analysts, so that they can stop an incident; releasing a switch
   is for administrators, with step-up.
2. **Step-up and tokens.** Step-up needs a person. The administrator token and API tokens cannot do it.
   **Recommendation:** routes that need step-up refuse API tokens, but accept the administrator token,
   which only someone with access to the server's files has. Profiles loaded from files are trusted for
   the same reason.
3. **Versions.** The addendum says v1.1 and v1.2; the code is 0.1.0. **Recommendation:** phases 11–14
   become 0.2.0, phase 15 becomes 0.3.0.
4. **Latency.** The budget is already tested, at 15 ms p95 (`backend/tests/integration/test_http.py:163`,
   `test_stdio.py:217`). On a busy computer it fails now and then, before and after recent changes alike.
   The new test with 200 rules and 50 policies needs a quiet runner, so it will run in CI and can be
   skipped locally under load.

## Decisions needed

**Approved on 2026-12-14, all six as recommended.**

1. **Tool approval on new installs.** The addendum wants `enforce`. Then the first call in setup fails,
   because every tool is new, and the setup step "Monitor only watches" would be untrue.
   **Recommendation:** follow the mode chosen in setup: Monitor means `monitor`, Enforce means `enforce`.
2. **Accounts with only a password.** L2 forbids them, and existing ones exist. **Recommendation:** they
   can still log in, but must add a passkey or TOTP before they can do anything else. Setup asks for a
   passkey, or a password with TOTP.
3. **The administrator token.** L1 wants a setup token that expires after 30 minutes and works once.
   **Recommendation:** add that token for setup only. Keep the administrator token for the command line and
   recovery until API tokens (L6) and `gatehold admin reset` (L8) replace it, then keep it only for
   recovery on the host. Before setup, other API routes return 503; recording and the MCP proxy keep
   working, so agents are not interrupted.
4. **CSRF.** L3 asks for tokens. Today every change needs a header that other websites cannot send, plus
   `SameSite=Strict`, which OWASP lists as an accepted defence. **Recommendation:** keep it and document it.
   Tokens would add work for every request and every script, and stop no attack that the header lets
   through.
5. **Muted text colour.** **Recommendation:** keep `#8793a5` (see §8).
6. **PDF reports (A13).** Making PDFs on the server needs a large library. **Recommendation:** reports are
   Markdown and a page made for printing, which the browser saves as PDF. Decide in phase 15.

## Order of work

As in §10 of the addendum, phases 11 to 16, stopping after each with a summary and passing tests. Phase
10 ends with the migrations 0007 and 0008, tested on a database written by 0.1.0
(`backend/tests/upgrade/release-0.1.0`). The colour stays as it is (decision 5). 0009 follows in phase 15.
