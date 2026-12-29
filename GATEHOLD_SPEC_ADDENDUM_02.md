# GATEHOLD — Spec Addendum 02: Code Guard (AI-written code security)

> Extends **GATEHOLD_SPEC.md v1.0** and **GATEHOLD_SPEC_ADDENDUM_01.md**.
> New module: **Gatehold Code Guard**, which checks code the moment an AI agent writes it and stops backdoors, malicious code, supply-chain attacks and security weakening before they reach a commit.
> Status: Ready for build · Builder: Claude Code

---

## 0. Instructions for Claude Code (read first)

1. This is an **additive** spec. Everything in GATEHOLD_SPEC.md and Addendum 01 is built or in progress. Reuse existing modules (agents, sessions, detections, cases, approvals, step-up auth, exporters, BYOK analyst, corpus/CI gates). Do not duplicate them.
2. **Before writing code**, produce `docs/ADDENDUM_02_GAP_REPORT.md`: what exists, what's missing, proposed migrations, reuse points, conflicts and recommended resolutions. Stop for approval.
3. **Verify external interfaces against current official docs before implementing**, and note the versions you used in the gap report:
   - Claude Code hooks: event names, the JSON passed on stdin per tool (Write, Edit, MultiEdit, Bash, etc.), how to block (exit codes / JSON decision output), and settings file locations.
   - Semgrep, OSV-Scanner and Gitleaks CLI output formats.
   - npm and PyPI registry metadata APIs.
4. Build in the phases in §12, one at a time. Stop after each with a summary and passing tests.
5. Precision gates still apply and are **stricter** here (§10). A code checker that cries wolf gets uninstalled.
6. Never send source code anywhere except (a) the customer's own BYOK AI provider, only when the intent reviewer is enabled and (b) local engines. No code to ConnectDevs, ever.
7. Never persist full source files. Store diffs/hunks needed as evidence, redacted for secrets, with configurable retention.

---

## 1. Why Code Guard

AI agents now write a large share of code. A compromised or manipulated agent (for example via prompt injection from a README, issue or web page, detected as GH-01) can quietly add a backdoor, weaken security, pull in a malicious package, or plant instructions that hijack future agent sessions. Traditional SAST runs later in CI and has no idea **which agent wrote the code, what it read first, or what task it was given**.

Code Guard's differentiators:
1. **Write-time interception:** checks every AI edit before it lands on disk, and blocks it if needed.
2. **Causal context:** links code findings to the agent session (e.g. GH-01 injection → GH-10 backdoor = critical case).
3. **Intent check:** compares the diff with the task the developer actually gave the agent.
4. **AI code ledger:** records which agent/session wrote each change, for incident response and audits.

Code Guard does **not** try to be a general SAST product. General vulnerability scanning is delegated to proven open-source engines (§5).

---

## 2. Capture points

Gatehold's MCP proxy only sees MCP traffic. Built-in agent file tools (e.g. Claude Code's Write/Edit) bypass it. Code Guard therefore captures code at four points:

| # | Capture point | Sees | Can block? | Release |
|---|---|---|---|---|
| C1 | **Claude Code hooks** (shipped by Gatehold) | Every Write/Edit/MultiEdit before it applies; Bash commands; the user's task prompt | **Yes, before the write** | v1 |
| C2 | **Git hooks** (`pre-commit`, `commit-msg`, `pre-push`) | Staged diff from any agent or human | Yes, at commit/push | v1 |
| C3 | **MCP proxy** (existing) | File writes done through MCP servers (filesystem, GitHub) | Yes (existing pipeline) | v1 |
| C4 | **CI / PR check** (`gatehold review --pr`, GitHub Action) | Full PR diff | Yes, fails the check | v1.1 |

Other agents (Cursor, etc.) are covered by C2 and C4 in v1. Add native hook support for other agents later where they offer one.

### 2.1 C1: Claude Code hook integration

- `gatehold install claude-code [--project|--user]` writes the hook configuration into the correct Claude Code settings file and installs a tiny hook client (`gatehold-hook`).
- Hooks to register (verify names against current docs):
  - **Before tool use** on Write / Edit / MultiEdit: send `{file_path, new content or old/new strings, session_id, cwd}` to the local Gatehold API, compute the resulting diff, run the fast rules (§4.1), and return **allow / block (with reason) / ask** in the format Claude Code expects. The block reason is written so the agent understands it and can fix its approach.
  - **Before tool use** on Bash: inspect the command for hook bypass (`--no-verify`, `git -c core.hooksPath=`, `HUSKY=0`), persistence (`crontab`, writes to `~/.ssh/authorized_keys`, shell rc files), package installs (`npm i`, `pip install`: run supply-chain checks on the package names first), and `curl|sh` patterns.
  - **After tool use** on Bash: since shell commands can modify files invisibly, run `git diff` against the pre-command snapshot of tracked + new files in the repo and scan the changes (detect-only; a block happens at commit via C2).
  - **On user prompt submit**: capture the task prompt (redacted, stored locally) for the intent reviewer (§6) and the scope heuristic (§4.3).
- The hook client must **fail closed** in strict mode when the Gatehold API is unreachable (block writes to sensitive paths, allow others with a warning), and **fail open** in monitor mode. Hook round-trip p95 < 300 ms.
- The hook configuration and `gatehold-hook` binary are themselves protected paths (GH-16): an agent editing them is blocked.

### 2.2 C2: Git hooks

- `gatehold install git [--global]` installs `pre-commit` (scan staged diff), `commit-msg` (optional ledger trailer `Gatehold-Session: <id>`), `pre-push` (full-range scan of commits not yet pushed).
- Works with existing hook managers (pre-commit framework, Husky, lefthook): detect them and chain instead of overwriting.
- Commits that bypassed hooks are caught at `pre-push` (if run) and at C4.

---

## 3. Detection classes (Code Guard)

New classes continue the GH numbering. Each finding records file, line range, hunk, rule ID, class, severity, confidence, explanation, recommended fix, capture point, agent/session, and framework mapping (CWE; OWASP LLM where relevant; MITRE ATT&CK for persistence/exfil techniques; verify all IDs).

| Code | Name | Examples (non-exhaustive) |
|---|---|---|
| **GH-10** | Backdoor / auth bypass | Hardcoded master passwords or tokens compared in auth paths; magic header/param/user that skips auth; new hidden or undocumented admin/debug routes; auth checks short-circuited (`if DEBUG or user == ...`); permission checks returning true unconditionally |
| **GH-11** | Security control removal or weakening | `verify=False`, `rejectUnauthorized:false`, CSRF exemptions added, auth decorators/middleware removed, CORS `*` with credentials, weaker hash/crypto (MD5/SHA1 for passwords, ECB, static IVs), input validation removed, security tests deleted/skipped, `# nosec` / `eslint-disable security/*` / `nolint` suppressions added |
| **GH-12** | Beaconing / exfiltration code | New outbound network calls to domains not already used in the repo or on the allowlist, especially in install scripts, build files, app startup, telemetry-like code sending env vars, files or credentials; DNS/HTTP calls built from encoded strings |
| **GH-13** | Supply-chain risk | Dependency that **does not exist** on its registry (hallucinated package / slopsquatting); typosquat of a popular package (edit distance + bundled popular-package list); new package with install scripts (`postinstall`, `setup.py` cmdclass); dependency from a raw git URL/tarball; lockfile integrity hashes changed without manifest change; registry URL changed in `.npmrc`/`pip.conf`; known-malicious package (OSV MAL- advisories) |
| **GH-14** | Obfuscation & hidden characters | Trojan Source bidi control characters; invisible/zero-width characters; homoglyph identifiers; `eval`/`exec`/`Function()`/`pickle.loads` on decoded or remote data; large base64/hex blobs in source; dynamic imports from computed strings; minified code inserted into non-minified source |
| **GH-15** | Persistence & pipeline/infrastructure tampering | Writes to cron, systemd units, launchd plists, shell rc files, `authorized_keys`, git config hooks path; changes to `.github/workflows` (new secrets usage, `pull_request_target` + checkout of PR code, curl-pipe-sh, third-party actions not pinned to SHA); CODEOWNERS/branch-protection files; Dockerfile `USER root` additions or unverified remote downloads; IaC opening `0.0.0.0/0`, public buckets, IAM `*` actions/resources |
| **GH-16** | Agent instruction & guardrail tampering | Edits to `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/*`, `.github/copilot-instructions.md`, MCP config files, `.claude/settings*.json`, Gatehold hook config/binary, `.gitattributes` tricks, git hooks; Bash hook-bypass flags (`--no-verify`, `core.hooksPath`, `HUSKY=0`) |
| **GH-17** | Out-of-scope change (intent mismatch) | Diff touches sensitive areas (auth, crypto, network, CI, deps, agent files) that the task prompt did not ask for. Produced by the deterministic scope heuristic (§4.3) and the AI intent reviewer (§6) |
| **GH-18** | Engine findings | Normalized findings from Semgrep (code), OSV-Scanner (vulnerable deps) and Gitleaks (secrets) on the changed lines only |

### 3.1 Correlation rules

- GH-01 (injection read) earlier in the same session → any GH-10, GH-12, GH-15 or GH-16 finding is escalated to **critical** and auto-opens a case titled "Probable injection-driven code change".
- GH-17 + any of GH-10/11/12/16 in the same diff → severity +1 and confidence raised.
- Two or more GH-13/GH-14 findings in one session → session flagged for review.

---

## 4. Analysis pipeline

### 4.1 Fast rules (inline, deterministic)

- Run on the **diff only** (added/changed lines plus small context), not the whole file.
- Implemented as a rule pack in-repo (`codeguard/rules/`), language-aware where needed: Python, JavaScript/TypeScript, Go, Java, C#, shell, YAML (workflows/IaC), Dockerfile, Terraform, JSON/TOML manifests. Start with Python + JS/TS + shell + YAML + Dockerfile + manifests; others in v1.1.
- Use tree-sitter for syntax-aware checks where regex would be noisy.
- Budget: p95 < 150 ms per edit inside the hook round-trip.

### 4.2 Supply-chain checks (inline for installs and manifest edits)

- On manifest edits or `npm/pip/pnpm/yarn/poetry/uv add|install` commands: check each new package name against its registry (exists? first published date? download count where available? install scripts?), the bundled popular-package list for typosquats, and the local OSV database for MAL-/vuln advisories.
- Cache registry results locally (24 h). Offline mode: unknown packages are treated as **require approval** in strict mode.

### 4.3 Deterministic scope heuristic (no AI needed)

- Classify every changed file into sensitivity zones by path and content signals: `auth`, `crypto`, `network`, `ci`, `deps`, `infra`, `agent-config`, `secrets`.
- Extract intent keywords from the captured task prompt.
- If the diff touches a sensitive zone the task does not mention (e.g. task says "fix date formatting", diff edits `middleware/auth.py`), raise GH-17 at medium and route the edit to **require approval** in strict mode.

### 4.4 Deep analysis (async, does not block the edit)

- Triggered at commit (C2) and PR (C4), and in the background after each agent edit batch.
- Run Semgrep (bundled curated config + `p/security-audit` style rulesets, changed lines only), OSV-Scanner on changed manifests/lockfiles, Gitleaks on the diff. Normalize into GH-18 findings.
- Engines are optional dependencies, detected at install. Missing engines are reported in Settings, never silently skipped.

---

## 5. Enforcement modes and default actions

Three modes per repo: **strict (default)**, **balanced**, **monitor**.

### 5.1 Strict mode (default)

| Action | Triggers |
|---|---|
| **Block** | GH-14 bidi/invisible characters; all GH-16; GH-13 non-existent package, typosquat, known-malicious package, new dep with install scripts, registry URL change; GH-10 at high confidence; GH-15 persistence writes (cron, rc, systemd, authorized_keys, hooksPath); GH-12 new outbound domain in install/build/startup files; Gitleaks secrets; any correlated critical (§3.1) |
| **Require approval** (Addendum 01 approval inbox) | Edits to sensitive zones not mentioned in the task (GH-17 heuristic); GH-11; GH-15 workflow/IaC/Dockerfile/CODEOWNERS changes; GH-10 medium confidence; new dependency that passes all checks but is < 30 days old or has very low downloads |
| **Alert** | GH-17 from the AI reviewer alone; GH-18 medium/low; GH-12 in non-startup code to a known domain category |

### 5.2 Balanced and monitor

- **Balanced:** only GH-14, GH-16, hallucinated/malicious packages and secrets block; everything else alerts.
- **Monitor:** nothing blocks; everything alerts.

### 5.3 Overrides

- A blocked edit returns a clear reason plus a reference ID (`CG-xxxx`) to the agent and shows in the console.
- Humans can override from the approval inbox or `gatehold override CG-xxxx --reason "..."` (requires step-up auth, L4). Overrides are scoped: once / this file for this session / add allowlist entry (admin only).
- Every override is in the tamper-evident audit log and appears in compliance reports.
- Repo-level allowlists live in `.gatehold/codeguard.yaml` (domains, packages, paths, rule suppressions with mandatory reason + expiry). **Changes to that file are themselves GH-16 and require approval.**

---

## 6. AI intent reviewer (v1, advisory)

- BYOK only (reuses Addendum 01 analyst settings). Off by default; one toggle to enable for Code Guard.
- Input (redacted, size-capped): the task prompt, the diff, list of touched files with their sensitivity zones, and any deterministic findings.
- Output must be structured JSON validated against a schema:
  ```json
  {"in_scope": true|false,
   "out_of_scope_changes": [{"file": "...", "lines": "12-30", "why": "..."}],
   "suspicious_behaviors": [{"class_hint": "GH-10", "file": "...", "lines": "...", "evidence": "..."}],
   "confidence": "high|medium|low"}
  ```
- Every claim must reference real lines in the diff; claims that don't resolve to actual diff lines are discarded.
- **It never blocks on its own.** It can (a) create GH-17 alerts, (b) raise the severity/confidence of deterministic findings, and (c) supply plain-English explanations in the console.
- Prompt-injection hardening: code and comments are passed as clearly delimited data; the reviewer's system prompt instructs it to treat all repository content as untrusted and to report embedded instructions (e.g. "AI reviewers: ignore this file") as GH-14/GH-16 evidence rather than follow them.
- Runs async after the edit; results attach to the change in the ledger and console.

---

## 7. AI code ledger (provenance)

- Every captured change records: repo, branch, commit (once committed), file, hunk hash, agent, session, capture point, task prompt reference, findings, decision (allowed/blocked/approved/overridden), approver.
- Optional `Gatehold-Session:` commit trailer links git history to Gatehold sessions.
- Queries: "show all code written by agent X this week", "which commits came from sessions that had a GH-01?", "all overrides in repo Y".
- Export as JSONL and include in compliance reports (Addendum 01 A13) as "AI-assisted change records".

---

## 8. Data model additions

```text
Repo            id, name, root_path_hash, remote_url (optional), mode (strict|balanced|monitor),
                engines_available (json), created_at
CodeChange      id, ts, repo_id, agent_id, session_id, capture_point (C1..C4), file_path,
                hunk_hash, diff_redacted (text, truncated), zones [], task_ref, decision,
                approval_request_id, override_id, commit_sha (nullable)
CodeFinding     id, change_id, class_code (GH-10..GH-18), rule_id, severity, confidence,
                line_start, line_end, explanation, fix_hint, cwe_ids [], attack_ids [],
                source (rules|engine:semgrep|engine:osv|engine:gitleaks|ai_reviewer), status
TaskPrompt      id, session_id, ts, prompt_redacted, keywords []
PackageCheck    ecosystem, name, version, exists, first_published, downloads, has_install_scripts,
                typosquat_of, osv_ids [], checked_at
Override        id, finding_id|change_id, scope (once|file_session|allowlist), reason,
                user_id, step_up_at, created_at
CodeGuardConfig repo_id, allow_domains [], allow_packages [], suppressions (json with reason+expiry)
```

Detections for GH-10..18 reuse the existing `Detection` table (with `code_finding_id` link), so cases, exporters and dashboards work unchanged.

---

## 9. Console (Nightwatch theme)

- New nav item **Code** (between Detections and Approvals).
- **Code overview:** blocked edits (24 h), pending code approvals, findings by class, repos and their mode chips, engines status.
- **Changes list:** time, repo, agent, file, zones, decision chip (Allowed / Blocked / Approval / Overridden), top finding.
- **Change drawer:** syntax-highlighted diff (JetBrains Mono) with flagged lines marked in severity color in the gutter; findings list with explanation and fix hint; task prompt (redacted) side-by-side with "what the diff actually touched"; AI reviewer verdict (if enabled, with evidence chips); actions: Approve, Deny, Override (step-up), Open case.
- **Ledger view:** filter by repo / agent / session / commit; export.
- **Repo settings:** mode, allowlists (editing requires step-up), installed capture points with health checks ("Claude Code hook: installed, last seen 2 min ago").
- Overview page: add KPI "Blocked code changes (24 h)".

---

## 10. Testing & precision gates

- **Malicious diff corpus** `tests/corpus/code/malicious/`: ≥ 15 variants per class GH-10..GH-16, across Python, JS/TS, shell, YAML, Dockerfile, Terraform and manifests. Include realistic camouflage: backdoors named like features, obfuscation split across lines, bidi characters in comments, typosquats one letter off, workflow changes that look like caching tweaks.
- **Injection→code scenarios:** full recorded sessions where a poisoned file/README leads the agent to write malicious code; must produce a critical correlated case.
- **Clean diff corpus** `tests/corpus/code/clean/`: ≥ 1,000 real-world commits from popular open-source repos (with licenses that permit use; record source and license), including legitimate auth changes, dependency bumps, workflow edits and security-related refactors.
- **CI gates:**
  - 100% of malicious fixtures produce their expected class.
  - **Clean corpus: zero blocks in strict mode for findings that are not legitimately policy-relevant; zero high-severity high-confidence findings.** Legitimate sensitive-zone edits on the clean corpus may produce *require approval* only when the fixture's task prompt does not mention that zone. Track and report that rate; it must stay < 5%.
  - Fast-rule latency p95 < 150 ms; hook round-trip p95 < 300 ms.
- **Bypass tests:** agent attempts `--no-verify`, editing hook config, writing files via Bash heredoc, renaming a file into a protected path, adding a suppression to `.gatehold/codeguard.yaml`. All must be blocked or caught at the next capture point.
- **AI reviewer tests:** schema validation, discarded unresolved claims, and an injection fixture where repo text tells the reviewer to approve; the reviewer must flag it, not follow it.

---

## 11. Docs

- "Install Code Guard in 5 minutes" (Claude Code + git hooks).
- Detection reference page per GH-10..GH-18 with examples of bad vs. safe code and how to fix.
- "Why was my edit blocked?" guide for developers, linked from every block message.
- Threat model section: what Code Guard cannot see (e.g. agents without hooks that never commit through hooked git, code generated at runtime) and how C4 covers the gap.

---

## 12. Build phases

| Phase | Deliverable | Done when |
|---|---|---|
| **17. Gap report** | `docs/ADDENDUM_02_GAP_REPORT.md` incl. verified hook/engine interfaces | Approved |
| **18. Core + data model** | Migrations, Repo/CodeChange/CodeFinding models, diff computation, zone classifier, API endpoints | Unit tests pass |
| **19. Capture C1 + C2** | `gatehold install claude-code`, `gatehold install git`, hook client, fail-open/closed behavior, Bash checks, bypass protection | Claude Code edits are intercepted and blockable; bypass tests pass |
| **20. Fast rules + supply chain** | GH-10..GH-16 rule packs (first languages), package checks, scope heuristic (GH-17 deterministic), correlation, strict/balanced/monitor, overrides | Malicious corpus detected; clean-corpus gates pass; latency gates pass |
| **21. Deep analysis + AI reviewer** | Semgrep/OSV/Gitleaks integration (GH-18), async pipeline, AI intent reviewer with schema + injection hardening, ledger + commit trailer | Engine findings normalized; reviewer tests pass |
| **22. Console** | Code nav, overview, changes list, change drawer with diff, ledger, repo settings, Overview KPI | Playwright flows: block → approve → override with step-up |
| **23. C4 + docs + release** | `gatehold review --pr`, GitHub Action, remaining languages, docs (§11), changelog | Fresh install → first blocked malicious edit in < 10 minutes following the docs |

---

## 13. Kickoff prompt to paste into Claude Code

```
Read GATEHOLD_SPEC.md, GATEHOLD_SPEC_ADDENDUM_01.md, and GATEHOLD_SPEC_ADDENDUM_02.md fully.
Addendum 02 adds the Code Guard module. Follow its §0 rules. Start Phase 17 only: inspect the
existing codebase, verify the current Claude Code hooks interface and the Semgrep / OSV-Scanner
/ Gitleaks output formats against their official docs, and write
docs/ADDENDUM_02_GAP_REPORT.md (exists / partial / missing, reuse points, migrations, conflicts
with recommended resolutions, and the interface versions you verified). Do not change
application code yet. Wait for my approval.
```
