# Addendum 02: gap report

Phase 17 of `GATEHOLD_SPEC_ADDENDUM_02.md` (Code Guard). It compares the addendum with the code on
`detection-alerts` at `8e74f7f` (version 0.3.0). It changes no application code.

**Status words:** *exists*, *partial* (something to build on), *missing*.

## Summary

| Area | Status | Build on |
|---|---|---|
| §2 C1 Claude Code hooks | Missing | Ingest token, `Approvals` |
| §2 C2 git hooks | Missing | – |
| §2 C3 MCP proxy | Partial: sees the writes, does not read them as code | `policy/guard.py`, `proxy/conversation.py` |
| §2 C4 pull requests (v1.1) | Missing | – |
| §3 GH-10 to GH-18 | Missing. Parts of GH-14 and the secrets of GH-18 exist | `engine/injection.py`, `proxy/redact.py` |
| §3.1 Correlation | Partial: GH-01 already escalates what follows, in MCP sessions only | `engine/engine.py` |
| §4.2 Package checks | Missing | – |
| §5 Modes, approvals, overrides | Partial: approvals, step-up and audit log exist | `store/approvals.py`, `api/auth.py`, `store/audit.py` |
| §6 AI reviewer | Partial: providers, vault, lock and budget exist | `analyst/` |
| §7 Ledger | Missing | `governance/reports.py` for the export |
| §9 Console | Missing | Existing tables, drawers, `useUrl` |
| §10 Gates | Partial: the corpus runner exists, the corpora do not | `tests/corpus/` |

Four findings change the design:

1. **Claude Code lets a call through when its hook is missing, crashes or times out.** Blocking on such a
   failure needs `"onFailure": "block"`, which came with Claude Code 2.1.295. The command line on the
   development computer is 2.1.214.
2. **The `gatehold` command is too slow to be the hook.** It takes about 970 ms to start, and the budget is 300 ms.
   A plain Python process takes about 63 ms, or 100 ms with an HTTP client.
3. **The poisoned README of §1 would not be seen.** GH-01 reads MCP answers only. Claude Code's own `Read`,
   `WebFetch` and `Bash` bypass the proxy, and the hooks in §2.1 do not cover what they return.
4. **The server runs in a container and cannot see the repository.** Everything that needs files or git has to
   run on the developer's computer.

## Interfaces verified

Read on 2026-12-20. "Tested" means that a live request was made as well.

### Claude Code hooks

Source: [hooks](https://code.claude.com/docs/en/hooks), [settings](https://code.claude.com/docs/en/settings).

| Question | Answer |
|---|---|
| Events used here | `PreToolUse` (can block), `PostToolUse` (cannot), `UserPromptSubmit`, `ConfigChange` (can stop a settings reload) |
| Input | JSON on stdin: `session_id`, `cwd`, `permission_mode`, `hook_event_name`, `tool_name`, `tool_input`, `tool_use_id`. Subagents add `agent_id` |
| `Write` | `file_path`, `content` |
| `Edit` | `file_path`, `old_string`, `new_string`, `replace_all` |
| `Bash` | `command`, `description`, `timeout`, `run_in_background` |
| `file_path` | Always absolute |
| `MultiEdit` | **Not in the current docs.** `NotebookEdit` and `PowerShell` are, and §2.1 does not name them. The input of `NotebookEdit` is not documented |
| Decision | `hookSpecificOutput.permissionDecision`: `allow`, `deny`, `ask` or `defer`, with `permissionDecisionReason`. Claude sees the reason of a `deny`, the person sees that of an `ask` |
| Exit codes | 0: the JSON counts. 2: blocked. **Any other: the call goes ahead** |
| Several hooks | `deny` beats `defer`, `ask`, `allow` |
| Files | `~/.claude/settings.json`, `.claude/settings.json`, `.claude/settings.local.json`, and managed settings, which only an administrator can change |
| Switching hooks off | `disableAllHooks` in a project's file also stops, in most cases, the hooks in the user's file. Only managed hooks are safe from it |
| Changes | Picked up in running sessions |
| Trust | Interactive sessions run no hooks until the folder is trusted |

Not confirmed word for word: the input of `UserPromptSubmit` (`prompt`), and that a hook's `deny` holds in
`bypassPermissions` mode. The docs say that the hooks run before every call in any mode. Phase 19 tests both
against a real Claude Code before anything relies on them.

### Engines

None of the three is installed on the development computer, so their output is from the docs. Phase 21 records
real output as fixtures.

| | Semgrep CE 1.190.0 | OSV-Scanner 2.8.0 | Gitleaks 8.30.1 |
|---|---|---|---|
| Command | `semgrep scan --json --metrics=off --disable-version-check --config <file>` | `osv-scanner scan source -L <lockfile> --format json` | `gitleaks git`, `dir` or `stdin`, with `--report-format json` |
| Findings | `results[]`: `check_id`, `path`, `start.line`, `end.line`, `extra.message`, `extra.severity`, `extra.metadata.cwe` | `results[].packages[].vulnerabilities[].id` | `RuleID`, `File`, `StartLine`, `EndLine`, `Match`, `Secret`, `Fingerprint` |
| Exit code for findings | 0, or 1 with `--error` | 1. 128: no packages found | 1, which can also mean an error |
| Watch out | `fingerprint` is not in CE. `--baseline-commit` refuses unstaged changes | Asks osv.dev and deps.dev, unless `--offline` | `detect` and `protect` are deprecated. **Security patches only from now on**, says its author |

**Semgrep's own rules may not be shipped with Gatehold.** Their
[licence](https://semgrep.dev/legal/rules-license/) allows internal use only, not distribution. This rules out
the "bundled" `p/security-audit` style rules of §4.4.

### Registries

| | npm | PyPI |
|---|---|---|
| Missing package | 404 (tested) | 404 (tested) |
| First published | `time.created`, in the full document only: 11 MB for `@types/node` (tested) | Earliest `upload_time_iso_8601`, under `releases`, which is deprecated |
| Install script | `hasInstallScript` in the short document, `scripts` at `/<name>/latest` (tested) | Cannot be read from the metadata. A source archive without a wheel is the only hint |
| Downloads | `api.npmjs.org/downloads/point/last-week/<name>` | **None.** The field is always -1 (tested) |

OSV's API returns `MAL-` advisories (tested: `flatmap-stream` gives `MAL-2025-20690`). Its offline databases are
225 MB for npm and 39 MB for PyPI. Rate limits are documented for none of them.

## Section by section

### §2.1 Hook client

- `gatehold-hook` becomes a second command in the Python package, with the standard library only. It reads
  the call, adds the current file for an `Edit`, sends both to the server, and prints the decision.
- The rules run in the server, which is warm. The server keeps the text in memory, and stores only redacted hunks.
- If the server cannot be reached, the client decides by itself: in strict mode, it denies writes to sensitive paths
  and lets others through with a warning. In monitor mode it lets everything through.
- The installer writes `"onFailure": "block"` in strict mode, for a client that is missing or crashes, and says so
  clearly if Claude Code is too old for it.
- **Extra hook, not in the addendum:** `PostToolUse` on `Read`, `WebFetch`, `Bash` and `mcp__.*`, to look for
  GH-01 in what the agent has read. Without it, "injection, then backdoor" is only found for MCP servers behind
  Gatehold. Only the excerpt of a finding is kept.

### §2.2 Git hooks

Husky and lefthook use `core.hooksPath` or their own file, so the installer has to recognize each and chain.
A global `core.hooksPath` would switch off the hooks of every repository, so `--global` has to call the
repository's own hooks too.

### §2 C3 MCP proxy

The proxy sees arguments such as `content`, but not the old file. It can check new text, not a true diff.
Findings on removed lines (GH-11) are therefore left to C2.

### §3 Rules

- Hidden characters and confusable letters exist in `engine/injection.py`, commands are split in `engine/shell.py`,
  and secrets are recognized in `proxy/redact.py`. All three are reused.
- `engine/mappings.yaml` gets CWE and ATT&CK ids. They are checked against the current releases in phase 20.
- The help and error texts that say "GH-01 to GH-09" change.

### §3.1 Correlation

A `Session` belongs to one MCP server (`store/models.py`, `server_id` is required), and `gatehold wrap` does not know
Claude Code's `session_id`. The extra hook above gives both sides the same id.

### §5 Approvals and overrides

- `ApprovalRequest.server_id` is required, and has to become optional, with a link to the change.
- An approval already allows one retry of the same call, recognized by its digest. That fits code: the edit is
  denied with `CG-xxxx`, a person approves, and the agent tries again.
- Step-up refuses API tokens (`api/auth.py`, `check_step_up`). `gatehold override` can therefore not override by
  itself, **and should not**: the agent has a shell, and could run it.

### §6 AI reviewer

Providers, the encrypted key, the budget and the lock can be reused. With `GATEHOLD_LOCAL_ONLY`, only a model on
this computer is allowed, and that stays so.

### §7 and §9

The ledger is a view of `CodeChange`. It joins the compliance reports. The new page **Code** gets the shortcut
`g w`, since the letters of "code" are taken.

## Migrations

| Migration | Adds |
|---|---|
| `0012_code_guard` | `Repo`, `CodeSession`, `CodeChange`, `CodeFinding`, `TaskPrompt`, `CodeGuardConfig`. `ApprovalRequest.server_id` optional, with `code_change_id`. `Detection.code_finding_id` and `code_session_id` |
| `0013_packages` | `PackageCheck`, `Override` |

`CodeSession` is not in §8. It is needed because a coding session is not tied to an MCP server.
Existing data does not change. The upgrade test starts from 0.1.0, and gets a 0.3.0 database too.

## Conflicts and recommendations

| # | Conflict | Recommendation |
|---|---|---|
| 1 | §5.1 blocks all GH-16, §5.3 sends `codeguard.yaml` to approval. Blocking every edit of `CLAUDE.md` would also stop ordinary work | Block hook files, settings and bypass flags. Ask for approval for instruction files and `codeguard.yaml` |
| 2 | §2.1 returns "ask", §5.1 uses the approval inbox. "Ask" is answered in the terminal, without step-up or audit | Deny with a reference, approve in the console, retry |
| 3 | §5.3 `gatehold override` with step-up | The command opens the change in the console, where the person confirms |
| 4 | Project settings can switch off user hooks | GH-16 blocks the edit. Add `--managed` for teams, which needs an administrator |
| 5 | §4.2 asks registries, and Gatehold promises to send nothing | Only package names leave, never code. A setting of its own, described on the privacy page. Names can be marked private and are then never sent |
| 6 | §4.4 bundles Semgrep's rules | Ship our own. Registry rules only if the customer turns them on |
| 7 | §5.1 relies on Gitleaks to block secrets, but it is optional | Block with our own recognizer. Gitleaks adds to it |
| 8 | §5.1 uses download counts | npm only. For PyPI, age alone |
| 9 | §10: 1,000 real commits | They have to be downloaded, and have no task prompts. Use permissive licences only, the commit message as the task, and say that this flatters the result |
| 10 | §10: all malicious fixtures detected | Keep the gate, and also publish the result on attacks written afterwards, as for GH-01 |

## What Code Guard will not do

It raises the cost of an attack and leaves a record. It is not a wall: the agent runs as the same user as its
guard. A command can write a file in ways no pattern foresees, which is found afterwards or at commit.
The documentation has to say so.

## Decisions needed

1. **Conflicts 1 to 10:** follow the recommendations?
2. **The extra `PostToolUse` hook:** add it? Recommended: yes.
3. **Package names to npm, PyPI and osv.dev:** on by default? Recommended: yes in the installer, shown to the person,
   with an offline mode.
4. **Downloads:** the commit corpus, the lists of popular packages, and the three engines for testing.
   Recommended: yes. Nothing is fetched before the answer.
5. **Release:** Recommended: release 0.3.0 without Code Guard, then Code Guard as 0.4.0. A checker that
   blocks by default and has not yet passed its gates on clean code would be the first thing people uninstall.

## Order of work

Phases 18 to 23 as in §12. Two changes: the test against a real Claude Code comes first in phase 19, because
everything else depends on it, and the clean corpus is collected during phase 18, so that the rules of phase 20
are measured from the start.
