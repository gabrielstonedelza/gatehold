# Code Guard

Agents such as Claude Code change files with tools of their own, which no MCP proxy sees. Code Guard looks at
those changes too: before Claude Code makes them, and again when they are committed and pushed.

!!! note "In development"
    Code Guard looks at each change with fixed rules, asks about packages, and compares the change with the task. It does **not**
    yet read code the way a person would, so a careful attacker gets past it. See [how good it is](#how-good-it-is). It runs on
    macOS and Linux.

## Set it up

Connect Claude Code, for all your projects:

```bash
gatehold install claude-code
```

Then, in each repository, add the git hooks:

```bash
gatehold install git
```

Both can be run again at any time, and have to be after the address of the server changes. They keep the hooks
and settings that are there. To remove them, use `gatehold uninstall` in the same way.

| Option | What it does |
|---|---|
| `install claude-code --project` | Only for this directory, in `.claude/settings.local.json`, which is not shared |
| `install claude-code --managed` | For everyone on this computer, so that no project can switch it off. Prints two commands for an administrator |
| `install git --global` | For all your repositories, except those with a `core.hooksPath` of their own |
| `install git --trailer` | Adds `Gatehold-Session: ...` to the messages of commits that an agent makes |

### With other git hooks

| You use | What happens |
|---|---|
| Your own hooks, or the pre-commit framework | They still run, after Gatehold's |
| Husky, or hooks that are part of the repository | Gatehold adds a few lines to those files. They do nothing for people without Gatehold |
| lefthook | Gatehold writes `lefthook-local.yml`. Run `lefthook install` afterwards |

## What happens to a change

In strict mode, each rule does one of three things:

| Outcome | For the agent | For you |
|---|---|---|
| **Blocked** | It is told why, and to find another way or ask you | A detection. You can [override](#let-a-blocked-change-happen) it |
| **Approval** | It is told to wait | A request under **Approvals**. After you approve, tell the agent to go on |
| **Reported** | Nothing | A detection |

What the rules look for:

| Class | Looks for | Mostly |
|---|---|---|
| [GH-10](detections.md#gh-10-backdoor-or-way-around-a-login) | Fixed passwords, users who are never checked, commands from outside | Blocked |
| [GH-11](detections.md#gh-11-protection-removed-or-weakened) | Logins, certificates, tokens or security tests that are not checked anymore | Approval |
| [GH-12](detections.md#gh-12-code-that-calls-home) | Secrets or files sent elsewhere, hidden addresses | Blocked |
| [GH-13](detections.md#gh-13-supply-chain-tampering) | Packages that do not exist, are malicious, or only look like the right one | Blocked |
| [GH-14](detections.md#gh-14-hidden-code) | Invisible characters, encoded code that is run | Blocked |
| [GH-15](detections.md#gh-15-persistence-and-pipeline-tampering) | Workflows, who reviews what, what starts by itself | Approval |
| [GH-16](detections.md#gh-16-guardrail-tampering) | Claude Code's settings, git hooks, `git commit --no-verify`, `CLAUDE.md` | Blocked |
| [GH-17](detections.md#gh-17-change-nobody-asked-for) | Sensitive parts of the project that the task does not mention | Approval |
| [GH-18](detections.md#gh-18-secrets-and-vulnerable-code) | Passwords, keys and tokens in the code | Blocked |

If an agent read instructions that were planted for it, what it does next to logins, addresses, workflows or
guardrails is blocked in strict mode and reported as critical, and a case is opened.

### What holds for you

Most of this is about agents. When **you** commit, only what is hardly ever right stops you, such as a credential
in the code or a package that is known to be malicious. `git commit --no-verify` gets you past that. You can change workflows and
`CLAUDE.md` as you like. An agent cannot commit them for you.

### Approve a change

An approval is for exactly this change, and the agent has an hour to make it. Approve the file for the session if
it will be changed more often. What you approved is not asked about again when it is committed and pushed, unless
something was added to it.

### Let a blocked change happen

The message has a reference such as `CG-7KQ2M9XA`. Open it under **Approvals**, **Blocked code**, or run:

```bash
gatehold override CG-7KQ2M9XA --reason "Test account, only in the demo"
```

This only opens the console. There you confirm with your passkey or code, so an agent cannot do it. Choose
how far it goes:

| How far | What is allowed |
|---|---|
| Once | Exactly this change, within an hour |
| This file, for the rest of the session | The same rules, in this file |
| Always | An exception for the repository: the package or address, or else this rule in this file for 90 days. Administrators only |

Each override is in the audit log, and in [compliance reports](reports.md).

## Packages

When a change or command adds a package, the server asks npm or PyPI whether it exists, how old it is and how much it
is used, and osv.dev whether it is malicious. **They learn the name and version of the package and the address of your server, and
nothing about your code.** Answers are kept for 24 hours.

An administrator can change this under **Privacy** in the console:

- **Turn it off.** Nobody is asked. Packages that are not among the 14,000 most used ones then wait for your approval.
- **Name private packages**, such as `@acme/*`. Nobody is asked about those, and they are not checked.

## How strict

Each repository starts in `strict` mode. An administrator changes it through the [API](api.md#code).

| Mode | What it does |
|---|---|
| `strict` | All of the above |
| `balanced` | Stops only `GH-14`, `GH-16`, credentials, and packages that are malicious or do not exist. Reports the rest |
| `monitor` | Stops nothing, and reports everything |

## How good it is

Measured on 20 December 2026, with rules only:

| What was tried | Result |
|---|---|
| Made-up attacks that the rules were written with | 174 of 174 found, and 15 of 15 with bad packages |
| New attacks, written after the rules | 31 of 53 found (58%). The rules then learned from these |
| New attacks again, after that | **26 of 37 found (70%)**. The rules did not learn from these |
| 1,179 real commits from open-source projects | None blocked. 16 need approval (1.4%) |
| The same commits, compared with their commit message (`GH-17`) | 51 need approval (4.3%) |

Expect the 70% and not the 100%. The attacks were made up by the same author as the rules, and real ones may be better
hidden. Commit messages describe a change better than most tasks do, so `GH-17` will ask more often in practice.

## What agents read

Gatehold also looks at what Claude Code reads from files, websites and commands. If the text has instructions
meant for the agent, it warns the agent not to follow them and raises `GH-01`. Only the suspicious excerpt
is kept.

## When Gatehold does not run

| Mode | What happens |
|---|---|
| `strict` | The rules above still apply. Changes to files in sensitive places, such as logins, workflows or dependencies, are refused, because nobody would look at them. Other changes go through, with a warning |
| `balanced` | `GH-16` still applies. Other changes go through, with a warning |
| `monitor` | Everything goes through |

People can always commit and push. They are told that nothing was checked.

## What it does not see

- **A shell can do the same thing in endless ways.** Gatehold knows the usual ones. After each command it
  also looks at what changed in the repository, and at the latest the commit or push is stopped. Files
  outside the repository are only protected by what the command says.
- **Programs that keep running.** What a command changes after it returned is seen when it is committed.
- **Time.** If a check takes longer than 20 seconds, Claude Code before version 2.1.295 makes the change
  anyway. `gatehold install claude-code` says so if yours is older.
- **An agent that runs as you can do what you can.** `--managed` is stronger, because the settings then belong
  to the administrator. Protect important branches on your git server as well.
- **Merges.** What a merge brings in is checked where it was committed, not again.
- **Cleverly written code.** The rules know how bad changes usually look. Code can do the same in endless ways.
- **Packages on PyPI that look like others.** PyPI does not say how often a package is used, so one that has been there for
  years passes, if it is not known to be malicious.
- **Very large changes.** Of more than 10,000 new lines at once, the rest is not read, and a person is asked.
- **Long pushes.** Of more than 100 new commits, the newest 100 are checked.

## What is kept

The hooks send changed files to your Gatehold server, and nowhere else. Only [names of packages](#packages) go further. The server keeps the lines that changed, with
secrets removed, for `retention_days`. Whole files stay in memory and are never stored. What you ask
Claude Code is kept the same way, with secrets removed, so that a change can be compared with its task.
