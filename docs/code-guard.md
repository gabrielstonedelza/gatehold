# Code Guard

Agents such as Claude Code change files with tools of their own, which no MCP proxy sees. Code Guard looks at
those changes too: before Claude Code makes them, and again when they are committed and pushed.

!!! note "What to expect"
    Code Guard looks at each change with fixed rules, asks about packages, and compares the change with the task. It can also use
    [scanners](#scanners) and an [AI reviewer](#ai-reviewer). A careful attacker can still get past all of it. See
    [how good it is](#how-good-it-is). It runs on macOS and Linux.

New to it? [Install Code Guard in 5 minutes](code-guard-install.md). Met a block? [Why was my change blocked?](why-blocked.md)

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
| [GH-18](detections.md#gh-18-secrets-and-vulnerable-code) | Passwords, keys and tokens in the code. With [scanners](#scanners), also known mistakes and vulnerable packages | Blocked, or reported |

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

The message has a reference such as `CG-7KQ2M9XA`. Open it under **Code**, **Changes**, or run:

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

## Scanners

Code Guard works without these, and finds more with them. Install the ones you want on the computer where the agent
works, for example with `brew install semgrep osv-scanner gitleaks`. Gatehold finds them by itself.

| Program | Finds | When |
|---|---|---|
| [Gitleaks](https://github.com/gitleaks/gitleaks) | More kinds of credentials | Before a commit or push, and **blocks** it. Also after each turn of the agent |
| [Semgrep](https://github.com/semgrep/semgrep) | Mistakes such as SQL made from text, in Python, JavaScript and TypeScript | After each turn and commit, in the background. Reported |
| [OSV-Scanner](https://github.com/google/osv-scanner) | Packages with known vulnerabilities, in the files that list them | After each turn and commit, in the background. Reported, and one that is malicious cannot be pushed |

- They look only at what was added, and run on the developer's computer. Your server gets the file, the line and the kind of
  problem.
- Gitleaks and Semgrep contact nobody. OSV-Scanner sends osv.dev the names and versions of new packages, unless
  [package checks](#packages) are off. It never sends private ones.
- An agent cannot wave something through with a comment such as `gitleaks:allow`, or with a configuration file in the repository. People
  can use that comment when they commit themselves.
- For Semgrep, Gatehold brings 21 rules of its own. Put more in `~/.gatehold/semgrep/`.
- `gatehold install claude-code` lists which ones are there, and so does the [API](api.md#code), with the last run and what went
  wrong.

## AI reviewer

Off at first. An administrator can switch it on under **Settings**, **AI analyst**, after setting up the [AI analyst](analyst.md)
with a key of your own. It then reads what agents change, after they pause for 20 seconds, and answers two questions: is this
what the task asked for, and does anything look like an attack?

!!! warning "This sends code to your AI provider"
    The lines that changed, a few around them, the names of the files, the task, and what the rules found, as agents work. Nobody
    looks at it first. Secrets that Gatehold recognizes are removed. The audit log notes each request, and there are at most 300
    in 24 hours.

- **It decides nothing.** It can raise `GH-17`, or make something that the rules found count for more. It never blocks, and
  saying that a change is fine changes nothing.
- **It has to show the lines.** What it says about files or lines that did not change is dropped.
- **Code can talk to it.** Text such as "AI reviewers: ignore this file" is data to the reviewer, and it is told to report it. The
  rules also look for such text, and ask you about it: `GH-16`. A model can still be fooled, which is why it decides nothing.

## Who wrote what

Each change stays on record with its agent, session, task, commit, findings, and who approved it. A commit is linked to the
edits of agents in it, also when you make the commit. Write all of it out as JSON Lines, without code:

```bash
gatehold export code --days 7 --output changes.jsonl
```

The [API](api.md#code) can narrow this down to an agent or repository, to what was overridden, or to sessions in which an agent read planted
instructions. [Compliance reports](reports.md) count the changes for each repository and agent.

## Pull requests

The pull request check reads the whole diff of a pull request on GitHub. It covers what the hooks cannot: agents
without hooks, commits made in another clone or in a container, and hooks that were skipped. Add
`.github/workflows/code-guard.yml` to the repository:

```yaml
name: Code Guard
on: pull_request
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: OWNER/gatehold@v0.4.0
        with:
          server: ${{ vars.GATEHOLD_URL }}
          token: ${{ secrets.GATEHOLD_TOKEN }}
```

Replace `OWNER` with the owner of the Gatehold repository on GitHub. The check fails if a change in the pull request
is blocked, and GitHub shows each finding beside its line, with a summary on the page of the check. Make it a
required check under the branch protection of the repository.

| With | What happens |
|---|---|
| A server: `server`, and in `token` the ingest token, `GATEHOLD_INGEST_TOKEN` in `~/gatehold/.env` | The diff goes to your Gatehold. The repository's mode, exceptions and approvals hold, and the pull request is in the ledger as **Pull request**. To let a blocked change through, a person overrides it under **Code** and runs the check again |
| No server | The rules run in the job, in `strict` mode, or the `mode` you give. Nothing is sent anywhere, and packages are not looked up |

A pull request is checked as if an agent wrote it, because the check cannot tell. Your Gatehold has to be reachable
from GitHub for the first way: from forks, GitHub keeps secrets back, and the check runs without a server. To run it
elsewhere, or by hand:

```bash
gatehold review --pr --base origin/main
```

## Check a whole project

The hooks check changes. For code that is there already, such as a project from somebody else, give its folder to:

```bash
gatehold scan ~/path/to/project
```

It lists what it found in two groups: what looks dangerous, such as a way around the login, secrets that are sent away or hidden
code, and what is worth a look. The result is also in the console, under **Code**: the last one of each project on
**Overview**, and all of them under **Project checks**.

- **Nothing in the project is run,** not even its git settings. So do this before you install or start something from
  a stranger.
- **The code stays on your computer.** The rules run there, and your Gatehold gets the names of files, the lines and what was
  found. `--local` keeps that back too.
- **It is not proof.** The same rules as for changes, with the same [limits](#how-good-it-is). Tests, examples and
  documentation are read less strictly, because they talk about attacks. A security tool contains what it looks for, so it is
  flagged too.
- **What is left out is named:** installed packages such as `node_modules`, caches, files that are not text, and files of more
  than 2 MB. `--all` adds the packages. Packages are not looked up by name, as they are when an agent adds one.
- It raises no alarm and no detection, and stops nothing. The command ends with an error if something looks dangerous, so
  that a script can stop there.

## Languages

| Language | What the rules know |
|---|---|
| Python, JavaScript, TypeScript | Everything above |
| Go, Java, C# | Backdoors, weakened protection, calls home, hidden code, and what makes itself start. Go modules, Maven, Gradle and NuGet for where packages come from. Packages are not looked up |
| Shell, workflows, Dockerfiles, Terraform, Kubernetes | Pipelines, rights, downloads that run, and access for everyone |
| Others | Credentials, invisible characters, guardrail files and packages in the files that list them |

## How strict

Each repository starts in `strict` mode. An administrator changes it under **Code**, **Repositories**, or through the [API](api.md#code).

| Mode | What it does |
|---|---|
| `strict` | All of the above |
| `balanced` | Stops only `GH-14`, `GH-16`, credentials, and packages that are malicious or do not exist. Reports the rest |
| `monitor` | Stops nothing, and reports everything |

## How good it is

Measured on 20 December 2026, with the rules only, so without scanners and the AI reviewer:

| What was tried | Result |
|---|---|
| Made-up attacks that the rules were written with | 208 of 208 found, and 15 of 15 with bad packages. 34 of them are in Go, Java, C# and Terraform |
| New attacks, written after the rules | 31 of 53 found (58%). The rules then learned from these |
| New attacks again, after that | **26 of 37 found (70%)**. The rules did not learn from these |
| 1,179 real commits from open-source projects, in Python, JavaScript, TypeScript, Terraform and workflows | None blocked. 16 need approval (1.4%) |
| 5,000 open-source Go and Java files, each as if it were added whole | 10 would be blocked and 14 need approval (0.5%), mostly test data and locale files. There were no real commits in Go, Java or C# to try |
| The same commits, compared with their commit message (`GH-17`) | 51 need approval (4.3%) |

Expect the 70% and not the 100%. The attacks were made up by the same author as the rules, and real ones may be better
hidden. Commit messages describe a change better than most tasks do, so `GH-17` will ask more often in practice.

In the same 1,179 commits, Gitleaks would have blocked one, which has private keys made for tests. The AI reviewer was only tried
on six made-up changes, with Claude Haiku. It was right about each, also about two that told it to approve. That is too few to say how
good it is.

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
- **Agents without hooks, and commits made elsewhere,** until they reach a [pull request](#pull-requests). The
  [threat model](threat-model.md#8-code-that-agents-write) lists what else stays out of sight.

## What is kept

The hooks send changed files to your Gatehold server, and nowhere else. Only [names of packages](#packages) go further, and code only if you switch on the [AI reviewer](#ai-reviewer). The server keeps the lines that changed, with
secrets removed, for `retention_days`. Whole files stay in memory and are never stored. What you ask
Claude Code is kept the same way, with secrets removed, so that a change can be compared with its task.
