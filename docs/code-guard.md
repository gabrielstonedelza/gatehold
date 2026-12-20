# Code Guard

Agents such as Claude Code change files with tools of their own, which no MCP proxy sees. Code Guard looks at
those changes too: before Claude Code makes them, and again when they are committed and pushed.

!!! note "In development"
    So far Code Guard protects the files and settings that control agents, stops commands that get around
    checks, and records who changed which code. It does **not** yet look for backdoors, weakened security,
    bad packages or secrets in the code itself. It runs on macOS and Linux.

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

## What is blocked

| Rule | What | In strict mode |
|---|---|---|
| `GH-16.guardrail` | Changes to Claude Code's settings and hooks, git's hooks and settings, and Gatehold's own files | Blocked |
| `GH-16.bypass` | Commands that get around checks, such as `git commit --no-verify`, `core.hooksPath` or `HUSKY=0` | Blocked |
| `GH-16.instructions` | Changes to what agents follow: `CLAUDE.md`, `AGENTS.md`, Cursor rules, MCP settings, `.gatehold/codeguard.yaml` | Blocked |
| `GH-15.persistence` | `crontab`, `~/.zshrc` and the like, `~/.ssh/authorized_keys`, services that start by themselves | Blocked |
| `GH-15.remote_script` | Scripts run straight from the internet, as in `curl ... \| sh` | Blocked |

These rules are about agents. **You can make all of these changes yourself**, and commit them. An agent
cannot commit them for you. Approving a blocked change in the console is not possible yet.

The agent is told why, and gets a reference such as `CG-7KQ2M9XA`. The same reference is in the detection.

## How strict

Each repository starts in `strict` mode. An administrator changes it through the [API](api.md#code).

| Mode | What it blocks |
|---|---|
| `strict` | All of the above |
| `balanced` | Only `GH-16` |
| `monitor` | Nothing. Everything is still recorded and reported |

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
- **Long pushes.** Of more than 100 new commits, the newest 100 are checked.

## What is kept

The hooks send changed files to your Gatehold server, and nowhere else. It keeps the lines that changed, with
secrets removed, for `retention_days`. Whole files stay in memory and are never stored. What you ask
Claude Code is kept the same way, with secrets removed, so that a change can be compared with its task.
