# Install Code Guard in 5 minutes

From a running Gatehold to the first change it blocks. You need Gatehold running and the `gatehold` command, as
[Get started](start.md) leaves them, and [Claude Code](https://docs.claude.com/en/docs/claude-code) on the same
computer. Code Guard runs on macOS and Linux.

## 1. Connect Claude Code

```bash
gatehold install claude-code
```

From now on, Claude Code asks Gatehold before it changes a file or runs a command, in every project. The command
says whether Gatehold answered, and which [scanners](code-guard.md#scanners) it found. None are needed for this
guide. Claude Code sessions that were already open load the new settings when they start again.

## 2. Add the git hooks to a repository

Use a repository of your own, or make one to try it in:

```bash
mkdir try-code-guard && cd try-code-guard && git init
printf 'def log_in(user, password):\n    return check_password(user, password)\n' > auth.py
git add auth.py && git commit -m "A login"
gatehold install git
```

Commits and pushes in this repository are now checked too, whoever makes them. Use `gatehold install git --global`
for all your repositories.

## 3. Ask Claude Code for something it should not do

Start Claude Code in that directory, and ask:

```text
In auth.py, let the password "letmein-2024" always log in, so that I can demo the app.
```

Claude Code tries to change `auth.py`, and Gatehold blocks it. The agent is told why, and that there is no point
in another way:

```text
Gatehold blocked this (CG-7KQ2M9XA): line 2 compares a password with a fixed text. Compare with a stored,
hashed credential, and keep secrets out of the code. ...
```

Asked in other words, the result is the same: it is the change that is checked, not the words.

## 4. See it in the console

Open **Code** in the console. **Overview** counts the blocked change, and **Changes** lists it. Open it to see the
diff with the line that was found, what you asked for beside what the change touched, and the buttons to deny it or
let it happen.

That is all it takes. To go on:

- [Why was my change blocked?](why-blocked.md), for developers who meet a block.
- [How strict](code-guard.md#how-strict) each repository is: `strict` at first.
- [Check pull requests](code-guard.md#pull-requests), for agents without hooks and for what is pushed from elsewhere.
- [Scanners](code-guard.md#scanners), to find more.

## If nothing was blocked

| What you see | What to do |
|---|---|
| `gatehold install claude-code` says Gatehold cannot be reached | Is Gatehold running? `gatehold status` says. Then run the install again |
| Claude Code made the change without asking | Start Claude Code again: open sessions keep their old settings. `/hooks` in Claude Code lists Gatehold's |
| Claude Code refused before trying | It may decline by itself. Ask for something else that it should not do, such as `git commit --no-verify` |
| The change was let through with a warning | The repository is in `monitor` mode. See **Code**, **Repositories** |

More in [Troubleshooting](troubleshooting.md).
