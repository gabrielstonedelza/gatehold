# Upgrade

From 0.1 or later to 0.5. The upgrade changes nothing that your agents notice: every new control starts off, or
only watches, until you turn it on. Then it leads to a first agent that may only do what it needs, in
about ten minutes.

## 1. Back up

There is no way back to 0.1 other than a backup. With Docker, in the folder with Gatehold:

```bash
docker compose stop
docker compose cp gatehold:/data ./gatehold-backup
docker compose start
```

Keep `.env` as well, somewhere else. [Run and maintain](operate.md#back-up) has more about backups.

## 2. Update

**If you installed Gatehold with its install command,** run that command again. It keeps your data and updates both the server and
the `gatehold` command on this computer:

```bash
curl -fsSL https://github.com/gabrielstonedelza/gatehold/releases/latest/download/install.sh | sh
```

Then restart your agents. If you use [Code Guard](code-guard.md) in Claude Code, also run `gatehold install claude-code` again.

**If you run Gatehold from its source,** get the new version of the folder, then:

```bash
docker compose up --build --detach --wait
uv tool install --reinstall ./backend
```

**Update the `gatehold` command on every computer where `gatehold wrap` runs.** For the servers it starts, the
wrapper is what refuses calls, and a wrapper of 0.1 only knows policies: kill switches, tool approval,
profiles, grants, caps and approvals do not reach agents that still use it, even where the console says
they are enforced. Until then such a wrapper keeps working, and its agents are recorded as before.
Remote servers behind the HTTP proxy need no update.

The server brings its database up to date when it starts, in one step that either succeeds completely or
changes nothing. When it is done, `docker compose logs gatehold` shows `started` with `version=0.5.0`.

## 3. What is different now

Nothing that 0.1 allowed is refused after the upgrade:

| New since 0.1 | After the upgrade | On a new installation |
|---|---|---|
| [Profiles](profiles.md) | Every agent has one in `learning` mode, with no rules: it blocks nothing | The same |
| [Tool approval](tool-approval.md) | `monitor`: tools that nobody approved are allowed, with an alert. Tools you approved in 0.1 stay approved | What was chosen in setup |
| [Quarantine](quarantine.md) | `off` | `label` |
| [Kill switches](kill-switches.md), [caps](kill-switches.md#usage-caps), [pins](pins.md) | None engaged, none set, pins recorded but not enforced | The same |
| [Agents without an enrollment token](people.md#enrolling-agents) | Allowed | Allowed |
| [Agent register](register.md) | Every agent, without an owner | The same |
| [Temporary access](grants.md), [simulation](simulation.md), [reports](reports.md), [AI-BOM](aibom.md), [templates](templates.md) | Available, used only when someone does | The same |
| [Policies that look back](policies.md#stop-a-theft-before-the-last-step), new in 0.5 | None until you write one. Before you do, run `gatehold install claude-code` again and restart your agents. Servers that you approved before count as sends until you say where they reach. If you have a [catalog](detections.md) of your own, write `internal_remotes` with host and owner, such as `github.com/acme` | The same |
| [Notifications on your computer](approvals.md#notifications-on-your-computer), new in 0.5 | On, where your agents run. They show what is blocked or waits, and change nothing else. `gatehold notify off` turns them off | The same |
| [Code Guard](code-guard.md) | Does nothing until you run `gatehold install claude-code` or `gatehold install git` | The same |
| [Daily report](reports.md#the-daily-report) and alarm | On. The report is filed on your Gatehold and sent nowhere | The same |

Logging in changes:

- **A password alone is no longer enough.** Whoever has only a password logs in as before, and is then
  asked to add a passkey or an authenticator app before anything else. [People and access](people.md) explains both.
- A login now ends after 30 minutes without use, and after 12 hours at the latest. Logins from before the
  upgrade follow these limits as well.
- Some changes ask you to confirm with your passkey or code, at most once in 5 minutes: enforcing a
  profile or policy, releasing a kill switch, and others listed in
  [People and access](people.md#confirming-it-is-you).
- Passkeys belong to the address of the console. If you change it, log in with a password and a recovery
  code, and add passkeys again.

The command line still accepts the administrator token, but an API token from **Settings**, **Security**
is better for daily use: it is named, can be limited, and expires. Put it in `GATEHOLD_API_TOKEN`.

## 4. A first agent that may only do what it needs

Your agents have been learning since the upgrade. To enforce a first profile:

1. Let an agent work for a while, so that its profile has seen what it does.
2. Open **Agents**, and select it.
3. Under **Suggested from learning**, select **Accept** for each tool that it should use. Or, under
   **Templates**, apply the one that is suggested for the agent, and accept the suggestions as well.
4. Select **Switch to enforce**. Gatehold shows what the rules would have done to the agent's calls of
   the last week. If nothing in the list should have been refused, select **Enforce**, and confirm with
   your passkey or code.

Calls that the profile does not allow are now refused, with a reason that the agent can read. Check it:
ask the agent for something its profile does not allow. If the call goes through, the agent's computer
still has the wrapper of 0.1; see step 2.

## 5. When you are ready

- Give each agent an owner in the [register](register.md).
- Enforce [tool approval](tool-approval.md), so that new and changed tools wait for an administrator.
- Choose a [quarantine](quarantine.md) action.
- Run a [simulation](simulation.md), to see which attacks your rules stop.

[What changed in each version](changelog.md).
