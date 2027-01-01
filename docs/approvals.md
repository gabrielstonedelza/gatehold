# Approval requests

Calls that wait for a person to decide.

A [profile](profiles.md) or [policy](policies.md) rule with `effect: require_approval` holds the
call until a person decides. Analysts and administrators decide in the console or with
`POST /api/approvals/{id}/decide`:

| Decision | What happens |
|---|---|
| `approve_once` | This call goes through, and the same call again within 10 minutes. Under a [policy that looks back](policies.md#stop-a-theft-before-the-last-step): only this call, once |
| `approve_session` | This tool, for the rest of the session |
| `approve_hour` | This tool on this server for an hour, for all sessions of the agent, as a [grant](grants.md) |
| `deny` | The agent gets an error that says a person denied it |
| `deny_and_kill` | Denied, and a kill switch stops the session |

Nobody deciding within `GATEHOLD_APPROVAL_TIMEOUT_SECONDS` (120 by default, or the rule's
`approval_timeout_s`) is a denial. An agent that cannot wait so long, or that gives up after
`GATEHOLD_APPROVAL_HOLD_SECONDS`, gets "Waiting for approval (ref APR-…)" instead, and passes once it
tries the same call again after a person approved it. Every decision is in the audit log.

## What you see

- **Every reason** why the call waits, if there are several.
- **The arguments,** with secrets removed. If they are too long, it says how many characters are missing.
- **What the agent read before,** and where the call sends something, if a
  [policy that looks back](policies.md#stop-a-theft-before-the-last-step) holds it. Such a call can
  only be approved once.

## Notifications on your computer

When Gatehold blocks something or needs your decision, a window appears on your screen, whatever you are doing and
whether or not the console is open:

| Button | What it does |
|---|---|
| **Reject** | Denies the request at once |
| **Approve…** | Opens the request in the console, where you approve it |
| **Later** | Closes the window. The request still waits under **Approvals** |

If something was blocked and there is nothing to decide, it offers **See why** instead.

- **Approving always takes the console.** An agent on your computer can do what a notification can, so it could otherwise
  approve its own calls. Rejecting is safe.
- **If you do not answer** within five minutes, or before the time runs out, a line stays in your computer's list of notifications. If you
  decide in the console first, the window closes.
- **The same thing is shown once in 10 minutes.** At most one window is open, and if many wait, the rest become one line each.
- **No secrets are shown,** and no commands or code: only the agent, the tool or file, and the reason.

Try it with `gatehold notify test`, and turn it off on this computer with `gatehold notify off`. Agents that Code Guard checks
may not turn it off.

**Where it works:** macOS, and Linux desktops with `notify-send` from libnotify 0.8 or newer. It covers Claude Code with [Code Guard](code-guard.md)
and servers that run through `gatehold wrap`. It does not cover remote servers that agents reach through Gatehold's own address, or Windows:
look in the console for those.

## Changes to code

[Code Guard](code-guard.md#approve-a-change) asks here too. The agent is not kept waiting: it is told that a person
was asked. After you approve, tell it to go on. An approval is for exactly that change and ends after an hour.
