# Approval requests

Calls that wait for a person to decide.

A [profile](profiles.md) or [policy](policies.md) rule with `effect: require_approval` holds the
call until a person decides. Analysts and administrators decide in the console or with
`POST /api/approvals/{id}/decide`:

| Decision | What happens |
|---|---|
| `approve_once` | This call goes through, and the same call again within 10 minutes |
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
  [policy that looks back](policies.md#stop-a-theft-before-the-last-step) holds it. **Approve recipient for session** then
  covers this tool to exactly these recipients, until the agent reads something else that is sensitive. Such a call cannot be
  approved for an hour.

## Changes to code

[Code Guard](code-guard.md#approve-a-change) asks here too. The agent is not kept waiting: it is told that a person
was asked. After you approve, tell it to go on. An approval is for exactly that change and ends after an hour.
