# Stop, hold and limit

What Gatehold can do about a call besides allowing or refusing it. Everything here is off after an
upgrade, apart from the kill switch, which only acts when someone engages it.

## Kill switches

A kill switch refuses every call it covers until someone releases it. It covers everything, one server,
one agent, or one session.

```bash
gatehold kill --agent claude-code --reason "Sent a key to a paste site"
```

```bash
gatehold kill --release <id>
```

Analysts and administrators can engage one; releasing it needs an administrator who has confirmed with a
passkey or code. The API is `GET` and `POST /api/kill-switches`, and
`POST /api/kill-switches/{id}/release`.

## Approval requests

A [profile](agents.md#profiles) or [policy](policies.md) rule with `effect: require_approval` holds the
call until a person decides. Analysts and administrators decide in the console or with
`POST /api/approvals/{id}/decide`:

| Decision | What happens |
|---|---|
| `approve_once` | This call goes through, and the same call again within 10 minutes |
| `approve_session` | This tool, for the rest of the session |
| `approve_hour` | This tool on this server for an hour, for all sessions of the agent, as a [grant](agents.md#temporary-access) |
| `deny` | The agent gets an error that says a person denied it |
| `deny_and_kill` | Denied, and a kill switch stops the session |

Nobody deciding within `GATEHOLD_APPROVAL_TIMEOUT_SECONDS` (120 by default, or the rule's
`approval_timeout_s`) is a denial. An agent that cannot wait so long, or that gives up after
`GATEHOLD_APPROVAL_HOLD_SECONDS`, gets "Waiting for approval (ref APR-…)" instead, and passes once it
tries the same call again after a person approved it. Every decision is in the audit log.

## Quarantine

When a tool's answer certainly contains instructions for the agent ([GH-01](detections.md#gh-01-injected-instructions-in-tool-output)),
Gatehold changes it before the agent sees it:

| Action | What the agent gets |
|---|---|
| `label` | The text, with the suspicious lines marked as untrusted data |
| `strip` | The text without those lines |
| `block` | An error that says the answer was quarantined |
| `off` | The answer as it was |

New installations use `label`; after an upgrade it is `off` until an administrator chooses. Set it, and
an action per server, with `PUT /api/access` (`quarantine_action`, `quarantine_servers`). Gatehold
keeps a hash of the original answer, not the answer.

## Usage caps

A cap counts calls in a rolling window, for each session, each agent, or all agents together, and when
they go over it either alerts or refuses calls until the window has room again. Going over opens
`GH-06.usage_cap`. Administrators manage caps with `/api/caps`:

```json
{"scope": "agent", "agent_id": "…", "metric": "calls", "window_s": 60, "limit": 100, "action": "block"}
```

## Server pins

The first time `gatehold wrap` starts a server, it records what it started: the package and version for
`npx` and `uvx`, and the SHA-256 of the program or script. For a remote server the HTTP proxy records the
fingerprint of its TLS certificate. These pins are not enforced until an administrator enforces them
with `PUT /api/pins/{id}`, optionally naming the allowed packages or hosts.

When what is started differs from a pin, Gatehold opens `GH-07.pin_violation`. If the pin is enforced,
`gatehold wrap` does not start the server, and the proxy does not connect to it.
