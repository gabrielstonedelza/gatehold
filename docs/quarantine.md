# Quarantine

What Gatehold does to a tool's answer that tries to give the agent instructions.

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
