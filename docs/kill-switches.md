# Kill switches and usage caps

A kill switch stops agents at once. A usage cap stops or reports an agent that does too much. Neither acts
after an upgrade until someone engages a switch or adds a cap.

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

## Usage caps

A cap counts calls in a rolling window, for each session, each agent, or all agents together, and when
they go over it either alerts or refuses calls until the window has room again. Going over opens
`GH-06.usage_cap`. Administrators manage caps with `/api/caps`:

```json
{"scope": "agent", "agent_id": "…", "metric": "calls", "window_s": 60, "limit": 100, "action": "block"}
```
