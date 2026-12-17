# Temporary access

Extra access for one agent that expires by itself.

A grant allows calls beyond an agent's profile for a while: from 15 minutes to 7 days, with a reason
that goes in the audit log. When it expires, the profile decides again. A grant only gets past the
profile. Policies, caps, kill switches, blocked servers and tool approval still apply.

- On the agent's page, **Grants**, choose the server, the tools and how long, and give a reason. Revoke
  it there before it expires.
- On a held call, **Approve for 1 hour** lets it through and grants the agent that tool on that server
  for an hour.

Calls that went through because of a grant say so in **Live activity**, with the grant's id. Analysts
and administrators can grant and revoke. The API is `GET` and `POST /api/agents/{id}/grants`, with
`{"rule": {"effect": "allow", "server": "github", "tools": ["merge_*"]}, "minutes": 60, "reason": "…"}`,
and `POST /api/grants/{id}/revoke`.
