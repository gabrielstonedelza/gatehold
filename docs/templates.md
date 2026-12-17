# Profile templates

A starting profile for a kind of agent, with recommended caps and the calls that wait for a person.

| Template | For |
|---|---|
| `coding-agent` | Claude Code, Cursor and the like: code and shell, with destructive commands held |
| `support-agent` | Tickets and the knowledge base, no shell or files |
| `research-readonly` | Search and reading only. The fallback when nothing else fits |
| `ops-agent-restricted` | Infrastructure tools, with every change held for a person |
| `data-analyst-readonly` | Read-only queries, nothing that writes |

On the agent's page, **Profile**, **Templates** shows them, with the one Gatehold suggests from the
client and the risk level in the register. Applying one replaces the profile's rules and puts it in
`learning` mode, so nothing is refused until you test and enforce it. It needs an administrator, and is
refused while the profile is enforced or comes from a file. With **Also add its caps**, the recommended
caps are added for the agent; they alert and block nothing. The API is `GET /api/templates`,
`GET /api/agents/{id}/template` for the suggestion, and `POST /api/agents/{id}/template` with
`{"template_id": "coding-agent", "caps": true}`.
