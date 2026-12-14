# API

Everything that the console does goes through this API, so scripts can do the same.

## Log in

Send the administrator token with each request:

```bash
TOKEN=$(cat ~/.gatehold/data/admin.token)
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:7470/api/servers
```

With Docker, read it with `docker compose exec gatehold cat /data/admin.token`. The token can do everything,
so do not put it into scripts that others can read.

## Activity

| Request | Purpose |
|---|---|
| `GET /api/overview` | The numbers of the overview |
| `GET /api/calls` | Tool calls with their decision and duration |
| `GET /api/events?decision=block` | Recorded messages, here those that were blocked |
| `GET /api/events/{id}` | One message with its content and detections |
| `GET /api/live` | Messages, detections and cases as they happen, as server-sent events |
| `GET /api/health` | Whether the server works. Needs no login |

## Agents, servers and tools

| Request | Purpose |
|---|---|
| `GET /api/agents` | Agents |
| `GET /api/servers?status=unapproved` | Servers, optionally by status |
| `GET /api/servers/{id}` | One server with its tools, its agents and its current `revision` |
| `PATCH /api/servers/{id}` | `{"status": "approved", "revision": "..."}`, or `blocked` or `unapproved` |
| `GET /api/tools?state=changed` | Tools, most recently changed first. States: `new`, `approved`, `changed` |
| `GET /api/tools/{id}` | One tool with all versions of its definition |
| `POST /api/tools/{id}/approve` | `{"desc_hash": "..."}` accepts a changed definition |

The `revision` proves that you saw the current tools: if one changed while you were looking, the request is
refused.

## Detections

| Request | Purpose |
|---|---|
| `GET /api/detections?status=open` | Detections. Also filters by `severity`, `class_code`, `agent_id` and `case_id` |
| `GET /api/detections/{id}` | One detection with its evidence, OWASP and ATLAS references, and advice |
| `PATCH /api/detections/{id}` | `{"status": "resolved"}`, or `false_positive` or `open` |
| `GET /api/detections/rules` | How often each rule was marked as a false positive here |

## Cases

| Request | Purpose |
|---|---|
| `GET /api/cases`, `GET /api/cases/{id}` | Cases, optionally by `status`, `severity` or `assignee` |
| `POST /api/cases` | `{"title": "...", "detection_ids": ["..."]}` |
| `PATCH /api/cases/{id}` | Change `title`, `severity`, `status`, `assignee` or `summary` |
| `POST /api/cases/{id}/detections`, `DELETE /api/cases/{id}/detections/{id}` | Add or remove detections |
| `POST /api/cases/{id}/notes` | `{"body": "..."}`. Notes cannot be changed, and secrets in them are removed |
| `GET /api/cases/{id}/timeline` | Messages, detections, notes and changes in order |
| `GET /api/cases/{id}/report` | All of it as Markdown |

## Policies

| Request | Purpose |
|---|---|
| `GET /api/policies` | All policies, and whether anything is enforced |
| `PUT /api/policies/{name}` | Create or replace one, sent as YAML or JSON |
| `DELETE /api/policies/{name}` | Delete one |
| `POST /api/policies/test?days=7` | Try out the policies that you send, or the stored ones. Or `?session_id=...` |

The API refuses to let a blocking policy block before it was tested as it is, unless you add
`?allow_untested=true`.

## People

| Request | Purpose |
|---|---|
| `POST /api/auth/login`, `POST /api/auth/logout` | Log in with a password, and out |
| `POST /api/auth/passkeys/options`, `POST /api/auth/passkeys` | Add a passkey, within 15 minutes of logging in |
| `POST /api/auth/passkey-login/options`, `POST /api/auth/passkey-login` | Log in with a passkey |
| `POST /api/auth/password` | Change your password, and log out everywhere else |
| `GET /api/users`, `PATCH /api/users/{id}` | See accounts, change a role, switch an account off |
| `POST /api/users` | Invite someone. The answer has a code with which they set their password, valid for 7 days |
| `POST /api/users/{id}/invite` | A new code for someone who lost access. Using it removes their old password and passkeys |

To create the first administrator without the console:

```bash
curl -H 'X-Gatehold: 1' --json "{\"token\": \"$TOKEN\", \"email\": \"you@example.com\", \"password\": \"...\"}" \
  http://127.0.0.1:7470/api/auth/setup
```

Requests from a browser need the header `X-Gatehold: 1`, so that other websites cannot act for someone who
is logged in. `GET /api/audit/verify` checks the audit log.
