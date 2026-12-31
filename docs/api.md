# API

Everything that the console does goes through this API, so scripts can do the same.

## Log in

Make an API token under **Settings**, **Security**, and send it with each request:

```bash
curl -H "Authorization: Bearer $GATEHOLD_API_TOKEN" http://127.0.0.1:7470/api/servers
```

It can do what its scope allows, and never more than your role. Some changes need someone to confirm in the
console, and no token can make them: see [Confirming it is you](people.md#confirming-it-is-you). The
administrator token in the data directory can do everything; keep it for recovery on the server.

Until Gatehold is set up, the API answers 503 to everyone without the administrator token.

## Activity

| Request | Purpose |
|---|---|
| `GET /api/overview` | The numbers of the overview |
| `GET /api/calls` | Tool calls with their decision and duration |
| `GET /api/events?decision=block` | Recorded messages, here those that were blocked |
| `GET /api/events/{id}` | One message with its content and detections |
| `GET /api/live` | Messages, detections and cases as they happen, as server-sent events |
| `GET /api/health` | Whether the server works, and in `components.storage` whether it can save: `ok`, `low` or `error`. Needs no login |

## Agents, servers and tools

| Request | Purpose |
|---|---|
| `GET /api/look` | How the console looks for whoever asks: what they chose, and what everyone else gets |
| `PUT /api/look`, `DELETE /api/look` | Choose `theme`, `shade` and `effects`, or go back to the look for everyone |
| `PUT /api/look/default` | The look for everyone who has not chosen. Administrators only |
| `GET /api/windows` | The running copies of agents in the last 24 hours, with the folder each works in |
| `GET /api/agents?needs_owner=true` | Agents, with their profile mode and owner |
| `GET /api/servers?status=unapproved` | Servers, optionally by status |
| `GET /api/servers/{id}` | One server with its tools, its agents and its current `revision` |
| `PUT /api/servers/{id}/reach` | `{"reach": "nowhere"}`, `own`, `outside` or `null`: where it passes on what it is given, and `code_host` such as `github.com`. For [policies with `sends`](policies.md#stop-a-theft-before-the-last-step) |
| `PATCH /api/servers/{id}` | `{"status": "approved", "revision": "..."}`, or `blocked` or `unapproved` |
| `GET /api/tools?state=changed` | Tools, most recently changed first. States: `new`, `approved`, `changed` |
| `GET /api/tools/{id}` | One tool with all versions of its definition |
| `POST /api/tools/{id}/approve` | `{"desc_hash": "...", "note": "..."}` approves this definition |
| `POST /api/tools/{id}/reject` | `{"desc_hash": "...", "note": "..."}` rejects it |
| `GET /api/tool-approvals?state=pending` | Tools by approval: `pending`, `approved` or `rejected` |
| `GET /api/access`, `PUT /api/access` | `{"tool_approval_mode": "monitor"}`, or `off` or `enforce` |

## Profiles and the register

| Request | Purpose |
|---|---|
| `GET /api/agents/{id}/profile`, `PUT /api/agents/{id}/profile` | The profile, as JSON: `{"mode": "...", "rules": [...]}` |
| `GET /api/agents/{id}/profile.yaml`, `PUT /api/agents/{id}/profile.yaml` | The profile as YAML |
| `POST /api/agents/{id}/profile/replay` | `{"rules": [...], "days": 7}`: what these rules would have decided. Analysts and administrators |
| `GET /api/agents/{id}/profile/suggestions` | `allow` rules for the tools the agent used |
| `GET /api/agents/{id}/register`, `PUT /api/agents/{id}/register` | Owner, purpose, business unit, data categories, risk level, next review |
| `POST /api/agents/{id}/register/reviewed` | The agent was reviewed today |

See [Agents](agents.md) for what they mean. Enforcing a profile, or tool approval, asks for step-up.

The `revision` proves that you saw the current tools: if one changed while you were looking, the request is
refused.

## Detections

| Request | Purpose |
|---|---|
| `GET /api/detections?status=open` | Detections. Also filters by `severity`, `class_code`, `agent_id` and `case_id` |
| `GET /api/detections/{id}` | One detection with its evidence, OWASP and ATLAS references, and advice |
| `PATCH /api/detections/{id}` | `{"status": "resolved"}`, or `false_positive` or `open` |
| `GET /api/detections/rules` | How often each rule was marked as a false positive here |

## Code

Filled by the hooks of [Code Guard](code-guard.md) and the [pull request check](code-guard.md#pull-requests), which send
to `POST /api/code/changes` with the ingest token. The answer says for each file its `decision` and `findings`, each
with its rule, line and advice, and without code. If something stops, `guide` links to
[Why was my change blocked?](why-blocked.md) in the console.

| Request | Purpose |
|---|---|
| `GET /api/code/overview` | What the Code page shows first: changes, blocked, waiting and overridden in 24 hours, and findings by class in 7 days |
| `GET /api/code/changes?zone=auth` | Changes to code, each with its worst finding. Also filters by `repo_id`, `agent_id`, `session_id`, `commit_sha` (also its first characters), `capture_point`, `decision`, `since` and `until`. `after_injection=true`: only sessions in which an agent read planted instructions. `overridden=true`: only what a person let happen although it was blocked |
| `GET /api/code/ledger` | The same as JSON Lines, with findings and who approved, and without code. Takes the same filters except `zone` and `capture_point`. Analysts and administrators |
| `GET /api/code/changes/{id}` | One change with its redacted diff, task and findings. Also takes a reference such as `CG-7KQ2M9XA` |
| `POST /api/code/changes/{id}/override` | `{"reason": "...", "scope": "once"}`, or `session`, or `always` for administrators. Lets a blocked change happen. With step-up |
| `GET /api/code/settings`, `PUT /api/code/settings` | `package_checks` and `private_packages`. Changes need an administrator and step-up |
| `GET /api/code/reviewer`, `PUT /api/code/reviewer` | `{"enabled": true}` switches the [AI reviewer](code-guard.md#ai-reviewer) on. Administrators, with step-up |
| `GET /api/code/checks`, `GET /api/code/checks/{id}` | [Whole projects](code-guard.md#check-a-whole-project) that `gatehold scan` checked, newest first, and one with all that was found |
| `GET /api/code/repos`, `GET /api/code/repos/{id}` | Repositories, with the [scanners](code-guard.md#scanners) that are there and their last run, and when each hook last sent something |
| `PATCH /api/code/repos/{id}` | `{"mode": "balanced"}`, or `strict` or `monitor`. Administrators, with step-up |
| `GET /api/code/repos/{id}/config`, `PUT /api/code/repos/{id}/config` | `allow_domains`, `allow_packages` and `suppressions`, each with a reason and an expiry. Changes need step-up |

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
| `GET /api/policies` | All policies, whether anything is enforced, and what of the connected agents they see |
| `PUT /api/policies/{name}` | Create or replace one, sent as YAML or JSON |
| `DELETE /api/policies/{name}` | Delete one |
| `GET /api/policies/{name}/trial` | What a policy with `after` found since it watches, and whether it may be enforced |
| `GET`, `PUT /api/policies/repositories` | Your private repositories. `{"address": "github.com/acme/app", "private": true}` adds one for 90 days |
| `GET /api/policies/notes`, `POST /api/policies/notes/{id}/clear` | Windows with missing notes, and clearing one |
| `POST /api/policies/test?days=7` | Try out the policies that you send, or the stored ones. Or `?session_id=...` |

The API refuses to let a blocking policy block before it was tested as it is, unless you add
`?allow_untested=true`.

## People

| Request | Purpose |
|---|---|
| `POST /api/auth/login`, `POST /api/auth/logout` | Log in with a password and `code`, and out. Without a code the answer says what the account needs: `passkey`, `code`, `passkey_or_code` or `recovery_code` |
| `POST /api/auth/logout-everywhere` | End every login of your account |
| `POST /api/auth/passkeys/options`, `POST /api/auth/passkeys` | Add a passkey. The first second factor also returns recovery codes |
| `POST /api/auth/passkey-login/options`, `POST /api/auth/passkey-login` | Log in with a passkey |
| `POST /api/auth/totp`, `POST /api/auth/totp/confirm`, `DELETE /api/auth/totp` | Set up an authenticator app, confirm it with a code, remove it |
| `POST /api/auth/recovery-codes` | New recovery codes, which replace the old ones |
| `POST /api/auth/step-up`, `POST /api/auth/step-up/options`, `POST /api/auth/step-up/passkey` | Confirm that it is you, with a code or a passkey |
| `POST /api/auth/password` | Change your password, and log out everywhere else |
| `GET /api/tokens`, `POST /api/tokens`, `DELETE /api/tokens/{id}` | Your API tokens. The answer to `POST` has the token, shown only there |
| `GET /api/enrollment`, `POST /api/enrollment`, `DELETE /api/enrollment/{id}` | Enrollment tokens for agents |
| `GET /api/users`, `PATCH /api/users/{id}` | See accounts, change a role, switch an account off |
| `POST /api/users` | Invite someone. The answer has a code with which they set their password, valid for 24 hours |
| `POST /api/users/{id}/invite` | A new code for someone who lost access. Using it removes their old password and second factors |

To create the first administrator without the console, take the token from the setup link
(`gatehold setup-url` prints one):

```bash
curl -H 'X-Gatehold: 1' --json "{\"token\": \"$SETUP_TOKEN\", \"email\": \"you@example.com\", \"password\": \"...\"}" \
  http://127.0.0.1:7470/api/auth/setup
```

That account then needs a passkey or an authenticator app before it can do anything else.

Requests from a browser need the header `X-Gatehold: 1`, so that other websites cannot act for someone who
is logged in. `GET /api/audit/verify` checks the audit log.
