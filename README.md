# Gatehold

See what your AI agents do. Stop what they shouldn't.

Gatehold is a self-hosted security monitor for AI agent tool activity (MCP servers and tool
calls). [GATEHOLD_SPEC.md](GATEHOLD_SPEC.md) is the full specification and build plan.

**Status:** Phase 9 (Hardening and release). Gatehold relays and records MCP traffic, keeps an
inventory of agents, servers and tools, reports threats, blocks what your policies forbid, and has a
console in which people work on cases. It can send what it finds to a SIEM. It blocks nothing, and sends
nothing anywhere, until you tell it to.

**New here?** [Get started](docs/start.md) leads from nothing to a first detection in about ten minutes.
The other guides are in [docs](docs/index.md), and [the threat model](docs/threat-model.md) says what
Gatehold protects against and what it does not.

## Run

```bash
docker compose up --build
```

Then open the console at http://localhost:7471. It leads you through creating the first administrator,
adding a passkey, and connecting your first MCP server. For that it asks for the administrator token:

```bash
docker compose exec gatehold cat /data/admin.token
```

That file is missing if you set `GATEHOLD_ADMIN_TOKEN`, because then that is the token.

The API is at http://127.0.0.1:7470, for example `/api/health`.

Both ports are published on loopback only. To let others in, put TLS in front, and set
`GATEHOLD_CONSOLE_URL` and `GATEHOLD_ALLOWED_HOSTS` to match.

## Console

| Key | |
|---|---|
| `⌘K`, `Ctrl+K` or `/` | Search, and run commands |
| `g` then `o` `a` `d` `c` `i` `p` `n` `s` | Overview, activity, detections, cases, inventory, policies, integrations, settings |
| `j` `k` `Enter` | Go through a list, and open a row |
| `x` | Select a row |
| `e` | Escalate a detection to a case |
| `p` | Pause live activity |

The console only passes requests on to the API, and what the API refuses, the console cannot do either.
Open it at the address in `GATEHOLD_CONSOLE_URL`, because passkeys work nowhere else.

## Put an agent behind Gatehold

**Local (stdio) servers.** Put `gatehold wrap` in front of the server's command. For Claude Code:

```bash
claude mcp add files -- gatehold wrap npx -y @modelcontextprotocol/server-filesystem ~/code
```

For Cursor, in `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "files": {
      "command": "gatehold",
      "args": ["wrap", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/code"]
    }
  }
}
```

Install the command with `uv tool install ./backend` or `pipx install ./backend`. If the agent does not
find it, give its full path, which `which gatehold` prints.

The tools keep working when the Gatehold server is down. Events are then saved to disk and
delivered later.

**Remote (Streamable HTTP) servers.** Name them in `~/.gatehold/config.toml`, and restart Gatehold:

```toml
[servers]
github = "https://api.githubcopilot.com/mcp/"
```

Then point the agent at `http://127.0.0.1:7470/mcp/github`, with the same headers it would send to
the server itself. Servers that need an OAuth sign-in through the agent may not work this way yet,
because the sign-in is tied to the server's own address. Access tokens sent as a header do work.

**With Gatehold in Docker,** `gatehold wrap` still runs next to the agent, and the two need a shared
token. Set `GATEHOLD_INGEST_TOKEN` to the same long random value for `docker compose` and in the
environment of `gatehold wrap`. Remote servers go in `GATEHOLD_SERVERS`, as JSON.

### What is stored

Every MCP message, as Parquet files under the data directory. Secrets are recognised and replaced
in memory first, for example with `«redacted:github_token:VcXz»`. Recognition works by known formats
and by names such as `password`, so a secret with neither can be missed. At most 64,000 characters are
kept per message.

## Inventory

Gatehold lists every agent, MCP server and tool it sees, and keeps each version of a tool's
definition. Scripts use the administrator token, which is created in the data directory:

```bash
TOKEN=$(cat ~/.gatehold/data/admin.token)
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:7470/api/servers
```

With Docker, set `GATEHOLD_ADMIN_TOKEN` to a long random value for `docker compose` instead.

| Request | Purpose |
|---|---|
| `GET /api/agents` | Agents |
| `GET /api/servers?status=unapproved` | Servers, optionally by status |
| `GET /api/servers/{id}` | One server with its tools, its agents and its current `revision` |
| `PATCH /api/servers/{id}` | `{"status": "approved", "revision": "..."}`, or `blocked` or `unapproved` |
| `GET /api/tools?state=changed` | Tools, most recently changed first. States: `new`, `approved`, `changed` |
| `GET /api/tools/{id}` | One tool with all versions of its definition |
| `POST /api/tools/{id}/approve` | `{"desc_hash": "..."}` accepts a changed definition |

Approving a server approves its tools as they are at that moment. The `revision` proves that you saw
the current ones: if a tool changed while you were looking, the request is refused.

Blocking a server cuts it off: agents get an error for everything they ask of it. Running
`gatehold wrap` processes follow within about three seconds.

## People

| Role | May |
|---|---|
| `viewer` | See everything except accounts and the audit log |
| `analyst` | Also work on detections and cases, and test policies |
| `admin` | Also approve and block servers and tools, change policies, manage accounts, and read the audit log |

Requests from a browser need the header `X-Gatehold: 1`, so that other websites cannot act for someone
who is logged in. To create the first administrator:

```bash
curl -c cookies -H 'X-Gatehold: 1' --json "{\"token\": \"$TOKEN\", \"email\": \"you@example.com\", \"password\": \"...\"}" http://localhost:7470/api/auth/setup
```

| Request | Purpose |
|---|---|
| `POST /api/auth/login`, `POST /api/auth/logout` | Log in with a password, and out |
| `POST /api/auth/passkeys/options`, `POST /api/auth/passkeys` | Add a passkey, within 15 minutes of logging in |
| `POST /api/auth/passkey-login/options`, `POST /api/auth/passkey-login` | Log in with a passkey |
| `POST /api/auth/password` | Change your password, and log out everywhere else |
| `GET /api/users`, `PATCH /api/users/{id}` | See accounts, change a role, switch an account off |
| `POST /api/users` | Invite someone. The answer has a code with which they set their password, valid for 7 days |
| `POST /api/users/{id}/invite` | A new code for someone who lost access. Using it removes their old password and passkeys |

Logins end after 12 hours without use, and after 7 days at the latest. Passkeys only work at the
address in `GATEHOLD_CONSOLE_URL`, and not at a bare IP address. Whoever has the administrator token
can do everything, so keep it as safe as the server itself.

**Audit log.** Logins and all changes to accounts, servers, tools, policies, detections and cases are
recorded. Each entry contains the hash of the one before it, and `GET /api/audit/verify` finds entries
that were changed or removed. Someone with write access to the database could still rewrite all of it,
or cut off the end. To notice that, ship the server's own log elsewhere: it has the hash of every
entry.

## Cases

Serious detections open a case by themselves. A case goes through `new`, `triage`, `investigating`,
`contained`, `resolved` and `closed`. Steps can be skipped, but only a resolved case can be closed, and
a closed one is reopened by investigating it again. Resolving a case also resolves its open detections.

| Request | Purpose |
|---|---|
| `GET /api/cases`, `GET /api/cases/{id}` | Cases, optionally by `status`, `severity` or `assignee` |
| `POST /api/cases` | `{"title": "...", "detection_ids": ["..."]}` |
| `PATCH /api/cases/{id}` | Change `title`, `severity`, `status`, `assignee` or `summary` |
| `POST /api/cases/{id}/detections`, `DELETE /api/cases/{id}/detections/{id}` | Add or remove detections |
| `POST /api/cases/{id}/notes` | `{"body": "..."}`. Notes cannot be changed, and secrets in them are removed |
| `GET /api/cases/{id}/timeline` | Messages, detections, notes and changes in order |
| `GET /api/cases/{id}/report` | All of it as Markdown |
| `GET /api/live` | Messages, detections and cases as they happen, as server-sent events |

## Detections

| Class | What it finds |
|---|---|
| GH-01 | Instructions to the agent in what a tool returned |
| GH-02 | Tool definitions with hidden instructions, or changed after approval |
| GH-03 | Sensitive data that was read and then sent out |
| GH-04 | Credentials in calls and results |
| GH-05 | Dangerous actions, such as deleting a database or force-pushing to `main` |
| GH-06 | Loops, bursts and activity unlike the agent's last week |
| GH-07 | Servers and tools that nobody approved |
| GH-08 | Tools that imitate or interfere with those of another server |

When an agent reads injected instructions and then does something dangerous, the two are linked, raised
to critical and put in a case. Serious detections with high confidence always open a case.

| Request | Purpose |
|---|---|
| `GET /api/detections?status=open` | Detections. Also filters by `severity`, `class_code`, `agent_id` and `case_id` |
| `GET /api/detections/{id}` | One detection with its evidence, OWASP and ATLAS references, and advice |
| `PATCH /api/detections/{id}` | `{"status": "resolved"}`, or `false_positive` or `open` |
| `GET /api/detections/rules` | How often each rule was marked as a false positive here |

**Do not expect every attack to be found.** In tests with attacks the detectors had not been written
for, dangerous actions and tampered tools were mostly recognised, but most injected texts were not:
[the corpus](backend/tests/corpus/README.md) has the numbers and a list of known misses. What recent
calls contained is kept in memory only, so a chain of actions that spans a restart is missed.

What counts as a sensitive source, an outside destination or an internal domain is defined in
[catalog.yaml](backend/gatehold/engine/catalog.yaml). To change it, copy the file and name your copy in
`GATEHOLD_CATALOG`. `gatehold wrap` and the server each read it, so set it for both.

## Policies

A policy says which tool calls to allow, alert on or block:

```yaml
name: block-external-email-from-coding-agents
mode: enforce              # monitor (the default) only raises an alert
scope:                     # all optional, * matches anything
  agents: [claude-code, cursor]
  tools: ["*send_email*", "*gmail*send*"]
conditions:                # all of them have to hold
  arg_matches:
    to: { not_domain: ["example.com"] }
action: block              # or alert, or allow
message: "Gatehold blocked this email: external recipients require approval."
```

| Condition | Holds if |
|---|---|
| `arg_matches: {name: ...}` | The argument passes `domain`, `not_domain`, `equals`, `not_equals`, `matches` or `not_matches`. The last two take [RE2](https://github.com/google/re2/wiki/Syntax) patterns. `message.to` looks inside objects |
| `destination: {not_domain: [...]}` | The call sends something elsewhere, whatever the argument is called |
| `risks: [delete_tree, force_push]` | The call is dangerous in one of the ways that GH-05 recognises |
| `tags: ["secret:*"]` | The call contains such data, or uses such a source or destination |
| `server_status: unapproved` | The server is `approved` or `unapproved` |
| `tool_state: [new, changed]` | The tool is `new`, `approved` or `changed` since it was approved |

An enforced block always wins, then a block that is only monitored (as an alert), then allow, then
alert. **A call that no policy mentions is allowed.** The agent gets the message of a blocked call as
an error, and the tool never sees the call.

**In files.** Name a YAML file, or a directory of them, in `GATEHOLD_POLICIES`. Docker reads
[deploy/policies](deploy/policies). Changes are picked up within seconds. If a file has a mistake, the
previous policies stay in force and `/api/health` reports the problem, but Gatehold does not start with
one. Policies from files cannot be changed through the API.

**Through the API:**

| Request | Purpose |
|---|---|
| `GET /api/policies` | All policies, and whether anything is enforced |
| `PUT /api/policies/{name}` | Create or replace one, sent as YAML or JSON |
| `DELETE /api/policies/{name}` | Delete one |
| `POST /api/policies/test?days=7` | Try out the policies that you send, or the stored ones. Or `?session_id=...` |
| `GET /api/events?decision=block` | Recorded messages, here those that were blocked |
| `GET /api/events/{id}` | One message with its content and detections |

**Test before you enforce.** This shows what policies would have done to recorded calls:

```bash
gatehold policy test policy.yaml --days 7
gatehold policy test policy.yaml --replay SESSION
```

The API refuses to enforce a blocking policy that was not tested as it is, unless you add
`?allow_untested=true`. For policies in files there is only a warning in the log.

**If policies cannot be checked,** calls are refused if any policy was being enforced, and go through
otherwise. `GATEHOLD_POLICY_ON_FAILURE` changes that. `gatehold wrap` keeps the last policies on disk,
so they stay in force while the server is down.

**What policies cannot do:**

- They only see what passes through Gatehold. An agent that can edit its own configuration, or run
  commands outside MCP, can go around it.
- Agents state their own names, so do not rely on `agents` to contain a hostile one.
- A shell command can hide where it sends data. For tools that run commands, block the tool, or the
  server, rather than a destination.
- Each call is judged by itself. Chains such as GH-03 are reported, not blocked.

## Send to other systems

On **Integrations** in the console, an administrator adds exporters. New detections and cases, and
messages if you want them, are then sent as they happen:

| Type | Sends |
| --- | --- |
| Webhook | `POST` with JSON: `{"source": "gatehold", "version": ..., "items": [...]}` |
| Splunk | To an HTTP Event Collector, with source types such as `gatehold:detection` |
| Syslog (CEF) | RFC 5424 over TLS, TCP or UDP, one entry per line |
| JSON Lines file | To `exports` in the data directory, rotated at 100 MB, with five older files |

**Send test event** shows whether it works. If a receiver is down, what is new waits and is sent
later, also after a restart. At most 20,000 entries wait, and the console shows how many were given up
beyond that. An entry can arrive twice, then with the same `id`. Syslog gives no receipts, so there a
lost entry goes unnoticed.

Connections must be encrypted unless the receiver is on the same computer or you switch that off for
one exporter; syslog over TCP and UDP never is. With a signing secret, a webhook has the header
`X-Gatehold-Signature: t=TIME,v1=MAC`, where `MAC` is the HMAC-SHA256 of `TIME`, a dot and the body.

Credentials are encrypted with `GATEHOLD_ENCRYPTION_KEY`, at least 32 random characters, or else with a
key that Gatehold puts in the keyring of your system. Docker has no keyring, so set the variable there
before you add an exporter, for example in `.env`:

```bash
echo "GATEHOLD_ENCRYPTION_KEY=$(openssl rand -hex 32)" >> .env
```

Keep a copy of it. Without it you have to enter all credentials again.

To export once what is stored:

```bash
gatehold export detections --days 7 --format jsonl --output detections.jsonl
```

## AI analyst

Off unless an administrator adds a key for Anthropic or OpenAI under **Settings**, **AI analyst**. It
can summarize a case, explain a detection, and turn a question such as "Which agents read secrets this
week?" into a search. Without a key, Gatehold contacts no AI provider.

- Nothing is sent by itself. Whoever asks first sees the whole request, and what they saw is what is
  sent. The audit log notes it.
- For a case or a detection: titles, explanations, times, decisions, and the names of agents, servers
  and tools. Arguments, results, excerpts and notes only if the administrator allows that. Secrets that
  Gatehold recognizes are removed.
- For a question: only the question. The model answers with a search, which runs on your server.
- Answers can be wrong, also because an attacker can write what the model reads. They decide nothing,
  and never change a policy, a detection or the status of a case.

If an Anthropic model declines, Gatehold lets Anthropic answer with another Claude model where that is
offered, and shows which one it was. `GATEHOLD_ANALYST_URL` sends requests to a gateway of your own.

## Develop

Needs [uv](https://docs.astral.sh/uv/) and Node.js 22.

```bash
cd backend
uv run gatehold up       # server on 127.0.0.1:7470
uv run gatehold status   # is it healthy?
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest
```

```bash
cd web
npm ci
npm run dev              # console on http://localhost:7471
npm run lint && npm run typecheck && npm run build
npm test                 # in a browser, against a server of its own. Needs Chrome, and the build
```

To fill a running server with made-up activity, run `uv run python -m tests.demo` in `backend`. It uses
the same settings as `gatehold wrap`.

## Configure

Set environment variables, or the same names in lower case without the prefix in
`~/.gatehold/config.toml` (or the file named by `GATEHOLD_CONFIG`). Environment variables win.

| Variable | Default | Meaning |
|---|---|---|
| `GATEHOLD_DATA_DIR` | `~/.gatehold/data` | SQLite database and Parquet events |
| `GATEHOLD_HOST` | `127.0.0.1` | Listen address. With anything but loopback, the server uses TLS |
| `GATEHOLD_PORT` | `7470` | Listen port |
| `GATEHOLD_TLS_CERT`, `GATEHOLD_TLS_KEY` | unset | PEM files. Set both. Without them, a server that others can reach makes its own certificate |
| `GATEHOLD_SERVER_CERTIFICATE` | unset | For `gatehold wrap` on another machine: the server's certificate, if that machine does not trust it |
| `GATEHOLD_ALLOW_INSECURE_BIND` | `false` | Allow a non-loopback address without TLS |
| `GATEHOLD_ALLOWED_HOSTS` | `["localhost", "127.0.0.1"]` | Accepted `Host` headers |
| `GATEHOLD_SERVERS` | `{}` | Remote MCP servers: names and URLs |
| `GATEHOLD_CATALOG` | built in | File that replaces the catalog of sources and destinations |
| `GATEHOLD_POLICIES` | unset | YAML file with policies, or a directory of such files |
| `GATEHOLD_POLICY_ON_FAILURE` | `auto` | `open` lets calls through while policies cannot be checked, `closed` refuses them, `auto` refuses them if any policy was enforced |
| `GATEHOLD_CONSOLE_URL` | `http://localhost:7471` | Where people open the console. With `https`, cookies are only sent encrypted |
| `GATEHOLD_RETENTION_DAYS` | `30` | Days of events to keep |
| `GATEHOLD_SERVER_URL` | from host and port | Where `gatehold wrap` finds the server |
| `GATEHOLD_INGEST_TOKEN` | created in the data directory | Lets `gatehold wrap` submit events |
| `GATEHOLD_ADMIN_TOKEN` | created in the data directory | Gives full access to the API |
| `GATEHOLD_ENCRYPTION_KEY` | kept in the system's keyring | Encrypts stored credentials. At least 32 characters |
| `GATEHOLD_EXPORT_DIR` | `exports` in the data directory | Where exporters write files |
| `GATEHOLD_ANALYST_URL` | that of the provider | Address for requests to the AI provider |
| `GATEHOLD_LOG_LEVEL` | `info` | `debug`, `info`, `warning` or `error` |
| `GATEHOLD_LOG_FORMAT` | `console` | `console` or `json` |

The console reads `GATEHOLD_API_URL` (default `http://127.0.0.1:7470`).

## Licence

[GNU AGPL v3](LICENSE).
