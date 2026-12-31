# Configuration

Gatehold runs without any configuration. To change something, set environment variables, or the same names in lower case without the prefix in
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
| `GATEHOLD_PROFILES` | unset | Directory of agent profiles in YAML, one a file. See [Profiles](profiles.md) |
| `GATEHOLD_APPROVAL_TIMEOUT_SECONDS` | `120` | How long a call waits for a person's approval. Then it is denied. See [Approval requests](approvals.md) |
| `GATEHOLD_APPROVAL_HOLD_SECONDS` | the whole timeout | At most this long the proxy holds a waiting call. Then the agent is told to try again |
| `GATEHOLD_PROBING_DENIALS` | `5` | Profile refusals within 10 minutes that count as probing (GH-09) |
| `GATEHOLD_POLICY_ON_FAILURE` | `auto` | `open` lets calls through while policies cannot be checked, `closed` refuses them, `auto` refuses them if any policy was enforced |
| `GATEHOLD_CONSOLE_URL` | `http://localhost:7471` | Where people open the console. With `https`, cookies are only sent encrypted |
| `GATEHOLD_KNOWN_AGENTS` | `[]` | Names of programs that are agents of your own, such as `["my-agent"]`, so that [policies that look back](policies.md#where-it-works) can tell their windows apart |
| `GATEHOLD_RETENTION_DAYS` | `30` | Days of events to keep |
| `GATEHOLD_SERVER_URL` | from host and port | Where `gatehold wrap` finds the server |
| `GATEHOLD_INGEST_TOKEN` | created in the data directory | Lets `gatehold wrap` submit events |
| `GATEHOLD_ADMIN_TOKEN` | created in the data directory | Gives full access to the API. For recovery on the server |
| `GATEHOLD_API_TOKEN` | unset | For the command line: a token from **Settings**, **Security** |
| `GATEHOLD_ENROLLMENT_TOKEN` | unset | For `gatehold wrap`: which agent it runs for. See [Enrolling agents](people.md#enrolling-agents) |
| `GATEHOLD_UNENROLLED_CLIENTS` | `allow` | Agents without an enrollment token: `allow`, `tag` them, or `block` them at the HTTP proxy |
| `GATEHOLD_SESSION_IDLE_MINUTES` | `30` | A login ends after this long without use |
| `GATEHOLD_SESSION_LONGEST_HOURS` | `12` | And after this long at the latest |
| `GATEHOLD_STEP_UP_MINUTES` | `5` | How long confirming with a passkey or code counts, for changes that need it |
| `GATEHOLD_ENCRYPTION_KEY` | kept in the system's keyring | Encrypts stored credentials. At least 32 characters |
| `GATEHOLD_EXPORT_DIR` | `exports` in the data directory | Where exporters write files |
| `GATEHOLD_ANALYST_URL` | that of the provider | Address for requests to the AI provider |
| `GATEHOLD_LOCAL_ONLY` | `true` | Refuse to send the record to another computer. See [Privacy](privacy.md#the-lock) |
| `GATEHOLD_LOG_LEVEL` | `info` | `debug`, `info`, `warning` or `error` |
| `GATEHOLD_LOG_FORMAT` | `console` | `console` or `json` |

The console reads `GATEHOLD_API_URL` (default `http://127.0.0.1:7470`).

With Docker, write the variables into `.env` next to `compose.yaml`, then run `docker compose up --detach`.
Compose passes on the ones that its file names: `GATEHOLD_INGEST_TOKEN`, `GATEHOLD_ADMIN_TOKEN`,
`GATEHOLD_ENCRYPTION_KEY`, `GATEHOLD_ANALYST_URL`, `GATEHOLD_LOCAL_ONLY`, `GATEHOLD_SERVERS`, `GATEHOLD_POLICY_ON_FAILURE`,
`GATEHOLD_CONSOLE_URL` and `GATEHOLD_ALLOWED_HOSTS`. Add others to `deploy/docker-compose.yml`.

## Example file

```toml
# ~/.gatehold/config.toml
retention_days = 90
policies = "/etc/gatehold/policies"
policy_on_failure = "closed"

[servers]
github = "https://api.githubcopilot.com/mcp/"
```

A misspelled name is an error, so that a setting is never ignored silently. `[servers]` has to come last,
because everything after it belongs to it.
