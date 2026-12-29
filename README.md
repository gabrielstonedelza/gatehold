# Gatehold

See what your AI agents do. Stop what they shouldn't.

Gatehold is a self-hosted security monitor for AI agent tool activity (MCP servers and tool
calls). [GATEHOLD_SPEC.md](GATEHOLD_SPEC.md) is the full specification and build plan, and
[GATEHOLD_SPEC_ADDENDUM_01.md](GATEHOLD_SPEC_ADDENDUM_01.md) adds the control layer.

**Status:** 0.4.0, [what changed](docs/changelog.md). Gatehold relays and records MCP traffic, keeps an
inventory of agents, servers and tools, and reports threats. It limits each agent to what it needs, holds
risky calls for a person, blocks what your policies forbid, and can stop an agent at once. [Code Guard](docs/code-guard.md)
checks the code that agents write. People work on
cases in its console, and it can send what it finds to a SIEM. It blocks nothing, and sends nothing to
another computer, until you tell it to.

[What Gatehold is](docs/what-is-gatehold.md) explains the problem, the mission and the purpose.
[Privacy](docs/privacy.md): what it records stays on your computer, and there is no telemetry.
[The threat model](docs/threat-model.md) says what Gatehold protects against and what it does not.

## Run

```bash
curl -fsSL https://github.com/gabrielstonedelza/gatehold/releases/latest/download/install.sh | sh
```

It needs Docker, keeps everything in `~/gatehold`, starts
Gatehold, installs the `gatehold` command for your agents, and opens the setup page, where you create the
first administrator and add a passkey or an authenticator app. Run it again to update.
[Get started](docs/start.md) goes on from there, and also shows how to run from the source:

```bash
docker compose up --build
```

The API is at http://127.0.0.1:7470, for example `/api/health`.

Both ports are published on loopback only. To let others in, put TLS in front, and set
`GATEHOLD_CONSOLE_URL` and `GATEHOLD_ALLOWED_HOSTS` to match.

## Guides

| Guide | What it is about |
|---|---|
| [Get started](docs/start.md) | From nothing to a first detection, and a first agent limited to what it needs |
| [Upgrade](docs/upgrade.md) | From 0.1, without blocking anything |
| [Your first week](docs/first-week.md) | From watching to blocking, day by day |
| [The console](docs/console.md) | Every screen, and the keyboard shortcuts |
| [Connect agents](docs/connect.md) | Claude Code, Cursor, remote servers |
| [Profiles](docs/profiles.md), [policies](docs/policies.md), [detections](docs/detections.md) | What each agent may do, what is blocked, and what is reported |
| [Approvals](docs/approvals.md), [kill switches](docs/kill-switches.md) | Holding a call for a person, and stopping an agent |
| [Simulation](docs/simulation.md), [reports](docs/reports.md), [AI-BOM](docs/aibom.md) | Testing your rules, and evidence for an assessment |
| [Configuration](docs/configuration.md), [command line](docs/command-line.md), [API](docs/api.md) | Reference |
| [Troubleshooting](docs/troubleshooting.md) | When something does not work |

The console has the same guides, under `/docs`.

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

## Licence

Made by [ConnectDevs](https://connectdevs.dev). Licensed under the [GNU AGPL v3](LICENSE).
