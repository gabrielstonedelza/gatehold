# Gatehold

See what your AI agents do. Stop what they shouldn't.

Gatehold is a self-hosted security monitor for AI agent tool activity (MCP servers and tool
calls). [GATEHOLD_SPEC.md](GATEHOLD_SPEC.md) is the full specification and build plan.

**Status:** Phase 1 (Foundation). The server, storage and console skeleton run, but nothing is
monitored yet: the MCP proxy arrives in Phase 2.

## Run

```bash
docker compose up --build
```

- API health: http://127.0.0.1:7470/api/health
- Console: http://127.0.0.1:7471

Both ports are published on loopback only. There is no authentication until Phase 6, so do not
expose them.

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
npm run dev              # console on 127.0.0.1:7471
npm run lint && npm run typecheck && npm run build
```

## Configure

Set environment variables, or the same names in lower case without the prefix in
`~/.gatehold/config.toml` (or the file named by `GATEHOLD_CONFIG`). Environment variables win.

| Variable | Default | Meaning |
|---|---|---|
| `GATEHOLD_DATA_DIR` | `~/.gatehold/data` | SQLite database and Parquet events |
| `GATEHOLD_HOST` | `127.0.0.1` | Listen address. Anything but loopback requires TLS |
| `GATEHOLD_PORT` | `7470` | Listen port |
| `GATEHOLD_TLS_CERT`, `GATEHOLD_TLS_KEY` | unset | PEM files. Set both |
| `GATEHOLD_ALLOW_INSECURE_BIND` | `false` | Allow a non-loopback address without TLS |
| `GATEHOLD_ALLOWED_HOSTS` | `["localhost", "127.0.0.1"]` | Accepted `Host` headers |
| `GATEHOLD_LOG_LEVEL` | `info` | `debug`, `info`, `warning` or `error` |
| `GATEHOLD_LOG_FORMAT` | `console` | `console` or `json` |

The console reads `GATEHOLD_API_URL` (default `http://127.0.0.1:7470`).

## Licence

[GNU AGPL v3](LICENSE).
