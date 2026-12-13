# Connect agents

## Local servers

Put `gatehold wrap` in front of the command that starts the server. What it allows is passed on
unchanged, and the added time is a few milliseconds at most.

=== "Claude Code"

    ```bash
    claude mcp add files -- gatehold wrap npx -y @modelcontextprotocol/server-filesystem ~/code
    ```

=== "Cursor"

    In `.cursor/mcp.json`:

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

If the agent does not find `gatehold`, give the full path, which `which gatehold` prints. Use
`gatehold wrap --name files ...` to choose the name shown in the console.

The tools keep working when the Gatehold server is down. What happens is saved on disk and delivered
later.

**If the server runs in Docker or on another computer,** both sides need the same `GATEHOLD_INGEST_TOKEN`.
Set `GATEHOLD_SERVER_URL` to the server's address if it is not on this computer.

## Remote servers

Name them in `~/.gatehold/config.toml` and restart Gatehold:

```toml
[servers]
github = "https://api.githubcopilot.com/mcp/"
```

With Docker, set `GATEHOLD_SERVERS` instead, as JSON: `{"github": "https://api.githubcopilot.com/mcp/"}`.

Then point the agent at `http://127.0.0.1:7470/mcp/github`, with the same headers that it would send to
the server itself.

!!! note
    Servers that need an OAuth sign-in through the agent may not work this way yet, because the sign-in
    is tied to the server's own address. Access tokens sent as a header do work.

## What is stored

Every MCP message, as Parquet files in the data directory, for 30 days unless you change
`GATEHOLD_RETENTION_DAYS`. Secrets are recognised and replaced in memory first, for example with
`«redacted:github_token:VcXz»`. That works by known formats and by names such as `password`, so a secret
with neither can be missed. At most 64,000 characters are kept per message.
