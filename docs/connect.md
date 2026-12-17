# Connect agents

## Local servers

Put `gatehold wrap` in front of the command that starts the server. What it allows is passed on
unchanged, and the added time is a few milliseconds at most.

=== "Claude Code"

    ```bash
    claude mcp add files -- gatehold wrap npx -y @modelcontextprotocol/server-filesystem ~/code
    ```

=== "Claude Desktop"

    Under **Settings**, **Developer**, **Edit Config**, in `claude_desktop_config.json`:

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

    Claude Desktop does not read your shell's `PATH`: if the server does not start, give the full path of
    `gatehold`. Then quit Claude Desktop and open it again.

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

=== "VS Code"

    In `.vscode/mcp.json`, for GitHub Copilot in agent mode:

    ```json
    {
      "servers": {
        "files": {
          "type": "stdio",
          "command": "gatehold",
          "args": ["wrap", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/code"]
        }
      }
    }
    ```

=== "Windsurf"

    In `~/.codeium/windsurf/mcp_config.json`:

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

=== "Codex CLI"

    In `~/.codex/config.toml`:

    ```toml
    [mcp_servers.files]
    command = "gatehold"
    args = ["wrap", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/code"]
    ```

=== "Gemini CLI"

    In `~/.gemini/settings.json`:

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

Any other agent that runs MCP servers works the same way: where its configuration names the server's
command, name `gatehold`, with `wrap` and the old command as arguments.

If the agent does not find `gatehold`, give the full path, which `which gatehold` prints. Use
`gatehold wrap --name files ...` to choose the name shown in the console.

The tools keep working when the Gatehold server is down. What happens is saved on disk and delivered
later.

The installer connects `gatehold` to the server on this computer. **If the server runs on another
computer,** set `GATEHOLD_SERVER_URL` to its address, and give both sides the same `GATEHOLD_INGEST_TOKEN`.

ChatGPT and other agents that run in the cloud cannot start a command on your computer, and reach only
servers on the internet. For them, Gatehold has to run on a server they can reach, with TLS (see
[For a team](team.md)), and they connect to it as to a remote server, below.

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
