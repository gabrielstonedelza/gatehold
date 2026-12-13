"use client";

import { Snippet } from "./layout";
import { Tabs } from "./ui/tabs";

const EXAMPLE = "@modelcontextprotocol/server-filesystem";
const CURSOR = JSON.stringify(
  {
    mcpServers: {
      files: { command: "gatehold", args: ["wrap", "npx", "-y", EXAMPLE, "/path/to/code"] },
    },
  },
  null,
  2,
);

/** How to put a server behind Gatehold. */
export function Connect() {
  return (
    <Tabs
      label="What to connect"
      tabs={[
        {
          id: "claude-code",
          name: "Claude Code",
          content: (
            <div className="space-y-3">
              <p>Put <code className="font-mono text-primary">gatehold wrap</code> in front of the server&apos;s command. With a server for files:</p>
              <Snippet label="Command for Claude Code" text={`claude mcp add files -- gatehold wrap npx -y ${EXAMPLE} ~/code`} />
              <Shared />
            </div>
          ),
        },
        {
          id: "cursor",
          name: "Cursor",
          content: (
            <div className="space-y-3">
              <p>In <code className="font-mono text-primary">.cursor/mcp.json</code>:</p>
              <Snippet label="Configuration for Cursor" text={CURSOR} />
              <Shared />
            </div>
          ),
        },
        {
          id: "remote",
          name: "Remote server",
          content: (
            <div className="space-y-3">
              <p>Name it in <code className="font-mono text-primary">~/.gatehold/config.toml</code>, and restart Gatehold:</p>
              <Snippet label="Configuration of Gatehold" text={'[servers]\ngithub = "https://api.githubcopilot.com/mcp/"'} />
              <p>Then give the agent this address, with the same headers it would send to the server itself:</p>
              <Snippet label="Address for the agent" text="http://127.0.0.1:7470/mcp/github" />
              <p className="text-xs text-muted">With Docker, set GATEHOLD_SERVERS instead, as JSON.</p>
            </div>
          ),
        },
      ]}
    />
  );
}

function Shared() {
  return (
    <p className="text-xs text-muted">
      If Gatehold runs in Docker or on another machine, give both sides the same long random value as
      GATEHOLD_INGEST_TOKEN. If the agent does not find gatehold, use its full path.
    </p>
  );
}
