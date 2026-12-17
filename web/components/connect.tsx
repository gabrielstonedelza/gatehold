"use client";

import { type ReactNode, useId, useState } from "react";

import { Snippet } from "./layout";
import { Select } from "./ui/field";

const EXAMPLE = "@modelcontextprotocol/server-filesystem";
const ARGS = ["wrap", "npx", "-y", EXAMPLE, "/path/to/code"];
const json = (value: unknown) => JSON.stringify(value, null, 2);
/** The shape that most agents read: a name, a command and its arguments. */
const SERVERS = json({ mcpServers: { files: { command: "gatehold", args: ARGS } } });

type Agent = { id: string; name: string; where?: ReactNode; text: string; command?: boolean; note?: ReactNode };

const Path = ({ children }: { children: ReactNode }) => <code className="font-mono text-primary">{children}</code>;

export const AGENTS: Agent[] = [
  { id: "claude-code", name: "Claude Code", command: true, text: `claude mcp add files -- gatehold wrap npx -y ${EXAMPLE} ~/code` },
  { id: "claude-desktop", name: "Claude Desktop", where: <>Under <b>Settings</b>, <b>Developer</b>, <b>Edit Config</b>, in <Path>claude_desktop_config.json</Path>:</>, text: SERVERS,
    note: <>Claude Desktop does not read your shell&apos;s PATH: if the server does not start, use the full path of gatehold. Then quit Claude Desktop and open it again.</> },
  { id: "cursor", name: "Cursor", where: <>In <Path>.cursor/mcp.json</Path>:</>, text: SERVERS },
  { id: "vscode", name: "VS Code", where: <>In <Path>.vscode/mcp.json</Path>, for GitHub Copilot in agent mode:</>,
    text: json({ servers: { files: { type: "stdio", command: "gatehold", args: ARGS } } }) },
  { id: "windsurf", name: "Windsurf", where: <>In <Path>~/.codeium/windsurf/mcp_config.json</Path>:</>, text: SERVERS },
  { id: "codex", name: "Codex CLI", where: <>In <Path>~/.codex/config.toml</Path>:</>,
    text: `[mcp_servers.files]\ncommand = "gatehold"\nargs = [${ARGS.map((one) => `"${one}"`).join(", ")}]` },
  { id: "gemini", name: "Gemini CLI", where: <>In <Path>~/.gemini/settings.json</Path>:</>, text: SERVERS },
];

/** How to put a server behind Gatehold, for the agent that someone uses. */
export function Connect() {
  const id = useId();
  const [chosen, choose] = useState(AGENTS[0]!.id);
  const remote = chosen === "remote";
  const agent = AGENTS.find((one) => one.id === chosen);
  return (
    <div className="space-y-4">
      <div className="space-y-1.5">
        <label htmlFor={id} className="text-sm font-medium text-primary">Your agent</label>
        <Select id={id} className="w-full" value={chosen} onChange={(event) => choose(event.target.value)}>
          {AGENTS.map((one) => <option key={one.id} value={one.id}>{one.name}</option>)}
          <option value="remote">A remote server, for any agent</option>
        </Select>
      </div>
      {agent && (
        <div className="space-y-3">
          <p>
            Put <Path>gatehold wrap</Path> in front of the server&apos;s command.{" "}
            {agent.where ?? "With a server for files:"}
          </p>
          <Snippet label={`${agent.command ? "Command" : "Configuration"} for ${agent.name}`} text={agent.text} wrap={agent.command} />
          {agent.note && <p className="text-xs text-muted">{agent.note}</p>}
          <p className="text-xs text-muted">
            Any other agent that runs MCP servers works the same way: where its configuration names the server&apos;s
            command, name <Path>gatehold</Path>, with <Path>wrap</Path> and the old command as arguments.
          </p>
          <Shared />
        </div>
      )}
      {remote && (
        <div className="space-y-3">
          <p>Name it in <Path>~/.gatehold/config.toml</Path>, and restart Gatehold:</p>
          <Snippet label="Configuration of Gatehold" text={'[servers]\ngithub = "https://api.githubcopilot.com/mcp/"'} />
          <p>Then give the agent this address, with the same headers it would send to the server itself:</p>
          <Snippet label="Address for the agent" text="http://127.0.0.1:7470/mcp/github" />
          <p className="text-xs text-muted">With Docker, set GATEHOLD_SERVERS instead, as JSON.</p>
        </div>
      )}
    </div>
  );
}

function Shared() {
  return (
    <p className="text-xs text-muted">
      The installer already connects gatehold to this server. If Gatehold runs on another computer, set
      GATEHOLD_SERVER_URL to its address and give both sides the same GATEHOLD_INGEST_TOKEN. If the agent
      does not find gatehold, use its full path, which <Path>which gatehold</Path> prints.
    </p>
  );
}
