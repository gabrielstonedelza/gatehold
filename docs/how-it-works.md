# How it works

## The path of a call

```
agent ──▶ gatehold wrap ──▶ MCP server         local servers
agent ──▶ Gatehold server ──▶ MCP server       remote servers
               │
               └──▶ records, detections, cases ──▶ console
```

1. The agent sends a call. Gatehold reads it and checks your policies.
2. If a policy blocks it, the agent gets your message as an error, and the server never sees the call.
3. Otherwise the call goes on unchanged, and so does the answer.
4. Meanwhile, secrets are replaced, the messages are stored, and detection looks at them.

The agent only waits for the first two steps, which take a few milliseconds. Detection happens afterwards, so it
reports and does not block.

## The parts

| Part | What it does |
|---|---|
| `gatehold wrap` | Runs next to the agent, in front of a local server. Checks policies and removes secrets on the spot |
| Gatehold server | Receives what wrappers record, passes calls on to remote servers, finds threats, and has the API |
| Console | What you see in the browser. It only talks to the server |

## If something fails

| What fails | What happens |
|---|---|
| The Gatehold server | Local tools keep working. Wrappers save what happens, deliver it later, and go on applying the last policies. Remote servers that are reached through Gatehold cannot be used |
| Checking policies | Calls are refused if any policy was blocking until then, and go through otherwise |
| A receiver of exports | What is new waits, up to 20,000 entries, and is sent later |
| The console | Nothing else is affected |

## Words used here

| Word | Meaning |
|---|---|
| MCP | Model Context Protocol, with which agents use tools |
| Server | A program that offers tools to agents, such as one for files |
| Tool | One thing that a server can do, such as reading a file |
| Call | An agent using a tool once |
| Session | Everything between an agent connecting to a server and leaving |
| Detection | Something that Gatehold found suspicious |
| Policy | Your rule about what is allowed |
| Case | What people work on until it is settled |
