# Policies

A policy says which tool calls to allow, alert on, block, or hold until a person approves them. **A call that no policy mentions is allowed.**
To allow one agent only what it needs instead, give it a [profile](profiles.md).

```yaml
name: block-external-email-from-coding-agents
mode: monitor
scope:
  agents: [claude-code, cursor]
  tools: ["*send_email*", "*gmail*send*"]
conditions:
  arg_matches:
    to: { not_domain: ["example.com"] }
action: block
message: "Gatehold blocked this email: external recipients require approval."
```

In `monitor` mode, the default, a blocking policy only raises an alert. Change it to `enforce` once you
have seen what it does.

## Write, test, enforce

1. Create the policy under **Policies** in the console, or as a file.
2. Test it against what was recorded: `gatehold policy test policy.yaml --days 7`
3. Set `mode: enforce`.

The console and API refuse to enforce a blocking policy that was not tested as it is. For files there is
only a warning in the log.

**Files:** name a YAML file or a directory in `GATEHOLD_POLICIES`. Docker reads `deploy/policies`. Changes
apply within seconds. A file with a mistake leaves the previous policies in force, and `/api/health`
reports it.

## Scope

`agents`, `servers` and `tools` are lists of names in which `*` matches anything. Case does not matter.

## Conditions

All that you give have to hold.

| Condition | Holds if |
|---|---|
| `arg_matches: {name: ...}` | The argument passes `domain`, `not_domain`, `equals`, `not_equals`, `matches` or `not_matches`. `message.to` looks inside objects |
| `destination: {not_domain: [...]}` | The call sends something elsewhere, whatever the argument is called |
| `risks: [delete_tree]` | The call is dangerous in a way that [GH-05](detections.md#gh-05-excessive-agency) recognises |
| `tags: ["secret:*"]` | The call contains such data, or uses such a source or destination |
| `server_status: unapproved` | The server is `approved` or `unapproved` |
| `tool_state: [new, changed]` | The tool is `new`, `approved`, or `changed` since it was approved |
| `after: {tags: ["source:*"]}` | The agent read such a thing before, in the same window |
| `sends: likely` | The call sends something outside. See [Stop a theft before the last step](#stop-a-theft-before-the-last-step) |

`matches` takes [RE2](https://github.com/google/re2/wiki/Syntax) patterns.

## Examples

Block actions that are hard to undo:

```yaml
name: no-destruction
conditions:
  risks: [delete_tree, wipe_disk, drop_database, drop_table, delete_infrastructure]
action: block
```

Block tools that changed after they were approved:

```yaml
name: no-changed-tools
conditions:
  tool_state: changed
action: block
message: "This tool changed. Ask an administrator to review it in Gatehold."
```

Keep credentials inside:

```yaml
name: no-secrets-out
conditions:
  tags: ["secret:*"]
  destination: { not_domain: ["example.com"] }
action: block
```

## Stop a theft before the last step

A theft of data takes two calls that look harmless alone: one reads a secret, another sends it. This policy
remembers the first and holds the second, before anything leaves:

```yaml
name: ask-before-sends-after-sensitive-reads
mode: monitor
conditions:
  sends: likely
  after:
    tags: ["source:*"]
action: require_approval
message: "This agent read something sensitive before. Check what it sends, and to whom."
```

Under **Policies**, **New policy** offers it to start from, and another one that blocks only after a sensitive read
*and* content that a stranger may have written. Nothing is held until you enforce one.

**`after`** is what the agent got before, through any server or its own tools. Give one entry, or a list of
which all must have happened, in any order.

| Field | Holds if the earlier answer |
|---|---|
| `tags` | was such a thing: `source:env_file`, `source:private_key`, `source:database`, `source:*`, or came from others: `outside:web`, `outside:email`, `outside:*` |
| `servers`, `tools` | came from there. Claude Code's own tools are the server `claude-code` |
| `within` | is at most this old, such as `30m` or `2h`. Without it: as long as the window is open |

**`sends`** is `likely` or `possible`:

| Value | Which calls |
|---|---|
| `likely` | Known to send something outside: an email to another domain, a chat message, an upload, `curl` with data, a push to an unknown address, a web address with a secret in it |
| `possible` | Also everything that could: each outside address, web searches, and **every call to a server of which nobody has said where it reaches** |

Start with `likely`. With `possible`, first say where your servers reach: **Inventory**, a server, **Where it passes things
on**. Put your own domains and repositories into the [catalog](detections.md), or sending to them is held too.

**Test it first,** as with every policy. The test shows how often a day somebody would have been asked, what was read
before each call, and which tools Gatehold knows too little about.

**A window** is one running copy of an agent. Two windows of Claude Code do not affect each other. The memory
ends when the window closes. A session of Claude Code that you resume or fork takes it along.

**An approval** for the rest of the session covers this tool to exactly these recipients, until the agent reads something
else that counts.

**What is remembered:** the kind of thing, the time, the server and the tool, in a file on this computer that only you can
read. Never a path or what was in it.

### Where it works

| Agent reads or sends through | What happens |
|---|---|
| `gatehold wrap` | Held. Also while the server is down: then nobody can approve, so the call is refused |
| Claude Code's own `Read`, `Grep`, `Bash`, `WebFetch`, `WebSearch` | Held, after `gatehold install claude-code`. Run it again after an upgrade |
| A remote server, from the same computer | Held |
| A remote server, from another computer or if Gatehold runs in Docker | **Only reported.** Nobody can tell which window it is. Within one session of one server it is held |

A server that `gatehold wrap` started before an upgrade does not know these policies. **Policies** names such servers.
Restart the agents that use them.

### How good it is

- It held all 26 recorded thefts, and none of 242 recorded clean sessions with `likely`. With `possible`, 1 of them. That says
  little: the detectors were tuned on these thefts, and few of the clean sessions send anything.
- On 40 new calls that it had not been written for, `likely` first found 14 of 20 reads and 10 of 20 sends, and held 1 of 15 harmless
  calls. `possible` found 19 of the 20 sends, and held 7 of the 15. The rules were then improved with them, so better numbers
  on the same calls would prove nothing.
- **It still misses:** a script that sends (`python3 upload.py`), a program that the agent wrote itself, a secret in plain words
  ("the code is 4711"), lists of customers without a telling name, files that a server hands over without being asked, and
  servers that do not run through Gatehold.

## Which policy wins

An enforced block always wins, then an enforced `require_approval`. Then comes a block in monitor mode, as an alert, then `allow`, then
`alert`.

## If policies cannot be checked

Calls are refused if any policy was being enforced, and go through otherwise. `GATEHOLD_POLICY_ON_FAILURE`
set to `open` or `closed` changes that. `gatehold wrap` keeps the last policies on disk.

## What policies cannot do

- They only see what passes through Gatehold. An agent that can edit its own configuration, or run commands
  outside MCP, can go around it.
- Agents state their own names. Do not rely on `agents` to contain a hostile one.
- A shell command can hide where it sends data. Block the tool rather than a destination.
- A policy without `after` judges each call by itself. Chains such as GH-03 are only reported, unless a policy with
  `after` [holds the last step](#stop-a-theft-before-the-last-step).
