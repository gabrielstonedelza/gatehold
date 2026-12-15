# Policies

A policy says which tool calls to allow, alert on or block. **A call that no policy mentions is allowed.**
To allow one agent only what it needs instead, give it a [profile](agents.md#profiles).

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

## Which policy wins

An enforced block always wins. Then comes a block in monitor mode, as an alert, then `allow`, then
`alert`.

## If policies cannot be checked

Calls are refused if any policy was being enforced, and go through otherwise. `GATEHOLD_POLICY_ON_FAILURE`
set to `open` or `closed` changes that. `gatehold wrap` keeps the last policies on disk.

## What policies cannot do

- They only see what passes through Gatehold. An agent that can edit its own configuration, or run commands
  outside MCP, can go around it.
- Agents state their own names. Do not rely on `agents` to contain a hostile one.
- A shell command can hide where it sends data. Block the tool rather than a destination.
- Each call is judged by itself. Chains such as GH-03 are reported, not blocked.
