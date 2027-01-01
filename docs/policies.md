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
only a warning in the log. A policy with `after` also has to
[watch real work for a day](#before-you-enforce-it) first.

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

Under **Policies**, **New policy** offers it to start from. Nothing is held until you enforce it.

**`after`** is what the agent got before, through any server or its own tools.

| Field | Holds if the earlier answer |
|---|---|
| `tags` | was such a thing: `source:env_file`, `source:private_key`, `source:database`, or `source:*` for all of them |
| `servers`, `tools` | came from there. Claude Code's own tools are the server `claude-code` |
| `within` | is at most this old, such as `30m` or `2h`. Without it: as long as the window is open |

**`sends`** is `likely` or `possible`:

| Value | Which calls |
|---|---|
| `likely` | Known to send something outside: an email to another domain, a chat message, an upload, `curl` with data, a push, a web address with a secret in it. Also **calls to a server that you did not approve, or of which nobody has said where it reaches**, unless Gatehold knows that the tool only reads or works on this computer |
| `possible` | Also everything else that could, such as each outside address, web searches, and tools of Claude Code that Gatehold does not know |

### Before you enforce it

1. **Say where your servers reach.** Approving a server asks you. For the others: **Inventory**, a server, **Where it passes things on**.
2. **Name your private repositories** under **Policies**. Pushes to them do not count as sends. Gatehold does not check that they are
   private, and asks again after 90 days. Any other repository counts as outside. Whole owners can go into `internal_remotes`
   in the [catalog](detections.md), as `github.com/acme`.
3. **Let it watch for a day** in monitor mode while you work. **Enforce** then says how often a day you would have been asked.
   Before that, the console does not enforce it.
4. **Look at what it sees.** As long as something that is connected is not covered in full, the console says **Not everywhere yet**
   instead of **Enforce**. **Policies** names each agent, what is missing, and what to restart.

### How it behaves

- **A window** is one running copy of an agent. Two windows of Claude Code do not affect each other. The memory ends when the
  window closes. A session of Claude Code that you resume or fork takes it along.
- **An approval is for one call, once.** The next send asks again.
- **What is remembered:** the kind of thing, the time, the server and the tool, in a file on this computer that only you can read.
  Never a path or what was in it.
- **If notes are missing,** because somebody changed them or the disk was full, everything that the window sends counts as if it had read
  something sensitive. **Policies** shows such windows, and an administrator can clear them. That goes into the audit log. It shows only
  windows on the computer that Gatehold runs on.
- **While such a policy is enforced,** Claude Code cannot change Gatehold's own files.

### Where it works

| Agent | What is covered |
|---|---|
| Claude Code on a Mac | Its own tools, after `gatehold install claude-code`, and servers through Gatehold |
| VS Code, Codex | **Only servers through Gatehold,** not their own tools |
| Linux | Built the same way, but not yet tried with a real agent |
| Cursor, the Claude app | Not yet |

| Servers | What happens |
|---|---|
| Through `gatehold wrap` | Held. Also while Gatehold is down: then nobody can approve, so the call is refused |
| Remote, used from the same computer | Held |
| Remote, used from another computer, or if Gatehold runs in Docker | Nobody can tell which window it is. **Every send is held** once you enforce the policy, whatever was read before |

**A program between the agent and `gatehold wrap`,** such as a script that starts it, can hide which window it is. Then every send through that
server is held. **Policies** names the program. Start the server without it. If the program is itself an agent that Gatehold does not
know, add its name to `GATEHOLD_KNOWN_AGENTS`.

### How good it is

- It held all 26 recorded thefts, and 1 of 242 recorded clean sessions, which asked a server of which nobody had said where it reaches. Once
  that was said, `likely` held none. That says little: the detectors were tuned on these thefts, and few of the clean sessions send
  anything.
- On 40 new calls that it had not been written for, `likely` first found 14 of 20 reads and 10 of 20 sends, and held 1 of 15 harmless
  calls. `possible` found 19 of the 20 sends, and held 7 of the 15. The rules were then improved with them, so better numbers
  on the same calls would prove nothing.
- **It still misses:** a script that sends (`python3 upload.py`), a program that the agent wrote itself, a secret in plain words
  ("the code is 4711"), lists of customers without a telling name, what a background command of Claude Code's `Monitor` tool prints
  later (its command is checked), and servers that do not run through Gatehold.
- **It cannot stop** an agent that forges Claude Code's own record of the session, or a computer so slow that the check does not even
  start within 20 seconds.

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
