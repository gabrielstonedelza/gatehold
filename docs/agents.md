# Agents: profiles, tool approval and the register

[Policies](policies.md) say what nobody may do. A **profile** says what one agent may do: everything else
is refused. **Tool approval** keeps tools away from every agent until a person has looked at them. The
**agent register** records who answers for each agent.

None of this blocks anything until you choose: after an upgrade, and for every new agent, profiles only
learn and tool approval only watches.

## What Gatehold checks, in order

For every tool call:

1. An engaged [kill switch](control.md#kill-switches), then a [blocked server](console.md#inventory).
2. **Tool approval**, if it is enforced: tools that nobody approved, or that someone rejected, are refused.
3. **The agent's profile**, if it monitors or enforces.
4. **[Policies](policies.md)**.
5. **[Usage caps](control.md#usage-caps)** that block.
6. Calls that a rule sends for [approval](control.md#approval-requests) wait for a person.

The first step that refuses a call decides. Refused calls get an error that the agent can read, with the
reason and a reference: the id of the recorded call under **Live activity**.

## Profiles

```yaml
agent: support-copilot
mode: enforce
rules:
  - effect: allow
    server: zendesk
    tools: ["get_ticket", "search_tickets", "add_internal_note"]
  - effect: require_approval
    server: zendesk
    tools: ["reply_to_customer"]
  - effect: deny
    server: "*"
    tools: ["*send_email*", "*delete*"]
data_scopes_denied: [secrets, hr, finance]
```

**A call that no rule allows is denied.** When several rules apply, the strictest decides, whatever their
order: `deny`, then `require_approval`, then `allow`.

| Field of a rule | Meaning |
|---|---|
| `effect` | `allow`, `deny` or `require_approval` |
| `server` | Name or id of the server. `*` matches anything. Default: every server |
| `tools` | Names of tools, with `*`. Default: every tool |
| `args` | Conditions on arguments, see below |
| `destinations` | Domains, with `*`, to which the call may send something. `*.example.com` |
| `data_scopes` | Only for `deny` and `require_approval`: the rule applies if the call touches this data |
| `approval_timeout_s` | Only for `require_approval`: 10 to 86400 seconds |

`data_scopes_denied` is a short way to write a `deny` rule with `data_scopes`. The scopes are defined in
the catalog: `secrets` (keys, tokens, private keys and files that hold them), `hr` and `finance`.

### Conditions on arguments

```yaml
args:
  path: { path_prefix: ["/srv/tickets"] }
  ticket_id: { matches: "^[0-9]+$" }
  status: { one_of: ["open", "pending"] }
  url: { domain: ["*.example.com"] }
  note: { max_length: 2000 }
```

An `allow` rule allows a call only if every value of every argument it names passes. A `deny` or
`require_approval` rule applies if any value fails to pass.

- `path_prefix` takes absolute paths only, and resolves `..` first: `/srv/tickets/../../etc` is not under
  `/srv/tickets`.
- `matches` is a regular expression of the RE2 kind, which cannot take long to check.

### Modes

| Mode | What happens to a call the profile does not allow |
|---|---|
| `learning` | Nothing. Gatehold records what the profile would have decided. Every agent starts here |
| `monitor` | It is allowed with an alert |
| `enforce` | It is refused |

Until approvals arrive in a later release, `require_approval` refuses the call in `enforce` mode.

### From learning to enforcing

1. Let the agent work in `learning` mode for a while.
2. `GET /api/agents/{id}/profile/suggestions` lists the tools it used, as `allow` rules to start from.
3. Write the profile, and test it against what was recorded:
   `POST /api/agents/{id}/profile/replay` with `{"rules": [...], "days": 7}`. It counts the calls that
   the profile would have allowed, denied or held for approval, with examples.
4. Set `mode: enforce`. The console and API refuse this unless these exact rules were tested, and ask you
   to confirm who you are again.

**Files:** name a directory in `GATEHOLD_PROFILES`. Each YAML file holds one profile, for the agent in its
`agent:` field or else the agent named like the file. A profile from a file cannot be changed in the
console. A file with a mistake leaves the previous profiles in force, and `/api/health` reports it.

## Tool approval

Every new tool, and every new version of a tool, waits for an administrator. Approve or reject it under
**Inventory**, **Tools**, or with `POST /api/tools/{id}/approve` and `POST /api/tools/{id}/reject`.

`GET /api/access` and `PUT /api/access` set what waiting means:

| `tool_approval_mode` | Calls to a tool that waits, or was rejected |
|---|---|
| `off` | Allowed |
| `monitor` | Allowed with an alert. The default after an upgrade |
| `enforce` | Refused. The agent is not even told about the tool when it asks for the list |

The mode you chose when you set Gatehold up is the mode of tool approval. Enforcing it asks you to confirm
who you are again.

## The agent register

For each agent: who owns it, what it is for, its business unit, the data it handles, its risk level and
when to review it next.

| Risk level | Review every |
|---|---|
| `low` | year |
| `medium` | 6 months |
| `high` | 3 months |
| `critical` | month |

The owner has to be a person with an account. **Overview** counts agents without an owner. When a review
is overdue there is a `GH-07.review_overdue` detection, of severity info. Integrations that subscribe to
`register` get a weekly list of agents without an owner.
