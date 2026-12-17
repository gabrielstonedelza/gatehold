# Profiles

A profile says what one agent may do. A call that no rule allows is refused, once the profile enforces.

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

## Conditions on arguments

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

## Modes

| Mode | What happens to a call the profile does not allow |
|---|---|
| `learning` | Nothing. Gatehold records what the profile would have decided. Every agent starts here |
| `monitor` | It is allowed with an alert |
| `enforce` | It is refused |

In `enforce` mode, `require_approval` holds the call for a person, as described in
[Approval requests](approvals.md).

## From learning to enforcing

![An agent in learning mode, with rules suggested from what it did](images/agent-profile.png)

In the console: **Agents**, the agent, then **Accept** or **Reject** each suggested rule and
**Switch to enforce**. Before it enforces, Gatehold shows which recorded calls the rules would have
stopped.

![The replay before enforcing: the two calls it would have stopped](images/agent-replay.png)

With the API:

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

## Starting points

Instead of writing rules from nothing, start from a [template](templates.md), from the suggestions of
learning, or from a [draft by the AI analyst](ai-profiles.md). Each needs testing before it enforces.
