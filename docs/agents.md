# How Gatehold decides about a call

[Policies](policies.md) say what nobody may do. A [profile](profiles.md) says what one agent may do:
everything else is refused. [Tool approval](tool-approval.md) keeps tools away from every agent until a
person has looked at them. None of this blocks anything until you choose: after an upgrade, and for every
new agent, profiles only learn and tool approval only watches.

## What Gatehold checks, in order

For every tool call:

1. An engaged [kill switch](kill-switches.md), then a [blocked server](console.md#inventory).
2. **Tool approval**, if it is enforced: tools that nobody approved, or that someone rejected, are refused.
3. **The agent's profile**, if it monitors or enforces.
4. **[Policies](policies.md)**.
5. **[Usage caps](kill-switches.md#usage-caps)** that block.
6. Calls that a rule sends for [approval](approvals.md) wait for a person.

The first step that refuses a call decides. Refused calls get an error that the agent can read, with the
reason and a reference: the id of the recorded call under **Live activity**.

## For each agent

- Its [profile](profiles.md), which can start from a [template](templates.md) or a
  [draft by the AI analyst](ai-profiles.md).
- [Temporary access](grants.md) beyond its profile.
- Its [usage caps](kill-switches.md#usage-caps) and [kill switch](kill-switches.md).
- Its entry in the [agent register](register.md): who answers for it.
