# Your first week

Gatehold is most useful once it knows what is normal for you. This plan leads from watching to blocking, a
few minutes a day. It assumes that you have followed [Get started](start.md).

## Day 1: watch

Put every MCP server that you use behind Gatehold, as described in [Connect agents](connect.md). Then work
as usual.

In the evening, open **Live activity**. Look at what your agents did, and ask yourself whether anything is a
surprise. Select a row to see the arguments and the answer.

## Day 2: approve what you know

Open **Inventory**, **MCP servers**. For each server:

1. Select it, and read what its tools say under **What agents are told**. Agents follow this text.
2. If you know the server and nothing looks odd, select **Approve**.
3. If nobody needs it, select **Block**. Agents then get an error for everything they ask of it.

From now on, GH-02 reports when an approved tool changes, and GH-07 is about servers that are really new.

## Day 3: clear the detections

Open **Detections**, and go through the list with `j` and `k`. Decide on each:

| What you find | What to do |
|---|---|
| It is harmless, and always will be | **False positive**. Gatehold counts how often each rule was wrong |
| It was real, and is dealt with | **Resolved** |
| It needs more than a minute | **Escalate** it to a case |

If your own domains are reported as outside destinations, add them to the
[catalog](detections.md#adjusting-them).

## Day 4: write a first policy

Open **Policies**, select **New policy**, and paste this:

```yaml
name: no-destruction
conditions:
  risks: [delete_tree, wipe_disk, drop_database, drop_table, delete_infrastructure]
action: block
message: "Gatehold stopped this: it is hard to undo. Ask a person to do it."
```

It has no `mode`, so it only watches: calls go through, and the ones it would have blocked are marked as
alerts.

## Day 5: let it block

Switch the policy on with the switch in its row. Gatehold first shows what it would have done to the calls of
the last seven days. If nothing in that list should have gone through, confirm.

The sign at the top of every page now says ENFORCE. An agent whose call is blocked gets your message as the
answer, so write what it, or its user, should do instead.

## After that

- Each agent has been learning since its first call. When you know what one needs, give it a
  [profile](profiles.md#from-learning-to-enforcing) that allows only that, and an owner in the register.
- Look at the **Overview** once a day. If the first number is zero, you are done.
- Send serious detections to where you will see them: [Send to other systems](integrations.md).
- Invite colleagues: [People and access](people.md).
- Read what Gatehold [does not protect against](threat-model.md).
