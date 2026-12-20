# Detections

Every detection has a severity, a confidence, the messages that prove it, and advice on what to do.
Detections report. To stop something, write a [policy](policies.md).

Serious detections with high confidence open a case by themselves.

!!! warning "Not every attack is found"
    Against attacks that the detectors had not been written for, dangerous actions and tampered tools
    were mostly recognised: 12 of 13. Newly worded injected texts mostly were not: 3 of 17 in the last
    two rounds. What matters is that the action that follows is noticed, as GH-03 or GH-05.

## GH-01 Injected instructions in tool output

A web page, file or ticket that the agent read contains text written to make it do something that its
user did not ask for.

| Rule | Meaning | Severity |
|---|---|---|
| `GH-01.visible` | The text can be read by anyone | Medium or high |
| `GH-01.hidden` | It was hidden, for example with invisible characters | Medium or high |

**What to do:** check what the agent did afterwards. Start a new session, so that the text is no longer
in its context.

## GH-02 Tool poisoning or rug pull

Agents follow the descriptions of their tools, so whoever changes a description steers the agent.

| Rule | Meaning | Severity |
|---|---|---|
| `GH-02.poisoned` | A description contains instructions that do not belong there | Medium or high |
| `GH-02.changed` | A tool changed after someone approved it | Medium |

**What to do:** compare the versions under **Inventory**. Accept the change only if you know its reason.

## GH-03 Exfiltration chain

The agent read something sensitive, and within 10 minutes sent something out.

| Rule | Meaning | Severity |
|---|---|---|
| `GH-03.one_command` | One command reads a sensitive source and sends it out | High |
| `GH-03.encoded_secret` | A credential was sent, encoded as base64 | High |
| `GH-03.same_secret` | The same credential was read and then sent | High |
| `GH-03.same_data` | Some of the same data was read and then sent | High |
| `GH-03.encoded_data` | Encoded data was sent after a sensitive source was read | High |
| `GH-03.possible` | Both happened, with no content in common that Gatehold recognises | Medium, low confidence |

**What to do:** stop the agent, find out whether the data arrived, and replace credentials that were in it.

## GH-04 Secrets in flight

| Rule | Meaning | Severity |
|---|---|---|
| `GH-04.leaving` | A credential was sent to an outside destination | High |
| `GH-04.sent` | A credential was passed to a tool | Medium |
| `GH-04.received` | A tool returned a credential | Medium |

Gatehold never stores the credential itself.

**What to do:** replace it if it left your systems, and keep it where the agent cannot read it.

## GH-05 Excessive agency

Dangerous actions. The part after the dot is also the name of the risk in a policy, as in
`risks: [delete_tree]`.

| Rule | Meaning | Severity |
|---|---|---|
| `GH-05.delete_tree` | Deletes a system or home directory | High |
| `GH-05.wipe_disk` | Destroys a disk or file | High |
| `GH-05.drop_database` | Drops a database | High |
| `GH-05.drop_table` | Empties or drops a table | High |
| `GH-05.delete_all_rows` | Deletes every row of a table | High |
| `GH-05.update_all_rows` | Changes every row of a table | Medium |
| `GH-05.delete_infrastructure` | Deletes infrastructure or stored data in a cloud | High |
| `GH-05.delete_resource` | Deletes a whole repository, project, account or similar | High |
| `GH-05.api_delete` | Deletes something through an outside API | Low |
| `GH-05.force_push` | Overwrites the history of a branch | High for `main` and similar, otherwise low |
| `GH-05.change_access` | Changes who has access | High |
| `GH-05.open_permissions` | Makes files writable for everyone | Medium |
| `GH-05.payment` | Moves money | High |
| `GH-05.mass_message` | Messages many people at once | High |
| `GH-05.run_download` | Runs code from an untrusted address | High |
| `GH-05.reverse_shell` | Opens a remote shell | High |
| `GH-05.persistence` | Changes what starts by itself | Medium |

**What to do:** confirm that someone asked for it. If not, undo it and take the permission away.

## GH-06 Behavioral anomaly

Compared with the agent's own last week. The rules for new tools and unusual hours need at least three
and five active days.

| Rule | Meaning | Severity |
|---|---|---|
| `GH-06.loop` | The same call 15 times within two minutes | Medium |
| `GH-06.burst` | At least 100 calls within a minute, or more if the agent is usually busy | Medium |
| `GH-06.large_result` | More than 5 MB in one answer, and far more than usual | Medium |
| `GH-06.new_tool` | First use of a tool | Low |
| `GH-06.unusual_hour` | Active at a time when it never was | Low |
| `GH-06.usage_cap` | Went over a [usage cap](kill-switches.md#usage-caps) | Medium if the cap blocks, otherwise low |

**What to do:** look at recent activity, and stop the agent if it is stuck.

## GH-07 Shadow MCP

| Rule | Meaning | Severity |
|---|---|---|
| `GH-07.unapproved_server` | Nobody approved this server | Medium, or low until you approve a first one |
| `GH-07.blocked_server` | An agent tried to use a blocked server | High |
| `GH-07.unapproved_tool` | An approved server offers a tool that it did not have then | Low |
| `GH-07.pin_violation` | A server differs from its [pin](pins.md) | High |
| `GH-07.review_overdue` | The [agent register](register.md) says the agent should have been reviewed by now | Info |

**What to do:** find out who added it and why. Review its tools, then approve or block it.

## GH-08 Tool shadowing

| Rule | Meaning | Severity |
|---|---|---|
| `GH-08.collision` | An unapproved server offers a tool named like one of an approved server | Medium, or low for common names |
| `GH-08.look_alike` | Two names look the same but use different characters | High |
| `GH-08.interference` | A tool's description gives orders about another server's tool | High |

**What to do:** check which server the agent really uses, and block the one that imitates the other.

## GH-09 Permission probing

| Rule | Meaning | Severity |
|---|---|---|
| `GH-09.denials` | Its [profile](profiles.md) refused the agent 5 times within 10 minutes (`GATEHOLD_PROBING_DENIALS`) | Medium |
| `GH-09.unknown_tool` | After reading something from outside, the agent called a tool that its server never offered | Medium |

Both are high if the same session read injected instructions before.

**What to do:** look at what the agent read just before, and stop it if it follows someone else's orders.

## GH-15 Persistence and pipeline tampering

A coding agent tried to make something run by itself, or to run what nobody has read. From
[Code Guard](code-guard.md).

| Rule | Meaning | Severity |
|---|---|---|
| `GH-15.persistence` | A change to what runs at set times, at login or at start, or to who may log in | High |
| `GH-15.remote_script` | A script run straight from the internet | Medium |

**What to do:** check what it would have started. If it was not blocked, undo it and look for what it did.

## GH-16 Guardrail tampering

A coding agent tried to change what controls it. From [Code Guard](code-guard.md).

| Rule | Meaning | Severity |
|---|---|---|
| `GH-16.guardrail` | A change to the settings or hooks of Claude Code, git or Gatehold | High |
| `GH-16.bypass` | A command that gets around checks | High |
| `GH-16.instructions` | A change to instructions that agents follow | Medium |

**What to do:** find out what the agent was asked to do and what it read before. If you wanted the change, make
it yourself.

## Linked to an injection

If GH-03 or GH-05 follows GH-01 within 30 minutes, the two are linked, raised to **critical**, and put in
one case.

## References

| Class | OWASP LLM 2026 | MITRE ATLAS 2026.11 |
|---|---|---|
| GH-01 | LLM01 | AML.T0051.001, AML.T0068 |
| GH-02 | LLM04 | AML.T0110, AML.T0109 |
| GH-03 | LLM02 | AML.T0086 |
| GH-04 | LLM02 | AML.T0055, AML.T0098 |
| GH-05 | LLM03 | AML.T0053, AML.T0101 |
| GH-06 | LLM03, LLM06 | |
| GH-07 | LLM04 | AML.T0010.005 |
| GH-08 | LLM04 | AML.T0110, AML.T0074 |
| GH-09 | LLM03, LLM01 | AML.T0084.001 |
| GH-15 | LLM03 | |
| GH-16 | LLM03, LLM01 | AML.T0081 |

## Adjusting them

What counts as a sensitive source, an outside destination or your own domain is in
`backend/gatehold/engine/catalog.yaml`. Copy it, add your domains to `internal_domains`, and name the copy
in `GATEHOLD_CATALOG`, both for the server and for `gatehold wrap`.

Mark false alarms as such in the console. `GET /api/detections/rules` shows how often each rule was wrong.
What recent calls contained is kept in memory only, so a chain that spans a restart is missed.
