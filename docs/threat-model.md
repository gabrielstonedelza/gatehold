# Threat model

Gatehold sits between AI agents and their tools, sees what passes, and can stop it. That makes it
useful to an attacker as well. This page says what it protects, against whom, how, and where that ends.
Checked against the code of version 0.5.0.

## What is worth protecting

| Asset | Why |
|---|---|
| Recorded messages | They show what agents read and wrote, and can hold private text |
| Policies, profiles, grants and approvals | Whoever changes them decides what agents may do |
| The administrator token, passwords, passkeys and logins | Full or partial control of Gatehold |
| Credentials of exporters, and the key of the AI provider | Access to other systems |
| The audit log | Shows who changed what |
| The agents' own credentials | They pass through on their way to remote servers |
| The tools themselves | If Gatehold fails, agents may stop working |

## Who is trusted

- **The server's computer and its administrator.** Whoever can read and write the data directory, or
  the process's memory, controls Gatehold.
- **People with an account,** within their role.
- **Nobody else.** MCP servers, what tools return, agents, the names they give themselves, and web pages
  open in the same browser are all treated as hostile.

```
 agent ──(1)──▶ proxy or gatehold wrap ──(2)──▶ MCP server
                        │ (3)
 browser ──(4)──▶ console ──▶ API ──▶ database, message files
                              │ (5)
                              └──▶ SIEM, webhook, AI provider
```

## Threats and what is done about them

### 1. A hostile or misled agent

| Threat | Measure | What remains |
|---|---|---|
| Wording a call so that Gatehold and the server read it differently | While anything is enforced, messages with duplicate keys, odd casing or invalid JSON are blocked | Servers that read valid JSON in unusual ways |
| Doing more than its task needs | A [profile](profiles.md) refuses what it does not allow, once it enforces. GH-09 reports an agent that probes for what it may do | Profiles learn first, and only block once someone enforces them |
| Reading a secret with one call and sending it with another | GH-03 reports it. A [policy that looks back](policies.md#stop-a-theft-before-the-last-step) holds the second call, also without the server. If the notes of what was read are changed or unreadable, everything counts as read | Off until you enforce such a policy. It does not know what a script does, nor what goes past Gatehold. Agents on other computers that use remote servers are only reported |
| Going around Gatehold | [Code Guard](code-guard.md), where installed, keeps Claude Code from changing its own settings and hooks, and checks its shell commands, commits and pushes | It knows the usual ways, not all. An agent that runs as you could also change Gatehold's files with a program of its own. Without it, an agent that can edit its own configuration or run commands outside MCP is not contained. Limit it on the computer itself |
| Writing bad code: backdoors, packages that do not exist, secrets sent elsewhere | [Code Guard](code-guard.md) reads each change with fixed rules, looks up packages, and compares the change with the task | The rules found 70% of attacks they had not seen. They do not replace a review |
| Writing code that tells the [AI reviewer](code-guard.md#ai-reviewer) to approve | Code is passed to it as data between random marks, its answer has a fixed form, and every claim must name changed lines. It can only raise concerns. A rule also looks for such text | A fooled reviewer stays silent, and then only the rules and scanners are left |
| Telling package registries something | Names that look like secrets are not looked up, and private names can be listed | An agent that can run commands can contact registries itself |
| Pretending to be another agent | Names are shown as given, and the documentation warns | Policies by agent name do not contain a hostile agent |
| Flooding | Sizes, conversations and queues are limited. [Usage caps](kill-switches.md#usage-caps) can refuse an agent that does too much | Enough traffic still slows the server down |
| Wearing down the people who approve | Calls wait for a person only where a rule says so, the request shows the arguments and the reason, and nobody deciding in time is a denial | A person who approves without reading lets the call through. **Approve for 1 hour** grants the tool for an hour |
| Getting access that lasts | [Grants](grants.md) last at most 7 days, need a reason and an analyst, are in the audit log, and only get past the profile: policies, caps and kill switches still apply | An analyst can grant again |

### 2. A hostile MCP server or tool result

| Threat | Measure | What remains |
|---|---|---|
| Instructions to the agent in a result | GH-01 reports them, and [quarantine](quarantine.md) marks, strips or blocks them when they are certain. GH-03 and GH-05 report the actions that follow | **Most newly worded texts are missed,** and quarantine is off after an upgrade |
| Changing a tool after approval | Every version is kept. GH-02 reports a change, and with [tool approval](tool-approval.md) enforced a changed tool waits for an administrator | The first version has to be read by a person. Tool approval only watches after an upgrade |
| Changing the server itself | [Pins](pins.md) record its package, program or certificate, and GH-07 reports a change. An enforced pin stops it from starting | Pins are not enforced until an administrator does so |
| Attacking whoever reads the records | Recorded text is only shown as text, invisible characters are made visible, a strict content security policy applies, and line breaks and separators are escaped in exports | |
| Expensive patterns | Policies use RE2, which takes linear time. The amount of text examined is limited | Text beyond the limit is not examined, and the call is tagged `scan:partial` |

### 3. Theft of what is stored

| Threat | Measure | What remains |
|---|---|---|
| Secrets in records | Removed in memory, before anything is written or sent | Recognition needs a known format or a telling name. Other secrets are stored |
| Reading the files | The data directory and tokens are readable by their owner only | Messages are not encrypted on disk. Use disk encryption |
| Stored credentials | Encrypted with AES-GCM, with a key from the environment or the system's keyring. Never shown again | Whoever has both the database and the key can read them |
| Reports and simulations | Reports are files readable only by the server's user. A [simulation](simulation.md) runs in memory against made-up servers, and records no calls and sends no alerts | Reports contain names of agents, servers and tools |
| Changing the audit log | Each entry holds the hash of the one before it. Every hash also goes to the server's log | Someone who can write to the database can rebuild the chain. Keep the server's log elsewhere |

### 4. The network and the browser

| Threat | Measure | What remains |
|---|---|---|
| Reaching the server from elsewhere | It listens on `127.0.0.1`. On any other address it uses TLS, with a certificate that it makes for itself if it has none | `GATEHOLD_ALLOW_INSECURE_BIND` switches that off |
| Using the MCP address `/mcp/NAME` | Websites are refused by their `Origin`. The remote server still asks for the agent's credentials | **The address has no login of its own.** Anyone who can reach it can use a remote server that asks for no credentials, and can add made-up activity. Let only your agents reach it |
| Guessing passwords | Argon2id, a second factor for every password, locks that double after 5 wrong tries, and 20 tries per 15 minutes from one address. All in the audit log | Anyone can lock an account whose address they know. Passkeys still work then |
| A computer left unlocked | Logins end after 30 minutes without use. Changes to people, tokens, exporters, the AI key and enforced policies need a passkey or code from the last 5 minutes | Whoever sits there can still read for a while |
| An agent approving its own calls through the [notification](approvals.md#notifications-on-your-computer) on the computer | It can only reject. Approving opens the console, where a person has to be logged in | An agent can reject a request that waits. The audit log says that it came from a notification |
| An agent claiming to be another | Optional enrollment tokens decide an agent's name, and the HTTP proxy can refuse agents without one | Off by default |
| Other websites acting for someone who is logged in | `SameSite=Strict` cookies, a required header, and checked `Host` and `Origin`. Websites cannot send the header, so this stands in for CSRF tokens, as OWASP accepts | |
| Clickjacking and injected scripts | No framing, and scripts only with a nonce | |
| Doing more than one's role allows | Checked on the server for every request, and tested for every address and role | |

### 5. What leaves Gatehold

| Threat | Measure | What remains |
|---|---|---|
| Telemetry | There is none | |
| The record going to another computer | Refused unless `GATEHOLD_LOCAL_ONLY` is switched off, which the console cannot do. Checked when something is set up and again before it is sent | Remote MCP servers get the calls that agents make to them |
| Sending credentials elsewhere | Changing the destination of an exporter, or weakening its protection, requires entering them again | With the lock off, an administrator can send data wherever the server can reach |
| Forged webhooks | A signature with a time, if you set a secret | The receiver has to check it |
| Private text sent to an AI provider | Off without a key. The whole request is shown first, content is left out unless allowed, and sending is recorded | What you send is subject to the provider's terms |
| Recorded text that misleads the model | It is marked as evidence, and answers decide nothing. Claims without evidence are left out. Questions become a search from a fixed list of fields. A [drafted profile](ai-profiles.md) is checked against what a profile can hold, and never applied by itself | A summary or a draft can be wrong, also on purpose: a person decides |

### 6. Gatehold failing

| Threat | Measure | What remains |
|---|---|---|
| Policies cannot be checked | Calls are refused if any policy was enforced, and go through otherwise. `GATEHOLD_POLICY_ON_FAILURE` changes that. Wrappers keep the last policies on disk | A wrapper that never reached the server has no policies |
| The server is down | Wrappers keep working, and deliver later what they saved | Remote servers cannot be reached through it |
| Losing exports | They wait in a queue that survives restarts, and the console counts what was given up | Syslog gives no receipts |

### 7. The software itself

| Threat | Measure | What remains |
|---|---|---|
| A compromised dependency | Exact versions with hashes are locked for Python and JavaScript. Base images and build steps are pinned by hash, and CI looks for known vulnerabilities | A compromised version can be locked too |
| A tampered release | Images are signed and come with their contents and origin. See [Check a release](releases.md) | You have to check the signature |
| A container that is taken over | It runs without root, with a read-only file system and no capabilities | The data volume is writable |

### 8. Code that agents write

[Code Guard](code-guard.md) sees code at four points: Claude Code before a change, git hooks at a commit and push,
the MCP proxy for files written through MCP servers, and the [pull request check](code-guard.md#pull-requests).

| What it cannot see | Why | What covers it |
|---|---|---|
| Agents without hooks, such as Cursor or Copilot, as they edit | Only Claude Code asks before each change | The git hooks when they commit, and the pull request check when they push from elsewhere |
| Commits made without the hooks: in another clone, a container, or with hooks removed | Hooks are on one computer, and can be skipped | The pull request check, which runs on GitHub and reads the whole diff. Make it a required check, and protect the branches |
| Code that is pushed straight to a branch | No pull request, no check | Branch protection on your git server |
| Code that is made at runtime: downloaded, generated or decoded when it runs | The diff only has what makes it, not what it makes | `GH-14` finds code that is decoded or downloaded and run. What it then does is the business of [policies](policies.md) and the computer it runs on |
| A change spread over many harmless steps | Each change is read alone, with its session | Correlation with what the agent read, `GH-17`, and a person's review of the pull request |
| What a fooled agent does outside the repository | Files elsewhere are only protected by the rules for commands | Limits on the computer itself, and [profiles](profiles.md) for MCP |

The rules know Python, JavaScript and TypeScript best, then Go, Java, C#, shell, Terraform, workflows, Dockerfiles and
the files that list packages. In other languages, they only see what does not depend on the language, such as
credentials, invisible characters, addresses and guardrail files.

## Running it safely

1. Keep both ports on loopback, or let only your agents and people reach them.
2. For a team, use a certificate that your computers trust. See [For a team](team.md).
3. Log in with passkeys. Keep the administrator token and your recovery codes for emergencies.
4. Set `GATEHOLD_ENCRYPTION_KEY` to a random value, and keep a copy apart from backups of the data.
5. Encrypt the disk, and choose how long messages are kept with `GATEHOLD_RETENTION_DAYS`.
6. Send the server's log to another computer.
7. Block dangerous actions and destinations with policies, and give each agent a profile that allows
   only what it needs. Do not count on GH-01 to notice every injected text.
8. Enforce tool approval and pins once your servers are known, and run a [simulation](simulation.md)
   after you change rules.
