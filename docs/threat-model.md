# Threat model

Gatehold sits between AI agents and their tools, sees what passes, and can stop it. That makes it
useful to an attacker as well. This page says what it protects, against whom, how, and where that ends.
Checked against the code of version 0.1.0.

## What is worth protecting

| Asset | Why |
|---|---|
| Recorded messages | They show what agents read and wrote, and can hold private text |
| Policies and approvals | Whoever changes them decides what agents may do |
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
| Going around Gatehold | None is possible from here | An agent that can edit its own configuration or run commands outside MCP is not contained. Limit it on the computer itself |
| Pretending to be another agent | Names are shown as given, and the documentation warns | Policies by agent name do not contain a hostile agent |
| Flooding | Sizes, conversations and queues are limited | Enough traffic still slows the server down |

### 2. A hostile MCP server or tool result

| Threat | Measure | What remains |
|---|---|---|
| Instructions to the agent in a result | GH-01 reports them. GH-03 and GH-05 report the actions that follow | **Most newly worded texts are missed.** Results are reported, not blocked |
| Changing a tool after approval | Every version is kept. GH-02 reports a change, and a policy can block changed tools | The first version has to be read by a person |
| Attacking whoever reads the records | Recorded text is only shown as text, invisible characters are made visible, a strict content security policy applies, and line breaks and separators are escaped in exports | |
| Expensive patterns | Policies use RE2, which takes linear time. The amount of text examined is limited | Text beyond the limit is not examined, and the call is tagged `scan:partial` |

### 3. Theft of what is stored

| Threat | Measure | What remains |
|---|---|---|
| Secrets in records | Removed in memory, before anything is written or sent | Recognition needs a known format or a telling name. Other secrets are stored |
| Reading the files | The data directory and tokens are readable by their owner only | Messages are not encrypted on disk. Use disk encryption |
| Stored credentials | Encrypted with AES-GCM, with a key from the environment or the system's keyring. Never shown again | Whoever has both the database and the key can read them |
| Changing the audit log | Each entry holds the hash of the one before it. Every hash also goes to the server's log | Someone who can write to the database can rebuild the chain. Keep the server's log elsewhere |

### 4. The network and the browser

| Threat | Measure | What remains |
|---|---|---|
| Reaching the server from elsewhere | It listens on `127.0.0.1`. On any other address it uses TLS, with a certificate that it makes for itself if it has none | `GATEHOLD_ALLOW_INSECURE_BIND` switches that off |
| Using the MCP address `/mcp/NAME` | Websites are refused by their `Origin`. The remote server still asks for the agent's credentials | **The address has no login of its own.** Anyone who can reach it can use a remote server that asks for no credentials, and can add made-up activity. Let only your agents reach it |
| Guessing passwords | Argon2id, a second factor for every password, locks that double after 5 wrong tries, and 20 tries per 15 minutes from one address. All in the audit log | Anyone can lock an account whose address they know. Passkeys still work then |
| A computer left unlocked | Logins end after 30 minutes without use. Changes to people, tokens, exporters, the AI key and enforced policies need a passkey or code from the last 5 minutes | Whoever sits there can still read for a while |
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
| Recorded text that misleads the model | It is marked as evidence, and answers decide nothing. Questions become a search from a fixed list of fields | A summary can be wrong |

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

## Running it safely

1. Keep both ports on loopback, or let only your agents and people reach them.
2. For a team, use a certificate that your computers trust. See [For a team](team.md).
3. Log in with passkeys. Keep the administrator token and your recovery codes for emergencies.
4. Set `GATEHOLD_ENCRYPTION_KEY` to a random value, and keep a copy apart from backups of the data.
5. Encrypt the disk, and choose how long messages are kept with `GATEHOLD_RETENTION_DAYS`.
6. Send the server's log to another computer.
7. Block dangerous actions and destinations with policies. Do not count on GH-01 to notice every
   injected text.
