# Privacy

**Does Gatehold collect any data about you? No.** There is no telemetry, no account with us and no
service behind it. What Gatehold records stays on the computer that it runs on. Nobody else gets it,
and that includes the makers of Gatehold. With Code Guard, npm, PyPI and osv.dev learn the names of packages that
your agents add, unless you turn that off.

**Privacy** in the console shows the settings that are really in force: what is kept, where, and every
way out that somebody set up.

![The Privacy page: the record stays on this computer](images/privacy.png)

## The lock

`GATEHOLD_LOCAL_ONLY` is on unless you change it. Gatehold then refuses to send what it recorded to
another computer, even if an administrator sets that up in the console:

| Way | With the lock | Without it |
|---|---|---|
| Exporters to a file, or to a program on this computer | Work | Work |
| Exporters to another computer | Refused | Work, once added |
| AI analyst | Off, unless `GATEHOLD_ANALYST_URL` points to a gateway on this computer | Works, once a key is added |
| [AI reviewer of code](code-guard.md#ai-reviewer) | Off in the same way | Off, until an administrator switches it on. Then it sends what agents change in code by itself, without the secrets that Gatehold recognizes |
| [Code Guard](code-guard.md#packages) asks npm, PyPI and osv.dev about new packages | Works, until an administrator turns it off under **Privacy**. Sends the name and version of a package, and nothing that was recorded | Works the same |

"This computer" means `localhost`, `127.0.0.1`, `::1`, and `host.docker.internal`, which is how a
container reaches the computer that it runs on. Other names are refused, also if they lead back here.

To take the lock off, write this into `.env` next to `compose.yaml`, then run
`docker compose up --detach`:

```bash
GATEHOLD_LOCAL_ONLY=false
```

Nobody can take it off from the console.

## What is kept

| What | How long |
|---|---|
| Calls and answers of your agents, without the secrets that Gatehold recognizes | 30 days. Change it with `GATEHOLD_RETENTION_DAYS` |
| With [Code Guard](code-guard.md): the lines that agents and commits change, and what you ask Claude Code, without the secrets that Gatehold recognizes. Never whole files, and a keyed fingerprint of each change, so that an approval is for exactly that one | 30 days, like calls. That there was a change, and by whom, until you delete the data |
| [Project checks](code-guard.md#check-a-whole-project): names of files, lines and what was found. Never the code, which stays on the computer where `gatehold scan` runs | 30 days, like calls |
| Names of agents, servers and tools, the name or network address of the computer that an agent runs on, and the name of the folder it works in | Until you delete the data |
| [Reports](reports.md): numbers and names, without the content of calls | Until you delete the data |
| Detections, with the text that gave rise to them, cases and notes | Until you delete the data |
| Accounts: email address, role, a password hash, the public part of passkeys, the encrypted key of an authenticator app, and hashes of recovery codes and API tokens | Until you delete the data |
| The audit log: who logged in and what they changed | Until you delete the data |

Your browser keeps a login cookie, and display settings such as the width of the menu.

All of it is in the data directory: the volume `data` with Docker, or `~/.gatehold/data`. Gatehold does
not encrypt the messages there, so switch on the disk encryption of your computer.
[Run and maintain](operate.md#remove) says how to delete everything.

## What Gatehold never does

- Report how it is used, or that it is used
- Look for updates, or send crash reports
- Load fonts, scripts or pictures from the web. The browser is told to refuse them

To install it, Docker or uv download the software and its parts. After that, Gatehold needs no internet
connection of its own, except to look up packages if you use Code Guard.

## What it cannot promise

- **Agents send data themselves.** Claude Code, Cursor and others send what they read to the company that
  runs their model. That happens with and without Gatehold. Read the terms of that company.
- **Remote MCP servers get the calls made to them.** The lock does not change that, because it would stop
  your agents from working. Gatehold shows those calls, and a [policy](policies.md) can block them.
- **Not every secret is recognized.** Known formats and telling names are. Others are stored.
- **A team shares one server.** If agents on other computers report to it, their calls are kept there.
  Tell your colleagues. See [For a team](team.md).

## If you offer it to others

Whoever runs Gatehold has the data, and decides about it. As long as people run it on their own
computers, you receive none of it. Their records can still contain personal data, so rules such as the
GDPR can apply to *them*. This is not legal advice.
