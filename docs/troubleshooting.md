# Troubleshooting

Begin with these two. The first says which part has a problem, and the second says why:

```bash
gatehold status
docker compose logs --tail 50 gatehold
```

## Nothing appears under Live activity

1. **Did the agent use the server?** Connecting is not enough. Ask for something that needs a tool.
2. **Was the agent restarted?** Most read their MCP configuration only when they start.
3. **Does the token match?** With Docker, `GATEHOLD_INGEST_TOKEN` in `.env` has to be the same as
   `ingest_token` in `~/.gatehold/config.toml`. If it was wrong, what happened was saved, and is delivered
   once it is right.
4. **Is the server found?** `gatehold status` shows the address that wrappers use.

## The agent does not find gatehold

Agents that are started from the desktop often do not know your shell's `PATH`. Give the full path, which this
prints:

```bash
which gatehold
```

## A call was blocked that should not be

Open **Live activity**, filter by **Blocked**, and select the call. It names the policy. Change the policy, or
switch it back to only watching, and the change applies within seconds.

If it names no policy, the reason is one of these: the server is blocked under **Inventory**, the message could
not be read reliably, or policies could not be checked.

## Claude Code says that a change was blocked

Look up the reference, such as `CG-7KQ2M9XA`, under **Approvals**. If it waits there, approve it and tell the agent to go
on. If it is under **Blocked code**, you can [let it happen](code-guard.md#let-a-blocked-change-happen).
If the message says that the server cannot be reached, start Gatehold. If it says that the hook program is
missing, install Gatehold again, then run `gatehold install claude-code`. To go on without it, run
`gatehold uninstall claude-code`.

## A scanner of Code Guard finds nothing

Run `gatehold install claude-code` again. It lists the [scanners](code-guard.md#scanners) that it finds, with their versions. A program
that is in the repository itself is not used. They run after the agent's turn and after a commit, and take some seconds. If one
failed, `GET /api/code/repos` says why.

## Policies do not change

If a policy file has a mistake, the last version that worked stays in force, and every page of the console says
so. Policies from files cannot be changed in the console.

## I cannot log in

- **The setup link does not work:** it works once, for 30 minutes. Make a new one with
  `docker compose -p gatehold exec gatehold gatehold setup-url`. Until someone has set Gatehold up, the console answers
  "not set up yet" to everything else.
- **It asks for a code:** enter the six digits from your authenticator app, or one of your recovery codes.
- **Locked out for good:** on the server, `gatehold admin reset --email you@example.com` prints a new link.
- **The passkey does not work:** open the console at exactly the address in `GATEHOLD_CONSOLE_URL`. By default
  that is `http://localhost:7471`, and not `http://127.0.0.1:7471`.
- **Otherwise,** see [People and access](people.md#if-someone-cannot-log-in).

## An exporter does not send

Open **Integrations**. It shows the last problem, and **Send test event** tries again.

| Message | What to do |
|---|---|
| The receiver's certificate is not trusted | Paste the certificate of your authority under **Certificate to trust** |
| The token is not valid | Enter the token again |
| The receiver could not be reached | Check the address and the firewall. What is new waits meanwhile |

If it cannot be saved at all, set `GATEHOLD_ENCRYPTION_KEY` as described under
[Send to other systems](integrations.md).

## A port is already in use

Gatehold needs 7470 and 7471. This shows what has them on macOS and Linux:

```bash
lsof -nP -iTCP:7470 -iTCP:7471 -sTCP:LISTEN
```
