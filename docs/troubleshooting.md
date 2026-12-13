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

## Policies do not change

If a policy file has a mistake, the last version that worked stays in force, and every page of the console says
so. Policies from files cannot be changed in the console.

## I cannot log in

- **The token is refused:** read it again with `docker compose exec gatehold cat /data/admin.token`. If you
  set `GATEHOLD_ADMIN_TOKEN`, that is the token, and there is no such file.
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
