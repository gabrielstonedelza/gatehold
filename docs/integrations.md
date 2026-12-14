# Send to other systems

On **Integrations** in the console, an administrator adds exporters. New detections and cases, and
messages if you want them, are then sent as they happen:

| Type | Sends |
| --- | --- |
| Webhook | `POST` with JSON: `{"source": "gatehold", "version": ..., "items": [...]}` |
| Splunk | To an HTTP Event Collector, with source types such as `gatehold:detection` |
| Syslog (CEF) | RFC 5424 over TLS, TCP or UDP, one entry per line |
| JSON Lines file | To `exports` in the data directory, rotated at 100 MB, with five older files |

**The server is locked to this computer at first,** and refuses exporters to another one. A file, or a
program on the same computer, works at once. For anything else, set `GATEHOLD_LOCAL_ONLY=false` and start
the server again. [Privacy](privacy.md#the-lock) explains it.

**Send test event** shows whether it works. If a receiver is down, what is new waits and is sent
later, also after a restart. At most 20,000 entries wait, and the console shows how many were given up
beyond that. An entry can arrive twice, then with the same `id`. Syslog gives no receipts, so there a
lost entry goes unnoticed.

Connections must be encrypted unless the receiver is on the same computer or you switch that off for
one exporter; syslog over TCP and UDP never is. With a signing secret, a webhook has the header
`X-Gatehold-Signature: t=TIME,v1=MAC`, where `MAC` is the HMAC-SHA256 of `TIME`, a dot and the body.

Credentials are encrypted with `GATEHOLD_ENCRYPTION_KEY`, at least 32 random characters, or else with a
key that Gatehold puts in the keyring of your system. Docker has no keyring, so set the variable there
before you add an exporter, for example in `.env`:

```bash
echo "GATEHOLD_ENCRYPTION_KEY=$(openssl rand -hex 32)" >> .env
```

Keep a copy of it. Without it you have to enter all credentials again.

To export once what is stored:

```bash
gatehold export detections --days 7 --format jsonl --output detections.jsonl
```
