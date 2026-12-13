# For a team

Run Gatehold on a server, and let only your agents and people reach it. The MCP addresses have no login
of their own: see the [threat model](threat-model.md#4-the-network-and-the-browser).

## Behind a reverse proxy

This is the simplest way. Let a proxy such as Caddy or nginx handle TLS, on the same computer as Docker.
Send `/mcp/` to port 7470, and everything else to port 7471. With Caddy:

```
gatehold.example.com {
    reverse_proxy /mcp/* 127.0.0.1:7470
    reverse_proxy /api/ingest 127.0.0.1:7470
    reverse_proxy /api/policies/snapshot 127.0.0.1:7470
    reverse_proxy 127.0.0.1:7471
}
```

Then set these in `.env`, and start again:

```bash
GATEHOLD_CONSOLE_URL=https://gatehold.example.com
GATEHOLD_ALLOWED_HOSTS=["localhost", "127.0.0.1", "gatehold", "gatehold.example.com"]
```

## With its own certificate

Without Docker, the server can handle TLS itself:

```toml
host = "0.0.0.0"
allowed_hosts = ["gatehold.example.com"]
tls_cert = "/etc/gatehold/server.crt"
tls_key = "/etc/gatehold/server.key"
```

**If you leave out the certificate,** Gatehold makes one, warns about it in its log, and stores it as
`tls/server.crt` in the data directory. Connections are then encrypted, but nothing trusts the
certificate by itself. Copy `server.crt`, and not the key, to each computer that runs `gatehold wrap`,
compare its fingerprint with the one in the log, and name it there in `GATEHOLD_SERVER_CERTIFICATE`.
Gatehold replaces the certificate when fewer than 30 days remain, or when `allowed_hosts` changes, so
this has to be repeated about once a year.

## On each computer

```toml
server_url = "https://gatehold.example.com"
ingest_token = "the same as on the server"
```
