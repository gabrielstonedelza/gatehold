# Before you deploy

A checklist for running Gatehold for real, on a server that your agents and people reach over the
network. Each step links to the page that explains it.

## The server

- [ ] **TLS in front.** Put Caddy or nginx before it, or give the server its own certificate. See
      [For a team](team.md). The MCP addresses have no login of their own, so let only your agents and
      people reach the server: see the [threat model](threat-model.md#4-the-network-and-the-browser).
- [ ] **`GATEHOLD_CONSOLE_URL`** is the `https` address people open. Cookies are then only sent encrypted.
- [ ] **`GATEHOLD_ALLOWED_HOSTS`** names that host, or the API refuses requests for it.
- [ ] **`GATEHOLD_ENCRYPTION_KEY`** is set, at least 32 characters, and kept somewhere safe outside the
      server. Without it, stored credentials can't be read, and passkeys and authenticator apps can't be set up.
- [ ] **`GATEHOLD_LOCAL_ONLY`** stays `true` unless you have decided to send the record elsewhere. See
      [Privacy](privacy.md#the-lock).
- [ ] **`GATEHOLD_POLICY_ON_FAILURE`**: choose `closed` if a call must never pass unchecked.
- [ ] **`GATEHOLD_RETENTION_DAYS`** matches how long you must keep the record.

## People

- [ ] Open the setup link from the log (or `gatehold setup-url`) yourself, before anyone else can.
- [ ] Every administrator sets up a passkey or an authenticator app. Keep the recovery codes offline.
      Changes such as the kill switch ask to confirm again.
- [ ] Invite the others with the role they need, not more. See [People](people.md).

## Agents

- [ ] On each computer, `gatehold wrap` points at the server, with the ingest token. See
      [For a team](team.md#on-each-computer) and [Connect an agent](connect.md).
- [ ] Enroll each agent, then set `GATEHOLD_UNENROLLED_CLIENTS` to `tag` or `block`. See
      [Enrolling agents](people.md#enrolling-agents).
- [ ] Let profiles learn for a week, then enforce them. See [Your first week](first-week.md).
- [ ] Run a [simulation](simulation.md) and close the gaps it finds.

## Keep it running

- [ ] Back up the data directory, and test a restore. See [Run and maintain](operate.md#back-up).
- [ ] Send detections where someone sees them at night. See [Send to other systems](integrations.md).
- [ ] Check each release's signature before you update. See [Check a release](releases.md).

## What was checked for 0.3.0

On a fresh install with `docker compose`:

- The images build, the API reports healthy, and the console serves its login page.
- The setup link appears in the log, and `gatehold setup-url` prints it again.
- The containers run as an unprivileged user, on a read-only filesystem, and only that user can read the data.
- The console sends a strict Content Security Policy, and refuses to be framed.
- A password alone does not log in once a second factor is set up. A wrong or missing code is refused.
- Detections are raised for test traffic, are still there after a restart, and a copy of the data
  directory taken while stopped restores.
