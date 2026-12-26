# People and access

## Roles

| Role | May |
|---|---|
| Viewer | See everything except accounts and the audit log |
| Analyst | Also work on detections and cases, and test policies |
| Admin | Also approve and block servers and tools, change policies, manage accounts, and read the audit log |

## Invite someone

Under **Settings**, **People**, enter the email address and choose a role. Gatehold shows a link, and sends no
email itself. Pass the link on in a safe way: whoever has it can set the password. It works once, and for 24
hours.

## Logging in

Everyone logs in with a passkey, or with a password and a second factor. A password alone opens nothing but the
page that adds one:

- **A passkey:** your fingerprint, your face or a security key. It is quicker than a password, and cannot be
  typed into a fake website.
- **An authenticator app:** after the password, Gatehold asks for the six-digit code from the app. Each code
  works once.

With the first of them come ten **recovery codes**. Each works once, instead of the passkey or the app, so keep
them somewhere safe. **Settings**, **Security** makes new ones, which replace the old ones.

After your password, Gatehold asks for what you added: your passkey, the code from your app, or either if you
have both. Without them, use a recovery code.

Passkeys only work at the address in `GATEHOLD_CONSOLE_URL`, and not at a bare IP address. **If that address
changes, every passkey stops working.** Log in with a password and a recovery code, then add passkeys again.

A login ends after 30 minutes without use, and after 12 hours at the latest. Set other limits with
`GATEHOLD_SESSION_IDLE_MINUTES` and `GATEHOLD_SESSION_LONGEST_HOURS`. **Log out everywhere** under **Settings**,
**Security** ends all logins of your account.

## Confirming it is you

Some changes need a passkey or an authenticator code from the last 5 minutes, even when you are logged in, so
that a computer left unlocked is not enough to make them:

- inviting people, changing roles and switching accounts off
- making API tokens, and new recovery codes
- adding, changing and removing exporters
- the AI analyst's key
- making a policy enforced

The console asks when it needs to. API tokens cannot make these changes. `GATEHOLD_STEP_UP_MINUTES` sets how
long a confirmation lasts.

## If someone cannot log in

- **Forgotten password, or lost passkey and phone:** select **Make a new code** for that person. Using it
  removes the old password, passkeys and authenticator app.
- **Too many attempts:** after 5 wrong passwords or codes in a row, the account is locked for a minute, and
  each further wrong one doubles that, up to an hour. **People** shows until when. Passkeys still work. Any
  address that sends 20 wrong ones in 15 minutes must wait as well.
- **The only administrator is locked out:** on the server's own computer, run
  `gatehold admin reset --email you@example.com`. It unlocks the account and prints a new invitation link. With
  Docker: `docker compose exec gatehold gatehold admin reset --email you@example.com`.

To end someone's access, switch the account off. They are logged out at once.

## API tokens

Scripts and the command line use API tokens, which you make under **Settings**, **Security**. Each has a name,
an expiry and what it may do: `read` like a viewer, `write` like an analyst, `admin` like an administrator, but
never more than your own role. The token is shown once, and only its hash is kept. Send it as
`Authorization: Bearer gha_...`, or set it as `GATEHOLD_API_TOKEN` for the [command line](command-line.md).

## Enrolling agents

Agents name themselves, and any agent can claim any name. An **enrollment token** tells Gatehold which agent
it really is. Make one per agent under **Settings**, **Security**, **Agent enrollment**:

- `gatehold wrap` reads it from `GATEHOLD_ENROLLMENT_TOKEN`.
- Agents that use the HTTP proxy send it in the header `X-Gatehold-Enrollment`. Gatehold removes it before the
  request goes on to the MCP server.

The agent then appears under the name of its token, whatever it calls itself, and no other agent can record
events in its name. `GATEHOLD_UNENROLLED_CLIENTS` says what happens to agents without a token: `allow` (the
default) changes nothing, `tag` marks them as not enrolled, and `block` makes the HTTP proxy refuse them.

## The administrator token

Gatehold makes it when it first starts, in `admin.token` in the data directory. Whoever has it can do
everything, so keep it as safe as the server itself. It is for recovery on the server's computer: scripts
elsewhere should use API tokens.

## Audit log

Logins and all changes to accounts, servers, tools, policies, detections and cases are recorded. Each entry
contains the hash of the one before it, and **Verify** finds entries that were changed or removed.

Someone with write access to the database could still rewrite all of it, or cut off the end. To notice that,
send the server's own log to another computer: it has the hash of every entry.
