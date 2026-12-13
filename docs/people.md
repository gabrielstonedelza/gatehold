# People and access

## Roles

| Role | May |
|---|---|
| Viewer | See everything except accounts and the audit log |
| Analyst | Also work on detections and cases, and test policies |
| Admin | Also approve and block servers and tools, change policies, manage accounts, and read the audit log |

## Invite someone

Under **Settings**, **People**, enter the email address and choose a role. Gatehold shows a link, and sends no
email itself. Pass the link on in a safe way: whoever has it can set the password. It works once, and for 7
days.

## If someone cannot log in

- **Forgotten password, or lost passkey:** select **Make a new code** for that person. Using it removes the
  old password and passkeys.
- **Too many attempts:** after 10 wrong passwords, the account waits 15 minutes. Passkeys still work.
- **The only administrator is locked out:** use the administrator token from the server to make a new code
  through the [API](api.md#people).

To end someone's access, switch the account off. They are logged out at once.

## Passkeys

A passkey is your fingerprint, your face or a security key. It is quicker than a password, and cannot be
typed into a fake website. Add one under **Settings**. Passkeys only work at the address in
`GATEHOLD_CONSOLE_URL`, and not at a bare IP address.

Logins end after 12 hours without use, and after 7 days at the latest.

## The administrator token

Gatehold makes it when it first starts, in `admin.token` in the data directory. Whoever has it can do
everything, so keep it as safe as the server itself.

## Audit log

Logins and all changes to accounts, servers, tools, policies, detections and cases are recorded. Each entry
contains the hash of the one before it, and **Verify** finds entries that were changed or removed.

Someone with write access to the database could still rewrite all of it, or cut off the end. To notice that,
send the server's own log to another computer: it has the hash of every entry.
