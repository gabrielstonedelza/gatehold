# Get started

From nothing to a first detection in about ten minutes, and to an agent that may only do what it needs in
five more. You need
[Docker](https://docs.docker.com/get-started/get-docker/), [uv](https://docs.astral.sh/uv/getting-started/installation/),
Node.js for the example server, and an agent such as Claude Code or Cursor.

## 1. Install

One command. It needs [Docker](https://docs.docker.com/get-started/get-docker/), and
[uv](https://docs.astral.sh/uv/getting-started/installation/) or pipx for the `gatehold` command:

```bash
curl -fsSL https://github.com/OWNER/gatehold/releases/latest/download/install.sh | sh
```

Replace `OWNER` with the owner of the repository on GitHub. The installer:

- keeps everything in `~/gatehold`: the compose file, a folder for policies, and `.env` with secrets it makes.
  Keep a copy of `.env`: without its encryption key, stored credentials and second factors can't be read;
- downloads the signed images, starts Gatehold, and waits until it is healthy;
- installs the `gatehold` command that agents run, and connects it to this Gatehold;
- opens the setup page.

To read it first, download it, read it, then run `sh install.sh`. If ports 7470 and 7471 are taken, put
`GATEHOLD_PORT=7570 GATEHOLD_CONSOLE_PORT=7571` before `sh`.

## 2. Create your account

The setup page opens by itself, and the installer prints its link too. Open it within 30 minutes. It works
once. For a new one:

```bash
docker compose -p gatehold exec gatehold gatehold setup-url
```

You add a passkey or an authenticator app, and keep the recovery codes that it shows. Then you choose
whether Gatehold only watches or also blocks, and see how to connect an agent. After that, the overview
shows how to make the first call, until there is one.

## 3. Day to day

From any folder:

```bash
docker compose -p gatehold stop
```

`start`, `logs` and `ps` work the same way. To update, run the installer again: it keeps your settings
and data.

To run from the source instead, clone the repository and see [Run from the source](#run-from-the-source).

## 4. Put a server behind it

For Claude Code, with a server for files:

```bash
claude mcp add files -- gatehold wrap npx -y @modelcontextprotocol/server-filesystem "$PWD"
```

Other agents are in [Connect agents](connect.md).

## 5. See the first detection

Start your agent and ask it to list the files in the folder. The call appears on the overview and under **Live activity**,
and **Detections** shows GH-07: nobody has approved this server yet. Review its tools under
**Inventory**, and approve it.

Nothing is blocked until you say so.

## 6. Let the agent do only what it needs

Every agent starts with a [profile](profiles.md) that only learns: it records what the agent does and
blocks nothing.

1. Open **Agents**, and select your agent.
2. Under **Suggested from learning**, select **Accept** for each tool that it used, such as
   `list_directory`.
3. Select **Switch to enforce**. Gatehold shows what these rules would have done to the agent's calls so
   far. If nothing in the list should have been refused, select **Enforce**, and confirm with your passkey
   or code if asked.
4. Ask your agent to read a file. The call is refused, because the profile allows only what it did
   before, and the refusal is under **Live activity**.

To allow more, add a rule on the same page, or go back to monitor. [Your first week](first-week.md)
leads from here to a first policy that blocks for every agent.

## Run from the source

In the folder with Gatehold:

```bash
echo "GATEHOLD_INGEST_TOKEN=$(openssl rand -hex 32)" >> .env
echo "GATEHOLD_ENCRYPTION_KEY=$(openssl rand -hex 32)" >> .env
docker compose up --build --detach --wait
docker compose logs gatehold | grep setup_needed
uv tool install ./backend
mkdir -p ~/.gatehold && chmod 700 ~/.gatehold
(umask 077; grep GATEHOLD_INGEST_TOKEN .env | sed 's/.*=\(.*\)/ingest_token = "\1"/' >> ~/.gatehold/config.toml)
gatehold status
```
