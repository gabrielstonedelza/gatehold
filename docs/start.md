# Get started

From nothing to a first detection in about ten minutes, and to an agent that may only do what it needs in
five more. You need
[Docker](https://docs.docker.com/get-started/get-docker/), [uv](https://docs.astral.sh/uv/getting-started/installation/),
Node.js for the example server, and an agent such as Claude Code or Cursor.

## 1. Start Gatehold

In the folder with Gatehold:

```bash
echo "GATEHOLD_INGEST_TOKEN=$(openssl rand -hex 32)" >> .env
echo "GATEHOLD_ENCRYPTION_KEY=$(openssl rand -hex 32)" >> .env
docker compose up --build --detach --wait
```

The first line makes a token with which `gatehold wrap` delivers what it records. The second protects
credentials that you store later. Keep `.env` private.

## 2. Create your account

When it starts, Gatehold prints a setup link in its log. Find it with:

```bash
docker compose logs gatehold | grep setup_needed
```

Open the link within 30 minutes and follow the steps. It works once. For a new one, run
`docker compose exec gatehold gatehold setup-url`. You add a passkey or an authenticator app, and keep the
recovery codes that it shows.

## 3. Install the command

`gatehold wrap` runs next to your agent, so it is installed on your computer and not in Docker:

```bash
uv tool install ./backend
```

Give it the same token:

```bash
mkdir -p ~/.gatehold && chmod 700 ~/.gatehold
(umask 077; grep GATEHOLD_INGEST_TOKEN .env | sed 's/.*=\(.*\)/ingest_token = "\1"/' >> ~/.gatehold/config.toml)
gatehold status
```

## 4. Put a server behind it

For Claude Code, with a server for files:

```bash
claude mcp add files -- gatehold wrap npx -y @modelcontextprotocol/server-filesystem "$PWD"
```

Other agents are in [Connect agents](connect.md).

## 5. See the first detection

Start your agent and ask it to list the files in the folder. The call appears under **Live activity**,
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
