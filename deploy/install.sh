#!/bin/sh
# Installs Gatehold, or updates it when run again:
#
#   curl -fsSL https://github.com/__REPO__/releases/latest/download/install.sh | sh
#
# It needs Docker. It keeps everything in ~/gatehold (or GATEHOLD_HOME): the compose file, the policies,
# and .env with the secrets it makes. It starts Gatehold, opens the setup page, and installs the
# `gatehold` command that agents run, if uv or pipx is there.
#
# Settings, all optional: GATEHOLD_HOME, GATEHOLD_PORT (7470), GATEHOLD_CONSOLE_PORT (7471),
# GATEHOLD_VERSION (this release), GATEHOLD_NO_OPEN=1 to not open a browser, GATEHOLD_NO_CLI=1 to not
# install the command.
set -eu

VERSION="${GATEHOLD_VERSION:-__VERSION__}"
REPO="__REPO__"
BASE="${GATEHOLD_DOWNLOAD:-https://github.com/$REPO/releases/download/$VERSION}"
DIR="${GATEHOLD_HOME:-$HOME/gatehold}"
PROJECT="${GATEHOLD_PROJECT:-gatehold}"

say() { printf '%s\n' "$*"; }
step() { printf '\n\033[1m%s\033[0m\n' "$*"; }
fail() { printf '\033[31mGatehold was not installed: %s\033[0m\n' "$*" >&2; exit 1; }
secret() { if command -v openssl >/dev/null 2>&1; then openssl rand -hex 32; else od -An -tx1 -N32 /dev/urandom | tr -d ' \n'; fi; }
# Reads NAME from .env, without running the file.
env_get() { sed -n "s/^$1=//p" "$DIR/.env" | tail -n 1; }
env_set() {
  if grep -q "^$1=" "$DIR/.env"; then
    sed "s|^$1=.*|$1=$2|" "$DIR/.env" > "$DIR/.env.new" && mv "$DIR/.env.new" "$DIR/.env"
  else
    printf '%s=%s\n' "$1" "$2" >> "$DIR/.env"
  fi
}
# Docker must not read stdin: with curl | sh, that is the rest of this script.
compose() { docker compose --project-name "$PROJECT" --project-directory "$DIR" "$@" </dev/null; }

# All in a function, so that the shell has read the whole script before it runs any of it.
main() {

step "Checking for Docker"
command -v docker >/dev/null 2>&1 || fail "Docker is not installed. Get it from https://docs.docker.com/get-started/get-docker/ and run this again."
docker compose version >/dev/null 2>&1 || fail "Docker Compose is missing. Update Docker, and run this again."
docker info </dev/null >/dev/null 2>&1 || fail "Docker is not running. Start it, and run this again."
command -v curl >/dev/null 2>&1 || fail "curl is not installed."
say "Docker is ready."

step "Getting Gatehold $VERSION"
umask 077
mkdir -p "$DIR/policies"
chmod 700 "$DIR"
chmod 755 "$DIR/policies"
curl -fsSL "$BASE/compose.yaml" -o "$DIR/compose.yaml.new" || fail "could not download $BASE/compose.yaml"
mv "$DIR/compose.yaml.new" "$DIR/compose.yaml"
chmod 644 "$DIR/compose.yaml"

if [ -f "$DIR/.env" ]; then
  say "Keeping the settings and secrets in $DIR/.env."
else
  {
    say "# Made by install.sh. Keep a copy somewhere safe: without GATEHOLD_ENCRYPTION_KEY, stored"
    say "# credentials and second factors cannot be read."
    say "GATEHOLD_INGEST_TOKEN=$(secret)"
    say "GATEHOLD_ENCRYPTION_KEY=$(secret)"
  } > "$DIR/.env"
  say "Made new secrets in $DIR/.env."
fi
env_set GATEHOLD_VERSION "$VERSION"
[ -n "${GATEHOLD_PORT:-}" ] && env_set GATEHOLD_PORT "$GATEHOLD_PORT"
[ -n "${GATEHOLD_CONSOLE_PORT:-}" ] && env_set GATEHOLD_CONSOLE_PORT "$GATEHOLD_CONSOLE_PORT"
PORT="$(env_get GATEHOLD_PORT)"; PORT="${PORT:-7470}"
CONSOLE_PORT="$(env_get GATEHOLD_CONSOLE_PORT)"; CONSOLE_PORT="${CONSOLE_PORT:-7471}"
CONSOLE="$(env_get GATEHOLD_CONSOLE_URL)"; CONSOLE="${CONSOLE:-http://localhost:$CONSOLE_PORT}"

# Something else on the ports makes Docker fail with a message that is hard to read.
if [ -z "$(compose ps --quiet 2>/dev/null)" ]; then
  for p in "$PORT" "$CONSOLE_PORT"; do
    code=0; curl -s -o /dev/null --max-time 2 "http://127.0.0.1:$p/" || code=$?
    [ "$code" -eq 7 ] || [ "$code" -eq 28 ] || fail "port $p is in use by another program. Stop it, or run the installer with other ports: ... | GATEHOLD_PORT=7570 GATEHOLD_CONSOLE_PORT=7571 sh"
  done
fi

step "Starting Gatehold"
compose pull --quiet --ignore-pull-failures || true
compose up --pull missing --detach --wait --remove-orphans || fail "it did not start. See: docker compose -p $PROJECT logs"
say "Gatehold is running at $CONSOLE"

step "The gatehold command"
if [ "${GATEHOLD_NO_CLI:-}" = 1 ]; then
  say "Skipped."
else
  WHEEL="${GATEHOLD_WHEEL:-$BASE/gatehold-${VERSION#v}-py3-none-any.whl}"
  if command -v uv >/dev/null 2>&1; then
    uv tool install --quiet --force "$WHEEL" && CLI=yes || CLI=no
  elif command -v pipx >/dev/null 2>&1; then
    pipx install --force "$WHEEL" >/dev/null && CLI=yes || CLI=no
  else
    CLI=missing
  fi
  case "$CLI" in
    yes) say "Installed. Agents run it as: gatehold wrap <the command of an MCP server>" ;;
    no) say "It could not be installed from $WHEEL." ;;
    missing) say "Install uv (https://docs.astral.sh/uv/) or pipx, then run this again, so that agents can use it." ;;
  esac
  # So that gatehold wrap on this computer can deliver what it records.
  CONFIG="$HOME/.gatehold/config.toml"
  mkdir -p "$HOME/.gatehold"
  chmod 700 "$HOME/.gatehold"
  if [ -s "$CONFIG" ]; then cp "$CONFIG" "$CONFIG.bak"; say "Saved the old settings as $CONFIG.bak."; fi
  touch "$CONFIG"
  {
    grep -v -e '^ingest_token *=' -e '^server_url *=' "$CONFIG" || true
  } > "$CONFIG.new"
  # Top-level keys have to come before any [table], so put ours first.
  { say "ingest_token = \"$(env_get GATEHOLD_INGEST_TOKEN)\""; say "server_url = \"http://127.0.0.1:$PORT\""; cat "$CONFIG.new"; } > "$CONFIG"
  rm -f "$CONFIG.new"
  say "Connected it to this Gatehold in $CONFIG."
fi

step "Your account"
if LINK="$(compose exec -T gatehold gatehold setup-url 2>&1)"; then
  say "Open this link within 30 minutes to create the first administrator:"
  say ""
  say "  $LINK"
  if [ "${GATEHOLD_NO_OPEN:-}" != 1 ]; then
    if command -v open >/dev/null 2>&1; then open "$LINK" 2>/dev/null || true
    elif command -v xdg-open >/dev/null 2>&1; then xdg-open "$LINK" >/dev/null 2>&1 || true
    fi
  fi
elif printf '%s' "$LINK" | grep -q "already set up"; then
  say "Gatehold is already set up. Log in at $CONSOLE"
else
  say "No setup link yet ($LINK). Get one with: docker compose -p $PROJECT exec gatehold gatehold setup-url"
fi

step "Next"
say "  Put an agent's MCP server behind Gatehold, for example in Claude Code:"
say "    claude mcp add files -- gatehold wrap npx -y @modelcontextprotocol/server-filesystem ~/code"
say ""
say "  Stop, start, or see the log, from any folder:"
say "    docker compose -p $PROJECT stop | start | logs"
say "  A new setup link:   docker compose -p $PROJECT exec gatehold gatehold setup-url"
say "  Update:             run this installer again"
say "  Back up:            keep $DIR/.env, and see https://github.com/$REPO/blob/main/docs/operate.md"
}

main "$@"
