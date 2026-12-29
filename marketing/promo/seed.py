"""python seed.py <url> [calm]: a morning of made-up work in several open windows, for the films.

``calm`` sends a few harmless calls at the pace of real ones instead. The token is in GATEHOLD_INGEST_TOKEN.
"""

import os
import sys
import time
from datetime import UTC, datetime, timedelta

import httpx2

from gatehold.events import Decision, Ruling
from tests.demo import Agent, main

URL, TOKEN = sys.argv[1], os.environ["GATEHOLD_INGEST_TOKEN"]
CALM = "calm" in sys.argv
client = httpx2.Client(headers={"Authorization": f"Bearer {TOKEN}"}, trust_env=False)


def send(batch):
    client.post(f"{URL}/api/ingest", content=batch.model_dump_json()).raise_for_status()


def block(name):
    return Ruling(Decision.BLOCK, name)


# The window's folder, the agent in it, its server, and what it asks for.
WORK = [
    ("shop", "claude-code", "files", "read_file", {"path": "src/cart.ts"}, None),
    ("research", "research-agent", "browser", "open_page", {"url": "https://docs.example.com"}, None),
    ("blog", "claude-code", "files", "write_file", {"path": "posts/launch.md"}, None),
    ("reports", "ops-bot", "database", "query", {"sql": "DROP TABLE customers"}, block("read-only-database")),
    ("mobile-app", "cursor", "mail", "send_email", {"to": "ama@example.com"}, None),
    ("billing", "claude-code", "database", "query", {"sql": "SELECT id FROM invoices"}, None),
    ("reports", "ops-bot", "database", "query", {"sql": "SELECT count(*) FROM orders"}, None),
    ("mobile-app", "cursor", "mail", "send_email", {"to": "x@evil.example"}, block("external-email")),
    ("research", "research-agent", "browser", "search", {"text": "rate limits"}, None),
    ("shop", "claude-code", "files", "list_directory", {"path": "src"}, None),
]
if not CALM:
    main(URL, TOKEN)
work = [one for one in WORK if not (CALM and one[-1])]
rounds = 1 if CALM else 3
start = datetime.now(UTC) - timedelta(seconds=0 if CALM else 240)
for n in range(rounds * len(work)):
    folder, name, server, tool, arguments, ruling = work[n % len(work)]
    at = datetime.now(UTC) if CALM else start + timedelta(seconds=7 * n)
    agent = Agent(send, name, server, f"uvx {server}-tools", at)
    agent.conversation.workspace = folder
    agent.conversation.client = f"window {folder}"
    agent.call(tool, "OK", ruling, **arguments)
    if CALM:
        time.sleep(0.7)
