"""python seed.py <url>: a morning of made-up work by four agents, for the films. The token is in GATEHOLD_INGEST_TOKEN."""

import os
import sys
from datetime import UTC, datetime, timedelta

import httpx2

from gatehold.events import Decision, Ruling
from tests.demo import Agent, main

URL, TOKEN = sys.argv[1], os.environ["GATEHOLD_INGEST_TOKEN"]
client = httpx2.Client(headers={"Authorization": f"Bearer {TOKEN}"}, trust_env=False)


def send(batch):
    client.post(f"{URL}/api/ingest", content=batch.model_dump_json()).raise_for_status()


def block(name):
    return Ruling(Decision.BLOCK, name)


main(URL, TOKEN)
WORK = [
    ("claude-code", "files", "read_file", {"path": "src/cart.ts"}, None),
    ("research-agent", "browser", "open_page", {"url": "https://docs.example.com"}, None),
    ("cursor", "files", "write_file", {"path": "README.md"}, None),
    ("ops-bot", "database", "query", {"sql": "DROP TABLE customers"}, block("read-only-database")),
    ("cursor", "mail", "send_email", {"to": "ama@example.com"}, None),
    ("claude-code", "files", "write_file", {"path": "src/cart.ts"}, None),
    ("ops-bot", "database", "query", {"sql": "SELECT count(*) FROM orders"}, None),
    ("cursor", "mail", "send_email", {"to": "x@evil.example"}, block("external-email")),
    ("research-agent", "browser", "search", {"text": "rate limits"}, None),
    ("claude-code", "files", "list_directory", {"path": "src"}, None),
]
start = datetime.now(UTC) - timedelta(minutes=4)
for n in range(3 * len(WORK)):
    name, server, tool, arguments, ruling = WORK[n % len(WORK)]
    agent = Agent(send, name, server, f"uvx {server}-tools", start + timedelta(seconds=7 * n))
    agent.call(tool, "OK", ruling, **arguments)
