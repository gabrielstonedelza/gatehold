"""A small MCP server for the tests: ``python server.py`` (stdio) or ``server.py <port>``."""

import os
import sys

from mcp.server import MCPServer

server = MCPServer("test-server")


# Lets a test change the description between runs.
@server.tool(description=os.environ.get("ECHO_DESCRIPTION", "Return the text."))
def echo(text: str) -> str:
    return text


@server.tool()
def fail() -> str:
    """Always raise an error."""
    raise ValueError("deliberate")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        server.run("streamable-http", port=int(sys.argv[1]))
    else:
        server.run("stdio")
