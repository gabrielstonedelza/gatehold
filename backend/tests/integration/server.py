"""A small MCP server for the tests: ``python server.py`` (stdio) or ``server.py <port>``."""

import sys

from mcp.server import MCPServer

server = MCPServer("test-server")


@server.tool()
def echo(text: str) -> str:
    """Return the text."""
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
