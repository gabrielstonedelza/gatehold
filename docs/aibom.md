# AI-BOM

An inventory of your agents, the MCP servers they use, and their tools, for supply-chain tools.

An AI bill of materials lists what your agents are made of: every agent, every MCP server it used, their
tools, and the versions they are pinned to. It is [CycloneDX 1.6](https://cyclonedx.org/), which tools
for software supply chains read.

| In the AI-BOM | As |
|---|---|
| An agent | An `application` component, with its owner, risk, data categories and profile mode as `gatehold:` properties |
| An MCP server | A service, with its endpoint or command (without secrets) and its pins |
| A tool | A service within its server |
| A pinned package | A `library` component with a package URL, such as `pkg:npm/%40scope/name@1.2.0` |
| Which agent used which server | `dependencies` |

Export it under **Inventory**, **Export AI-BOM**, with `gatehold export aibom`, or with
`GET /api/aibom?format=cyclonedx` or `csv`. It needs an analyst or administrator. The CSV has one row for
each agent, server and tool; cells that a spreadsheet would run as a formula start with `'`.
