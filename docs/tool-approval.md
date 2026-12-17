# Tool approval

New tools, and new versions of tools, wait for an administrator before agents may use them.

Every new tool, and every new version of a tool, waits for an administrator. Approve or reject it under
**Inventory**, **Tools**, or with `POST /api/tools/{id}/approve` and `POST /api/tools/{id}/reject`.

`GET /api/access` and `PUT /api/access` set what waiting means:

| `tool_approval_mode` | Calls to a tool that waits, or was rejected |
|---|---|
| `off` | Allowed |
| `monitor` | Allowed with an alert. The default after an upgrade |
| `enforce` | Refused. The agent is not even told about the tool when it asks for the list |

The mode you chose when you set Gatehold up is the mode of tool approval. Enforcing it asks you to confirm
who you are again.
