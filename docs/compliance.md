# Simulation and compliance

What Gatehold can show to someone who asks whether your agents are under control: which attacks your
rules stop, what you run, and the evidence for a framework.

## Simulation

A simulation replays known attacks against the policies, profiles and grants in force now, and says
which would be stopped. The attacks are the scenarios that Gatehold's detections are tested with, one or
more for each [detection class](detections.md). The servers in them are made up: nothing reaches a real
server, nothing is recorded as a call or a detection, and no alert is sent.

Without an agent, only policies apply. With one, its profile and grants apply as well, as if it made the
calls. Kill switches, caps and tool approval are left out, so that the result says what your rules do.

- **Coverage** is the share of scenarios in which a call was refused or held for a person.
- **Detected** is the share that raised the detections they should. A scenario of probing
  (`GH-09`) needs earlier refusals, so it is only detected when something was blocked.
- Each **gap** says which call would get through and why, such as a profile in learning mode or no rule
  that refuses that tool.

Run it under **Simulation**, with `gatehold simulate`, or with `POST /api/simulations` and
`{"scenario": "all", "agent": "claude-code"}`. A full run takes about 20 seconds; one runs at a time.
Analysts and administrators can run one; everyone can see the results. Runs are kept, and each is in the
audit log.

## AI-BOM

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

## Reports

A report gathers what Gatehold recorded in a period, from one day to a year, under the headings of a
framework:

| Report | What is in it |
|---|---|
| NIST AI RMF | Evidence for 17 subcategories of Govern, Map, Measure and Manage (AI RMF 1.0) |
| ISO/IEC 42001 | Evidence for 12 controls of Annex A |
| OWASP Top 10 for LLM | For each risk Gatehold covers: the controls in force, detections, and simulated blocks |
| MITRE ATLAS coverage | Each technique: scenarios, how many were detected and blocked in the latest simulation, and detections in the period |
| Agent register | Every agent with its owner, risk, profile mode and reviews |

The evidence is the inventory, the register, profiles, policies, approvals, grants, kill switches,
caps, detections, cases, the latest simulation and the audit log, with whether its chain of hashes is
intact. A report is evidence for an assessment. It does not show that you comply, and says so at the top.

Generate one under **Compliance**, or with `POST /api/reports` and
`{"type": "nist_ai_rmf", "start": "2026-10-01", "end": "2026-12-31"}`. Analysts and administrators can
generate them; everyone can read them. Each is saved as Markdown in `reports/` within the data directory,
readable only by the server, and is in the audit log. Open one to print it or save it as PDF.
