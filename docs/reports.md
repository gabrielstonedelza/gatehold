# Compliance reports

Evidence for an assessment against NIST AI RMF, ISO/IEC 42001, the OWASP Top 10 for LLM applications and MITRE ATLAS.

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
