# Reports

What your agents did, every day by itself, and evidence for an assessment.

## The daily report

Every day at 18:00, Gatehold files a report on what your agents did:

- how many calls each agent made, in which folder, with which servers and tools;
- each kind of call that was blocked, how often, and what stopped it: a policy by name, the agent's profile, a usage cap,
  a person who did not approve, or a kill switch;
- new detections, and how many serious ones are open;
- changes to code, and kill switches.

It says what was called, not with which arguments. Each report begins where the last one ended, so what happens in the
evening is in the next one. If the server was off at that time, the report is made when it starts again, for up to seven days.

The newest one is on the **Overview**, and all of them are under **Reports**. There, an administrator sets the time and time zone,
or switches it off. For a report up to now, choose **What agents did**, **Today** and **Generate**.

**A bell with a number** in the menu, on the **Overview** and under **Reports** says how many daily reports you have not read. Open the
newest one, and it goes back to 0: older ones then count as read too. Each person has their own count.

## Compliance reports

Evidence for an assessment against NIST AI RMF, ISO/IEC 42001, the OWASP Top 10 for LLM applications and MITRE ATLAS.

A report gathers what Gatehold recorded in a period, from one day to a year, under the headings of a
framework:

| Report | What is in it |
|---|---|
| NIST AI RMF | Evidence for 17 subcategories of Govern, Map, Measure and Manage (AI RMF 1.0) |
| ISO/IEC 42001 | Evidence for 12 controls of Annex A |
| OWASP Top 10 for LLM | For each risk Gatehold covers: the controls in force, detections, and simulated blocks |
| MITRE ATLAS coverage | Each technique: scenarios, how many were detected and blocked in the latest simulation, and detections in the period |
| What agents did | The same as the daily report, for the days you choose |
| Agent register | Every agent with its owner, risk, profile mode and reviews |

The evidence is the inventory, the register, profiles, policies, approvals, grants, kill switches,
caps, detections, cases, the latest simulation and the audit log, with whether its chain of hashes is
intact. A report is evidence for an assessment. It does not show that you comply, and says so at the top.

Generate one under **Reports**, or with `POST /api/reports` and
`{"type": "nist_ai_rmf", "start": "2026-10-01", "end": "2026-12-31"}`. Analysts and administrators can
generate them; everyone can read them. Each is saved as Markdown in `reports/` within the data directory,
readable only by the server, and is in the audit log. Open one to print it or save it as PDF.
