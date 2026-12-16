# Attack simulation

Which known attacks the rules in force now would stop.

A simulation replays known attacks against the policies, profiles and grants in force now, and says
which would be stopped. The attacks are the scenarios that Gatehold's detections are tested with, one or
more for each [detection class](detections.md). The servers in them are made up: nothing reaches a real
server, nothing is recorded as a call or a detection, and no alert is sent.

Without an agent, only policies apply. With one, its profile and grants apply as well, as if it made the
calls. Kill switches, caps and tool approval are left out, so that the result says what your rules do.

![A simulation of GH-03 as one agent: every scenario stopped by its profile](images/simulation.png)

- **Coverage** is the share of scenarios in which a call was refused or held for a person.
- **Detected** is the share that raised the detections they should. A scenario of probing
  (`GH-09`) needs earlier refusals, so it is only detected when something was blocked.
- Each **gap** says which call would get through and why, such as a profile in learning mode or no rule
  that refuses that tool.

Run it under **Simulation**, with `gatehold simulate`, or with `POST /api/simulations` and
`{"scenario": "all", "agent": "claude-code"}`. A full run takes about 20 seconds; one runs at a time.
Analysts and administrators can run one; everyone can see the results. Runs are kept, and each is in the
audit log.
