# The console

The console is at <http://localhost:7471/overview>. To be shown around, open the menu with your name, at the bottom
left, and select **Take the tour**.

## On every page

- **The menu** follows the work: **Watch** what agents do, **Respond** to what was found, **Control** what is allowed,
  and **Assure** others of it.
- **The line at the bottom** says how things are in one word, with the numbers behind it, whether the stream of activity is
  connected, and the time in UTC. The word is the first of these that is true:

  | Word | It means |
  | --- | --- |
  | **Not recording** | Gatehold [cannot save](operate.md#disk-space) what your agents do |
  | **Critical** | A critical detection is open |
  | **Elevated** | A high detection is open |
  | **Waiting for you** | An action waits for a person |
  | **Watching** | Nothing serious is open, and Gatehold only watches |
  | **Not everywhere yet** | Policies about what was read before are enforced, but do not see [everything that is connected](policies.md#before-you-enforce-it) |
  | **Guarded** | Nothing serious is open, and policies can block calls |

- **ENFORCE or MONITOR,** at the top: whether anything can block calls: a policy,
  [tool approval](tool-approval.md) or an agent's [profile](profiles.md). MONITOR means that
  Gatehold only watches. NOT EVERYWHERE YET means the same as in the line at the bottom.
- **Live:** new activity arrives by itself. **Connecting** means that the console has lost the server.
- **New detections** are announced wherever you are, so you need not open Detections to know: a count
  on the bell and beside Detections in the sidebar (orange when one is critical or high), a message at
  the bottom of the screen as each one arrives, and the count in the tab's title. Opening the bell or
  the Detections page counts as seeing them. What you have seen is kept in this browser.
- **The alarm:** each new critical or high detection, and each time one happens again, sounds a siren, lights the
  edges of the window red and puts a red bar on top of every page. It goes on until somebody selects **Stop alarm** or the
  detection is settled, also after a reload. It also rings when Gatehold [cannot save](operate.md#disk-space). A blocked call gives one short sound and two flashes, and a line on top
  says which agent tried what until you close it. Both open
  the Overview from whatever page you are on, unless you are filling in something. For blocked calls that follow each other
  within a minute, only the first does. The speaker at the
  top switches sound off, for all or only for blocked calls, keeps you on your page, and lets you try each sound. To hear it from another room, keep the
  console open, the computer awake and its volume up. After a reload, click once on the page: browsers play
  nothing before that, and the speaker says so. To be told when no console is open, add an [integration](integrations.md).
- **The clock and OP:** the time in UTC, as logs have it, and who is logged in.
- **How it looks:** four themes, each dark and light. See [Appearance](#appearance).
- **The search field:** finds agents, servers, tools, detections and cases, and leads to every page.

## Appearance

Under **Settings**, **Appearance**, or by typing "theme" in the search field:

- **Theme:** Ultraviolet (violet and cyan), Phantom (phosphor green), Ice Grid (arctic cyan) or Venom (acid green on
  violet). Colours of severity mean the same in each.
- **Light or dark:** or **Match my computer**, which changes when your computer does. The menu under your name, at the
  bottom of the sidebar, switches between the two, and so does the sun or moon on the pages that need no login.
- **Visual effects:** **Full** has glows, the grid and animations. **Reduced** keeps a faint grid, and nothing glows or
  moves. **Off** is plain, for projectors and sharing your screen. The red light of an alarm then stays lit and does not
  flash. If your computer asks for less motion, nothing moves in any of them.

Your choice belongs to your account, so every browser you log in with has it. An administrator can make their look
the one for everyone who has not chosen.

## Overview

![The overview with its state, its numbers and the agents at work](images/overview.png)

Answers three questions: is anything wrong, what is going on, and what needs you?

- **The first panel** says how things are in one word, and why.
- **Agents at work** is a small [agent floor](#agent-floor).
- **Live feed** shows the last calls, code changes and new cases as in a terminal: `ALLOW`, `ALERT`, `BLOCK`, `APPRV` (it asks
  a person), `QUARNT` (its result was quarantined) and `CASE`. It stands still while the mouse is on it. **Live activity** has it too.
- The numbers lead to what is behind them. **Pending approvals** counts calls that wait for a person. With
  [Code Guard](code-guard.md), **Blocked code changes** counts the changes it stopped in the last 24 hours.
- **Detections, last 14 days** shows each day by severity. Select a day to see its detections.
- **Needs attention** lists the most serious open detections.
- **Inventory to review** lists servers that nobody approved, and tools that changed.
- **Agents without an owner** lists agents that nobody in the [register](register.md)
  answers for.
- **Stop everything** engages a [kill switch](kill-switches.md) for all tool calls. While any switch
  is engaged, a red banner on every page says what it stops.

## Agent floor

![Agents at their desks, the gate, and the servers and repositories behind it](images/floor.png)

Your agents at work, as a picture for a wall display or a second screen. Agents sit at desks on the left, the gate is in the
middle, and MCP servers and code repositories are on the right.

- **Each packet is real:** a tool call or a code change that Gatehold recorded. Green passed, yellow passed or waits and raised
  an alert, and red was blocked and breaks at the gate.
- **Now** marks what just happened. When it is quiet, the last 60 actions are shown again, and the line below says
  **Replay**. That line leads to the details.
- **Each window of an agent has a robot of its own,** with the name of the folder it works in. Two windows in the same folder are
  numbered. It stays while the window is open, also when it is quiet. Policies, profiles and approvals still see one agent.
- Up to eight agents and eight servers or repositories are shown, open ones first, and six on the Overview. How many more there
  are is said above the picture.
- Select an agent, server or repository to open it. **Last actions** beside the picture says the same in words.
- **Pause** stops the movement. With less motion asked for in your system settings, it is a still picture. A browser without
  WebGL shows a flat one.

## Live activity

![Live activity with one call open](images/activity-drawer.png)

Every tool call, newest first. Filter by agent, server or decision. **Pause** holds the list while you read,
and counts what is new.

A row opens the details: the arguments and the answer without secrets, how long it took, what else happened in
the session, and detections about it. **Kill switch** there stops that session.

## Detections

![The list of detections with one open](images/detections-drawer.png)

The list starts with what is open and most serious. The colour at the edge of a row is its severity. The details say what happened, show the excerpt and the
calls that prove it, and advise what to do. The buttons decide on one detection, and the boxes select several
at once. [What each rule means](detections.md).

## Code

What agents change in code, from [Code Guard](code-guard.md). It has five tabs:

- **Overview**: changes that were blocked, wait for a person or were overridden in the last 24 hours, the last
  result of each project check, findings in changes by class over 7 days, the repositories with their mode, and which [scanners](code-guard.md#scanners) and whether the
  [AI reviewer](code-guard.md#ai-reviewer) are working.
- **Changes**: each change with its repository, agent, file, sensitive parts, decision and worst finding. Filter by
  decision, sensitive part, repository or agent.
- **Ledger**: the record, filtered by repository, agent, session or commit, or to what was overridden or came after
  planted instructions. **Export JSON Lines** writes it out without code, as `gatehold export code` does.
- **Repositories**: how strict each is, exceptions, and when its hooks last sent something. Changes need an
  administrator, who confirms that it is them.
- **Project checks**: whole projects that somebody checked with
  [`gatehold scan`](code-guard.md#check-a-whole-project), and what was found in each.

A change opens with its diff, in which the lines that findings are about are marked in the colour of their severity,
next to what the agent was asked to do. A change that waits can be approved or denied there, one that was blocked
can be [let through](code-guard.md#let-a-blocked-change-happen), and **Open case** escalates its detections.

## Approvals

Calls that wait for a person, with the time that is left before they are denied. It turns orange under 30
seconds, and the number beside **Approvals** in the menu counts them. A row opens the arguments without
secrets, why the call waits, and what else the session did. Analysts and administrators choose **Approve
once**, **Approve for session**, **Approve for 1 hour**, **Deny** or **Deny and kill session**; `a` approves the current one once and
`d` denies it. [How approvals work](approvals.md).

## Cases

![A case with its summary, detections and timeline](images/case.png)

A case is for what takes longer than a moment. It goes through these steps, which can be skipped:

| Step | Meaning |
|---|---|
| New | Nobody has looked yet |
| Triage | Somebody finds out whether it is real |
| Investigating | What happened, and how far did it go? |
| Contained | It cannot get worse |
| Resolved | Done. Its open detections are resolved as well |
| Closed | Filed. Only a resolved case can be closed |

On the board, drag a case to the next column, or choose the step in its menu. Within a case, write the summary
and notes, choose who works on it, and follow the timeline. Notes cannot be changed later, so that they can
be relied on. **Export report** saves all of it as Markdown or PDF.

Serious detections with high confidence open a case by themselves. Further ones about the same agent within an
hour join it.

## Agents

Every agent, with its owner, risk, [profile](profiles.md) mode, the calls its profile denied in the
last 24 hours, its [usage caps](kill-switches.md#usage-caps), and whether a kill switch stops it. An agent's page
has its profile, its latest calls, its [temporary access](grants.md), its entry in the
register and its caps.

The profile shows each rule as a sentence, grouped by server. **Suggested from learning** offers rules for
what the agent has done so far, to accept or reject. **Switch to enforce** first shows what the rules would
have done to the agent's calls of the last week, and enforces them only when you confirm. The **YAML** tab
shows the same profile as a file. **Templates** starts a profile from a [template](templates.md),
and **AI draft** asks the [AI analyst](ai-profiles.md) for one.

## Inventory

![Two versions of a tool's definition side by side](images/inventory-diff.png)

All servers and tools that Gatehold has seen.

- **Approve** a server after reading what its tools say. This also approves its tools as they are now.
- **Block** a server to cut it off. Wrappers follow within about three seconds.
- **Where it passes things on** tells policies whether a server can send something outside: nowhere, only to your own
  systems, or outside. Gatehold cannot find that out by itself, so it asks when you approve a server.
- **Compare versions** shows how a tool's definition changed. Characters that people cannot see are shown as
  their number.
- **Tool approval** lists tools that wait for an administrator, with detections about them.
- The **Pin** column shows whether what a server is made of is [pinned](pins.md). A server's
  details confirm and enforce its pins.
- **Export AI-BOM** saves the [inventory of agents, servers and tools](aibom.md) as CycloneDX or
  CSV.

## Policies

![A policy and what it would have done](images/policy-test.png)

The rules about what agents may do. The editor checks what you write, and the test shows what it would have
done to the calls of the last seven days. [How to write them](policies.md).

If a policy looks at what was read before, the page also shows which connected agents it sees in full, your private repositories, and windows
with missing notes.

## Simulation

Replays known attacks against the rules in force now, and shows how many would be stopped, what would get
through and why, and which MITRE ATLAS techniques are covered. **Create rule** beside a gap opens the
policy editor, or the agent's profile when the run was for an agent. [About simulation](simulation.md).

## Reports

The [daily report](reports.md#the-daily-report) on what your agents did and what was blocked, which Gatehold files by itself, with its
time and time zone. And evidence reports for NIST AI RMF, ISO/IEC 42001, the OWASP Top 10 for LLM applications and MITRE ATLAS,
and the agent register, for a period you choose. A report opens as a page to print or save as PDF, or to
download as Markdown. [About the reports](reports.md).

## Integrations

Where Gatehold sends what it finds. Nothing is sent until you add something here.
[How to set it up](integrations.md).

## Privacy

![Privacy](images/privacy.png)

What is kept, where, and every way in which something could leave this computer. The server is locked at
first, so nothing does. [All about privacy](privacy.md).

## Settings

Your password and passkeys, people and their roles, the [AI analyst](analyst.md), how long data is kept, and
the audit log. **Security** has your authenticator app, recovery codes, logins, API tokens and, for
administrators, [agent enrollment](people.md#enrolling-agents). **Access control** has tool approval,
[quarantine](quarantine.md), caps for all agents, and the history of kill switches.

## Keyboard shortcuts

| Key | What it does |
|---|---|
| `⌘K`, `Ctrl+K` or `/` | Search, and go to any page |
| `g` then `o` `a` `d` `k` `r` `c` `e` `i` `p` `m` `l` `n` `v` `s` | Overview, activity, detections, code, approvals, cases, agents, inventory, policies, simulation, compliance, integrations, privacy, settings |
| `a`, `d` | In Approvals: approve the current call once, or deny it |
| `j` `k` `Enter` | Go through a list, and open a row |
| `x` | Select a row |
| `e` | Escalate a detection to a case |
| `p` | Pause live activity |
| `Esc` | Close the details |
