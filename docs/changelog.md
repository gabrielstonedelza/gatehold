# Changes

What changed in each version, and what to do about it. To upgrade, follow [Upgrade](upgrade.md).

## 0.5.0 (1 January 2027)

To update, run the install command again, then restart your agents. If you use Claude Code with Gatehold, also run
`gatehold install claude-code` again. Your data stays, and nothing new is blocked. Migrations `0019` and `0020` run by themselves.

- **A notification on your computer when something is blocked or needs your decision,** also when the console is closed. You can
  reject there, and **Approve…** opens the request in the console. For Claude Code and `gatehold wrap`, on macOS and Linux.
  See [Notifications on your computer](approvals.md#notifications-on-your-computer). **To get it:** upgrade `gatehold` on the
  computer where your agents run, and restart them. `gatehold notify off` turns it off.
- **A theft of data can be stopped before the last step.** Policies can look at what the agent read before (`after`) and at whether
  a call sends something (`sends`). One policy then holds an email, upload, push or `curl` once the agent has read a secret,
  whichever server or tool it read it with. You approve each send by itself. Nothing is held until you enforce such a policy. See
  [Stop a theft before the last step](policies.md#stop-a-theft-before-the-last-step), which also says what it misses.
  **To use it:** upgrade `gatehold wrap`, restart your agents, and run `gatehold install claude-code` again.
- **It covers all of Claude Code's own tools,** also in sessions that you resume or fork. While such a policy watches or is enforced, Gatehold looks
  before and after each tool call, which takes about a fifth of a second in all, more on a busy computer.
- **It says where it does not work yet.** The console, `/api/health` and reports show **Not everywhere yet** as long as a connected agent is not
  covered in full, and **Policies** says what is missing. In VS Code and Codex, only servers through Gatehold are covered.
- **Such a policy has to watch for a day** before you can enforce it. Then you see how often a day you would have been asked.
- **Approving a server asks where it passes things on.** Until somebody says so, its calls count as sends, unless Gatehold knows the tool. That
  includes servers that you approved before.
- **Name your private repositories** under **Policies**, so that pushes to them are not held.
- **`internal_remotes` in a catalog of your own needs whole addresses,** such as `github.com/acme`. An entry such as `acme` matched look-alike
  addresses, so it no longer counts. **Policies** and the log name such entries.
- **Approvals show everything:** all reasons for a call to wait, how many characters of long arguments are missing, what the agent
  read before, and where the call sends something.
- **The console tests policies that ask a person before they are enforced,** as it did with those that block.
- **A profile that only learns no longer raises `GH-09`,** "Agent keeps trying what its profile denies". It did when an
  agent used tools that nobody had approved yet, although nothing was refused. **Agents** no longer counts such calls as
  denied either.

## 0.4.0 (29 December 2026)

**Code Guard: the code that agents write.** It does nothing until you run `gatehold install claude-code` or
`gatehold install git`. See [Code Guard](code-guard.md).

- Claude Code asks Gatehold before each change and shell command. Agents cannot change what controls them, get
  around git hooks, or make something run by itself: `GH-15` and `GH-16`. The agent is told why.
- Git hooks check commits and pushes, and work along with Husky, lefthook, the pre-commit framework and your
  own hooks.
- Instructions hidden in what Claude Code reads raise `GH-01`, and the agent is warned.
- Without the server, strict mode refuses changes to sensitive files.
- **It reads what changes.** New detection classes: backdoors (`GH-10`), weakened protection (`GH-11`), code that
  calls home (`GH-12`), bad packages (`GH-13`), hidden code (`GH-14`), changes that the task did not ask for
  (`GH-17`) and credentials in the code (`GH-18`). [How good it is](code-guard.md#how-good-it-is) says how many
  attacks it finds and how often it objects to ordinary work.
- **Packages are looked up** at npm, PyPI and osv.dev, by name and version and never with code. Turn it off, or name private
  packages, under **Privacy**.
- Risky changes wait for a person under **Approvals**. `gatehold override CG-...` opens a blocked one, to let it happen
  with a reason and your passkey or code.
- What an agent changes after it read planted instructions is critical, and opens a case.
- **Scanners**, if you install them: Gitleaks blocks credentials before a commit, Semgrep and OSV-Scanner report mistakes and
  vulnerable packages in the background. Missing ones are named.
- **An AI reviewer**, off until an administrator switches it on. It sends what agents change to your own AI provider, and says
  what the task did not ask for. It never blocks.
- **Pull requests** are checked by `gatehold review --pr` and a GitHub Action, also those of agents without hooks. With your
  server, its mode, exceptions and approvals hold. Without one, nothing leaves the job. See [Pull requests](code-guard.md#pull-requests).
- **More languages:** the rules also know Go, Java, C# and Terraform, and where Go modules, Maven, Gradle and NuGet take packages
  from.
- Every block links to [Why was my change blocked?](why-blocked.md). New: [Install Code Guard in 5 minutes](code-guard-install.md).
- **A Code page** in the console: what was blocked or waits, each change with its diff and the lines that were
  found marked, the ledger, and the settings of each repository.
- **Check a whole project** for malicious code with `gatehold scan`, before you run it. Nothing in it is run, its code stays on
  your computer, and the result is on the Code page. See [Check a whole project](code-guard.md#check-a-whole-project).
- `gatehold export code` writes out which agent changed what, and who approved it. Compliance reports count it.
- A kill switch also stops an agent's changes and shell commands.
- **Four new themes, each dark and light:** Ultraviolet (the default), Phantom, Ice Grid and Venom, with a setting for how much
  glows and moves. They replace Nightwatch, Neon, Synth and Aurora; whoever used one of those gets the closest new one. Your
  choice follows your account, and an administrator can set the look for everyone. See [Appearance](console.md#appearance).
- **A live feed** on the Overview and Live activity, as in a terminal, and shorter severity badges: `CRIT`, `HIGH`, `MED`, `LOW`.
- **An agent floor** in the console: your agents at their desks in 3D, and what they do on its way through the gate. A small
  one is on the Overview, and the front page shows one with made-up work. See [Agent floor](console.md#agent-floor).
- **An alarm** you can hear from another room: a siren and red light in the console for each critical or high detection until
  somebody stops it, and one short sound for a blocked call. See [Console](console.md#on-every-page).
- **A report every day** on what your agents did, what was blocked and why, filed by itself at a time you choose. See
  [Reports](reports.md#the-daily-report).
- **A bell counts the daily reports** that you have not read yet.
- **The agent floor shows each window of an agent** as a robot with the name of its folder, and keeps quiet ones. The server learns
  the name of the folder from `gatehold wrap`, not where it is.
- **Compliance** in the menu is now called **Reports**.
- **Gatehold says when it cannot save,** such as with a full disk: with the alarm, on every page, in `/api/health` and in
  `gatehold status`. It warns before that, and the console still opens. See [Disk space](operate.md#disk-space).
- **The console says how things are** in one word, on the Overview and in a line at the bottom of every page. The menu is grouped by
  the work, and rows carry the colour of their severity.

- The server can record changes to code: what changed, in which repository, by which agent, and for which
  task. It keeps redacted lines and never whole files, and deletes them after `retention_days`. That there
  was a change, and by whom, stays on record.
- Each change is sorted by the sensitive parts of a repository that it touches: `auth`, `crypto`, `network`,
  `ci`, `deps`, `infra`, `agent-config` and `secrets`.
- In the [API](api.md#code), `server_id` of an approval can now be empty.
- **A lost setup link is easier to replace.** The setup page gives the command for Docker first, also when a link is too old, and
  `gatehold setup-url` says what to run when the server is in Docker or cannot be reached. The page also
  accepts the whole link where it asks for the token.
- **Setup ends when you know how to connect an agent.** It no longer waits for a first call. The overview shows how to make one,
  with something to ask your agent, and shows the call as soon as it happens.
- **Logging in asks for what you added.** With a passkey, the browser asks for it right after the password. Only accounts with an
  authenticator app are asked for its code.
- **Live activity loads faster**, and no longer gets slower with every agent: calls and their answers are read together.

Migration `0012` adds six tables, and links to them from approvals and detections. Migration `0013` adds two more, for packages and overrides.
`0014` adds one for the AI reviewer, and `0017` one for project checks. `0015`, `0016` and `0018` add columns: the window of an agent,
which reports a person has read, and how they want the console to look.

## 0.3.0 (not released on its own; part of 0.4.0)

**Governance and testing your rules.** Nothing here is used until someone uses it.

- [Temporary access](grants.md): give an agent more than its profile allows, for 15 minutes to 7 days,
  with a reason. **Approve for 1 hour** on a held call makes one.
- [Attack simulation](simulation.md): `gatehold simulate` and the **Simulation** page replay known
  attacks against your rules, and say which would get through and why. It exits with 1 when one would,
  so it can fail a pipeline.
- [Compliance reports](reports.md) for NIST AI RMF 1.0, ISO/IEC 42001, the OWASP Top 10 for LLM
  applications, MITRE ATLAS coverage and the agent register, to print or save as PDF.
- [AI-BOM](aibom.md): agents, MCP servers, tools and pinned packages as CycloneDX 1.6 or CSV.
- [Profile templates](templates.md) for five kinds of agent, applied in learning mode.
- [Profiles drafted by AI](ai-profiles.md), shown next to the suggestions of learning and never applied
  by themselves.
- Documentation is arranged by the domains of CompTIA SecAI+.

Migration `0011` adds three tables.

## 0.2.0 (not released on its own; part of 0.4.0)

**Control: what each agent may do.** After an upgrade, everything here is off or only watches.

- [Profiles](profiles.md) say what one agent may do, learn from what it does, and are tested on recorded
  calls before they enforce.
- [Tool approval](tool-approval.md): new and changed tools wait for an administrator.
- [Approval requests](approvals.md): a rule can hold a call until a person decides, on the new
  **Approvals** page or with `a` and `d`.
- [Quarantine](quarantine.md) marks, strips or blocks instructions in a tool's answer.
- [Kill switches and usage caps](kill-switches.md), also with `gatehold kill`.
- [Server pins](pins.md) notice when the package, program or certificate of a server changes.
- The [agent register](register.md): an owner, purpose, risk level and review date for each agent.
- A new detection, GH-09, for an agent that probes for what it may do.
- AI analyst answers name the evidence for each claim, and leave out claims without any.
- **Logging in:** a password needs a passkey or an authenticator app as well; ten recovery codes; logins
  end after 30 minutes without use and after 12 hours; confirming with a passkey or code before changes
  that matter; invitation links; API tokens; enrollment tokens for agents; locking after wrong attempts;
  `gatehold admin reset`.
- A new **Agents** page, and the agents tab of **Inventory** moved there.

**Upgrading from 0.1:** update `gatehold wrap` on every computer that runs it. A wrapper of 0.1 knows
only policies, so the controls above do not reach its agents. Accounts with only a password must add a
passkey or an authenticator app at the next login. Migrations `0007` to `0010` give every agent a
learning profile and a register entry, and keep approved tools approved.

## 0.1.0

The first version: recording MCP tool calls through `gatehold wrap` and the HTTP proxy, eight detection
rules, policies, cases, integrations, the console, passkeys and roles, and the AI analyst.
