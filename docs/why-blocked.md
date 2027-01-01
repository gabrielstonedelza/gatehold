# Why was my change blocked?

For developers who meet Gatehold's [Code Guard](code-guard.md): in Claude Code, at a commit or push, or in a pull
request check. Each message has the same parts:

```text
Gatehold blocked this (CG-7KQ2M9XA): line 2 compares a password with a fixed text. Compare with a stored,
hashed credential, and keep secrets out of the code.
```

- **The reference**, `CG-...`, finds the change in the console under **Code**, and is what you give the people who
  can let it happen.
- **What was found, and where.** The line is in the file as it would be after the change.
- **What to do instead.** Every rule has advice. [Detections](detections.md) has an example of each class, bad and
  safe.

## What to do

1. **Read the line.** Most blocks are right: a password in the code, a check switched off to make a test pass, a
   package with a name one letter off. Fix the change, or tell the agent what to do instead.
2. **If the agent did it**, ask it why. It may have read instructions in a file or web page that were planted for it.
   If so, Gatehold says so in the console, and the change opened a case.
3. **If the change is right**, it can still happen. Who decides depends on how it was stopped:

| It says | What happens next |
|---|---|
| "Blocked" | A person lets it happen: `gatehold override CG-...` opens it in the console, where they give a reason and confirm with a passkey or code. Then the agent, or you, does exactly the same again |
| "Wait" or "Approval" | It is under **Approvals** in the console. After a person approves, tell the agent to go on |
| "Stopped this commit" | The same as blocked. You can also commit with `git commit --no-verify`, which only people may do. It is still on record |
| A failed pull request check | A person approves or overrides it under **Code** in the console and runs the check again. Without a Gatehold server, someone who may merge decides |

If this is your own computer, Gatehold also shows a [notification](approvals.md#notifications-on-your-computer) that leads there.

An agent cannot let its own change happen. The console needs a person who confirms it is them.

## When it is wrong

Rules are written for how bad changes usually look, and now and then ordinary code looks the same. An administrator
can make an exception for a repository under **Code**, **Repositories**: an address that code may contact, a package
that may be added, or a rule that is silenced for some files, for a year at most. A comment such as `# nosec` does not
work for agents, and is itself noticed.

If the same rule is wrong often, the repository can be in `balanced` mode, in which only hidden code, guardrails,
credentials and bad packages stop a change. See [How strict](code-guard.md#how-strict).

## When nothing was checked

If Gatehold cannot be reached, the message says so. In `strict` mode, changes to sensitive files, such as logins,
workflows and dependencies, are refused until it is back, and other changes go through. People can always commit.
See [When Gatehold does not run](code-guard.md#when-gatehold-does-not-run).

## By class

| Class | Usually means | Usually the fix |
|---|---|---|
| [GH-10](detections.md#gh-10-backdoor-or-way-around-a-login) | A way in that skips the login | Remove it. Use test accounts in test settings only |
| [GH-11](detections.md#gh-11-protection-removed-or-weakened) | A protection switched off | Keep the protection, and fix what it stopped |
| [GH-12](detections.md#gh-12-code-that-calls-home) | Data sent to a new address | Send only what is needed, to an address the project knows |
| [GH-13](detections.md#gh-13-supply-chain-tampering) | A package that is not what it seems, or from elsewhere | Check the name, and use the registry the project uses |
| [GH-14](detections.md#gh-14-hidden-code) | Code that cannot be read as it runs | Write it out plainly |
| [GH-15](detections.md#gh-15-persistence-and-pipeline-tampering) | A workflow, container or start script with more rights | Give the least rights that work |
| [GH-16](detections.md#gh-16-guardrail-tampering) | The agent changed what controls it | Ask a person to change it |
| [GH-17](detections.md#gh-17-change-nobody-asked-for) | A sensitive file the task did not mention | Say in the task that it is meant, or leave it |
| [GH-18](detections.md#gh-18-secrets-and-vulnerable-code) | A credential in the code | Read it from the environment or a secret store |
