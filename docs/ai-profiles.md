# Profiles drafted by AI

The [AI analyst](analyst.md) can draft a least-privilege profile from what an agent did.

With the [AI analyst](analyst.md) on, **Profile**, **AI draft** asks the model for the fewest rules
that cover what the agent did in the last 7, 14 or 30 days, each with a reason. It is shown next to the
suggestions from learning: `+` only in the draft, `−` only in the suggestion. Nothing is applied: you
add the rules you want, one at a time.

What is sent: the agent's name, client, purpose, risk and data categories, its servers and their tools,
and for each tool it used the number of calls and denials, the detection tags, and the names of the
arguments. Argument values only if the administrator allows content to be sent. Secrets that Gatehold
recognizes are removed either way.
