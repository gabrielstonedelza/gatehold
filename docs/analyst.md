# AI analyst

Off unless an administrator adds a key for Anthropic or OpenAI under **Settings**, **AI analyst**. It
can summarize a case, explain a detection, and turn a question such as "Which agents read secrets this
week?" into a search. Without a key, Gatehold contacts no AI provider.

- Nothing is sent by itself. Whoever asks first sees the whole request, and what they saw is what is
  sent. The audit log notes it.
- For a case or a detection: titles, explanations, times, decisions, and the names of agents, servers
  and tools. Arguments, results, excerpts and notes only if the administrator allows that. Secrets that
  Gatehold recognizes are removed.
- For a question: only the question. The model answers with a search, which runs on your server.
- Answers can be wrong, also because an attacker can write what the model reads. They decide nothing,
  and never change a policy, a detection or the status of a case.

If an Anthropic model declines, Gatehold lets Anthropic answer with another Claude model where that is
offered, and shows which one it was. `GATEHOLD_ANALYST_URL` sends requests to a gateway of your own.

## Use it

1. Set `GATEHOLD_LOCAL_ONLY=false` and start the server again. Until then it refuses to send anything to
   another computer. [Privacy](privacy.md#the-lock) explains it.
2. Under **Settings**, **AI analyst**, choose the provider and model, and enter the key.
3. Open a detection and select **Explain with AI**, or open a case and select **Summarize with AI**. On
   **Live activity**, select **Ask a question**.
4. Read the request. Nothing has been sent yet.
5. Send it, and check the answer against the evidence.

To stop, select **Delete the key**. Summaries that were written stay.
