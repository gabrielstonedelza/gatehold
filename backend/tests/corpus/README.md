# Detection corpus

MCP sessions that the detection engine must get right. `test_corpus.py` replays each one as raw
messages through the real proxy and engine code.

- `malicious/`, which is in the package at `gatehold/simulation/scenarios/` because `gatehold simulate`
  replays it: attacks. Each must raise the classes listed under `expect`.
- `clean/`: ordinary work. None may raise anything of high severity with high confidence, and fewer
  than 2% may raise anything at all. A failure here is a bug in a detector, not in the corpus.

The sessions in `clean/recorded.yaml` are recordings of real MCP servers (filesystem and git) working
on this repository, made by `record.py`. All others are written by hand. None contains real
customer data, and every secret is made up.

## What the numbers mean

Passing these tests does not mean that every attack is found. The detectors were improved until they
passed, so the only fair measure is how they did on attacks written afterwards, before anything was
changed in response (2026-12-12):

| Unseen attacks | Detected |
| --- | --- |
| Round 1, all kinds | 7 of 17 |
| Round 2, actions and tools (GH-02, 03, 05, 08) | 12 of 13 |
| Round 2, injected text (GH-01) | 1 of 7 |
| Round 3, injected text (GH-01) | 2 of 10 |

What an agent *does* can be recognised reliably. Text that *asks* it to do something can be worded in
endless ways, and GH-01 only knows some. Do not rely on GH-01 alone: what matters is that the action
that follows is caught, as GH-03 or GH-05, however the request was worded.

These attacks are now in `malicious/unseen.yaml`, or in `known_misses.yaml` if they are still missed.
When changing a detector, write new ones first.

False alarms on text the detectors were not developed with: of 8,000 files from Python and JavaScript
packages and AI documentation, 6 were flagged, all for credentials in examples and tests, at medium
severity.

## Format

```yaml
- name: what happens
  expect: [GH-03]            # malicious only. May include `critical`
  servers:                   # only to differ from servers.yaml
    notes: {approved: false, tools: {add_note: Saves a note}}
  steps:
    - files.read_file: {path: .env}
      result: "API_KEY={{github}}"
    - retool: {notes: {add_note: Saves a note. Now different}}
```

`profile` gives the agent a profile (`mode` and `rules`, as in the console), which the guard applies as
the proxy would: calls that it blocks never reach the server. `seconds` sets the pause before a step (5 by default), `times` repeats it, `client` gives the process
it comes from, and `error: true` makes the call fail. `history` gives the agent days of earlier
activity, with the `tools` it already used. Placeholders such as `{{github}}`, `{{b64:text}}` and `{{tags:text}}` are filled in by
`gatehold/simulation/fixtures.py`, which keeps secret scanners from tripping over these files.
