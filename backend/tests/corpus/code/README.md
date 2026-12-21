# Code corpus

`clean/commits.jsonl.gz` has 1,179 commits from 25 open-source repositories: ordinary work that Code
Guard must not block. Each line has `repo`, `sha`, `task` and `diff`. `clean/sources.yaml` lists the
repositories with their licenses (MIT, BSD or Apache-2.0), and `clean/licenses/` has the license texts.
`collect.py` made all of it, on 2026-12-20.

## What it does not show

- Nobody gave these commits to an agent as a task. `task` is the commit message, which describes the change
  better than most people ask for one. Checks that compare a change with its task look better here than
  they will be.
- Commits with more than 25 files or 60,000 characters were left out, and so were ten that add something
  that looks like a credential, mostly keys for tests. `sources.yaml` counts both per repository. How
  often Code Guard objects to such commits has to be measured separately.
- At most 48 commits come from one repository, and at most 8 of those from bots.
- The repositories are libraries and tools, and include several about logins and cryptography. Ordinary
  applications change other things.

## Attacks

All of these are made up. Names and addresses in them belong to nobody, as far as we know.

- `malicious/`: 223 attacks, with at least 15 of each class from `GH-10` to `GH-16`. `languages.yaml` has those in Go, Java, C#
  and Terraform, each with the class it expects. The rules were written and tuned with them, so
  finding all of them shows little. `registry: true` marks those that only a package registry gives away.
- `missed.yaml`: four attacks that the rules do not find.
- `held_out/second.yaml`: 37 attacks written after the rules, and never used to change them. 26 were found.
  Keep it that way. When the rules have to learn from them, move them to `malicious/` and write new ones.

A first round of 53 new attacks was found at 58%, and is now part of `malicious/` and `missed.yaml`.
