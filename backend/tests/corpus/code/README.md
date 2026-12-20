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
