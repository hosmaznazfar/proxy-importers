---
description: Prepare a maintainer pull, test, and review handover
---

Prepare a handover for the current work: $ARGUMENTS

Inspect `git status --short --branch`, recent commits, diff statistics, changed files, and the relevant coverage/status documentation. Do not stage, commit, push, publish, or modify files as part of handover.

Report:
- branch and exact commit SHA(s) to pull;
- concise change summary and files touched;
- focused tests and broader checks actually completed, with outcomes;
- checks not run and why;
- agent-verified versus maintainer-verified versus native-validated evidence;
- remaining plan items, risks, and the next bounded batch;
- any local pull/test instructions.

Never describe GitHub-only edits as locally tested. If the branch is published to origin, provide the exact Fish-compatible fetch/switch/pull commands. Preserve the user's uncommitted work and remind them not to reset or clean the checkout.
