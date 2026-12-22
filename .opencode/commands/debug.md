---
description: Systematically diagnose importer bugs and failing regressions
---
Debug this issue: $ARGUMENTS

Load the systematic-debugging skill before proposing a fix. Read root `AGENTS.md` and current coverage docs to establish the relevant importer, active batch, and pinned upstream version. The core tracks are Mihomo, sing-box (1.14.10 and separate 1.15), and Xray; identify the correct one rather than assuming.

Inspect `git status --short` and preserve unrelated changes. If Graphify's graph exists, use it before code search; use Serena to locate exact symbols and references, then inspect relevant source. Reproduce the failure with the narrowest focused test or command. Trace the root cause rather than patching the assertion blindly.

Check upstream source for defaults, null/omission semantics, inactive fields, duplicate YAML/JSON keys, type coercion, bounds, and version differences. Add a regression that fails before the fix. Make the smallest correct change and run focused tests, formatting, then broader checks as appropriate.

Report root cause, exact files changed, regression added, commands actually run and results, remaining uncertainty, and whether documentation needs updating. Do not claim success without observed output. Fish-compatible commands only.