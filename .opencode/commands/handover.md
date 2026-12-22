---
description: Prepare a precise handover for the next session or maintainer pull
---
Prepare a handover for: $ARGUMENTS

Read root `AGENTS.md`, the coverage plan, FORMAT_STATUS.md, and the matrix. Include the full core roadmap (Mihomo, sing-box 1.14.10/1.15, Xray) and state the active stage plus later gated stages. Do not imply the project is Mihomo-only.

Summarize completed implementation, exact commits/files, tests actually run and results, tests not run, native-validator status, unresolved findings, and the next approved batch. Distinguish maintainer-reported verification from independently observed checks. Mention required Fish-compatible pull/test commands when useful.

Do not create a standalone PROGRESS.md; progress remains in the existing plan log and FORMAT_STATUS.md. Do not edit source or docs unless explicitly asked. Do not commit, push, create CI, or use `gh` automation. Be concise and factual.