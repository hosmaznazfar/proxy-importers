---
description: Perform an independent read-only review of importer changes
agent: reviewer
---

Review $ARGUMENTS as an independent reviewer. Do not modify files.

Follow `AGENTS.md`. If Graphify exists, use it before source search/reads; use Serena/LSP for definitions and references where available. Inspect the actual diff and relevant tests/docs, not only the summary. Check source-contract accuracy against pinned upstream evidence, version gates, field preservation, null/default semantics, error handling, resource limits, secret redaction, feature combinations, API stability, and architecture boundaries.

Report findings first, ordered Critical/High/Medium/Low, with file and line references and concrete failure scenarios. Distinguish definite defects from questions and optional improvements. Check for missing negative tests and claims that overstate native or destination-core support. If no findings, state what was reviewed and the limits of the review; do not claim tests were run unless they were.
