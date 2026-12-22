---
description: Reconcile importer roadmap, implementation status, and verification evidence
---

Produce an evidence-based project status report for $ARGUMENTS.

Read `AGENTS.md`, then inspect the relevant sections of `docs/IMPORTER_COVERAGE_PLAN.md`, `docs/FORMAT_STATUS.md`, and `docs/IMPORTER_COVERAGE_MATRIX.md`. Use Graphify before code search/source reads when its graph exists. Use Serena for exact symbol references where available.

Compare documentation claims with recent commits and current working-tree state. Do not infer completion from a heading, commit message, parser acceptance, or test name alone. Classify each relevant item as planned, implemented, committed, agent-verified, maintainer-verified, native-validated, or blocked. Highlight contradictions and stale status text. Preserve the active core-first order and sing-box version separation.

Return completed work, remaining work in execution order, unverified claims, blockers, and the next small batch. This command is read-only; do not edit docs or code.
