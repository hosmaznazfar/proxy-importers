---
description: Build a source-backed, testable implementation plan with bounded batches
---

Prepare an implementation plan for: $ARGUMENTS

Read `AGENTS.md`, the active coverage plan, format status, matrix, development guide, and security rules. Use Graphify first when its graph exists; use Serena for exact code symbols. Research pinned upstream behavior before specifying implementation details. Load the Superpowers writing-plans and test-driven-development skills when available.

Break the work into small, independently reviewable batches. For each batch specify:
- source contract and exact upstream version/evidence;
- files/symbols likely affected;
- fields and semantics to preserve;
- positive, negative, boundary, null/default, alias, and version-gate tests as relevant;
- security/resource-limit considerations;
- focused tests and phase-gate checks;
- documentation updates and acceptance criteria.

Preserve the core-first roadmap and the sing-box 1.14.10/1.15 separation. A request for 30 batches means 30 coherent, ordered batches, each with a clear stop condition and verification.

Do not implement code. If the user explicitly requested updating the plan, edit only the relevant sections of `docs/IMPORTER_COVERAGE_PLAN.md` and companion status/matrix documents, preserving historical evidence and marking newly planned work accurately. Otherwise return the proposed plan without editing files.
