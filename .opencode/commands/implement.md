---
description: Implement one explicitly scoped importer batch using tests-first Rust development
---

Implement the requested batch: $ARGUMENTS

Follow `AGENTS.md` and the approved current plan. Inspect the working tree first and preserve unrelated changes. Use Graphify before code search/source reads when its graph exists, then Serena for exact definitions/references. Verify pinned upstream behavior and load Superpowers systematic-debugging/test-driven-development plus relevant Rust skills.

Work only on the named batch:
1. State the acceptance criteria and exact files/symbols in scope.
2. Add or update a focused regression test before changing behavior.
3. Run the focused test and confirm it fails for the intended reason when practical.
4. Implement the smallest correct change. Preserve representable settings; never silently drop fields or expose secrets.
5. Run focused tests, formatting, and relevant feature checks. Run workspace tests and warning-denied Clippy at the phase boundary or when requested.
6. Update Graphify after code changes.
7. Update plan/status/matrix/upstream notes with exact evidence. Mark agent-run checks separately from maintainer verification.
8. Review the diff for unrelated changes, secret leakage, fixture safety, and accidental API/feature changes.

Do not broaden scope or start the next batch unless requested. Do not push or publish. Create a small local commit after successful checks when the approved batch workflow calls for commits; never claim a check passed unless its command completed successfully. Report changed files, tests actually run, commit SHA if created, remaining concerns, and the next batch.
