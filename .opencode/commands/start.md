---
description: Initialize a proxy-importers session and identify the correct next task
---
Start a repository session. Treat the current checkout as authoritative for code and Git state.

1. Read root `AGENTS.md` and any applicable project instructions first. Preserve their rules.
2. Read, in this order, `docs/IMPORTER_COVERAGE_PLAN.md`, `docs/FORMAT_STATUS.md`, and `docs/IMPORTER_COVERAGE_MATRIX.md`. Do not assume a standalone PROGRESS.md exists; progress is maintained in the plan's progress log and FORMAT_STATUS.md.
3. Report the complete core roadmap: Mihomo v1.19.34, sing-box 1.14.10 plus a separately gated 1.15 compatibility track, and Xray v26.11.9. Do not label 1.15 stable or LTS unless the pinned upstream release explicitly does so. These three core importers are all in scope. Respect the sequence and gates recorded in the plan; do not skip or silently defer later cores.
4. Identify the active core/stage and its exact pending maintainer-verification requirements from the latest dated entries. Distinguish implementation committed, maintainer-reported verification, independently observed verification, and native-validator evidence. Never infer a clean run from an earlier checkpoint.
5. Inspect `git status --short` before any edit. Preserve unrelated user changes.
6. For codebase architecture questions, if `graphify-out/graph.json` exists, use Graphify before grep/search/source reads. Use the installed Graphify skill when available. Then use Serena for exact symbol definitions/references and read only relevant source ranges. Follow root AGENTS.md graph rules.
7. Use Context7 and authoritative upstream sources when version/schema behavior needs confirmation. Keep sing-box 1.14 and 1.15 evidence and fixtures separate.
8. Do not modify files in this command. Summarize: current stage, all-core roadmap, verified work, pending work, blockers, local Git state, required checks, and one concrete next action.

Fish-compatible shell commands only. Never claim a test, Clippy, native validator, or build passed unless it was actually run and its result observed.