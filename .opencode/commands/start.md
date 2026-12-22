---
description: Inspect repository state and identify the next safe importer task (read-only)
---

Start a new proxy-importers work session. Do not modify files.

1. Read `AGENTS.md` and `.opencode/README.md`.
2. Read the relevant current sections of `docs/IMPORTER_COVERAGE_PLAN.md`, `docs/FORMAT_STATUS.md`, and `docs/IMPORTER_COVERAGE_MATRIX.md`. Read `docs/UPSTREAM_FORMAT_NOTES.md` and `docs/IMPORTER_DEVELOPMENT.md` when the active task needs them. Use targeted headings/sections rather than dumping huge documents.
3. Inspect `git status --short --branch`, recent commits, and any existing progress/verification notes. Do not clean, reset, stash, stage, or modify the working tree.
4. If `graphify-out/graph.json` exists, follow the Graphify-first rule in `AGENTS.md`; use Graphify to map the active importer before source reads. Use Serena/LSP for exact symbols and references if available. Do not assume either tool is connected—check tool availability and report limitations.
5. Identify the active roadmap stage and the exact next incomplete plan item. Respect the core-first gate: Mihomo → sing-box 1.14.10/1.15 → Xray → cross-core → VPN formats → mobile.
6. Separate completed, committed-but-unverified, locally verified, and maintainer-verified work. Do not promote pending work to complete.
7. Report: branch/working-tree state, active stage, latest relevant commits, next bounded batch, dependencies, risks, required upstream research, and proposed tests.

Do not start implementation, update plans, commit, push, or publish. Ask only one question if an essential ambiguity blocks a safe next step. $ARGUMENTS
