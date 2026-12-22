# OpenCode workflow for proxy-importers

This project layer extends the existing Graphify integration. It does not replace the existing Graphify skill, plugin, hooks, or repository documentation.

## Commands

| Command | Purpose |
|---|---|
| `/start` | Read project state and report the next safe task; read-only |
| `/project-status` | Reconcile plan, status, matrix, commits, and verification state |
| `/research <topic>` | Investigate pinned upstream behavior and report evidence |
| `/plan <scope>` | Prepare a testable, batched implementation plan and update plan docs when requested |
| `/implement <batch>` | Implement one explicitly scoped batch using TDD |
| `/debug <failure>` | Reproduce and isolate a regression systematically |
| `/review [scope]` | Run read-only independent review |
| `/verify [scope]` | Run appropriate local checks and report exact results |
| `/handover` | Prepare a maintainer handover with commits, checks, and remaining work |

## Specialist agents

- `architect`: read-only architecture and boundary analysis; Graphify first, Serena for symbol navigation.
- `researcher`: read-only upstream/specification research with pinned versions and source evidence.
- `rust-implementer`: bounded Rust implementation using tests-first development.
- `test-engineer`: regression fixtures, edge cases, and verification design.
- `reviewer`: read-only correctness, security, compatibility, and regression review.

Agents inherit the currently selected model. No model is pinned in these files.

## Standard sequence

`/start` → `/research` → `/plan` → `/implement` (repeat for requested batches) → `/review` → `/verify` → `/handover`.

For a task whose upstream contract is already established, research can be narrowed, but do not skip the plan/status read or relevant source evidence. Keep each batch independently reviewable. A request for 30 batches means 30 coherent iterations, not one unbounded patch.

## Trust and verification

The agent must distinguish:
- source-backed behavior,
- importer implementation,
- fixture/test coverage,
- native upstream validation,
- destination-core runtime compatibility,
- maintainer verification.

A passing parser test does not establish native runtime support. Checks run by an agent are not maintainer verification unless the maintainer confirms them. Never publish from GitHub-only edits; follow `docs/RELEASE_CHECKLIST.md` after the maintainer pulls and verifies locally.

## Safety defaults

The start/status/research/review/handover commands are read-only. Planning may update documentation only when the user requests that update. Implementation may modify only the requested scope and relevant tests/docs. Do not push, publish, add CI, or alter unrelated files without explicit authorization.
