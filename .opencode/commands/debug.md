---
description: Systematically diagnose an importer failure and add a regression test
---

Debug this failure: $ARGUMENTS

Follow `AGENTS.md`. Load the Superpowers systematic-debugging and test-driven-development skills. Preserve the current working tree and reproduce the exact failure before editing. If Graphify exists, query the relevant architecture before source reads; use Serena/LSP to locate exact symbols and references. Trace the data flow through facade/registry/detection/importer/parser/report layers where relevant.

Do not guess from a panic line alone. Identify the failing input shape, expected source semantics, actual parser behavior, and the narrowest root cause. Research the pinned upstream implementation when behavior depends on source decoding/defaults. Add a focused regression test that fails before the fix, implement the minimal correction, and run the focused test plus relevant crate/workspace checks.

Check that errors, panic messages, fixtures, and diagnostics do not reveal credentials or source fragments. Update Graphify and relevant progress/status documentation. Do not fix unrelated failures in the same batch. Do not push or publish. Report root cause, evidence, fix, exact commands/results, and remaining verification.
