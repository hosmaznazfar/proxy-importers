---
description: Research exact upstream format behavior and record source-backed findings
agent: researcher
---

Research the requested importer topic: $ARGUMENTS

Follow repository `AGENTS.md`. Before source exploration, use Graphify if `graphify-out/graph.json` exists; use Serena/LSP for exact symbols and references where available. Research exact pinned upstream tags/commits, official documentation, release notes, and implementation code. Use Context7 for relevant library documentation when it materially helps.

For every finding, record: upstream project and exact version/tag/commit, source URL, file/symbol/field, observed behavior, importer implication, positive and negative cases, version-specific caveats, and checked date. Distinguish documented schema from implementation behavior and native-validator evidence. Check null/default behavior, omitted fields, weak decoding/coercion, aliases, ranges, nested structures, and constructor activation when relevant. Do not infer from a newer or older version.

Do not modify source code. Return a concise evidence table, proposed regression cases, unresolved questions, and exact plan sections affected. Only update `docs/UPSTREAM_FORMAT_NOTES.md` if the user explicitly asks to record the research.
