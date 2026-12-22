# Repository agent instructions

These instructions apply to every coding agent and subagent working in this repository. Read them before exploring or modifying the project.

## Required workflow

For importer work, follow this order:

1. Read the relevant sections of `docs/IMPORTER_COVERAGE_PLAN.md`, `docs/FORMAT_STATUS.md`, and `docs/IMPORTER_COVERAGE_MATRIX.md`. Also read `docs/IMPORTER_DEVELOPMENT.md`, `docs/ARCHITECTURE.md`, and `docs/SECURITY.md` when relevant.
2. Inspect the working tree and recent commits. Preserve user changes; never reset, clean, or overwrite unrelated work.
3. If `graphify-out/graph.json` exists, use Graphify before the first grep, search, or source-file read for codebase questions. Follow the installed `.opencode/skills/graphify/SKILL.md`. Use Serena/LSP for exact symbols and references after Graphify has scoped the investigation.
4. Research the exact upstream version and schema before implementing format behavior. Prefer tagged source, official documentation, release notes, and native validators. Record the version, source URL, relevant symbols/files, and checked date. Do not infer behavior from a different release.
5. Form a field-level plan with positive, negative, boundary, null/default, and preservation cases as applicable. Use the installed Superpowers brainstorming, writing-plans, systematic-debugging, and test-driven-development skills when relevant.
6. Implement in the user's requested batches. The established importer workflow uses small, independently reviewable batches and may request a run of 30 batches. Do not silently reinterpret that as 30 unrelated files or expand scope.
7. Run focused regression tests after each batch. Run formatting, workspace tests, and warning-denied Clippy at the agreed phase boundaries. Update Graphify after code changes.
8. Update the coverage plan, format status, matrix, upstream notes, and progress evidence where relevant. Distinguish agent-run checks from maintainer verification.
9. Create small, focused local commits after the batch has been reviewed and its required checks pass. Never push or publish unless explicitly asked.

## Current coverage sequence

The active roadmap is core-first:

1. Mihomo v1.19.34.
2. sing-box 1.14.10 stable baseline and a separately gated 1.15 prerelease schema track.
3. Xray v26.11.9.
4. Cross-core structured regression.
5. OpenVPN, WireGuard, and AmneziaWG.
6. Mobile formats only after the preceding core and VPN gates are complete.
7. Cross-format integration and release acceptance.

Do not advance to mobile formats early. Do not label a prerelease stable or LTS unless upstream explicitly does so. Preserve version-specific negative tests so newer fields cannot leak into older schema validation.

## Architecture and data-preservation rules

- This workspace owns source-format detection, decoding, parsing, core-neutral normalization, import reports, and importer tests.
- Proxyctl owns destination-core compatibility, adapters, native config generation/validation, persistence, activation, and runtime lifecycle.
- Importers must not depend on Proxyctl or destination runtimes.
- Never silently discard a meaningful source setting. Preserve it in a typed model field, structured/repeated option, or profile data; otherwise emit a specific loss diagnostic or reject the affected entry.
- A recognized protocol or parsed node is not proof of complete field coverage or destination runtime support.
- Keep static registration and Cargo feature gates. Do not introduce dynamic plugin loading without an explicit architectural decision.

## Security requirements

Treat all imported content as untrusted and potentially sensitive. Enforce input, nesting, decompression, string, and entry-count limits. Never execute imported scripts, commands, hooks, or embedded payloads. Never read arbitrary external paths referenced by an imported profile. Never put credentials, tokens, private keys, UUIDs, subscription URLs, private endpoints, device identifiers, or parser fragments containing secrets in logs, warnings, errors, Debug output, fixtures, commits, or progress documents. Use synthetic or redacted fixtures. Do not bypass password protection, device binding, or application locks.

## Rust quality and verification

Use the installed Rust skills selectively: idiomatic Rust, ownership, API design, type-driven design, serde, errors, testing, performance, concurrency, observability, documentation, supply-chain, FFI, and unsafe Rust as applicable. Prefer targeted tests first. At release/phase gates, follow `docs/RELEASE_CHECKLIST.md`. Typical workspace checks:

- `cargo fmt --all -- --check`
- `cargo test --workspace --all-targets --all-features`
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`

Also test relevant no-default-feature and individual feature combinations. Run only checks that fit the task and report exactly what was run. Native upstream validation is a separate evidence category from importer tests.

## Tool and collaboration rules

- Graphify is the first architecture map when its graph exists. Include these Graphify requirements in every subagent prompt that explores code.
- Use Serena/LSP for exact definitions, implementations, and references; inspect source to confirm dynamic dispatch and behavior not represented in either graph.
- Use Context7 for current library documentation where relevant, and authoritative upstream sources for source-format semantics.
- Use specialist agents for bounded independent research, architecture, testing, and review. Keep implementation ownership and final integration with the primary agent.
- No GitHub Actions/CI additions, no `gh` CLI automation, and no unrequested release/publish operations.
- Use Fish-compatible shell commands for user-facing terminal instructions. Avoid Bash-only syntax.
- Do not force a model choice in project commands or agents; inherit the model selected by the user.
- Do not claim tests, native validation, commits, or documentation updates that did not actually happen.

## Existing Graphify rules

When the user types `/graphify`, use the installed Graphify skill or instructions before doing anything else.


When `graphify-out/graph.json` exists, use the graph before your first grep, search or source-file read for a codebase question, and put this rule in every subagent prompt that explores code. For a precise structural lookup, use `graphify def NAME`, `graphify callers NAME`, `graphify callees NAME`, `graphify chain FROM TO`, `graphify importers FILE`, `graphify tests NAME`, or `graphify outline FILE`. Use `graphify query` for broad cross-file questions, `graphify path` for relationships, and `graphify explain` for focused concepts. Read raw files only after narrowing the relevant locations.

Dirty Graphify output after hooks or incremental updates is expected. Do not treat it as unwanted churn or skip Graphify because generated files are dirty. After code changes, run `graphify update .`. Read `graphify-out/GRAPH_REPORT.md` only for broad architecture review or when targeted queries are insufficient. The detailed Graphify procedure remains in `.opencode/skills/graphify/SKILL.md`.
