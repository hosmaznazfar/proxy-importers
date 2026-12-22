---
description: Run the appropriate local verification suite and report exact outcomes
---

Verify the requested scope: $ARGUMENTS

Read `AGENTS.md` and the relevant crate/workspace test instructions. Inspect the diff and working tree first. Run focused tests for changed behavior before broader checks. At a phase/release gate, use the documented commands:
- `cargo fmt --all -- --check`
- `cargo test --workspace --all-targets --all-features`
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`

Also exercise no-default-feature and independently selectable importer feature combinations relevant to the change. Use native upstream validators only when available and report them separately from Rust tests. Never imply destination-core runtime compatibility from parser tests.

Do not modify implementation code to make a check pass unless the user explicitly asks you to fix failures; report failures with exact output and likely owning test/crate. Update progress docs only if explicitly requested. Do not push or publish. End with a table of command, result, and scope, plus unverified items.
