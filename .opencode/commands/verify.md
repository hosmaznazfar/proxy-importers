---
description: Run and record importer verification without overstating results
---
Verify the requested stage/batch: $ARGUMENTS

Read root `AGENTS.md`, the plan, FORMAT_STATUS.md, and matrix. Identify the exact core/version and acceptance gate. Keep the three core tracks distinct: Mihomo v1.19.34; sing-box 1.14.10 and separately gated 1.15; Xray v26.11.9.

Inspect `git status --short` first and preserve unrelated changes. Run the focused crate tests and formatting check, then the required workspace checks:
- `cargo test -p proxy-import-mihomo` (for Mihomo)
- `cargo fmt --all -- --check`
- `cargo test --workspace --all-targets --all-features`
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`

Use the relevant focused crate/schema-version tests for sing-box and Xray, and explicitly verify both sing-box schema tracks independently. Run native-core validation only against the exact installed/pinned runtime and a generated test profile; record the binary version and exact result. Native validation is separate from Rust tests and must not be implied by them.

Only record commands actually executed and observed. If a check cannot run, label it NOT RUN with the reason. Distinguish local execution from maintainer-reported verification. Update the plan/status/matrix only when evidence is complete; do not mark a gate passed because a subagent says so. Fish-compatible commands only.