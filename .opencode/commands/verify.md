---
description: Run and record importer verification without overstating results
---
Verify the requested stage/batch: $ARGUMENTS

Read root `AGENTS.md`, the plan, FORMAT_STATUS.md, and matrix. Identify the exact core, version, feature set, and acceptance gate. Keep the three tracks distinct: Mihomo v1.19.34; sing-box 1.14.10 baseline plus intended 1.15 track; Xray v26.11.9.

Inspect `git status --short` first and preserve unrelated changes. Run the focused checks for the selected importer, then formatting and workspace checks as appropriate.

**Focused Fish-compatible commands**
- Mihomo:
  `cargo test -p proxy-import-mihomo --all-features`
- sing-box (structured importer feature):
  `cargo test -p proxy-import-structured --no-default-features --features sing-box`
- Xray (structured importer feature):
  `cargo test -p proxy-import-structured --no-default-features --features xray`

The `proxy-import-structured` package contains both sing-box and Xray; there is no separate `proxy-import-xray` package. Its current manifest has one `sing-box` feature and no distinct 1.14/1.15 feature gates. Consequently the focused sing-box command verifies the currently compiled sing-box importer, but **does not independently prove compatibility with both 1.14 and 1.15**. Mark 1.15 independent verification as NOT AVAILABLE until version-aware implementation, fixtures, and separate tests exist. Do not imply that repeating the same command establishes two-version coverage.

**Formatting and workspace checks**
- `cargo fmt --all -- --check`
- `cargo test --workspace --all-targets --all-features`
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`

Run the focused command(s) relevant to the changed core before the workspace suite. Do not run unnecessary or destructive commands. If a check fails, preserve the complete failure context and diagnose the actual failing target rather than weakening tests.

**Native validation boundary:** Native config generation and native-core acceptance are downstream Proxyctl responsibilities. Do not ask this importer repository to claim native acceptance from importer tests. If a downstream Proxyctl integration result is supplied, record it separately with exact core binary/version, generated profile/config, command, and observed result. Otherwise mark native validation as DOWNSTREAM / NOT RUN / NOT EVIDENCED.

Only record commands actually executed and observed. If a check cannot run, label it NOT RUN with the reason. Distinguish local execution from maintainer-reported verification. Update the plan/status/matrix only when evidence is complete; do not mark a gate passed because a subagent says so. Fish-compatible commands only.