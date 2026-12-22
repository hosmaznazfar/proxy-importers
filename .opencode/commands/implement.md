---
description: Implement the next approved importer coverage batch safely
---
Implement only the approved task/batch: $ARGUMENTS

Before editing, read root `AGENTS.md`, the coverage plan, FORMAT_STATUS.md, and the matrix. Confirm the active stage and exact batch acceptance criteria. All three core importers are in the project scope, but follow the documented order and gates; do not jump from Mihomo to sing-box/Xray or to VPN/mobile work unless the plan and maintainer explicitly authorize that transition.

For code questions, use Graphify first if `graphify-out/graph.json` exists, then Serena for exact symbols and references, then inspect relevant source ranges. Research exact upstream version behavior before implementing. Use relevant Superpowers skills (systematic-debugging, test-driven-development, executing-plans, subagent-driven-development, verification-before-completion) and installed Rust skills. Delegate independent research/review/test design to the specialized agents where useful; keep source edits coordinated.

Use test-driven development: add focused positive, negative, boundary, omission/null, and inactive-field regressions before or alongside the smallest implementation change. Preserve source data without silent loss; keep secrets out of fixtures/logs; preserve feature gates and public API compatibility. Keep sing-box 1.14 and 1.15 validation paths isolated.

Respect the 30-batch Mihomo workflow. Do not expand unrelated scope. Preserve existing user changes. Use Fish-compatible commands. Run only relevant checks and report exact commands/results; never claim unrun checks passed. Update plan/status/matrix only with evidence-backed progress. Do not create CI/GitHub Actions or use `gh` automation. Do not commit or push unless explicitly requested.