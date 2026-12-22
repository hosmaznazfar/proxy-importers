---
description: Perform an independent correctness and regression review
---
Review the current changes or target: $ARGUMENTS

Use the requesting-code-review skill and launch the reviewer subagent for an independent pass when available. Read root `AGENTS.md` and the current plan/status/matrix. Determine which core and exact upstream version are affected; review all three core tracks as context, but do not conflate Mihomo, sing-box 1.14/1.15, and Xray schemas.

If Graphify exists, use it before source search; use Serena for exact definitions/references. Review the diff and relevant surrounding code. Look for silent field loss, wrong defaults, type coercion, null/omission/inactive-field mistakes, duplicate-key fixtures, version-gate leakage, bounds/overflow, secret exposure, diagnostics accuracy, feature-gate/API regressions, and missing positive/negative tests.

Return findings first, ordered Critical/High/Medium/Low, each with file/line, concrete failure scenario, and evidence. Then list test gaps and non-blocking observations. Be independent and read-only: do not modify files. Do not report a clean review if evidence is incomplete.