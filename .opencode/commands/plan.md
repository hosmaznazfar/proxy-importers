---
description: Update the importer coverage plan from verified upstream and repository evidence
---
Prepare or update the coverage plan for: $ARGUMENTS

Read root `AGENTS.md` and all three authoritative coverage documents. The roadmap includes Mihomo v1.19.34, sing-box 1.14.10 plus an independently gated 1.15 track, and Xray v26.11.9. Keep all three visible in the overall plan while respecting the active sequence and acceptance gates. Do not describe later cores as out of scope.

Research upstream behavior before planning implementation. Use Graphify before source browsing when its graph exists, Serena for exact symbols, and official version-pinned sources/Context7 for schema claims. Separate source parser behavior, normalized preservation, destination adapter support, and native validation.

Break work into bounded, reviewable batches (the maintainer's current Mihomo workflow uses 30 batches). Each batch must state scope, source evidence, implementation locations, positive/negative tests, preservation/loss behavior, version gates, and verification requirements. Do not mix sing-box 1.14 and 1.15 schema acceptance.

Update the existing plan, matrix, and FORMAT_STATUS.md only where evidence supports it. Append to the plan's progress log; do not create a competing PROGRESS.md. Preserve history and unrelated edits. Do not mark work verified based on agent claims or unobserved test output. Report changed files and unresolved decisions.