---
description: Show authoritative progress and blockers across Mihomo, sing-box, and Xray
---
Produce a read-only project status report. Read root `AGENTS.md` and then the three authoritative documents: `docs/IMPORTER_COVERAGE_PLAN.md`, `docs/FORMAT_STATUS.md`, and `docs/IMPORTER_COVERAGE_MATRIX.md`.

The report must cover all three core importer tracks, not only the active one:
- Mihomo v1.19.34
- sing-box 1.14.10 stable baseline and the separately version-gated 1.15 track (currently prerelease unless upstream evidence says otherwise)
- Xray v26.11.9

Use the latest dated checkpoint in the documents. For each core, report implemented areas, outstanding schema/field/fixture work, maintainer verification state, native-validator state, and its position in the agreed sequence. Include cross-core structured regression and version-gate work where the plan lists them.

Do not confuse source parser coverage, normalized-model preservation, destination runtime compatibility, and native-core acceptance. Distinguish maintainer-reported results from tests actually run in this session. Do not call work complete based on a stale earlier checkpoint.

Also report the current gate: the next stage may proceed only when the preceding stage's documented acceptance and maintainer verification requirements are satisfied. VPN formats and mobile formats remain later roadmap stages, not substitutes for the three core tracks.

Do not edit files or run tests. Do not invent a PROGRESS.md; progress is recorded in the plan's progress log and FORMAT_STATUS.md. Finish with the single most useful next action.