---
description: Show authoritative progress and blockers across Mihomo, sing-box, and Xray
---
Produce a read-only project status report. Read root `AGENTS.md` and then compare all three project documents: `docs/IMPORTER_COVERAGE_PLAN.md`, `docs/FORMAT_STATUS.md`, and `docs/IMPORTER_COVERAGE_MATRIX.md`.

The report must cover all three core importer tracks, not only the active one:
- Mihomo v1.19.34
- sing-box 1.14.10 stable baseline and the separately intended 1.15 track
- Xray v26.11.9

For each core, report:
- implemented parser/schema areas and known omissions;
- normalized-model preservation and regression coverage;
- outstanding fixtures, schema/field work, and compatibility limitations;
- maintainer verification state, distinguishing reported verification from tests run in this session;
- native-core validation state (downstream evidence only; see below);
- current roadmap position and the next acceptance gate.

**Cross-document consistency audit is mandatory.** Compare the claims in the plan, FORMAT_STATUS, and matrix for every active or recently completed batch. Explicitly list contradictions, stale checkpoints, and claims that appear in one document but are absent or marked differently in another. For every discrepancy, identify the document/section and quote or accurately summarize both conflicting statuses. Do not silently choose whichever document has the newest date, and do not convert a maintainer report into independently verified evidence. If the documents establish a source-of-truth hierarchy, apply it and explain; otherwise mark the status as CONFLICTED / NEEDS RECONCILIATION and recommend the exact evidence or maintainer confirmation needed to resolve it.

**Cargo layout and verification scope:** Mihomo is tested through `proxy-import-mihomo`. sing-box and Xray are both implemented in the `proxy-import-structured` package, behind the `sing-box` and `xray` features respectively; there is no separate `proxy-import-xray` package. The current Cargo manifest exposes only one `sing-box` feature, not separate 1.14/1.15 features. Therefore do not claim independent sing-box 1.14 and 1.15 verification until version-aware gates/API and distinct tests actually exist. Report this as a version-coverage gap.

Do not conflate source parser coverage, normalized-model preservation, destination runtime compatibility, and native-core acceptance. Native config generation and native-core validation belong to downstream Proxyctl integration; importer-local tests do not establish native acceptance. Report native validation as DOWNSTREAM / NOT EVIDENCED HERE unless explicit evidence is present, and identify what downstream evidence is missing.

Also report the current sequencing gate. The next stage may proceed only when the preceding stage's documented acceptance and maintainer-verification requirements are satisfied. VPN formats and mobile formats remain later roadmap stages, not substitutes for the three core tracks.

Do not edit files or run tests. Do not invent a PROGRESS.md; progress is recorded in the plan's progress log and FORMAT_STATUS.md. Finish with the single most useful next action.