---
description: Research upstream format behavior and implementation evidence
---
Research the requested importer topic: $ARGUMENTS

Start with root `AGENTS.md` and the coverage plan/status/matrix to establish the exact source application, core, and pinned version. The full core scope is Mihomo, sing-box, and Xray; never generalize one core's schema to another. For sing-box, keep 1.14.10 and 1.15 evidence strictly separate.

For architecture, use Graphify first when its graph exists, then Serena for exact symbols/references, then inspect the relevant source. Consult official version-tagged documentation, source code, release notes, and Context7 where appropriate. Prefer exact tags/commits over moving branches. Record URL, version/tag, source location, accepted types/defaults/ranges, null/omission/inactive-field behavior, and conflicts.

Compare upstream behavior with importer code, normalized-model preservation, fixtures, and existing diagnostics. Explicitly identify what belongs to Proxyctl runtime adapters rather than this source importer. Do not assume native-core acceptance from docs alone.

Deliver an evidence table, implementation gaps, proposed positive/negative regression cases, uncertainty, and source links. Research only: do not edit code or claim tests were run.