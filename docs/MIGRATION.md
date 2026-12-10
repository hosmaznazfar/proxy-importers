# Proxyctl extraction and migration

## Intended boundary

Proxyctl depends on the facade and consumes the shared model/report. Its parser module is a compatibility re-export during migration; parsing implementation must live in this workspace.

Proxyctl retains:

- node database and duplicate handling;
- CLI output and user confirmation;
- destination-core compatibility checks;
- core adapters and runtime/TUN lifecycle.

The importer ecosystem owns:

- format detection and parsing;
- normalized nodes and profile containers;
- import warnings, skipped entries, and parser errors;
- bounded input handling within each format.

## Local development dependency

During initial extraction and local validation, Proxyctl may use a sibling path dependency. Distributable builds must use a pinned Git revision or a published crates.io version; do not rely on a sibling folder. Git dependencies on private repositories require the consuming environment to configure access.

## Compatibility gate

Do not remove the old parser implementation until the extracted crate passes its tests and Proxyctl's import end-to-end suite demonstrates equivalent behavior for all existing formats. Any changed warning text, skipped-entry behavior, or partial-import semantics must be deliberate and documented.
