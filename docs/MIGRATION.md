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

During the initial extraction, Proxyctl uses a sibling path dependency at `../proxy-importers/crates/proxy-import`. Before publishing or pushing the Proxyctl dependency change, publish the importer repository to the chosen Git remote and replace the local path dependency with a pinned Git or crates.io dependency. Do not leave a sibling path dependency in a distributable Proxyctl revision.

## Compatibility gate

Do not remove the old parser implementation until the extracted crate passes its tests and Proxyctl's import end-to-end suite demonstrates equivalent behavior for all existing formats. Any changed warning text, skipped-entry behavior, or partial-import semantics must be deliberate and documented.
