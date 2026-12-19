# Release checklist

This checklist applies to the public importer workspace. Do not publish from an unverified GitHub-only edit; the maintainer must pull the commits, run the checks locally, inspect the package contents, and approve publication.

## 1. Code and test readiness

- [ ] Run `cargo fmt --all -- --check`.
- [ ] Run focused tests for every changed parser and regression case.
- [ ] Run `cargo test --workspace --all-features`.
- [ ] Run `cargo clippy --workspace --all-targets --all-features -- -D warnings`.
- [ ] Verify feature combinations, including no-default-features and each independently selectable importer feature.
- [ ] Confirm no test fixture, error, warning, Debug output, or progress document contains live credentials, subscription URLs, private keys, or device identifiers.
- [ ] Confirm locked/device-bound formats still fail closed and no script, hook, embedded command, or protected profile is executed or unlocked.

## 2. Versioning and package graph

- [ ] Keep all workspace crate versions aligned unless a deliberate dependency-graph reason requires an individual package version.
- [ ] The structured importer parser changes recorded in the coverage plan require a new patch release; do not republish modified source under the already-published 1.0.0 version.
- [ ] Update the package's docs.rs URL, README/changelog metadata, and workspace dependency constraints consistently with the chosen release version.
- [ ] Preserve the separately prepared share-link 1.0.1 work; do not overwrite or accidentally publish it as part of an unrelated package bump.
- [ ] Review the complete crates.io dependency graph and publish in dependency order if any internal crate versions are bumped.
- [ ] Confirm the facade's published dependency requirements can resolve the intended patched importer crate versions.

## 3. Package inspection

- [ ] Run `cargo package --list -p <crate>` for each crate to be released and inspect the exact included files.
- [ ] Run `cargo publish --dry-run -p <crate>` before any real publish.
- [ ] Verify licenses, third-party notices, README links, rust-version, feature declarations, and docs.rs metadata.
- [ ] Ensure no local path override, `[patch.crates-io]`, unpublished sibling dependency, local fixture secret, or development-only file is required by the published package.
- [ ] Verify independently that the published crate builds using only registry dependencies.

## 4. Proxyctl integration

- [ ] Keep Proxyctl's temporary local `[patch.crates-io]` override uncommitted and out of public release commits.
- [ ] After publication, update Proxyctl's lockfile from registry packages and verify the resolved versions; do not assume the lockfile picked up the new patch release.
- [ ] Run Proxyctl focused importer/adapter tests and full regression at the agreed phase boundary.
- [ ] Confirm each imported node's per-core compatibility status and that unsupported settings produce explicit warnings rather than silent loss.
- [ ] Confirm profile sections are archived separately and are not represented as active runtime behavior unless an adapter actually applies them.

## 5. Publication and final acceptance

- [ ] Publish only after local tests, Clippy, package inspection, and maintainer review are complete.
- [ ] Verify each released version on crates.io and docs.rs after publication.
- [ ] Tag the source commit corresponding to the published package versions.
- [ ] Update `FORMAT_STATUS.md`, `IMPORTER_COVERAGE_MATRIX.md`, and `IMPORTER_COVERAGE_PLAN.md` with exact released versions and evidence.
- [ ] Record the commit SHA, crate versions, commands run, results, and remaining limitations in the progress log.
- [ ] Do not claim full format support from parser acceptance alone; require field-level evidence, fixtures, and native validation where applicable.

