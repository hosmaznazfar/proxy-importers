# Developing an importer

## Implement the contract

Add a crate depending on `proxy-import-api`, `proxy-import-model`, and `proxy-import-report`. Implement `Importer` with stable metadata, conservative detection, and a safe `import` method.

An importer must:

1. Accept bytes, not assume that every input is UTF-8 text.
2. Apply bounded input, nesting, entry-count, and decompression limits before expensive work.
3. Treat filename extensions as hints only.
4. Return credential-free errors and skipped-entry reasons.
5. Preserve all representable settings in the shared model.
6. Emit structured warnings for privacy, security, format, and lossy-conversion concerns.
7. Never execute scripts, commands, hooks, or embedded payloads.
8. Never put secret values in warnings, errors, Debug output, or test failure messages.
9. Add synthetic fixtures and tests for malformed, oversized, ambiguous, and secret-bearing inputs.

## Register it

A consuming application adds the importer crate as an optional dependency and connects it to a Cargo feature. The application then registers the importer explicitly. The facade's `default_registry` demonstrates this pattern.

Cargo cannot automatically add an arbitrary third-party crate to another application's dependency graph. The consumer must choose and compile the crate. This is intentional: builds remain reproducible and auditable.

## Tests

Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, and `cargo test --workspace --all-features`. Use the `proxy-import-testkit` crate when the common fixture/contract test helpers are introduced.


## Release

Before publishing a crate, follow the repository [release checklist](RELEASE_CHECKLIST.md). Do not publish directly from unverified remote edits: pull locally, run focused and workspace checks, inspect the package contents, and verify that published dependencies resolve without local patches.
