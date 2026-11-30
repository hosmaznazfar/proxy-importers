# Architecture

## Goals

`proxy-importers` is a reusable Rust ecosystem for importing proxy and VPN configuration formats. Any Rust application can consume the public crates. Proxyctl is an initial consumer, not a dependency of this project.

The library owns format recognition, parsing, normalization, safe import diagnostics, and importer registration. The consuming application owns persistence, user interaction, destination-core compatibility, and runtime behavior.

## Workspace layers

- `proxy-import-model`: shared protocol/node/profile types. It has no dependency on Proxyctl or any proxy runtime.
- `proxy-import-report`: structured warnings, severity, categories, locations, skipped entries, and safe node-security analysis.
- `proxy-import-api`: public input/options/result/error types and the `Importer` trait.
- `proxy-import-core`: explicit registry, detection ordering, dispatch, and optional shared subscription decoding.
- `proxy-import-share-link`: share-link URI parsing.
- `proxy-import-structured`: sing-box, Xray, and SIP008 JSON parsing, with independent Cargo feature gates for each parser.
- `proxy-import-mihomo`: Mihomo/Clash YAML parsing.
- `proxy-import-openvpn`: bounded OpenVPN client-profile parsing.
- `proxy-import`: optional convenience facade and feature-controlled default registry.

## Import boundary

An importer converts source bytes into an `ImportDocument`. The document contains normalized `ProxyNode` values, an optional shared `ImportedProfile`, and an `ImportReport`. It does not write to a database or launch a proxy core.

A node is an individual connection definition. A profile is a configuration-level container for groups, routing, DNS, providers, and namespaced source extensions. Profile representation does not imply that a consumer can execute every profile feature. Consumers must report unsupported execution capabilities rather than silently flattening or discarding them.

## Registration and detection

Registration is explicit. `ImporterRegistry::register` receives importer instances compiled into the consuming binary. `detect` returns confidence-ranked matches; extensions are hints, not proof. The registry never discovers or loads arbitrary dynamic libraries.

The facade registers exactly the importer implementations selected by Cargo features. Applications that depend directly on importer crates can construct their own registry.

## Versioning

The workspace starts at `0.1.0`; public contracts are pre-1.0 and may evolve with migration notes. Once the trait, model, report, and options have real external consumers, the project should stabilize them and follow semantic versioning.
