# Proxy Importers

A reusable Rust importer ecosystem for proxy and VPN configuration formats. It is designed for independent use by Rust applications; Proxyctl is an initial consumer, not a dependency.

## Workspace crates

- `proxy-import-model`: shared normalized node and profile model.
- `proxy-import-report`: shared warnings, security diagnostics and import reports.
- `proxy-import-api`: public importer contract.
- `proxy-import-core`: explicit registry and dispatch.
- `proxy-import-share-link`, `proxy-import-structured`, `proxy-import-mihomo`, `proxy-import-openvpn`: format implementations.
- `proxy-import`: optional facade with Cargo feature selection.

## Feature selection

```toml
proxy-import = { version = "0.1", default-features = false, features = ["ovpn"] }
```

The `proxy-import` facade registers only enabled importer crates. Applications can also depend directly on individual importer crates and register them explicitly.

## Security

Warnings are structured once and can be rendered in concise human-readable or detailed developer modes. Developer details must remain redacted; they are not permission to print secrets. Importers never execute imported scripts or commands.

## Status

Initial extraction workspace. Existing share-link, structured JSON, Mihomo YAML, and OpenVPN parser implementations have been moved into these crates. Proxyctl now consumes the facade locally. The API remains pre-1.0 while third-party integration and new format importers are developed.
