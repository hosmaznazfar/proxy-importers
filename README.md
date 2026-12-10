# Proxy Importers

**A modular Rust library for reading proxy and VPN configuration formats.**

Proxy Importers turns different configuration formats into a shared, application-friendly data model. It can be embedded in Rust applications, used through a feature-selectable facade, or integrated crate by crate. Proxyctl is one consumer; it is not required by the library.

**Languages:** English · [فارسی](README.fa.md) · [Русский](README.ru.md) · [简体中文](README.zh-CN.md)

---

## Why use it?

Proxy and VPN configurations arrive as links, subscriptions, JSON, YAML, and profile files. Each format has its own structure and edge cases. This workspace provides a common importer API, normalized models, and consistent reports so applications do not need to build every parser from scratch.

## Supported formats

| Importer / feature | Input |
|---|---|
| `share-link` | Proxy URI links and Base64-wrapped text subscriptions |
| `sing-box` | sing-box JSON outbounds |
| `xray` | Xray JSON outbounds |
| `sip008` | SIP008 Shadowsocks JSON |
| `mihomo` | Mihomo / Clash YAML |
| `ovpn` | OpenVPN `.ovpn` profiles |
| `structured` | Convenience feature enabling `sing-box`, `xray`, and `sip008` |

The facade's default feature set enables the supported importers. You can disable defaults and compile only what your application needs.

## Add it to a Rust project

For the current workspace API version:

```toml
[dependencies]
proxy-import = { version = "0.1.0", default-features = false, features = ["ovpn"] }
```

For example, to enable selected formats:

```toml
[dependencies]
proxy-import = { version = "0.1.0", default-features = false, features = [
  "share-link",
  "sing-box",
  "mihomo",
  "ovpn",
] }
```

The facade registers only the enabled importer crates. You can also depend directly on an individual importer crate and register it with `ImporterRegistry`.

## Workspace layout

| Crate | Responsibility |
|---|---|
| `proxy-import-model` | Shared normalized node and profile types |
| `proxy-import-report` | Import reports, warnings, and security diagnostics |
| `proxy-import-api` | Public importer contract and options |
| `proxy-import-core` | Registry, dispatch, and shared decoding |
| `proxy-import-share-link` | URI and text-subscription imports |
| `proxy-import-structured` | sing-box, Xray, and SIP008 JSON |
| `proxy-import-mihomo` | Mihomo / Clash YAML |
| `proxy-import-openvpn` | OpenVPN profiles |
| `proxy-import` | Optional feature-selectable facade |

## A design that treats input carefully

Configuration files are untrusted input and may contain credentials or unsafe references.

- Importers do not execute scripts or commands found in imported data.
- Original source files are read-only.
- Secret values are redacted from normal and developer diagnostics.
- Warnings use a shared structured format, so applications can present readable messages while retaining machine-readable severity and location.
- Parsing limits and external-reference rules are part of the security model.

Read [the security requirements](docs/SECURITY.md) before integrating the library with untrusted files.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Feature selection](docs/FEATURES.md)
- [Importer development](docs/IMPORTER_DEVELOPMENT.md)
- [Migration notes](docs/MIGRATION.md)
- [Security requirements](docs/SECURITY.md)

## Build and test

This repository is a Rust workspace. From its root:

```sh
cargo check --workspace --all-features
cargo test --workspace --all-features
cargo clippy --workspace --all-features -- -D warnings
```

For a smaller build, check only the formats your application enables. For example:

```sh
cargo check -p proxy-import --no-default-features --features ovpn
```

## Project status

The workspace currently provides share-link, structured JSON, Mihomo YAML, and OpenVPN importers with a shared API, model, and report layer. The public API and supported format set may evolve as additional integrations are developed.

## License

See [LICENSE-MIT](LICENSE-MIT).
