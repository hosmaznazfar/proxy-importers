# Proxy Importers

**A modular Rust library for turning proxy and VPN configuration files into application-ready data.**

Proxy Importers gives Rust applications one consistent way to read supported proxy formats. Use the feature-selectable facade for convenience, or integrate individual importer crates when you want tighter control. It can be used independently of proxyctl.

**Read this page in:** English · [فارسی](README.fa.md) · [Русский](README.ru.md) · [简体中文](README.zh-CN.md)

---

## Supported formats

| Feature | Input |
|---|---|
| `share-link` | Proxy URI links and Base64-wrapped text subscriptions |
| `sing-box` | sing-box JSON outbounds |
| `xray` | Xray JSON outbounds |
| `sip008` | SIP008 Shadowsocks JSON |
| `mihomo` | Mihomo / Clash YAML |
| `ovpn` | OpenVPN `.ovpn` profiles |
| `structured` | Convenience feature enabling `sing-box`, `xray`, and `sip008` |

The facade enables the supported importers by default. You can turn off default features and compile only the formats your application needs.

## Add it to a Rust project

The facade crate is named `proxy-import`. For the current workspace package version:

```toml
[dependencies]
proxy-import = { version = "0.1.0", default-features = false, features = ["ovpn"] }
```

For example, to enable a few formats:

```toml
[dependencies]
proxy-import = { version = "0.1.0", default-features = false, features = [
  "share-link",
  "sing-box",
  "mihomo",
  "ovpn",
] }
```

The version above describes the current workspace package version; check the package registry before relying on it as a published dependency.

## How the workspace is organized

| Crate | What it provides |
|---|---|
| `proxy-import-model` | Shared node and profile data types |
| `proxy-import-report` | Import reports, warnings, and security diagnostics |
| `proxy-import-api` | The public importer interface and options |
| `proxy-import-core` | Registry, dispatch, and shared decoding |
| `proxy-import-share-link` | URI and text-subscription import |
| `proxy-import-structured` | sing-box, Xray, and SIP008 JSON import |
| `proxy-import-mihomo` | Mihomo / Clash YAML import |
| `proxy-import-openvpn` | OpenVPN profile import |
| `proxy-import` | Feature-selectable facade |

You can use the facade, or depend on an individual importer crate and register it with `ImporterRegistry`.

## Handling untrusted configuration safely

Configuration files may contain credentials, unexpected values, or references to external resources. Treat files from unknown sources as untrusted input.

- Importers do not execute scripts or commands found in imported data.
- Original source files are read-only.
- Secret values are redacted from normal reports and developer diagnostics.
- Warnings share a structured format, allowing applications to show readable messages while retaining severity and location.
- Parsing limits and external-reference rules are part of the security model.

Review the [security requirements](docs/SECURITY.md) before accepting untrusted files in your application.

## Build and test from source

This repository is a Rust workspace. From its root, run:

```sh
cargo check --workspace --all-features
cargo test --workspace --all-features
cargo clippy --workspace --all-features -- -D warnings
```

To check a smaller feature set:

```sh
cargo check -p proxy-import --no-default-features --features ovpn
```

Generate local API documentation with:

```sh
cargo doc --workspace --no-deps --open
```

## Project status

The workspace currently includes share-link, structured JSON, Mihomo YAML, and OpenVPN importers with shared API, model, and reporting crates. The API and supported formats may evolve as the project grows.

## License

See [LICENSE-MIT](LICENSE-MIT).
