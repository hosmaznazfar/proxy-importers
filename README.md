# Proxy Importers

**A modular Rust library for turning proxy and VPN configuration files into application-ready data.**

Proxy Importers gives Rust applications one consistent way to read supported proxy formats. Use the feature-selectable facade for convenience, or integrate individual importer crates when you want tighter control. It can be used independently of proxyctl.

<<<<<<< HEAD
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
=======
- `proxy-import-model`: shared normalized node and profile model.
- `proxy-import-report`: structured warnings, security diagnostics and import reports.
- `proxy-import-api`: public importer contract, options, detection and errors.
- `proxy-import-core`: explicit registry and dispatch.
- `proxy-import-share-link`, `proxy-import-structured`, `proxy-import-mihomo`, `proxy-import-openvpn`, `proxy-import-wireguard`: format importers.
- `proxy-import-mobile-cleartext`: bounded mobile payload import, including NapsternetV NPVO1/NPVT1/NPVS, HA Tunnel Plus passphrase exports, unlocked HTTP Injector EHI Xray/V2Ray exports, HTTP Custom HC Xray/V2Ray exports and manual-key legacy SSH profiles, and cleartext extraction for selected app extensions.
- `proxy-import-mobile-decryptors`: isolated HA Tunnel/EHI/HC decryption primitives with bundled MIT and custom-license notices, enabled only by their compile-time importer features.
- `proxy-import`: optional feature-selectable facade.

## Use the facade

```toml
proxy-import = { version = "0.1", default-features = false, features = ["ovpn", "share-link", "wireguard"] }
```

Then use the compiled registry:

```rust
use proxy_import::{api::{ImportInput, ImportOptions}, default_registry};

fn import_profile(profile_bytes: &[u8]) -> Result<(), proxy_import::api::ImportError> {
    let registry = default_registry();
    let input = ImportInput { name: Some("profile.conf"), bytes: profile_bytes };
    let document = registry.import(&input, &ImportOptions::default())?;
    let _ = document;
    Ok(())
}
```

See [feature selection](docs/FEATURES.md) for all formats, isolated build examples and direct-crate registration.

## Current format coverage

- URI links/subscriptions, including the URL schemes advertised by installed Throne and v2rayN clients; generic protocol URLs are preserved with compatibility warnings when no dedicated converter exists
- sing-box JSON, Xray JSON, SIP008 JSON
- Mihomo/Clash YAML
- OpenVPN .ovpn profiles
- Standard WireGuard .conf and syntax-compatible WGTunnel exports
- AmneziaWG .conf with its obfuscation fields
- NapsternetV NPVO1, NPVT1 legacy containers, and creator-passphrase NPVS Gen-1/Gen-2; cleartext URI/JSON and single-layer Base64 subscriptions in selected mobile tunnel export extensions

NPVTSUB1 and the proprietary encrypted/locked variants of HA Tunnel Plus, HTTP Injector, HTTP Custom, TLS Tunnel, Dark Tunnel and ZIVPN are not decoded. NPVT1 is a legacy three-chunk encrypted container and is supported with explicit warnings about unauthenticated encryption and unenforced lock policy. Other mobile extensions accept only validated cleartext URI/JSON or single-layer Base64 subscription payloads.

See [format status](docs/FORMAT_STATUS.md) for the exact support matrix and limitations.

## Public API and diagnostics

Importers return an `ImportDocument` containing normalized nodes, an optional shared `ImportedProfile` and an `ImportReport`. Warnings are structured once and can be rendered in concise human-readable or detailed developer modes. Developer details must remain redacted; they are not permission to print secrets. The consumer owns persistence, destination-core compatibility, user interaction and runtime behavior.
>>>>>>> 816172d (commit)

```toml
[dependencies]
proxy-import = { version = "0.1.0", default-features = false, features = [
  "share-link",
  "sing-box",
  "mihomo",
  "ovpn",
] }
```

<<<<<<< HEAD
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
=======
Importers process untrusted files and apply bounded-input handling. Importers never execute imported scripts or commands, never write imported data into a database, and must not expose secrets through errors, warnings or debug output. See [security requirements](docs/SECURITY.md).

## Status and migration

The API remains pre-1.0; see [architecture](docs/ARCHITECTURE.md), [importer development](docs/IMPORTER_DEVELOPMENT.md) and [migration](docs/MIGRATION.md).
>>>>>>> 816172d (commit)
