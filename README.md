# Proxy Importers

**A modular Rust workspace for importing proxy and VPN configurations.**

Proxy Importers provides reusable Rust crates for detecting, parsing, and normalizing proxy links, subscriptions, and configuration files. It is independent of Proxyctl: any Rust application can use the public API, or compose individual importer crates in its own registry.

**Read this page in:** English · [فارسی](README.fa.md) · [Русский](README.ru.md) · [简体中文](README.zh-CN.md)

## What it provides

- Content-aware format detection and explicit importer registration.
- A shared normalized node/profile model.
- Structured warnings, skipped-entry diagnostics, and security-aware reporting.
- Compile-time feature selection so consumers can include only the formats they need.
- No database, proxy runtime, system networking changes, or execution of imported scripts.

## Supported importer features

| Cargo feature | Input |
|---|---|
| `share-link` | Proxy URI links and Base64-wrapped text subscriptions |
| `sing-box` | sing-box JSON outbounds |
| `xray` | Xray JSON outbounds, including the supported TCP HTTP-header subset |
| `sip008` | SIP008 Shadowsocks JSON |
| `mihomo` | Mihomo / Clash YAML |
| `ovpn` | OpenVPN client profiles (`.ovpn`) |
| `wireguard` | WireGuard `.conf` and standard-syntax-compatible WGTunnel exports |
| `amneziawg` | AmneziaWG `.conf` |
| `mobile-cleartext` | Supported mobile URI/JSON/Base64 payloads and NapsternetV variants |
| `mobile-http-injector` | Selected unlocked HTTP Injector EHI exports |
| `mobile-http-custom` | Selected HTTP Custom HC exports |
| `mobile-ha-tunnel` | Selected HA Tunnel Plus exports |
| `structured` | Convenience feature enabling `sing-box`, `xray`, and `sip008` |

The facade's default feature set enables the importer families above. Disable default features and select only the formats your application needs. See [feature selection](docs/FEATURES.md) for the exact feature graph and format boundaries.

## Compatibility notes

Common NapsternetV and HTTP Custom variants—including `.nvpm`, `.nvpt`, and `.hc`—have broad practical coverage. Selected NPVS/NPVT generations and unlock methods are implemented, but other generations, protected/device-bound exports, and some app-specific settings remain partial or unsupported. Encrypted TLS Tunnel, DARK TUNNEL VPN, and ZIVPN containers are not generally supported.

In the current manually tested sample, approximately 90% of mobile-format files and 95% of importer files overall were imported successfully. These are sample-specific observations, not formal benchmarks or guarantees for every application version or export mode. Remaining work includes NPVS/NPVT edge cases, broader real-world `.ovpn` verification, and individual failing fixtures.

A successful import means that configuration data was extracted and represented. It does not guarantee that every setting was preserved or that a destination proxy core can run the resulting node. See [format status](docs/FORMAT_STATUS.md) and [mobile-format research](docs/MOBILE_FORMAT_RESEARCH.md) for detailed limitations.

## Quick start

The workspace currently declares version `1.0.0`. The repositories are maintained separately. For local development alongside Proxyctl, check out both repositories as sibling directories and add the facade as a path dependency:

```toml
[dependencies]
proxy-import = { path = "../proxy-importers/crates/proxy-import", default-features = false, features = [
  "share-link",
  "sing-box",
  "mihomo",
  "ovpn",
] }
```

A minimal registry-based import:

```rust
use proxy_import::{api::{ImportInput, ImportOptions}, default_registry};

fn import_profile(bytes: &[u8]) -> Result<(), proxy_import::api::ImportError> {
    let registry = default_registry();
    let input = ImportInput {
        name: Some("profile.conf"),
        bytes,
    };
    let document = registry.import(&input, &ImportOptions::default())?;

    println!("Imported {} nodes", document.nodes.len());
    Ok(())
}
```

The path-dependency example is for a local checkout. If using a published package, use the version and registry source actually published for this workspace; do not assume that a GitHub repository automatically implies a crates.io release.

## Workspace design

| Crate | Responsibility |
|---|---|
| `proxy-import-model` | Shared normalized node and profile types |
| `proxy-import-report` | Structured warnings, skipped entries, and security diagnostics |
| `proxy-import-api` | Public input/options/result types and importer contract |
| `proxy-import-core` | Registry, content detection, dispatch, and shared decoding |
| `proxy-import-share-link` | Share-link URI parsing |
| `proxy-import-structured` | sing-box, Xray, and SIP008 JSON importers |
| `proxy-import-mihomo` | Mihomo / Clash YAML importer |
| `proxy-import-openvpn` | OpenVPN profile importer |
| `proxy-import-wireguard` | WireGuard and AmneziaWG importers |
| `proxy-import-mobile-cleartext` | Supported mobile payload parsing |
| `proxy-import-mobile-decryptors` | Isolated format-specific decryption primitives |
| `proxy-import` | Optional feature-selectable facade |

The library owns format detection, parsing, normalization, and import diagnostics. The consuming application owns persistence, user interaction, destination-core compatibility, and runtime behavior. Proxyctl is one consumer; it delegates to this workspace rather than maintaining duplicate parsers.

See [architecture](docs/ARCHITECTURE.md), [feature selection](docs/FEATURES.md), and [importer development](docs/IMPORTER_DEVELOPMENT.md).

## Import result and security model

Importers return an `ImportDocument` containing normalized nodes, an optional shared `ImportedProfile`, and an `ImportReport`. The report can describe warnings, skipped entries, and conversion limitations in a structured form suitable for both user-facing messages and developer diagnostics.

Treat files from unknown sources as untrusted input. Importers use bounded parsing, do not execute embedded scripts or commands, and must not expose secrets in errors, warnings, or debug output. They do not persist imported data or bypass application/device locks. Review [security requirements](docs/SECURITY.md) before integrating the library.

## Build and test

Run from the workspace root:

```sh
cargo check --workspace --all-features
cargo test --workspace --all-features
cargo clippy --workspace --all-features -- -D warnings
```

Check a minimal feature selection:

```sh
cargo check -p proxy-import --no-default-features --features ovpn
```

Generate local API documentation:

```sh
cargo doc --workspace --no-deps --open
```

## License

The workspace package metadata declares MIT. Some isolated mobile decoder components carry separate license terms; review their notices before enabling or redistributing those features.
