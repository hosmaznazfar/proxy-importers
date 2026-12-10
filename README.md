# Proxy Importers

**A modular Rust workspace for importing proxy and VPN configurations.**

Proxy Importers gives Rust applications a shared API for reading supported links, subscriptions and configuration files. It can be used independently of Proxyctl. Choose the feature-selectable `proxy-import` facade, or depend on individual crates and register only the importers you need.

**Read this page in:** English · [فارسی](README.fa.md) · [Русский](README.ru.md) · [简体中文](README.zh-CN.md)

## Supported formats

| Cargo feature | Input |
|---|---|
| `share-link` | Proxy URI links and Base64-wrapped text subscriptions |
| `sing-box` | sing-box JSON outbounds |
| `xray` | Xray JSON outbounds, including the supported TCP HTTP-header subset |
| `sip008` | SIP008 Shadowsocks JSON |
| `mihomo` | Mihomo / Clash YAML |
| `ovpn` | OpenVPN client profile files (`.ovpn`) |
| `wireguard` | WireGuard `.conf` and standard-syntax-compatible WGTunnel exports |
| `amneziawg` | AmneziaWG `.conf` |
| `mobile-cleartext` | Selected mobile cleartext URI/JSON/Base64 payloads and NapsternetV formats |
| `mobile-http-injector` | Limited unlocked HTTP Injector EHI exports |
| `mobile-http-custom` | Limited HTTP Custom HC exports |
| `mobile-ha-tunnel` | Limited HA Tunnel Plus exports |
| `structured` | Convenience feature enabling `sing-box`, `xray` and `sip008` |

The facade's default feature set enables the importer families listed above. Disable default features to build a smaller dependency set. See [feature selection](docs/FEATURES.md) for exact feature relationships and examples.

## Mobile-format compatibility

Mobile configuration import has broad practical coverage for common NapsternetV and HTTP Custom variants, including `.nvpm`, `.nvpt` and `.hc` files. The user reports approximately 90% success across the mobile-format cases tested, while the broader real-world importer-file test set is approximately 95% successful overall. These are observed results from those samples, not universal compatibility guarantees or formal benchmarks.

The remaining compatibility-hardening set includes NPVS/NPVT generation and unlock edge cases, broader real-world `.ovpn` verification, and individual files that failed in the user's test set. Some less common variants, protected or device-bound profiles, alternate encryption/unlock methods, and app-specific settings remain unsupported or only partially mapped. Known examples include NPVTSUB1 and some NPVS unlock paths, as well as encrypted TLS Tunnel, DARK TUNNEL VPN and ZIVPN containers. A successful import means the configuration data was extracted and represented; it does not guarantee that every setting is preserved or that every destination proxy core can run it. The importer reports skipped entries and conversion limitations rather than treating an extension match alone as a successful decode.

See [format status](docs/FORMAT_STATUS.md) and [mobile-format research](docs/MOBILE_FORMAT_RESEARCH.md) for generation-by-generation details, evidence and limitations.

## Use the facade

The workspace currently declares version `1.0.0`. The example below shows feature selection; check the package registry before using it as a published dependency.

```toml
[dependencies]
proxy-import = { version = "1.0.0", default-features = false, features = [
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
    let _ = document;
    Ok(())
}
```

## Workspace crates

- `proxy-import-model`: shared normalized node and profile model.
- `proxy-import-report`: structured reports, warnings and security diagnostics.
- `proxy-import-api`: public importer contract, options, detection and errors.
- `proxy-import-core`: importer registry, dispatch and shared decoding.
- `proxy-import-share-link`, `proxy-import-structured`, `proxy-import-mihomo`, `proxy-import-openvpn`, `proxy-import-wireguard`: format-specific importers.
- `proxy-import-mobile-cleartext`: bounded mobile payload parsing and supported cleartext extraction.
- `proxy-import-mobile-decryptors`: isolated format-specific decryption primitives with their applicable license notices.
- `proxy-import`: optional feature-selectable facade.

Individual crates can also be integrated directly. See [architecture](docs/ARCHITECTURE.md), [feature selection](docs/FEATURES.md) and [importer development](docs/IMPORTER_DEVELOPMENT.md).

## Integration and validation status

The library is integrated into Proxyctl as its shared importer implementation. Proxyctl constructs the public import input, invokes the registry, and consumes the structured document/report; parsing remains owned by this workspace rather than duplicated in Proxyctl. The two repositories are maintained independently. Remaining work is format compatibility hardening, not a redesign of the integration.

The reported approximately 95% success rate refers to the user's tested file sample and should not be generalized to every version, export mode, or encrypted profile. Keep unresolved files as regression fixtures with secrets removed, and distinguish parser acceptance from per-core runtime compatibility.

## API output and compatibility

Importers return an `ImportDocument` containing normalized nodes, an optional shared `ImportedProfile`, and an `ImportReport`. Warnings have a structured representation suitable for concise user-facing messages and more detailed developer diagnostics.

Recognizing or importing a format does not guarantee that a particular proxy core can run every imported node. Some protocols are preserved as generic URL data with a compatibility warning rather than converted into a dedicated normalized node. The consuming application is responsible for persistence, destination-core compatibility, user interaction and runtime behavior. Proxyctl currently persists normalized node records; profile-level settings that cannot be persisted are reported as lossy conversion.

## Security

Treat configuration files from unknown sources as untrusted input. Importers use bounded parsing, do not execute imported scripts or commands, and must not expose secrets in errors, warnings or debug output. They do not write imported data to a database or bypass application/device locks. Review [security requirements](docs/SECURITY.md) before integrating the library.

## Build and test

Run these commands from the workspace root:

```sh
cargo check --workspace --all-features
cargo test --workspace --all-features
cargo clippy --workspace --all-features -- -D warnings
```

To check a smaller feature set:

```sh
cargo check -p proxy-import --no-default-features --features ovpn
```

Generate local API documentation:

```sh
cargo doc --workspace --no-deps --open
```

## License

See [LICENSE-MIT](LICENSE-MIT) and the license notices shipped with individual components. Some isolated mobile decoder components have separate license terms; review their notices before enabling or redistributing those features.
