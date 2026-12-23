# proxy-import-structured

Import sing-box, Xray, and SIP008 structured JSON configuration formats.

This crate is part of [Proxy Importers](https://github.com/hosmaznazfar/proxy-importers), a modular Rust workspace for parsing and normalizing proxy and VPN configurations. It does not start a proxy, modify system networking, or execute imported configuration content.

## Documentation

- [Workspace overview and integration guide](https://github.com/hosmaznazfar/proxy-importers#readme)
- [Architecture](https://github.com/hosmaznazfar/proxy-importers/blob/main/docs/ARCHITECTURE.md)
- [Feature selection](https://github.com/hosmaznazfar/proxy-importers/blob/main/docs/FEATURES.md)
- [API documentation](https://docs.rs/proxy-import-structured)

## sing-box schema versions

The shared `sing-box-core` feature compiles the common importer implementation. The independently selectable `sing-box-1-14` and `sing-box-1-15` features compile the stable 1.14.11 and prerelease 1.15.0-beta.5 schema tracks respectively. The 1.15 track is not labelled stable or LTS. The legacy `sing-box` feature remains a backwards-compatible facade for the stable 1.14.11 track.

The public enum variant names are stable track identifiers retained for source compatibility; they do not encode the current patch or beta release. For a core-specific registry, register `SingBoxJsonImporter::new(SingBoxVersion::V1_14_10)` or `SingBoxJsonImporter::new(SingBoxVersion::V1_15_0Beta4)` explicitly. Each instance has its own stable registry ID (`sing-box-json-v1-14` or `sing-box-json-v1-15`), so both versions can coexist in one registry. The lower-level `parse_profile_detailed_with_singbox_version` API is also available. The legacy `StructuredJsonImporter` remains available for compatibility: it defaults to stable 1.14.11 when both tracks are compiled, and to beta5 when only the 1.15 track is compiled. Version-only builds do not silently auto-register this defaulting importer in `proxy_import::default_registry()`; applications should register the explicit versioned importer that matches their target core.

## Version

The workspace currently develops this crate as version **1.0.0**. Check the published crate page for registry availability before adding it as a dependency.

## License

MIT. See [LICENSE-MIT](LICENSE-MIT). The separate `proxy-import-mobile-decryptors` crate has additional third-party license notices; review its `LICENSES.md` before enabling or redistributing those decoder components.
