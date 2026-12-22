# proxy-import-structured

Import sing-box, Xray, and SIP008 structured JSON configuration formats.

This crate is part of [Proxy Importers](https://github.com/hosmaznazfar/proxy-importers), a modular Rust workspace for parsing and normalizing proxy and VPN configurations. It does not start a proxy, modify system networking, or execute imported configuration content.

## Documentation

- [Workspace overview and integration guide](https://github.com/hosmaznazfar/proxy-importers#readme)
- [Architecture](https://github.com/hosmaznazfar/proxy-importers/blob/main/docs/ARCHITECTURE.md)
- [Feature selection](https://github.com/hosmaznazfar/proxy-importers/blob/main/docs/FEATURES.md)
- [API documentation](https://docs.rs/proxy-import-structured)

## sing-box schema versions

The legacy `sing-box` Cargo feature retains the stable sing-box 1.14.10 schema behavior. Enable `sing-box-1-14` or `sing-box-1-15` to compile the corresponding explicit schema track. The 1.15 track currently targets prerelease `1.15.0-beta.4`; it is not labelled stable or LTS.

Use `SingBoxJsonImporter::new(SingBoxVersion::V1_14_10)` or `SingBoxJsonImporter::new(SingBoxVersion::V1_15_0Beta4)` when importing a full `ImportDocument` with an explicitly selected version. The lower-level `parse_profile_detailed_with_singbox_version` API is also available. The legacy `StructuredJsonImporter` remains version-defaulted for compatibility. When both tracks are enabled, register only the version-selected importer you intend to use; the two instances share the same importer ID.

## Version

The workspace currently develops this crate as version **1.0.0**. Check the published crate page for registry availability before adding it as a dependency.

## License

MIT. See [LICENSE-MIT](LICENSE-MIT). The separate `proxy-import-mobile-decryptors` crate has additional third-party license notices; review its `LICENSES.md` before enabling or redistributing those decoder components.
