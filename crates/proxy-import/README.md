# proxy-import

Feature-selectable facade for importing proxy and VPN links and configuration files.

This crate is part of [Proxy Importers](https://github.com/hosmaznazfar/proxy-importers), a modular Rust workspace for parsing and normalizing proxy and VPN configurations. It does not start a proxy, modify system networking, or execute imported configuration content.

## Feature selection

Disable default features when you want to keep the dependency graph small, then enable only the formats your application needs. See the [feature selection guide](https://github.com/hosmaznazfar/proxy-importers/blob/main/docs/FEATURES.md) for the complete feature graph and format boundaries.

## Documentation

- [Workspace overview and integration guide](https://github.com/hosmaznazfar/proxy-importers#readme)
- [Architecture](https://github.com/hosmaznazfar/proxy-importers/blob/main/docs/ARCHITECTURE.md)
- [Feature selection](https://github.com/hosmaznazfar/proxy-importers/blob/main/docs/FEATURES.md)
- [API documentation](https://docs.rs/proxy-import)

## Version

The workspace currently develops this crate as version **1.0.0**. Check the published crate page for registry availability before adding it as a dependency.

## License

MIT. See [LICENSE-MIT](LICENSE-MIT). The separate `proxy-import-mobile-decryptors` crate has additional third-party license notices; review its `LICENSES.md` before enabling or redistributing those decoder components.
