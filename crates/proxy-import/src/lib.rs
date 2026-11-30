//! Feature-selectable facade. Applications explicitly register the importers they enable.
pub use proxy_import_api as api;
pub use proxy_import_core::{ImporterRegistry, merge_warnings};
#[cfg(feature = "mihomo")]
pub use proxy_import_mihomo as mihomo;
pub use proxy_import_model as model;
#[cfg(feature = "ovpn")]
pub use proxy_import_openvpn as openvpn;
pub use proxy_import_report as report;
#[cfg(feature = "share-link")]
pub use proxy_import_share_link as share_link;
#[cfg(any(feature = "sing-box", feature = "xray", feature = "sip008"))]
pub use proxy_import_structured as structured;

/// Construct a registry containing exactly the importer crates enabled by Cargo features.
pub fn default_registry() -> ImporterRegistry {
    let mut registry = ImporterRegistry::new();
    #[cfg(feature = "share-link")]
    registry.register(proxy_import_share_link::ShareLinkImporter);
    #[cfg(any(feature = "sing-box", feature = "xray", feature = "sip008"))]
    registry.register(proxy_import_structured::StructuredJsonImporter);
    #[cfg(feature = "mihomo")]
    registry.register(proxy_import_mihomo::MihomoImporter);
    #[cfg(feature = "ovpn")]
    registry.register(proxy_import_openvpn::OpenVpnImporter);
    registry
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn default_registry_contains_only_compiled_importer_families() {
        let expected = cfg!(feature = "share-link") as usize
            + cfg!(any(
                feature = "sing-box",
                feature = "xray",
                feature = "sip008"
            )) as usize
            + cfg!(feature = "mihomo") as usize
            + cfg!(feature = "ovpn") as usize;
        assert_eq!(default_registry().importers().count(), expected);
    }
}
