//! Feature-selectable facade. Applications explicitly register compiled importer crates.
pub use proxy_import_api as api;
pub use proxy_import_core::{ImporterRegistry, merge_warnings};
#[cfg(feature = "mihomo")]
pub use proxy_import_mihomo as mihomo;
#[cfg(feature = "mobile-cleartext")]
pub use proxy_import_mobile_cleartext as mobile_cleartext;
pub use proxy_import_model as model;
#[cfg(feature = "ovpn")]
pub use proxy_import_openvpn as openvpn;
pub use proxy_import_report as report;
#[cfg(feature = "share-link")]
pub use proxy_import_share_link as share_link;
#[cfg(any(
    feature = "sing-box",
    feature = "sing-box-1-14",
    feature = "sing-box-1-15",
    feature = "xray",
    feature = "sip008"
))]
pub use proxy_import_structured as structured;
#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
pub use proxy_import_wireguard as wireguard;
pub fn default_registry() -> ImporterRegistry {
    #[allow(unused_mut)]
    let mut registry = ImporterRegistry::new();
    #[cfg(feature = "share-link")]
    registry.register(proxy_import_share_link::ShareLinkImporter);
    #[cfg(any(
        feature = "sing-box",
        feature = "sing-box-1-14",
        feature = "sing-box-1-15",
        feature = "xray",
        feature = "sip008"
    ))]
    registry.register(proxy_import_structured::StructuredJsonImporter);
    #[cfg(feature = "mihomo")]
    registry.register(proxy_import_mihomo::MihomoImporter);
    #[cfg(feature = "ovpn")]
    registry.register(proxy_import_openvpn::OpenVpnImporter);
    #[cfg(feature = "wireguard")]
    registry.register(proxy_import_wireguard::WireGuardImporter);
    #[cfg(feature = "amneziawg")]
    registry.register(proxy_import_wireguard::AmneziaWgImporter);
    #[cfg(feature = "mobile-cleartext")]
    registry.register(proxy_import_mobile_cleartext::MobileCleartextImporter);
    registry
}
#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "mobile-cleartext")]
    use api::Importer as _;
    #[test]
    fn registry_contains_only_enabled_families() {
        let expected = cfg!(feature = "share-link") as usize
            + cfg!(any(
                feature = "sing-box",
                feature = "xray",
                feature = "sip008",
                feature = "sing-box-1-14",
                feature = "sing-box-1-15"
            )) as usize
            + cfg!(feature = "mihomo") as usize
            + cfg!(feature = "ovpn") as usize
            + cfg!(feature = "wireguard") as usize
            + cfg!(feature = "amneziawg") as usize
            + cfg!(feature = "mobile-cleartext") as usize;
        assert_eq!(default_registry().importers().count(), expected);
    }
    #[cfg(feature = "mobile-cleartext")]
    #[test]
    fn opaque_mobile_extension_is_not_misclassified_as_encrypted_without_a_format_marker() {
        let input = api::ImportInput {
            name: Some("locked.hat"),
            bytes: b"opaque-encrypted-payload",
        };
        let result = default_registry().import(&input, &api::ImportOptions::default());
        assert!(
            matches!(result, Err(api::ImportError::UnrecognizedFormat)),
            "unexpected result: {result:?}"
        );
    }
    #[cfg(feature = "mobile-cleartext")]
    #[test]
    fn mobile_extensions_are_recognized_as_possible_candidates_without_claiming_decode() {
        let importer = mobile_cleartext::MobileCleartextImporter;
        for extension in [
            "npvs", "npvt", "npv4", "inpv", "hat", "ha", "ehi", "hc", "tls", "dark", "drak", "dt",
            "ziv",
        ] {
            let name = format!("fixture.{extension}");
            let input = api::ImportInput {
                name: Some(&name),
                bytes: b"opaque",
            };
            assert_eq!(
                importer.detect(&input).confidence,
                api::DetectionConfidence::Possible,
                "{extension}"
            );
        }
    }
}
