//! Cleartext importers for selected mobile tunnel export containers.
use base64::{Engine as _, engine::general_purpose};
#[cfg(feature = "http-injector")]
mod ehi;
#[cfg(feature = "ha-tunnel")]
mod ha_tunnel;
#[cfg(feature = "http-custom")]
mod hc;
mod napsternetv;
mod npvs_encrypted;
mod npvt_cipher;
mod npvt_legacy;
use proxy_import_api::{
    DetectionResult, ImportDocument, ImportError, ImportInput, ImportOptions, Importer,
    ImporterMetadata,
};
use proxy_import_model::{ImportSource, ImportedProfile, ProfileSection};
use proxy_import_report::{
    ImportLocation, ImportWarning, WarningCategory, WarningSeverity, WarningSource,
    analyze_node_security,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
const MAX: usize = 32 * 1024 * 1024;
const EXT: &[&str] = &[
    "npvs", "npvt", "npv4", "inpv", "hat", "ha", "ehi", "hc", "tls", "dark", "drak", "dt", "ziv",
];
fn extension(i: &ImportInput<'_>) -> Option<String> {
    i.extension().map(|e| e.trim().to_ascii_lowercase())
}

fn pending_encrypted_format_reason(extension: &str) -> Option<&'static str> {
    match extension {
        "npv4" | "inpv" => Some(
            "This file uses the separate NPV Tunnel NPV4/INPV family. Its subtraction-cipher framing and version rules are not verified, so Proxyctl will not guess a decoder.",
        ),
        "tls" => Some(
            "This appears to be a TLS Tunnel export, but the encrypted format's current key/version workflow is not established. Cleartext URI and JSON exports are supported.",
        ),
        "dark" | "drak" | "dt" => Some(
            "This appears to be an encrypted DARK TUNNEL VPN export. The extension alone cannot identify its exact app generation, and no license-compatible, fixture-verified decoder is integrated. Cleartext URI and JSON exports are supported.",
        ),
        "ziv" => Some(
            "This appears to be an encrypted ZIVPN export. Its versioned decryption and lock-policy handling are not established; cleartext URI and JSON exports are supported.",
        ),
        _ => None,
    }
}
fn links_from_text(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim().trim_matches('\u{feff}');
            (line.contains("://") && proxy_import_share_link::parse_proxy_url(line).is_ok())
                .then(|| line.to_owned())
        })
        .collect()
}

fn text_profile(i: &ImportInput<'_>) -> Option<Vec<String>> {
    let text = std::str::from_utf8(i.bytes).ok()?;
    let direct = links_from_text(text);
    if !direct.is_empty() {
        return Some(direct);
    }

    // Some mobile clients export a plain subscription body as Base64 even when
    // the filename uses an app-specific extension. Decode only a single bounded
    // UTF-8 layer, and accept it only when it contains valid proxy share links.
    let compact: String = text
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace())
        .collect();
    if compact.len() < 16 || compact.len() > MAX * 2 || compact.len() % 4 == 1 {
        return None;
    }
    let decoded = general_purpose::STANDARD
        .decode(&compact)
        .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(&compact))
        .or_else(|_| general_purpose::URL_SAFE.decode(&compact))
        .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(&compact))
        .ok()?;
    let decoded = std::str::from_utf8(&decoded).ok()?;
    let links = links_from_text(decoded);
    (!links.is_empty()).then_some(links)
}
fn json_profile(i: &ImportInput<'_>) -> Option<Value> {
    serde_json::from_str(std::str::from_utf8(i.bytes).ok()?.trim()).ok()
}
fn find_links(v: &Value) -> Option<Vec<String>> {
    let mut out = Vec::new();
    collect(v, &mut out);
    if out.is_empty() { None } else { Some(out) }
}

#[cfg(any(
    feature = "http-injector",
    feature = "http-custom",
    feature = "ha-tunnel"
))]
fn parse_xray_config(value: &Value) -> Result<Vec<proxy_import_model::ProxyNode>, ImportError> {
    let text = match value {
        Value::String(text) => text.clone(),
        value => value.to_string(),
    };
    let parsed = proxy_import_structured::parse_profile_detailed(&text).map_err(|_| {
        ImportError::InvalidInput("embedded Xray JSON is malformed or has no outbounds".into())
    })?;
    if parsed.nodes.is_empty() || !parsed.skipped.is_empty() {
        return Err(ImportError::UnsupportedRequiredSettings);
    }
    Ok(parsed.nodes)
}

#[cfg(any(
    feature = "http-injector",
    feature = "http-custom",
    feature = "ha-tunnel"
))]
#[allow(clippy::too_many_arguments)]
fn build_mobile_document(
    input: &ImportInput<'_>,
    importer_id: &str,
    format: &str,
    format_version: Option<String>,
    section: &str,
    decoded: Value,
    nodes: Vec<proxy_import_model::ProxyNode>,
    warnings: Vec<ImportWarning>,
) -> ImportDocument {
    let mut document = ImportDocument {
        source: Some(ImportSource {
            importer_id: importer_id.into(),
            format: format.into(),
            format_version: format_version.clone(),
            display_name: input.name.map(str::to_owned),
        }),
        nodes,
        profile: Some(ImportedProfile {
            name: input.name.map(str::to_owned),
            format: format.into(),
            format_version,
            sections: BTreeMap::from([(
                section.into(),
                ProfileSection {
                    fields: BTreeMap::from([("decoded_profile".into(), decoded)]),
                },
            )]),
        }),
        ..ImportDocument::default()
    };
    document.report.imported_entries = document.nodes.len();
    for (index, node) in document.nodes.iter().enumerate() {
        for mut warning in analyze_node_security(node) {
            warning.importer_id = Some(importer_id.into());
            warning.location = Some(ImportLocation {
                entry: Some(index + 1),
                path: None,
                label: None,
            });
            document.report.push_warning(warning);
        }
    }
    for warning in warnings {
        document.report.push_warning(warning);
    }
    document
}
fn collect(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => {
            if s.contains("://") && proxy_import_share_link::parse_proxy_url(s.trim()).is_ok() {
                out.push(s.trim().to_string());
            }
        }
        Value::Array(a) => {
            for x in a {
                collect(x, out)
            }
        }
        Value::Object(o) => {
            for x in o.values() {
                collect(x, out)
            }
        }
        _ => {}
    }
}
#[cfg(test)]
fn extract(i: &ImportInput<'_>) -> Result<ImportDocument, ImportError> {
    extract_with_password(i, None)
}

fn extract_with_password(
    i: &ImportInput<'_>,
    password: Option<&str>,
) -> Result<ImportDocument, ImportError> {
    if i.bytes.len() > MAX {
        return Err(ImportError::ResourceLimitExceeded(
            "mobile profile exceeds 32 MiB limit".into(),
        ));
    }
    if napsternetv::recognizes(i) {
        return napsternetv::import(i);
    }
    if let Some(version) = napsternetv::encrypted_generation(i) {
        if !npvs_encrypted::supports_creator_password(i.bytes)? {
            if let Some(reason) = npvs_encrypted::unsupported_key_method_reason(i.bytes) {
                return Err(ImportError::InvalidInput(reason.into()));
            }
            if let Some(reason) = npvs_encrypted::unsupported_creator_key_reason(i.bytes) {
                return Err(ImportError::InvalidInput(reason));
            }
            return Err(ImportError::InvalidInput(
                "NPVS encrypted envelope uses an unsupported or unrecognized key configuration; the original file is retained".into(),
            ));
        }
        let password = password
            .filter(|value| !value.is_empty())
            .ok_or(ImportError::PasswordRequired)?;
        let (decoded, generation, metadata) = npvs_encrypted::decrypt(i.bytes, password)?;
        let format = match generation {
            1 => "napsternetv-npvs-gen1",
            5 => "napsternetv-npvs-gen2",
            _ => return Err(ImportError::UnsupportedRequiredSettings),
        };
        let _ = version;
        return napsternetv::import_decoded_with_metadata(i, decoded, format, metadata);
    }
    if npvt_legacy::recognizes(i) {
        return npvt_legacy::import(i);
    }
    if napsternetv::legacy_generation(i) {
        let marker = if i.bytes.starts_with(b"NPVTSUB1") {
            "NPVTSUB1"
        } else {
            "unknown NPVT legacy generation"
        };
        return Err(ImportError::InvalidInput(format!(
            "{marker} was recognized, but its container framing is not verified; import is refused rather than guessing that it is NPVT1"
        )));
    }
    #[cfg(feature = "http-injector")]
    if ehi::recognizes(i) {
        return ehi::import(i);
    }
    #[cfg(feature = "http-custom")]
    if hc::recognizes(i) {
        match hc::import(i, password) {
            Err(ImportError::UnrecognizedFormat) => {}
            result => return result,
        }
    }
    #[cfg(feature = "ha-tunnel")]
    if ha_tunnel::recognizes(i) {
        return ha_tunnel::import(i, password);
    }
    let id = extension(i).unwrap_or_else(|| "mobile-cleartext".into());
    let links = text_profile(i)
        .or_else(|| json_profile(i).and_then(|v| find_links(&v)))
        .ok_or_else(|| {
            extension(i)
                .and_then(|ext| pending_encrypted_format_reason(&ext))
                .map(|reason| ImportError::InvalidInput(reason.into()))
                .unwrap_or(ImportError::UnrecognizedFormat)
        })?;
    let mut nodes = Vec::new();
    for link in &links {
        if let Ok(node) = proxy_import_share_link::parse_proxy_url(link)
            && !nodes.contains(&node)
        {
            nodes.push(node);
        }
    }
    if nodes.is_empty() {
        return Err(ImportError::UnrecognizedFormat);
    }
    let mut d = ImportDocument {
        nodes,
        source: Some(ImportSource {
            importer_id: "mobile-cleartext".into(),
            format: id.clone(),
            format_version: None,
            display_name: i.name.map(str::to_string),
        }),
        profile: Some(ImportedProfile {
            name: i.name.map(str::to_string),
            format: id,
            format_version: None,
            sections: BTreeMap::from([(
                "raw_cleartext".into(),
                ProfileSection {
                    fields: BTreeMap::from([("link_count".into(), json!(links.len()))]),
                },
            )]),
        }),
        ..ImportDocument::default()
    };
    d.report.imported_entries = d.nodes.len();
    for (idx, n) in d.nodes.iter().enumerate() {
        for mut w in analyze_node_security(n) {
            w.importer_id = Some("mobile-cleartext".into());
            w.location = Some(ImportLocation {
                entry: Some(idx + 1),
                path: None,
                label: None,
            });
            d.report.push_warning(w);
        }
    }
    d.report.push_warning(ImportWarning{source:WarningSource::Format,category:WarningCategory::UnsupportedSettings,severity:WarningSeverity::Info,message:"Cleartext profile payload was imported. Other proprietary encrypted or locked mobile variants remain unsupported.".into(),developer_detail:Some("This generic extraction path accepts only cleartext proxy links or JSON values containing proxy URI strings; NPVT1/NPVS and optional HAT/EHI/HC decoders are separate format-specific paths.".into()),location:None,importer_id:Some("mobile-cleartext".into())});
    Ok(d)
}
pub struct MobileCleartextImporter;
impl Importer for MobileCleartextImporter {
    fn metadata(&self) -> ImporterMetadata {
        let mut formats = vec![
            "NapsternetV NPVO1 cleartext".into(),
            "NapsternetV NPVT1 legacy container".into(),
            "TLS Tunnel cleartext".into(),
            "Dark Tunnel cleartext".into(),
            "ZIVPN cleartext".into(),
        ];
        #[cfg(feature = "ha-tunnel")]
        formats
            .push("HA Tunnel Plus .hat/.ha user-passphrase Xray/V2Ray/share-link exports".into());
        #[cfg(not(feature = "ha-tunnel"))]
        formats.push("HA Tunnel cleartext".into());
        #[cfg(feature = "http-injector")]
        formats.push("HTTP Injector EHI unlocked Xray/V2Ray exports".into());
        #[cfg(not(feature = "http-injector"))]
        formats.push("HTTP Injector cleartext".into());
        #[cfg(feature = "http-custom")]
        formats.push("HTTP Custom HC modern and legacy Xray/V2Ray exports".into());
        #[cfg(not(feature = "http-custom"))]
        formats.push("HTTP Custom cleartext".into());

        ImporterMetadata {
            id: "mobile-cleartext".into(),
            display_name: "Mobile tunnel exports".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            extensions: EXT.iter().map(|e| e.to_string()).collect(),
            mime_types: vec!["application/json".into(), "text/plain".into()],
            formats,
        }
    }
    fn detect(&self, i: &ImportInput<'_>) -> DetectionResult {
        if napsternetv::recognizes(i) {
            return DetectionResult::certain("napsternetv-npvo1");
        }
        if let Some(version) = napsternetv::encrypted_generation(i) {
            return DetectionResult::certain(format!("napsternetv-npvs-v{version}"));
        }
        if npvt_legacy::recognizes(i) {
            return DetectionResult::certain("napsternetv-npvt1");
        }
        if napsternetv::legacy_generation(i) {
            return DetectionResult {
                confidence: proxy_import_api::DetectionConfidence::Certain,
                format: Some("napsternetv-npvt-legacy-unknown".into()),
                reason: Some("NPVTSUB1 or an unknown NPVT legacy marker was recognized, but its exact container framing is not verified; it will not be guessed as NPVT1.".into()),
            };
        }
        #[cfg(feature = "http-injector")]
        if ehi::recognizes(i) {
            return DetectionResult::probable("http-injector-ehi-unlocked");
        }
        #[cfg(feature = "http-custom")]
        if hc::recognizes(i) {
            return DetectionResult::probable("http-custom-hc");
        }
        #[cfg(feature = "ha-tunnel")]
        if ha_tunnel::recognizes(i) {
            return DetectionResult::probable("ha-tunnel-plus-hat");
        }
        if !extension(i).is_some_and(|e| EXT.contains(&e.as_str())) {
            return DetectionResult::none();
        }
        if text_profile(i).is_some() || json_profile(i).and_then(|v| find_links(&v)).is_some() {
            DetectionResult::probable("mobile-cleartext")
        } else if let Some(reason) =
            extension(i).and_then(|ext| pending_encrypted_format_reason(&ext))
        {
            DetectionResult::possible("mobile-cleartext", reason)
        } else {
            DetectionResult::possible(
                "mobile-cleartext",
                "File extension matches a mobile tunnel export; payload may be encrypted or unsupported.",
            )
        }
    }
    fn import(
        &self,
        i: &ImportInput<'_>,
        o: &ImportOptions,
    ) -> Result<ImportDocument, ImportError> {
        if o.max_input_bytes.is_some_and(|m| i.bytes.len() > m) {
            return Err(ImportError::ResourceLimitExceeded(
                "input exceeds configured limit".into(),
            ));
        }
        extract_with_password(i, o.password.as_ref().map(|password| password.expose()))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mobile_container_input_limit_is_32_mib() {
        let bytes = vec![0u8; MAX + 1];
        let input = ImportInput {
            name: Some("oversized.npvt"),
            bytes: &bytes,
        };
        assert!(matches!(
            extract(&input),
            Err(ImportError::ResourceLimitExceeded(_))
        ));
    }

    #[test]
    fn imports_cleartext_link_payload_with_mobile_extension() {
        let bytes = b"{\"profile\":\"vless://uuid@example.com:443?security=tls#clear\"}";
        let i = ImportInput {
            name: Some("profile.hc"),
            bytes,
        };
        let d = extract(&i).unwrap();
        assert_eq!(d.nodes.len(), 1);
        assert_eq!(d.nodes[0].protocol, proxy_import_model::Protocol::Vless);
    }
    #[test]
    fn deduplicates_repeated_links_in_generic_mobile_subscriptions() {
        let link =
            "vless://11111111-1111-4111-8111-111111111111@edge.example:443?security=tls#fixture";
        let input_text = format!("{link}\n{link}\n");
        let input = ImportInput {
            name: Some("duplicate-subscription.tls"),
            bytes: input_text.as_bytes(),
        };
        let document = MobileCleartextImporter
            .import(&input, &ImportOptions::default())
            .unwrap();
        assert_eq!(document.nodes.len(), 1);
        assert_eq!(document.report.imported_entries, 1);
    }

    #[test]
    fn imports_single_layer_base64_mobile_subscription_payload() {
        let link =
            "vless://11111111-1111-4111-8111-111111111111@edge.example:443?security=tls#fixture";
        let encoded = general_purpose::STANDARD.encode(link);
        let input = ImportInput {
            name: Some("subscription.hat"),
            bytes: encoded.as_bytes(),
        };
        let document = MobileCleartextImporter
            .import(&input, &ImportOptions::default())
            .unwrap();
        assert_eq!(document.nodes.len(), 1);
        assert_eq!(document.nodes[0].server, "edge.example");
    }

    #[test]
    fn cleartext_uri_import_is_supported_for_every_advertised_mobile_extension() {
        let bytes =
            b"vless://11111111-1111-4111-8111-111111111111@edge.example:443?security=tls#fixture";
        for extension in EXT {
            let name = format!("fixture.{extension}");
            let input = ImportInput {
                name: Some(&name),
                bytes,
            };
            let document = MobileCleartextImporter
                .import(&input, &ImportOptions::default())
                .unwrap();
            assert_eq!(document.nodes.len(), 1, "{extension}");
            assert_eq!(
                document.nodes[0].protocol,
                proxy_import_model::Protocol::Vless,
                "{extension}"
            );
        }
    }
    #[test]
    fn napsternetv_encrypted_and_legacy_signatures_are_classified_explicitly() {
        let unsupported = b"NPVS\x09\x00\x00\x00\x00";
        let input = ImportInput {
            name: Some("fixture.npvs"),
            bytes: unsupported,
        };
        assert!(matches!(
            MobileCleartextImporter
                .import(&input, &ImportOptions::default())
                .unwrap_err(),
            ImportError::InvalidInput(_)
        ));
        assert_eq!(
            MobileCleartextImporter.detect(&input).confidence,
            proxy_import_api::DetectionConfidence::Certain
        );
        let legacy = ImportInput {
            name: Some("fixture.npvt"),
            bytes: b"NPVTSUB1\nlegacy",
        };
        assert!(matches!(
            MobileCleartextImporter.import(&legacy, &ImportOptions::default()),
            Err(ImportError::InvalidInput(message)) if message.contains("NPVTSUB1") && message.contains("guessing")
        ));
    }

    #[test]
    fn pending_encrypted_mobile_formats_explain_why_they_are_not_decoded() {
        let cases = [
            ("npv4", "NPV Tunnel"),
            ("inpv", "NPV Tunnel"),
            ("tls", "TLS Tunnel"),
            ("dark", "DARK TUNNEL VPN"),
            ("drak", "DARK TUNNEL VPN"),
            ("dt", "DARK TUNNEL VPN"),
            ("ziv", "ZIVPN"),
        ];
        for (extension, expected) in cases {
            let name = format!("fixture.{extension}");
            let input = ImportInput {
                name: Some(&name),
                bytes: b"opaque encrypted payload",
            };
            let detection = MobileCleartextImporter.detect(&input);
            assert_eq!(
                detection.confidence,
                proxy_import_api::DetectionConfidence::Possible,
                "{extension}"
            );
            assert!(
                detection
                    .reason
                    .as_deref()
                    .is_some_and(|reason| reason.contains(expected)),
                "{extension}: {:?}",
                detection.reason
            );
            assert!(
                matches!(
                    MobileCleartextImporter.import(&input, &ImportOptions::default()),
                    Err(ImportError::InvalidInput(message)) if message.contains(expected)
                ),
                "{extension}"
            );
        }
    }

    #[test]
    fn imports_reference_generated_npvt1_three_chunk_fixture() {
        let bytes = include_bytes!("../tests/fixtures/npvt1-three-chunk.npvt");
        let input = ImportInput {
            name: Some("reference.npvt"),
            bytes,
        };
        assert_eq!(
            MobileCleartextImporter.detect(&input).confidence,
            proxy_import_api::DetectionConfidence::Certain
        );
        let document = MobileCleartextImporter
            .import(&input, &ImportOptions::default())
            .expect("reference-generated NPVT1 fixture should import");
        assert_eq!(document.nodes.len(), 1);
        assert_eq!(document.nodes[0].server, "edge.example");
        assert_eq!(
            document.nodes[0].protocol,
            proxy_import_model::Protocol::Vless
        );
        assert_eq!(
            document
                .source
                .as_ref()
                .map(|source| source.format.as_str()),
            Some("napsternetv-npvt1")
        );
        assert!(document.report.warnings.iter().any(|warning| {
            warning.category == WarningCategory::EncryptedProfile
                && warning.message.contains("without an authentication tag")
        }));
        assert!(document.profile.as_ref().is_some_and(|profile| {
            profile.sections["napsternetv"].fields["envelope_metadata"]["lockConfig"]["isLocked"]
                == true
        }));
    }

    #[test]
    fn npvt1_requires_exactly_three_chunks_and_matching_lock_metadata() {
        let input = ImportInput {
            name: Some("malformed.npvt"),
            bytes: b"NPVT1\nonly-one-chunk",
        };
        assert!(matches!(
            MobileCleartextImporter.import(&input, &ImportOptions::default()),
            Err(ImportError::InvalidInput(_))
        ));
    }
    #[test]
    fn opaque_payload_is_not_assumed_to_be_password_protected() {
        let i = ImportInput {
            name: Some("locked.ehi"),
            bytes: b"opaque binary\x00\x01",
        };
        assert_eq!(extract(&i).unwrap_err(), ImportError::UnrecognizedFormat);
    }
    #[test]
    fn wrong_extension_is_not_detected() {
        let i = ImportInput {
            name: Some("x.bin"),
            bytes: b"vless://x@example.com:443",
        };
        assert_eq!(
            MobileCleartextImporter.detect(&i).confidence,
            proxy_import_api::DetectionConfidence::None
        );
    }
}
