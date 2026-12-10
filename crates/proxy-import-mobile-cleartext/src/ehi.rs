//! HTTP Injector EHI decoder integration. Only unlocked, non-device-bound exports are accepted.
use proxy_import_api::{ImportDocument, ImportError, ImportInput};
use proxy_import_report::{ImportWarning, WarningCategory, WarningSeverity, WarningSource};
use serde_json::Value;

pub(super) fn recognizes(input: &ImportInput<'_>) -> bool {
    super::extension(input).as_deref() == Some("ehi")
        && proxy_import_mobile_decryptors::ehi::looks_like_ehi_file(input.bytes)
}

fn extract_nodes(decoded: &Value) -> Result<Vec<proxy_import_model::ProxyNode>, ImportError> {
    let mut nodes = Vec::new();
    // These are independent APK-decoded configuration sources. A profile may
    // legitimately contain a primary V2Ray config plus overwrite/server data;
    // stopping after the first populated field silently loses imported nodes.
    for field in ["v2rRawJson", "overwriteServerData", "configData"] {
        let Some(value) = decoded.get(field).filter(|value| !value.is_null()) else {
            continue;
        };
        let candidates = match super::parse_xray_config(value) {
            Ok(parsed) => parsed,
            Err(_) => {
                let Some(links) = super::find_links(value) else {
                    continue;
                };
                links
                    .iter()
                    .map(|link| {
                        proxy_import_share_link::parse_proxy_url(link)
                            .map_err(|_| ImportError::UnsupportedRequiredSettings)
                    })
                    .collect::<Result<Vec<_>, _>>()?
            }
        };
        for node in candidates {
            if !nodes.contains(&node) {
                nodes.push(node);
            }
        }
    }
    Ok(nodes)
}

pub(super) fn import(input: &ImportInput<'_>) -> Result<ImportDocument, ImportError> {
    let decoded = proxy_import_mobile_decryptors::ehi::decrypt_ehi_file(input.bytes, false)
        .map_err(|error| ImportError::InvalidInput(error.to_string()))?;

    let nodes = extract_nodes(&decoded)?;
    if nodes.is_empty() {
        return Err(ImportError::InvalidInput(
            "HTTP Injector EHI was decrypted, but it contains no supported Xray/V2Ray outbounds or share links; SSH and custom tunnel settings are not mapped yet".into(),
        ));
    }

    let warnings = vec![
        ImportWarning {
            source: WarningSource::Security,
            category: WarningCategory::EncryptedProfile,
            severity: WarningSeverity::Warning,
            message: "HTTP Injector EHI uses an unauthenticated outer encryption layer; the file's origin and integrity cannot be verified.".into(),
            developer_detail: Some("Only the unlocked-profile AES-CBC/XXTEA path is accepted. Password-, HWID-, provider-, and expiry-locked profiles are rejected.".into()),
            location: None,
            importer_id: Some("http-injector-ehi".into()),
        },
        ImportWarning {
            source: WarningSource::Format,
            category: WarningCategory::UnsupportedSettings,
            severity: WarningSeverity::Warning,
            message: "Only embedded Xray/V2Ray outbounds and valid share links are normalized; remaining HTTP Injector app settings are retained as profile metadata.".into(),
            developer_detail: Some("SSH and payload-specific configData semantics are not yet mapped to the shared node model.".into()),
            location: None,
            importer_id: Some("http-injector-ehi".into()),
        },
    ];
    let version = decoded
        .get("configVersion")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(super::build_mobile_document(
        input,
        "http-injector-ehi",
        "http-injector-ehi",
        version,
        "http_injector",
        decoded,
        nodes,
        warnings,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxy_import_api::ImportInput;

    #[test]
    fn rejects_non_ehi_payloads_without_treating_the_extension_as_proof() {
        let input = ImportInput {
            name: Some("plain.ehi"),
            bytes: b"vless://11111111-1111-4111-8111-111111111111@example.com:443",
        };
        assert!(!recognizes(&input));
    }

    #[test]
    fn collects_nodes_from_all_independent_decoded_fields_without_duplicates() {
        let first = "vless://11111111-1111-4111-8111-111111111111@one.example:443?security=tls#one";
        let second = "trojan://secret@two.example:443?sni=two.example#two";
        let decoded = serde_json::json!({
            "v2rRawJson": first,
            "overwriteServerData": [first, second],
            "configData": second
        });
        let nodes = extract_nodes(&decoded).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].server, "one.example");
        assert_eq!(nodes[1].server, "two.example");
    }

    #[test]
    fn recognizes_only_length_framed_ehi_files() {
        let input = ImportInput {
            name: Some("bad.ehi"),
            bytes: b"not an EHI container",
        };
        assert!(!recognizes(&input));
    }
}
