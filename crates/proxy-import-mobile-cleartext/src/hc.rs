//! HTTP Custom decoder integration. Legacy slots are not treated as verified protocol semantics.
use std::collections::BTreeMap;

use proxy_import_api::{ImportDocument, ImportError, ImportInput};
use proxy_import_model::{OptionEntry, Protocol, ProxyNode, SecretString};
use proxy_import_report::{ImportWarning, WarningCategory, WarningSeverity, WarningSource};
use serde_json::Value;
use url::Url;

pub(super) fn recognizes(input: &ImportInput<'_>) -> bool {
    super::extension(input).as_deref() == Some("hc")
        && (proxy_import_mobile_decryptors::hc::looks_like_hc_file(input.bytes)
            || proxy_import_mobile_decryptors::hc_legacy_manual::looks_like_legacy_manual_file(
                input.bytes,
            ))
}

pub(super) fn import(
    input: &ImportInput<'_>,
    password: Option<&str>,
) -> Result<ImportDocument, ImportError> {
    // Preserve the generic cleartext path for files that merely use the .hc extension.
    if super::text_profile(input).is_some()
        || super::json_profile(input)
            .and_then(|value| super::find_links(&value))
            .is_some()
    {
        return Err(ImportError::UnrecognizedFormat);
    }

    if proxy_import_mobile_decryptors::hc_legacy_manual::looks_like_legacy_manual_file(input.bytes)
    {
        let password = password
            .filter(|value| !value.is_empty())
            .ok_or(ImportError::PasswordRequired)?;
        let decoded = proxy_import_mobile_decryptors::hc_legacy_manual::decrypt_legacy_manual(
            input.bytes,
            password,
        )
        .map_err(|error| ImportError::InvalidInput(error.to_string()))?;
        return import_legacy_manual(input, decoded);
    }

    let decoded =
        proxy_import_mobile_decryptors::hc::decrypt_hc_file(input.bytes).map_err(|error| {
            match error {
                proxy_import_mobile_decryptors::hc::HcError::TooManyProfiles => {
                    ImportError::ResourceLimitExceeded(
                        "HTTP Custom modern container exceeds 2000 profiles".into(),
                    )
                }
                error => ImportError::InvalidInput(error.to_string()),
            }
        })?;
    let mut nodes = Vec::new();
    let mut is_legacy = false;

    if let Some(profiles) = decoded
        .get("decoded")
        .and_then(|value| value.get("profiles"))
        .and_then(Value::as_object)
    {
        if profiles.is_empty() || profiles.len() > 2_000 {
            return Err(ImportError::ResourceLimitExceeded(
                "HTTP Custom profile count must be between 1 and 2000".into(),
            ));
        }
        for profile in profiles.values() {
            let config = profile
                .get("configJson")
                .filter(|value| !value.is_null())
                .ok_or_else(|| {
                    ImportError::InvalidInput(
                        "HTTP Custom profile has no supported configJson Xray/V2Ray payload; SSH and custom tunnel modes are not mapped yet".into(),
                    )
                })?;
            nodes.extend(super::parse_xray_config(config)?);
        }
    } else {
        is_legacy = true;
        let config = decoded
            .get("config")
            .and_then(Value::as_object)
            .ok_or(ImportError::UnsupportedRequiredSettings)?;
        let enabled = config
            .get("v2rayEnabled")
            .is_some_and(|value| truthy(Some(value)));
        if !enabled {
            return Err(ImportError::InvalidInput(
                "Legacy HTTP Custom slot semantics are not fully verified; only an explicitly enabled v2rayConfig can be imported safely".into(),
            ));
        }
        let v2ray = config
            .get("v2rayConfig")
            .filter(|value| !value.is_null())
            .ok_or(ImportError::UnsupportedRequiredSettings)?;
        nodes.extend(super::parse_xray_config(v2ray)?);
    }

    if nodes.is_empty() {
        return Err(ImportError::InvalidInput(
            "HTTP Custom profile did not contain a supported Xray/V2Ray outbound".into(),
        ));
    }

    let mut warnings = vec![ImportWarning {
        source: WarningSource::Format,
        category: WarningCategory::UnsupportedSettings,
        severity: WarningSeverity::Warning,
        message: "Only embedded Xray/V2Ray outbounds are normalized; SSH, custom payload, and other HTTP Custom tunnel modes are not mapped yet.".into(),
        developer_detail: Some("The decrypted source profile is preserved in the http_custom metadata section. Unknown profile modes are rejected rather than silently discarded.".into()),
        location: None,
        importer_id: Some("http-custom-hc".into()),
    }];
    if is_legacy {
        warnings.push(legacy_crypto_warning());
    }

    let version = decoded
        .get("metadata")
        .and_then(|metadata| metadata.get("key_scheme"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            decoded
                .get("config")
                .and_then(|config| config.get("version"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        });
    Ok(super::build_mobile_document(
        input,
        "http-custom-hc",
        if is_legacy {
            "http-custom-hc-legacy"
        } else {
            "http-custom-hc-modern"
        },
        version,
        "http_custom",
        decoded,
        nodes,
        warnings,
    ))
}

fn import_legacy_manual(
    input: &ImportInput<'_>,
    decoded: Value,
) -> Result<ImportDocument, ImportError> {
    let node = parse_legacy_ssh_node(&decoded, input.name)?;
    let mut warnings = vec![
        legacy_crypto_warning(),
        ImportWarning {
            source: WarningSource::Format,
            category: WarningCategory::UnsupportedSettings,
            severity: WarningSeverity::Warning,
            message: "Legacy HTTP Custom payload/root/mobile-network policy flags are preserved but cannot be enforced outside the original app.".into(),
            developer_detail: Some("The manual key is used only for local decryption and is not retained. The importer refuses non-empty HWID or expiry restrictions.".into()),
            location: None,
            importer_id: Some("http-custom-hc-legacy-manual".into()),
        },
    ];
    Ok(super::build_mobile_document(
        input,
        "http-custom-hc-legacy-manual",
        "http-custom-hc-legacy-manual-key",
        Some("CJK-XOR/AES-128-ECB".into()),
        "http_custom",
        decoded,
        vec![node],
        std::mem::take(&mut warnings),
    ))
}

fn parse_legacy_ssh_node(decoded: &Value, name: Option<&str>) -> Result<ProxyNode, ImportError> {
    if truthy(decoded.get("hasHWID"))
        || has_material(decoded.get("hwid"))
        || has_material(decoded.get("expiryDate"))
        || truthy(decoded.get("lockPayload"))
        || truthy(decoded.get("lockPayloadAndServers"))
    {
        return Err(ImportError::InvalidInput(
            "HTTP Custom profile has HWID, expiry, or payload/server lock restrictions; import is refused rather than bypassing them".into(),
        ));
    }
    if !truthy(decoded.get("shouldConnectUsingSSH")) {
        return Err(ImportError::InvalidInput(
            "This legacy HTTP Custom profile is not an explicitly enabled SSH profile; its protocol semantics are not mapped".into(),
        ));
    }

    let address = decoded
        .get("sshAddress")
        .and_then(Value::as_str)
        .ok_or(ImportError::UnsupportedRequiredSettings)?;
    let (host_port, auth) = address
        .split_once('@')
        .ok_or(ImportError::UnsupportedRequiredSettings)?;
    let (host, port) = host_port
        .rsplit_once(':')
        .ok_or(ImportError::UnsupportedRequiredSettings)?;
    let (username, embedded_password) = auth.split_once(':').unwrap_or((auth, ""));
    let password = if embedded_password.is_empty() {
        decoded
            .get("password")
            .and_then(Value::as_str)
            .unwrap_or("")
    } else {
        embedded_password
    };
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or(ImportError::UnsupportedRequiredSettings)?;
    if host.trim().is_empty() || username.trim().is_empty() || password.is_empty() {
        return Err(ImportError::InvalidInput(
            "HTTP Custom SSH endpoint is missing a host, username, or password".into(),
        ));
    }

    let mut original = Url::parse(&format!("ssh://{host}:{port}"))
        .map_err(|_| ImportError::UnsupportedRequiredSettings)?;
    original
        .set_username(username)
        .map_err(|_| ImportError::UnsupportedRequiredSettings)?;
    original
        .set_password(Some(password))
        .map_err(|_| ImportError::UnsupportedRequiredSettings)?;

    let mut options = Vec::new();
    for key in [
        "payload",
        "payloadProxyURL",
        "sslSni",
        "udpgwPort",
        "vpnAddress",
        "sslAndPayloadMode",
        "unlockRemoteProxy",
    ] {
        if let Some(value) = decoded.get(key).filter(|value| !value.is_null()) {
            options.push(OptionEntry {
                key: key.into(),
                value: value.clone(),
            });
        }
    }

    Ok(ProxyNode::new(
        Protocol::Ssh,
        host.trim_matches(['[', ']']).to_owned(),
        port,
        name.map(str::to_owned),
        Some(SecretString::new(username)),
        Some(SecretString::new(password)),
        BTreeMap::new(),
        SecretString::new(original.to_string()),
    )
    .with_option_entries(options))
}

fn legacy_crypto_warning() -> ImportWarning {
    ImportWarning {
        source: WarningSource::Security,
        category: WarningCategory::EncryptedProfile,
        severity: WarningSeverity::Warning,
        message: "Legacy HTTP Custom uses unauthenticated AES-128-ECB obfuscation; the source profile's integrity and origin cannot be verified.".into(),
        developer_detail: Some("No embedded/default key list is shipped. The caller-supplied key is used locally and is not stored in the imported profile.".into()),
        location: None,
        importer_id: Some("http-custom-hc-legacy-manual".into()),
    }
}

fn truthy(value: Option<&Value>) -> bool {
    value.is_some_and(|value| match value {
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_i64().is_some_and(|number| number != 0),
        Value::String(value) => matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "enabled"
        ),
        _ => false,
    })
}

fn has_material(value: Option<&Value>) -> bool {
    value.is_some_and(|value| match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_f64().is_some_and(|number| number != 0.0),
        Value::String(value) => !value.trim().is_empty() && value != "0",
        Value::Array(values) => !values.is_empty(),
        Value::Object(values) => !values.is_empty(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxy_import_api::ImportInput;

    #[test]
    fn recognizes_hc_by_signature_and_does_not_confuse_cleartext_with_encrypted_data() {
        let cleartext = ImportInput {
            name: Some("cleartext.hc"),
            bytes: b"vless://11111111-1111-4111-8111-111111111111@example.com:443",
        };
        assert!(!recognizes(&cleartext));
        assert_eq!(
            import(&cleartext, None).unwrap_err(),
            ImportError::UnrecognizedFormat
        );
    }

    #[test]
    fn encrypted_hc_requires_a_valid_container() {
        let input = ImportInput {
            name: Some("broken.hc"),
            bytes: b"not an HC container",
        };
        assert!(!recognizes(&input));
        assert!(matches!(
            import(&input, None),
            Err(ImportError::InvalidInput(_))
        ));
    }

    #[test]
    fn manual_key_legacy_hc_requests_password_before_decryption() {
        let input = ImportInput {
            name: Some("legacy.hc"),
            bytes: "。「〄々〆〇〈〉《》".as_bytes(),
        };
        assert!(recognizes(&input));
        assert_eq!(
            import(&input, None).unwrap_err(),
            ImportError::PasswordRequired
        );
        assert_eq!(
            import(&input, Some("")).unwrap_err(),
            ImportError::PasswordRequired
        );
    }

    #[test]
    fn rejects_hwid_expiry_and_payload_locked_manual_profiles() {
        let decoded = serde_json::json!({
            "hasHWID": "true",
            "hwid": "device-id",
            "expiryDate": ""
        });
        assert!(matches!(
            parse_legacy_ssh_node(&decoded, None),
            Err(ImportError::InvalidInput(message)) if message.contains("lock restrictions")
        ));

        for key in ["lockPayload", "lockPayloadAndServers"] {
            let decoded = serde_json::json!({
                "shouldConnectUsingSSH": true,
                "sshAddress": "server.example:22@alice:secret",
                key: true
            });
            assert!(
                matches!(
                    parse_legacy_ssh_node(&decoded, None),
                    Err(ImportError::InvalidInput(message)) if message.contains("lock restrictions")
                ),
                "{key}"
            );
        }
    }

    #[test]
    fn maps_only_explicitly_enabled_ssh_profiles() {
        let decoded = serde_json::json!({
            "shouldConnectUsingSSH": "true",
            "sshAddress": "server.example:22@alice:secret",
            "payload": "CONNECT [host_port] HTTP/1.1[crlf][crlf]",
            "sslSni": "cdn.example.com",
            "hasHWID": "false",
            "hwid": "",
            "expiryDate": ""
        });
        let node = parse_legacy_ssh_node(&decoded, Some("fixture.hc")).unwrap();
        assert_eq!(node.protocol, Protocol::Ssh);
        assert_eq!(node.server, "server.example");
        assert_eq!(node.port, 22);
        assert_eq!(node.identity.as_ref().unwrap().expose(), "alice");
        assert_eq!(node.secret.as_ref().unwrap().expose(), "secret");
        assert_eq!(node.option("sslSni").unwrap(), "cdn.example.com");
    }
}
