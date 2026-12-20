//! HA Tunnel Plus encrypted text export integration; only user-passphrase decrypt and safe payload mapping.
use proxy_import_api::{ImportDocument, ImportError, ImportInput};
use proxy_import_report::{ImportWarning, WarningCategory, WarningSeverity, WarningSource};
use serde_json::Value;

pub(super) fn recognizes(input: &ImportInput<'_>) -> bool {
    matches!(super::extension(input).as_deref(), Some("hat" | "ha"))
        && proxy_import_mobile_decryptors::ha_tunnel::looks_like_hat_file(input.bytes)
}

pub(super) fn import(
    input: &ImportInput<'_>,
    password: Option<&str>,
) -> Result<ImportDocument, ImportError> {
    let password = password
        .filter(|value| !value.is_empty())
        .ok_or(ImportError::PasswordRequired)?;
    let decoded =
        proxy_import_mobile_decryptors::ha_tunnel::decrypt_hat_file(input.bytes, password)
            .map_err(|error| ImportError::InvalidInput(error.to_string()))?;

    if has_active_lock(&decoded) {
        return Err(ImportError::InvalidInput(
            "HA Tunnel Plus export contains active method/device/expiry lock metadata; import is refused rather than bypassing the exporter's restrictions".into(),
        ));
    }

    let nodes = extract_nodes(&decoded)?;
    if nodes.is_empty() {
        return Err(ImportError::InvalidInput(
            "HA Tunnel Plus was decrypted, but no supported Xray/V2Ray outbounds or proxy share links were found; app-specific SSH/payload fields require a verified export fixture".into(),
        ));
    }

    let warnings = vec![
        ImportWarning {
            source: WarningSource::Security,
            category: WarningCategory::EncryptedProfile,
            severity: WarningSeverity::Warning,
            message: "HA Tunnel Plus uses unauthenticated AES-128-ECB encryption; the decrypted file's origin and integrity cannot be verified.".into(),
            developer_detail: Some("Only a user-supplied import passphrase is used. No embedded/default key list is shipped.".into()),
            location: None,
            importer_id: Some("ha-tunnel-plus".into()),
        },
        ImportWarning {
            source: WarningSource::Format,
            category: WarningCategory::UnsupportedSettings,
            severity: WarningSeverity::Warning,
            message: "Only embedded Xray/V2Ray outbounds and valid proxy share links are normalized; remaining HA Tunnel Plus app settings are retained as profile metadata.".into(),
            developer_detail: Some("Unknown method, payload, and SSH fields are not guessed. Active lock metadata is rejected.".into()),
            location: None,
            importer_id: Some("ha-tunnel-plus".into()),
        },
    ];
    let version = decoded
        .get("version")
        .or_else(|| decoded.get("appVersion"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(super::build_mobile_document(
        input,
        "ha-tunnel-plus",
        "ha-tunnel-plus-hat",
        version,
        "ha_tunnel_plus",
        decoded,
        nodes,
        warnings,
    ))
}

fn extract_nodes(decoded: &Value) -> Result<Vec<proxy_import_model::ProxyNode>, ImportError> {
    // HA Tunnel exports can carry more than one independently nested V2Ray
    // configuration, alongside share links. Import every verified source and
    // deduplicate identical nodes instead of silently stopping at the first.
    let mut nodes = Vec::new();
    let mut configs = Vec::new();
    find_xray_configs(decoded, &mut configs);
    for config in configs {
        for node in super::parse_xray_config(config)? {
            if !nodes.contains(&node) {
                nodes.push(node);
            }
        }
    }
    if let Some(links) = super::find_links(decoded) {
        for link in links {
            let node = proxy_import_share_link::parse_proxy_url(&link)
                .map_err(|_| ImportError::UnsupportedRequiredSettings)?;
            if !nodes.contains(&node) {
                nodes.push(node);
            }
        }
    }
    Ok(nodes)
}

fn find_xray_configs<'a>(value: &'a Value, out: &mut Vec<&'a Value>) {
    match value {
        Value::Object(object) => {
            if object.get("outbounds").is_some_and(Value::is_array) {
                out.push(value);
            }
            for (key, child) in object {
                // An outbound config can be accompanied by additional named
                // configs at the same object level. Do not recursively scan
                // its own outbound list, but do inspect all sibling metadata.
                if key != "outbounds" {
                    find_xray_configs(child, out);
                }
            }
        }
        Value::Array(values) => {
            for child in values {
                find_xray_configs(child, out);
            }
        }
        _ => {}
    }
}

fn has_active_lock(value: &Value) -> bool {
    match value {
        Value::Object(object) => object.iter().any(|(key, value)| {
            let key = key.to_ascii_lowercase();
            if key == "lockmethodsettings" && !matches!(value, Value::Null | Value::Bool(false)) {
                return true;
            }
            if (key.contains("lock") && !key.contains("unlock"))
                || matches!(
                    key.as_str(),
                    "hwid"
                        | "deviceid"
                        | "deviceids"
                        | "deviceidlist"
                        | "alloweddevices"
                        | "expirydate"
                        | "expiredate"
                )
            {
                return active(value);
            }
            has_active_lock(value)
        }),
        Value::Array(values) => values.iter().any(has_active_lock),
        _ => false,
    }
}

fn active(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_f64().is_some_and(|number| number != 0.0),
        Value::String(value) => !matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "" | "0" | "false" | "off" | "none" | "null"
        ),
        Value::Array(values) => values.iter().any(active),
        Value::Object(values) => values.values().any(active),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxy_import_api::ImportInput;
    use serde_json::json;

    #[test]
    fn rejects_active_lock_and_device_metadata() {
        assert!(has_active_lock(
            &json!({"lockMethodSettings": {"enabled": true}})
        ));
        assert!(has_active_lock(&json!({"deviceId": "bound-device"})));
        assert!(has_active_lock(
            &json!({"deviceIds": ["device-a", "device-b"]})
        ));
        assert!(has_active_lock(&json!({"deviceIdList": ["device-a"]})));
        assert!(has_active_lock(&json!({"allowedDevices": ["device-a"]})));
        assert!(!has_active_lock(&json!({"deviceIds": []})));
        assert!(has_active_lock(&json!({"expiryDate": "2030-01-01"})));
        assert!(!has_active_lock(&json!({"isLocked": false, "hwid": ""})));
    }

    #[test]
    fn requires_a_passphrase_for_recognized_hat_payloads() {
        let input = ImportInput {
            name: Some("fixture.hat"),
            bytes: b"AAAAAAAAAAAAAAAAAAAAAA==",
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
    fn imports_all_embedded_configs_and_deduplicates_repeated_links() {
        let link = "ss://YWVzLTI1Ni1nY206c2VjcmV0@three.example:8388#three";
        let decoded = json!({
            "primary": {"outbounds": [{"protocol": "vless", "settings": {"vnext": [{"address": "one.example", "port": 443, "users": [{"id": "11111111-1111-4111-8111-111111111111", "encryption": "none"}]}]}}]},
            "backup": {"outbounds": [{"protocol": "trojan", "settings": {"servers": [{"address": "two.example", "port": 443, "password": "secret"}]}}]},
            "links": [link, link]
        });
        let nodes = extract_nodes(&decoded).unwrap();
        assert_eq!(nodes.len(), 3);
        assert!(nodes.iter().any(|node| node.server == "one.example"));
        assert!(nodes.iter().any(|node| node.server == "two.example"));
        assert!(nodes.iter().any(|node| node.server == "three.example"));
    }

    #[test]
    fn locates_all_embedded_xray_configurations_without_guessing_other_modes() {
        let config = json!({
            "outbounds": [{"protocol": "vmess"}],
            "primary": {"outbounds": [{"protocol": "vless"}]},
            "backup": [{"config": {"outbounds": [{"protocol": "trojan"}]}}],
            "sshHost": "host.example"
        });
        let mut found = Vec::new();
        find_xray_configs(&config, &mut found);
        assert_eq!(found.len(), 3);
        let ssh_only = json!({"sshHost": "host.example"});
        let mut unsupported = Vec::new();
        find_xray_configs(&ssh_only, &mut unsupported);
        assert!(unsupported.is_empty());
    }
}
