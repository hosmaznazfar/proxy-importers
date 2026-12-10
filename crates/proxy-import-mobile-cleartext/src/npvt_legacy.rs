//! Decoder for the documented three-chunk NapsternetV NPVT1 legacy container.
use proxy_import_api::{ImportDocument, ImportError, ImportInput};
use proxy_import_report::{ImportWarning, WarningCategory, WarningSeverity, WarningSource};
use serde_json::{Value, json};

const MAX_CHUNK_TEXT: usize = 4 * 1024 * 1024;
const MAX_PROFILE_COUNT: usize = 2_000;

pub(super) fn recognizes(input: &ImportInput<'_>) -> bool {
    std::str::from_utf8(input.bytes).ok().is_some_and(|text| {
        let text = text.trim_start_matches('\u{feff}').trim_start();
        text.starts_with("NPVT1") || text.starts_with("npvt://NPVT1")
    })
}

pub(super) fn import(input: &ImportInput<'_>) -> Result<ImportDocument, ImportError> {
    let raw = std::str::from_utf8(input.bytes).map_err(|_| ImportError::InvalidEncoding)?;
    let raw = raw.trim_start_matches('\u{feff}').trim();
    let raw = raw.strip_prefix("npvt://").unwrap_or(raw);
    let body = raw
        .strip_prefix("NPVT1")
        .ok_or(ImportError::UnrecognizedFormat)?
        .trim_start_matches(|c: char| c.is_whitespace() || matches!(c, ':' | '=' | '-' | ','));
    let mut parts = body.split(',').map(str::trim);
    let version = parts.next().filter(|v| !v.is_empty()).ok_or_else(|| {
        ImportError::InvalidInput("NPVT1 container is missing its version chunk".into())
    })?;
    let profiles = parts.next().filter(|v| !v.is_empty()).ok_or_else(|| {
        ImportError::InvalidInput("NPVT1 container is missing its profile chunk".into())
    })?;
    let lock = parts.next().filter(|v| !v.is_empty()).ok_or_else(|| {
        ImportError::InvalidInput("NPVT1 container is missing its lockConfig chunk".into())
    })?;
    if parts.next().is_some()
        || [version, profiles, lock]
            .iter()
            .any(|v| v.len() > MAX_CHUNK_TEXT)
    {
        return Err(ImportError::InvalidInput(
            "NPVT1 container must contain exactly three bounded chunks".into(),
        ));
    }

    let version = decrypt_text(version)?;
    if version != "1" {
        return Err(ImportError::InvalidInput(
            "NPVT1 container payload version is unsupported; this decoder currently supports version 1 only".into(),
        ));
    }
    let profiles: Value = serde_json::from_str(&decrypt_text(profiles)?)
        .map_err(|_| ImportError::InvalidInput("NPVT1 profile chunk is not valid JSON".into()))?;
    let lock: Value = serde_json::from_str(&decrypt_text(lock)?).map_err(|_| {
        ImportError::InvalidInput("NPVT1 lockConfig chunk is not valid JSON".into())
    })?;
    let profiles = profiles.as_array().ok_or_else(|| {
        ImportError::InvalidInput("NPVT1 profile chunk must be a JSON array".into())
    })?;
    if profiles.is_empty() || profiles.len() > MAX_PROFILE_COUNT {
        return Err(ImportError::ResourceLimitExceeded(
            "NPVT1 profile count must be between 1 and 2000".into(),
        ));
    }
    validate_lock_config(&lock)?;
    for (index, profile) in profiles.iter().enumerate() {
        if !profile.is_object() {
            return Err(ImportError::InvalidInput(format!(
                "NPVT1 profile #{} is not a JSON object",
                index + 1
            )));
        }
        if !profile.get("v2rayProfile").is_some_and(Value::is_object)
            && !profile.get("sshConfig").is_some_and(Value::is_object)
        {
            let fields = profile
                .as_object()
                .map(|object| {
                    object
                        .keys()
                        .take(24)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_else(|| "non-object JSON value".into());
            let ssh_shape = profile
                .get("sshConfig")
                .map(|value| json_shape(value, 0))
                .unwrap_or_else(|| "absent".into());
            return Err(ImportError::InvalidInput(format!(
                "NPVT1 profile #{} is missing an object-valued v2rayProfile; top-level fields present: {}; sshConfig shape: {}. This export variant is not yet mapped",
                index + 1,
                fields,
                ssh_shape
            )));
        }
        if let Some(profile_lock) = profile.get("lockConfig") {
            if !profile_lock.is_object() {
                return Err(ImportError::InvalidInput(
                    "NPVT1 profile lockConfig must be a JSON object when present".into(),
                ));
            }
            validate_lock_config(profile_lock)?;
        }
    }

    let mut document = super::napsternetv::import_decoded_with_metadata(
        input,
        json!({"configs": profiles}),
        "napsternetv-npvt1",
        Some(json!({"lockConfig": lock})),
    )?;
    document.report.push_warning(ImportWarning {
        source: WarningSource::Security,
        category: WarningCategory::EncryptedProfile,
        severity: WarningSeverity::Warning,
        message: "This NPVT1 file uses legacy encryption without an authentication tag; its contents may have been modified and cannot be cryptographically verified.".into(),
        developer_detail: Some("NPVT1 applies a custom counter-mode stream transform with a nonce, but the format has no authenticated integrity check. Structural validation succeeded; this does not establish file authenticity.".into()),
        location: None,
        importer_id: Some("napsternetv-npvt1".into()),
    });
    document.report.push_warning(ImportWarning {
        source: WarningSource::Format,
        category: WarningCategory::UnsupportedSettings,
        severity: WarningSeverity::Warning,
        message: "NapsternetV runtime policy flags (root, mobile-network, and official-store restrictions) are preserved but cannot be enforced outside NPV Tunnel.".into(),
        developer_detail: Some("Non-empty password, deviceIds, or expiryDate access-lock material causes the import to fail closed. Runtime policy flags are preserved, but Proxyctl does not reproduce NPV Tunnel's root/mobile-network/official-store checks.".into()),
        location: None,
        importer_id: Some("napsternetv-npvt1".into()),
    });
    Ok(document)
}

fn json_shape(value: &Value, depth: usize) -> String {
    match value {
        Value::Object(object) => {
            if depth >= 5 {
                return format!("object{{{} keys}}", object.len());
            }
            let fields = object
                .iter()
                .take(32)
                .map(|(key, value)| {
                    let safe_value = match key.as_str() {
                        "sshConfigType" | "dnsTTMode" | "tlsVersion" | "type" => {
                            value.as_str().map(|value| format!("enum({value})"))
                        }
                        "sshPort" | "udpgwPort" => {
                            value.as_u64().map(|value| format!("number({value})"))
                        }
                        "sshPassword" | "sshUsername" | "sshHost" => value.as_str().map(|value| {
                            format!(
                                "string(len={},blank={})",
                                value.len(),
                                value.trim().is_empty()
                            )
                        }),
                        "authenticateProxy" | "udpgwTransparentDNS" => {
                            value.as_bool().map(|value| format!("bool({value})"))
                        }
                        _ => None,
                    };
                    format!(
                        "{key}:{}",
                        safe_value.unwrap_or_else(|| json_shape(value, depth + 1))
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            format!("object{{{fields}}}")
        }
        Value::Array(values) => {
            let sample = values.first().map(|value| json_shape(value, depth + 1));
            format!("array[{}]{}", values.len(), sample.unwrap_or_default())
        }
        Value::String(value) => format!("string[{}]", value.len()),
        Value::Number(_) => "number".into(),
        Value::Bool(_) => "bool".into(),
        Value::Null => "null".into(),
    }
}

fn validate_lock_config(lock: &Value) -> Result<(), ImportError> {
    if !lock.is_object() {
        return Err(ImportError::InvalidInput(
            "NPVT1 lockConfig chunk must be a JSON object".into(),
        ));
    }
    if lock.get("version").and_then(Value::as_u64) != Some(1) {
        return Err(ImportError::InvalidInput(
            "NPVT1 lockConfig version is not supported".into(),
        ));
    }

    // Do not turn password-, device-, or expiry-locked exports into usable
    // nodes. These access restrictions cannot be enforced by this importer.
    for field in ["password", "deviceIds", "expiryDate"] {
        if lock.get(field).is_some_and(has_lock_material) {
            return Err(ImportError::InvalidInput(
                "NPVT1 password/device/expiry access lock detected; import is refused rather than bypassing the restriction".into(),
            ));
        }
    }
    Ok(())
}

fn has_lock_material(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_f64().is_some_and(|number| number != 0.0),
        Value::String(value) => !value.trim().is_empty(),
        Value::Array(values) => !values.is_empty(),
        Value::Object(values) => !values.is_empty(),
    }
}

fn decrypt_text(chunk: &str) -> Result<String, ImportError> {
    if chunk.is_empty() || chunk.len() > MAX_CHUNK_TEXT {
        return Err(ImportError::ResourceLimitExceeded(
            "NPVT1 chunk exceeds the size limit".into(),
        ));
    }
    let bytes = super::npvt_cipher::decrypt_chunk(chunk)
        .map_err(|message| ImportError::InvalidInput(message.into()))?;
    if bytes.len() > 4 * 1024 * 1024 {
        return Err(ImportError::ResourceLimitExceeded(
            "decrypted NPVT1 chunk exceeds 4 MiB".into(),
        ));
    }
    let text = String::from_utf8(bytes).map_err(|_| ImportError::InvalidEncoding)?;
    Ok(text.trim_end_matches('\0').trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::validate_lock_config;
    use proxy_import_api::ImportError;
    use serde_json::json;

    #[test]
    fn rejects_password_hwid_and_expiry_locked_npvt_profiles() {
        for field in ["password", "deviceIds", "expiryDate"] {
            let mut lock = json!({
                "version": 1,
                "isLocked": true,
                "password": "",
                "deviceIds": "",
                "expiryDate": ""
            });
            lock[field] = json!("protected");
            assert!(matches!(
                validate_lock_config(&lock),
                Err(ImportError::InvalidInput(message))
                    if message.contains("import is refused")
            ));
        }
    }

    #[test]
    fn permits_default_npvt_runtime_policy_without_access_lock_material() {
        let lock = json!({
            "version": 1,
            "isLocked": true,
            "password": "",
            "onlyMobileNetwork": false,
            "blockRootedAndJailbroken": true,
            "onlyOfficialStores": false,
            "expiryDate": "",
            "deviceIds": ""
        });
        assert!(validate_lock_config(&lock).is_ok());
    }
}
