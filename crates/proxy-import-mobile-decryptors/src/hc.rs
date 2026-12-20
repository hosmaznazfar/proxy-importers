//! HTTP Custom format detection and shared native/WASM entry points.
//! Legacy build-810 and authenticated modern (n11/n15) decoding stay separate.

mod legacy;
mod modern;

use serde_json::Value;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum HcError {
    #[error("HC input is empty")]
    EmptyInput,
    #[error("HC input is not valid UTF-8")]
    InvalidText,
    #[error("HC input contains a character outside the byte mapping")]
    InvalidByteMapping,
    #[error("HC outer XOR layer did not produce hexadecimal data")]
    InvalidOuterHex,
    #[error("HC outer ChaCha20 layer could not be decrypted")]
    OuterDecryption,
    #[error("HC outer payload is not a JSON object")]
    InvalidOuterJson,
    #[error("HC outer JSON does not contain the verified slot fields")]
    InvalidOuterLayout,
    #[error("HC modern container authentication failed")]
    ModernAuthentication,
    #[error("HC modern container has an invalid layout")]
    InvalidModernLayout,
    #[error("HC modern key scheme, password, or access protection is not supported")]
    UnsupportedModernProtection,
    #[error(
        "HC profile has active password, HWID, expiry, provider, or device policy locks; import is refused"
    )]
    LockedProfileUnsupported,
    #[error("HC decoded slot stream is empty")]
    EmptySlotStream,
    #[error("HC modern container exceeds the supported profile count")]
    TooManyProfiles,
    #[error("HC profile contains {found} slots; expected {expected}")]
    UnexpectedSlotCount { found: usize, expected: usize },
}

/// Check the bounded outer JSON envelope without decrypting the profile payload.
pub fn looks_like_hc_file(file_bytes: &[u8]) -> bool {
    !file_bytes.is_empty()
        && file_bytes.len() <= 4 * 1024 * 1024
        && decode_outer_json(file_bytes).is_ok()
}

/// Decode a legacy or modern HTTP Custom file without network/device access.
/// Raw fields are retained alongside readable or best-effort decoded views.
pub fn decrypt_hc_file(file_bytes: &[u8]) -> Result<Value, HcError> {
    if file_bytes.is_empty() {
        return Err(HcError::EmptyInput);
    }
    let outer = decode_outer_json(file_bytes)?;
    let decoded = if outer.get("a").and_then(Value::as_str) == Some("HCCFG") {
        modern::decode(&outer)?
    } else {
        legacy::decode(&outer)?
    };
    if has_active_protections(&decoded) {
        return Err(HcError::LockedProfileUnsupported);
    }
    Ok(decoded)
}

fn has_active_protections(decoded: &Value) -> bool {
    if has_active_legacy_slot_locks(decoded) {
        return true;
    }
    let Some(protections) = decoded.get("protections").and_then(Value::as_object) else {
        return false;
    };
    const ACTIVE_FLAGS: &[&str] = &[
        "expiryEnabled",
        "hwidLockEnabled",
        "loginHwidEnabled",
        "loginHwidAuthorizationRequired",
        "legacyHwidEnabled",
        "mobileDataOnly",
        "blockRoot",
        "legacyExtraProtectionEnabled",
        "providerLockEnabled",
        "countryLockEnabled",
        "blockApplicationsEnabled",
    ];
    if ACTIVE_FLAGS.iter().any(|key| {
        protections.get(*key).is_some_and(|value| match value {
            Value::Bool(value) => *value,
            Value::Number(value) => value.as_i64().is_some_and(|n| n != 0),
            Value::String(value) => !value.trim().is_empty() && value != "0",
            Value::Array(values) => !values.is_empty(),
            Value::Object(values) => !values.is_empty(),
            Value::Null => false,
        })
    }) {
        return true;
    }
    if protections
        .get("accessMode")
        .is_some_and(|mode| match mode {
            Value::Bool(value) => *value,
            Value::Number(value) => value.as_i64().is_some_and(|number| number != 0),
            Value::String(value) => !matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "" | "0" | "none" | "off" | "unlocked" | "false"
            ),
            Value::Array(values) => !values.is_empty(),
            Value::Object(values) => !values.is_empty(),
            Value::Null => false,
        })
    {
        return true;
    }
    [
        "password",
        "hwid",
        "provider",
        "area",
        "hwids",
        "providerCodes",
        "countryCodes",
    ]
    .iter()
    .any(|key| {
        protections.get(*key).is_some_and(|value| match value {
            Value::Null => false,
            Value::Bool(value) => *value,
            Value::Number(value) => value.as_f64().is_some_and(|number| number != 0.0),
            Value::String(value) => !value.trim().is_empty(),
            Value::Array(values) => !values.is_empty(),
            Value::Object(values) => !values.is_empty(),
        })
    })
}

fn has_active_legacy_slot_locks(decoded: &Value) -> bool {
    if decoded.get("format").and_then(Value::as_str) != Some("http-custom") {
        return false;
    }
    let Some(config) = decoded.get("config").and_then(Value::as_object) else {
        return false;
    };
    const BOOLEAN_LOCKS: &[&str] = &[
        "lockAllConfig",
        "blockedByRoot",
        "blockedByHwid",
        "blockedByPassword",
        "unlockUserAndPass",
        "unlockUserAndPass2",
    ];
    if BOOLEAN_LOCKS.iter().any(|key| {
        config.get(*key).is_some_and(|value| match value {
            Value::Null => false,
            Value::Bool(value) => *value,
            Value::Number(value) => value.as_f64().is_some_and(|number| number != 0.0),
            Value::String(value) => !matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "" | "0" | "false" | "off" | "none" | "null" | "unlocked"
            ),
            Value::Array(values) => !values.is_empty(),
            Value::Object(values) => !values.is_empty(),
        })
    }) {
        return true;
    }
    ["expiryTime", "mobileDataAndLockProvider", "blockArea"]
        .iter()
        .any(|key| {
            config.get(*key).is_some_and(|value| match value {
                Value::Null => false,
                Value::Bool(value) => *value,
                Value::Number(value) => value.as_f64().is_some_and(|number| number != 0.0),
                Value::String(value) => !matches!(
                    value.trim().to_ascii_lowercase().as_str(),
                    "" | "0" | "false" | "off" | "none" | "null"
                ),
                Value::Array(values) => !values.is_empty(),
                Value::Object(values) => !values.is_empty(),
            })
        })
}

fn decode_outer_json(file_bytes: &[u8]) -> Result<Value, HcError> {
    let text = std::str::from_utf8(file_bytes).map_err(|_| HcError::InvalidText)?;
    // Do not normalize line endings: mapped CR and LF characters are ciphertext.
    let mapped = text
        .chars()
        .map(|character| u8::try_from(character as u32).map_err(|_| HcError::InvalidByteMapping))
        .collect::<Result<Vec<_>, _>>()?;
    match legacy::open_envelope(&mapped)? {
        Some(outer) => Ok(outer),
        None => modern::open_envelope(&mapped),
    }
}

#[cfg(test)]
mod import_safety_tests {
    use super::has_active_protections;
    use serde_json::json;

    #[test]
    fn rejects_active_hwid_expiry_and_provider_restrictions() {
        for key in [
            "hwidLockEnabled",
            "expiryEnabled",
            "providerLockEnabled",
            "blockRoot",
        ] {
            assert!(has_active_protections(&json!({
                "protections": { key: true }
            })));
        }
        assert!(has_active_protections(&json!({
            "protections": {"password": "locked"}
        })));
    }

    #[test]
    fn rejects_active_legacy_slot_access_and_device_restrictions() {
        for key in [
            "lockAllConfig",
            "blockedByRoot",
            "blockedByHwid",
            "blockedByPassword",
            "unlockUserAndPass",
            "unlockUserAndPass2",
            "expiryTime",
            "mobileDataAndLockProvider",
            "blockArea",
        ] {
            assert!(
                has_active_protections(&json!({
                    "format": "http-custom",
                    "config": { key: "restricted" }
                })),
                "{key}"
            );
        }
    }

    #[test]
    fn accepts_disabled_legacy_slot_restrictions() {
        assert!(!has_active_protections(&json!({
            "format": "http-custom",
            "config": {
                "lockAllConfig": "false",
                "blockedByRoot": "0",
                "blockedByHwid": "",
                "blockedByPassword": false,
                "unlockUserAndPass": "off",
                "unlockUserAndPass2": "none",
                "expiryTime": "0",
                "mobileDataAndLockProvider": "",
                "blockArea": null
            }
        })));
    }

    #[test]
    fn accepts_empty_or_disabled_protection_metadata() {
        assert!(!has_active_protections(&json!({
            "protections": {
                "expiryEnabled": false,
                "hwidLockEnabled": false,
                "providerLockEnabled": false,
                "blockRoot": false,
                "password": "",
                "hwids": []
            }
        })));
    }
}
