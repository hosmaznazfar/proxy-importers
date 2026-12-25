//! Strict support for NapsternetV's unencrypted NPVO1 JSON export generation.
use base64::{Engine as _, engine::general_purpose};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use proxy_import_api::{ImportDocument, ImportError, ImportInput};
use proxy_import_model::{ImportSource, ImportedProfile, ProfileSection, ProxyNode};
use proxy_import_report::{
    ImportLocation, ImportWarning, SkippedEntry, WarningCategory, WarningSeverity, WarningSource,
    analyze_node_security,
};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

const MAX_PROFILES: usize = 2_000;
const MAX_DEPTH: usize = 32;
const MAX_MARKER_BYTES: usize = 128 * 1024;
const PROFILE_FIELDS: &[&str] = &[
    "configType",
    "configVersion",
    "subscriptionId",
    "addedTime",
    "remarks",
    "persistJson",
    "v2rayJson",
    "server",
    "serverPort",
    "password",
    "method",
    "alterId",
    "aid",
    "network",
    "headerType",
    "host",
    "path",
    "security",
    "sni",
    "alpn",
    "fingerPrint",
    "fingerprint",
    "insecure",
    "tlsAllowInsecure",
    "allowInsecure",
    "flow",
    "publicKey",
    "shortId",
    "spiderX",
    "mode",
    "serviceName",
    "authority",
    "xhttpMode",
    "xhttpExtra",
    "pinnedPeerCertSha256",
    "verifyPeerCertByName",
];

pub(super) fn recognizes(input: &ImportInput<'_>) -> bool {
    std::str::from_utf8(input.bytes)
        .ok()
        .is_some_and(|text| text.trim_start_matches('\u{feff}').starts_with("NPVO1\n"))
}

pub(super) fn encrypted_generation(input: &ImportInput<'_>) -> Option<u8> {
    (input.bytes.len() >= 5 && &input.bytes[..4] == b"NPVS").then_some(input.bytes[4])
}

pub(super) fn legacy_generation(input: &ImportInput<'_>) -> bool {
    std::str::from_utf8(input.bytes).ok().is_some_and(|text| {
        let text = text.trim_start_matches('\u{feff}');
        text.starts_with("NPVT1") || text.starts_with("NPVTSUB1")
    })
}

pub(super) fn import(input: &ImportInput<'_>) -> Result<ImportDocument, ImportError> {
    let raw = std::str::from_utf8(input.bytes).map_err(|_| ImportError::InvalidEncoding)?;
    let raw = raw.trim_start_matches('\u{feff}');
    let payload = raw
        .strip_prefix("NPVO1\n")
        .ok_or(ImportError::UnrecognizedFormat)?;
    let original: Value = serde_json::from_str(payload)
        .map_err(|_| ImportError::InvalidInput("NapsternetV NPVO1 JSON is malformed".into()))?;
    import_decoded_with_metadata(input, original, "napsternetv-npvo1", None)
}

pub(super) fn import_decoded_with_metadata(
    input: &ImportInput<'_>,
    mut original: Value,
    format: &str,
    envelope_metadata: Option<Value>,
) -> Result<ImportDocument, ImportError> {
    let configs = original
        .get("configs")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ImportError::InvalidInput("NapsternetV profile has no config list".into())
        })?;
    if configs.is_empty() || configs.len() > MAX_PROFILES {
        return Err(ImportError::ResourceLimitExceeded(
            "NapsternetV profile must contain between 1 and 2000 configs".into(),
        ));
    }
    decode_tree(&mut original, 0)?;
    let configs = original["configs"]
        .as_array()
        .expect("validated config array");
    let mut nodes = Vec::with_capacity(configs.len());
    let mut rejected_count = 0usize;
    let mut rejected_reasons = Vec::new();
    let mut rejected_profiles = Vec::new();
    for (index, config) in configs.iter().enumerate() {
        let result = if config.get("sshConfig").is_some_and(Value::is_object) {
            profile_to_nodes(config, config.get("name").and_then(Value::as_str))
        } else {
            config
                .get("v2rayProfile")
                .ok_or_else(|| "profile is missing v2rayProfile or sshConfig".to_owned())
                .and_then(|profile| {
                    profile_to_nodes(profile, config.get("name").and_then(Value::as_str))
                })
        };
        match result {
            Ok(imported_nodes) => nodes.extend(imported_nodes),
            Err(reason) => {
                rejected_count += 1;
                rejected_profiles.push((index + 1, reason.clone()));
                if rejected_reasons.len() < 5 && !rejected_reasons.contains(&reason) {
                    rejected_reasons.push(reason);
                }
            }
        }
    }
    if nodes.is_empty() {
        return Err(ImportError::InvalidInput(format!(
            "NapsternetV export has no supported proxy profiles ({} of {} profile(s) rejected): {}",
            rejected_count,
            configs.len(),
            rejected_reasons.join("; ")
        )));
    }

    let mut profile_fields = BTreeMap::new();
    profile_fields.insert(
        "decoded_configs".into(),
        original.get("configs").cloned().unwrap_or(Value::Null),
    );
    if let Some(metadata) = envelope_metadata {
        profile_fields.insert("envelope_metadata".into(), metadata);
    }
    let mut document = ImportDocument {
        source: Some(ImportSource {
            importer_id: format.into(),
            format: format.into(),
            format_version: Some("1".into()),
            display_name: input.name.map(str::to_owned),
        }),
        nodes,
        profile: Some(ImportedProfile {
            name: input.name.map(str::to_owned),
            format: format.into(),
            format_version: Some("1".into()),
            sections: BTreeMap::from([(
                "napsternetv".into(),
                ProfileSection {
                    fields: profile_fields,
                },
            )]),
        }),
        ..ImportDocument::default()
    };
    document.report.imported_entries = document.nodes.len();
    document.report.rejected_entries = rejected_count;
    for (index, reason) in rejected_profiles {
        document.report.skipped.push(SkippedEntry {
            location: Some(ImportLocation {
                entry: Some(index),
                path: Some("configs".into()),
                label: Some(format!("NapsternetV profile #{index}")),
            }),
            reason,
        });
    }
    for (index, node) in document.nodes.iter().enumerate() {
        for mut warning in analyze_node_security(node) {
            warning.importer_id = Some(format.into());
            warning.location = Some(ImportLocation {
                entry: Some(index + 1),
                path: None,
                label: None,
            });
            document.report.push_warning(warning);
        }
    }
    document.report.push_warning(ImportWarning {
        source: WarningSource::Conversion,
        category: WarningCategory::LossyConversion,
        severity: WarningSeverity::Info,
        message: "NapsternetV profiles were converted to proxy nodes; original decoded profile metadata is retained in the shared profile document.".into(),
        developer_detail: Some("The original decoded config objects are preserved under the napsternetv profile section. Consumer applications should persist this profile section if lossless round-trip export is required.".into()),
        location: None,
        importer_id: Some(format.into()),
    });
    if configs
        .iter()
        .any(|config| config.get("sshConfig").is_some_and(Value::is_object))
    {
        document.report.push_warning(ImportWarning {
            source: WarningSource::Format,
            category: WarningCategory::UnsupportedSettings,
            severity: WarningSeverity::Warning,
            message: "NapsternetV SSH-Direct profiles are imported as SSH nodes. NPV Tunnel-specific DNS, UDP-gateway, and app-level routing settings are not reproduced.".into(),
            developer_detail: Some("Proxyctl preserves the decoded sshConfig in the imported profile. Mihomo supports SSH nodes; sing-box and Xray do not. HTTP-proxy chaining and key-file authentication are not mapped by this SSH-Direct importer.".into()),
            location: None,
            importer_id: Some(format.into()),
        });
    }
    if format.starts_with("napsternetv-npvs-") {
        document.report.push_warning(ImportWarning {
            source: WarningSource::Security,
            category: WarningCategory::UnsupportedSettings,
            severity: WarningSeverity::Info,
            message: "NPVS payload authentication succeeded with the supplied creator passphrase; the producer signature and optional content trailer were not verified.".into(),
            developer_detail: Some("ChaCha20-Poly1305 authentication was verified for the key wrap, body metadata and every decrypted field. The trailing 64-byte producer signature and optional 32-byte content digest are retained only in the source file and are not validated by this importer.".into()),
            location: None,
            importer_id: Some(format.into()),
        });
    }
    Ok(document)
}

fn decode_tree(value: &mut Value, depth: usize) -> Result<(), ImportError> {
    if depth > MAX_DEPTH {
        return Err(ImportError::ResourceLimitExceeded(
            "NapsternetV NPVO1 nesting limit exceeded".into(),
        ));
    }
    match value {
        Value::String(text) if text.starts_with("npvs1:") => {
            let encoded = &text[6..];
            if encoded.is_empty() || encoded.len() > MAX_MARKER_BYTES || encoded.len() % 4 == 1 {
                return Err(ImportError::InvalidInput(
                    "NapsternetV NPVO1 contains an invalid encoded field".into(),
                ));
            }
            let bytes = general_purpose::STANDARD
                .decode(encoded)
                .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(encoded))
                .or_else(|_| general_purpose::URL_SAFE.decode(encoded))
                .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(encoded))
                .map_err(|_| {
                    ImportError::InvalidInput(
                        "NapsternetV NPVO1 contains invalid Base64 data".into(),
                    )
                })?;
            *text = String::from_utf8(bytes).map_err(|_| {
                ImportError::InvalidInput("NapsternetV NPVO1 encoded field is not UTF-8".into())
            })?;
        }
        Value::Array(values) => {
            for value in values {
                decode_tree(value, depth + 1)?;
            }
        }
        Value::Object(values) => {
            if values
                .keys()
                .any(|key| matches!(key.as_str(), "__proto__" | "constructor" | "prototype"))
            {
                return Err(ImportError::InvalidInput(
                    "NapsternetV NPVO1 contains an unsafe object key".into(),
                ));
            }
            for value in values.values_mut() {
                decode_tree(value, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn field<'a>(profile: &'a Value, key: &str) -> Option<&'a Value> {
    profile.get(key)
}
fn string<'a>(profile: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|key| {
        field(profile, key)
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
    })
}
fn boolean(profile: &Value, keys: &[&str]) -> Result<bool, String> {
    let mut parsed = None;
    for key in keys {
        let Some(value) = field(profile, key).filter(|value| !value.is_null()) else {
            continue;
        };
        let value = match value {
            Value::Bool(value) => *value,
            Value::Number(value) if value.as_i64() == Some(0) => false,
            Value::Number(value) if value.as_i64() == Some(1) => true,
            Value::String(value) => match value.trim().to_ascii_lowercase().as_str() {
                "0" | "false" | "no" | "off" => false,
                "1" | "true" | "yes" | "on" => true,
                _ => return Err(format!("profile {key} has an invalid boolean value")),
            },
            _ => return Err(format!("profile {key} must be a boolean")),
        };
        if parsed.is_some_and(|previous| previous != value) {
            return Err("profile has conflicting TLS certificate-validation settings".into());
        }
        parsed = Some(value);
    }
    Ok(parsed.unwrap_or(false))
}

fn reject_nonempty_fields(profile: &Value, keys: &[&str], reason: &str) -> Result<(), String> {
    if keys.iter().any(|key| {
        profile
            .get(*key)
            .is_some_and(|value| !value.is_null() && value != "")
    }) {
        return Err(reason.into());
    }
    Ok(())
}

fn validate_aliases(profile: &Value, keys: &[&str]) -> Result<(), String> {
    let mut previous: Option<String> = None;
    for key in keys {
        let Some(value) = profile.get(*key).filter(|value| !value.is_null()) else {
            continue;
        };
        let normalized = value
            .as_str()
            .map(str::to_owned)
            .or_else(|| value.as_u64().map(|number| number.to_string()))
            .ok_or_else(|| format!("profile {key} has an invalid aliased value"))?;
        if previous.as_ref().is_some_and(|prior| prior != &normalized) {
            return Err(format!(
                "profile contains conflicting {}/{} aliases",
                keys[0], key
            ));
        }
        previous = Some(normalized);
    }
    Ok(())
}

fn validate_string_fields(profile: &Value, keys: &[&str]) -> Result<(), String> {
    for key in keys {
        if let Some(value) = field(profile, key)
            && !value.is_null()
            && !value.is_string()
        {
            return Err(format!("profile {key} must be a string"));
        }
    }
    Ok(())
}
fn query(pairs: &[(&str, String)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in pairs {
        if !value.is_empty() {
            serializer.append_pair(key, value);
        }
    }
    serializer.finish()
}
fn host(value: &str) -> String {
    if value.contains(':') && !(value.starts_with('[') && value.ends_with(']')) {
        format!("[{value}]")
    } else {
        value.to_owned()
    }
}
fn fragment(value: &str) -> String {
    utf8_percent_encode(value, NON_ALPHANUMERIC).to_string()
}
fn uuid_shaped(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && [8, 13, 18, 23]
            .into_iter()
            .all(|index| bytes[index] == b'-')
        && bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| [8, 13, 18, 23].contains(&index) || byte.is_ascii_hexdigit())
}

fn json_shape(value: &Value) -> String {
    fn describe(value: &Value, depth: usize) -> String {
        // Keep enough structural depth to diagnose nested Xray/Sing-box fields
        // without ever printing profile values, credentials, or endpoint strings.
        if depth >= 12 {
            return match value {
                Value::Object(_) => "object".to_owned(),
                Value::Array(items) => format!("array[{}]", items.len()),
                Value::String(text) => format!("string[{}]", text.len()),
                Value::Null => "null".to_owned(),
                Value::Bool(_) => "bool".to_owned(),
                Value::Number(_) => "number".to_owned(),
            };
        }
        match value {
            Value::Object(object) => {
                let mut fields = object
                    .iter()
                    .take(12)
                    .map(|(key, value)| {
                        let safe_flag =
                            matches!(key.as_str(), "isKeyFile" | "ota" | "enabled" | "multiMode");
                        let safe_enum =
                            matches!(key.as_str(), "protocol" | "network" | "security" | "type");
                        let description = if safe_flag {
                            value.as_bool().map(|flag| format!("bool({flag})"))
                        } else if safe_enum {
                            value
                                .as_str()
                                .filter(|item| {
                                    matches!(
                                        *item,
                                        "tcp"
                                            | "raw"
                                            | "ws"
                                            | "grpc"
                                            | "http"
                                            | "httpupgrade"
                                            | "xhttp"
                                            | "none"
                                            | "httpheader"
                                            | "tls"
                                            | "reality"
                                            | "shadowsocks"
                                            | "vless"
                                            | "vmess"
                                            | "trojan"
                                    )
                                })
                                .map(|item| format!("enum({item})"))
                        } else {
                            None
                        };
                        format!(
                            "{key}:{}",
                            description.unwrap_or_else(|| describe(value, depth + 1))
                        )
                    })
                    .collect::<Vec<_>>();
                fields.sort();
                format!("object{{{}}}", fields.join(","))
            }
            Value::Array(items) => format!(
                "array[{}]{}",
                items.len(),
                items
                    .first()
                    .map(|item| describe(item, depth + 1))
                    .unwrap_or_default()
            ),
            Value::String(text) => format!("string[{}]", text.len()),
            Value::Null => "null".to_owned(),
            Value::Bool(_) => "bool".to_owned(),
            Value::Number(_) => "number".to_owned(),
        }
    }
    describe(value, 0)
}

fn profile_to_nodes(profile: &Value, name: Option<&str>) -> Result<Vec<ProxyNode>, String> {
    let object = profile.as_object().ok_or("profile is not an object")?;
    if let Some(ssh_config) = object.get("sshConfig").filter(|value| value.is_object()) {
        return ssh_config_to_node(profile, ssh_config, name).map(|node| vec![node]);
    }
    if let Some(embedded) = object
        .get("v2rayJson")
        .filter(|value| !value.is_null() && value.as_str() != Some(""))
    {
        for (key, value) in object {
            if key != "v2rayJson"
                && !PROFILE_FIELDS.contains(&key.as_str())
                && !value.is_null()
                && value.as_str() != Some("")
            {
                return Err(format!(
                    "profile contains unrecognized setting '{key}' alongside v2rayJson"
                ));
            }
        }
        let embedded_value = match embedded {
            Value::String(text) => serde_json::from_str::<Value>(text)
                .map_err(|error| format!("profile v2rayJson is not valid JSON: {error}"))?,
            Value::Object(_) | Value::Array(_) => embedded.clone(),
            _ => return Err("profile v2rayJson must contain a JSON object or JSON string".into()),
        };
        let parsed = proxy_import_structured::parse_profile_detailed(&embedded_value.to_string())
            .map_err(|error| {
            format!("embedded v2rayJson could not be parsed as proxy JSON: {error:?}")
        })?;
        let outbounds = embedded_value.get("outbounds").and_then(Value::as_array);
        let unsupported_proxy_outbounds = parsed
            .skipped
            .iter()
            .filter(|entry| {
                let outbound = outbounds.and_then(|items| items.get(entry.index.saturating_sub(1)));
                let protocol = outbound
                    .and_then(|value| value.get("protocol").or_else(|| value.get("type")))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                !matches!(
                    protocol.as_str(),
                    "freedom"
                        | "blackhole"
                        | "dns"
                        | "loopback"
                        | "direct"
                        | "block"
                        | "selector"
                        | "urltest"
                )
            })
            .collect::<Vec<_>>();
        if !unsupported_proxy_outbounds.is_empty() {
            let first = unsupported_proxy_outbounds[0];
            let outbound = outbounds.and_then(|items| items.get(first.index.saturating_sub(1)));
            let protocol = outbound
                .and_then(|value| value.get("protocol").or_else(|| value.get("type")))
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            return Err(format!(
                "embedded v2rayJson contains {} unsupported proxy outbound(s); first protocol '{protocol}': {}; shape: {}",
                unsupported_proxy_outbounds.len(),
                first.reason,
                outbound.map(json_shape).unwrap_or_else(|| "missing".into())
            ));
        }
        if parsed.nodes.is_empty() {
            return Err(format!(
                "embedded v2rayJson contains no supported proxy outbound (shape: {}; outbound_protocols={:?})",
                json_shape(&embedded_value),
                outbounds
                    .map(|items| items
                        .iter()
                        .filter_map(|item| {
                            item.get("protocol")
                                .or_else(|| item.get("type"))
                                .and_then(Value::as_str)
                        })
                        .collect::<Vec<_>>())
                    .unwrap_or_default()
            ));
        }
        let mut nodes = parsed.nodes;
        let count = nodes.len();
        for (index, node) in nodes.iter_mut().enumerate() {
            if node.name.is_none() {
                let base = name
                    .filter(|value| !value.is_empty())
                    .unwrap_or("NapsternetV profile");
                node.name = Some(if count == 1 {
                    base.to_owned()
                } else {
                    format!("{base} #{}", index + 1)
                });
            }
        }
        return Ok(nodes);
    }

    let uri = profile_to_uri(profile, name)?;
    let mut node = proxy_import_share_link::parse_proxy_url(&uri)
        .map_err(|error| format!("generated share link is invalid: {error}"))?;
    if node.name.is_none()
        && let Some(name) = name.filter(|value| !value.is_empty())
    {
        node.name = Some(name.to_owned());
    }
    Ok(vec![node])
}

fn ssh_config_to_node(
    profile: &Value,
    ssh: &Value,
    fallback_name: Option<&str>,
) -> Result<ProxyNode, String> {
    let config_type = string(ssh, &["sshConfigType"]).unwrap_or_default();
    if config_type != "SSH-Direct" {
        return Err(format!(
            "NapsternetV SSH config type '{config_type}' is unsupported; only SSH-Direct is mapped"
        ));
    }
    if field(ssh, "authenticateProxy").and_then(Value::as_bool) == Some(true)
        || ["httpProxy", "proxyUsername", "proxyPassword", "payload"]
            .iter()
            .any(|key| string(ssh, &[*key]).is_some_and(|value| !value.trim().is_empty()))
    {
        return Err("NapsternetV SSH-Direct profile requires an HTTP-proxy/payload chain that is not mapped".into());
    }
    let server = string(ssh, &["sshHost"])
        .filter(|value| !value.trim().is_empty())
        .ok_or("NapsternetV SSH profile is missing sshHost")?;
    let port = field(ssh, "sshPort")
        .and_then(Value::as_u64)
        .and_then(|value| u16::try_from(value).ok())
        .filter(|value| *value != 0)
        .ok_or("NapsternetV SSH profile has an invalid sshPort")?;
    let username = string(ssh, &["sshUsername"])
        .filter(|value| !value.trim().is_empty())
        .ok_or("NapsternetV SSH profile is missing sshUsername")?;
    let password = string(ssh, &["sshPassword"])
        .filter(|value| !value.is_empty())
        .ok_or(
            "NapsternetV SSH profile has no password; SSH key authentication is not yet mapped",
        )?;
    let name = string(profile, &["name", "remarks"])
        .or(fallback_name)
        .filter(|value| !value.is_empty())
        .unwrap_or("NapsternetV SSH");
    let authority = format!("{}:{}", host(server), port);
    if url::Url::parse(&format!("ssh://{authority}/")).is_err() {
        return Err("NapsternetV SSH host is invalid".into());
    }
    let uri = format!(
        "ssh://{}:{}@{}#{}",
        fragment(username),
        fragment(password),
        authority,
        fragment(name)
    );
    proxy_import_share_link::parse_proxy_url(&uri)
        .map_err(|error| format!("generated NapsternetV SSH link is invalid: {error}"))
}

fn profile_to_uri(profile: &Value, name: Option<&str>) -> Result<String, String> {
    let object = profile.as_object().ok_or("profile is not an object")?;
    if let Some(value) = object.get("persistJson")
        && !value.is_null()
        && !value.is_boolean()
    {
        return Err("persistJson metadata flag must be boolean".into());
    }
    for (key, value) in object {
        if !PROFILE_FIELDS.contains(&key.as_str()) && !value.is_null() && value != "" {
            return Err(format!(
                "profile contains unrecognized setting '{key}' with no verified proxy URI mapping"
            ));
        }
    }
    validate_string_fields(
        profile,
        &[
            "server",
            "password",
            "method",
            "network",
            "headerType",
            "host",
            "path",
            "security",
            "sni",
            "alpn",
            "fingerPrint",
            "fingerprint",
            "flow",
            "publicKey",
            "shortId",
            "spiderX",
            "mode",
            "serviceName",
            "authority",
            "xhttpMode",
            "pinnedPeerCertSha256",
            "verifyPeerCertByName",
        ],
    )?;
    validate_aliases(profile, &["alterId", "aid"])?;
    validate_aliases(profile, &["fingerPrint", "fingerprint"])?;
    for key in ["alterId", "aid"] {
        if let Some(value) = profile.get(key).filter(|value| !value.is_null())
            && !value.is_string()
            && value.as_u64().is_none()
        {
            return Err(format!(
                "profile {key} must be a string or unsigned integer"
            ));
        }
    }
    let kind = profile
        .get("configType")
        .and_then(Value::as_u64)
        .ok_or("profile protocol type is missing or is not an unsigned integer")?;
    if ![1, 3, 5, 6].contains(&kind) {
        return Err("profile protocol type is unsupported".into());
    }
    let server = string(profile, &["server"]).ok_or("profile server is missing")?;
    if server.trim().is_empty() || server.chars().any(char::is_whitespace) {
        return Err("profile server is empty or contains whitespace".into());
    }
    let port = string(profile, &["serverPort"])
        .map(str::to_owned)
        .or_else(|| {
            profile
                .get("serverPort")
                .and_then(Value::as_u64)
                .map(|v| v.to_string())
        })
        .ok_or("profile port is missing")?;
    let port_number = port.parse::<u16>().map_err(|_| "profile port is invalid")?;
    if port_number == 0 {
        return Err("profile port is invalid".into());
    }
    let credential = string(profile, &["password"]).ok_or("profile credential is missing")?;
    let name = string(profile, &["remarks"])
        .or(name)
        .unwrap_or("NapsternetV profile");
    let tag = fragment(name);
    let network = string(profile, &["network"])
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    if ![
        "tcp",
        "ws",
        "grpc",
        "http",
        "httpupgrade",
        "splithttp",
        "xhttp",
    ]
    .contains(&network.as_str())
    {
        return Err("profile transport is unsupported".into());
    }
    // Keep unfamiliar TCP header modes as importable options. Proxyctl's core
    // compatibility report will identify cores that cannot apply them; the
    // original NapsternetV profile is also retained for lossless recovery.
    let header_type = string(profile, &["headerType"]).unwrap_or("none");
    let mode = string(profile, &["mode"]).unwrap_or("");
    let xhttp_mode = string(profile, &["xhttpMode"]).unwrap_or("");
    if (kind != 5 || network != "xhttp")
        && ((!mode.is_empty() && !(network == "grpc" && mode == "gun"))
            || (!xhttp_mode.is_empty() && !(network == "grpc" && xhttp_mode == "gun")))
    {
        return Err("profile transport mode cannot be represented safely".into());
    }
    if network == "xhttp" && !mode.is_empty() && !xhttp_mode.is_empty() && mode != xhttp_mode {
        return Err("profile contains conflicting XHTTP modes".into());
    }
    if network == "xhttp" {
        let selected_mode = if !xhttp_mode.is_empty() {
            xhttp_mode
        } else {
            mode
        };
        if !selected_mode.is_empty()
            && !["auto", "packet-up", "stream-up", "stream-one"].contains(&selected_mode)
        {
            return Err("profile XHTTP mode is unsupported".into());
        }
    }
    if kind == 3 && network != "tcp" {
        return Err("Shadowsocks transport cannot be represented in a standard URI".into());
    }
    let insecure = boolean(profile, &["insecure", "tlsAllowInsecure", "allowInsecure"])?;
    let security = string(profile, &["security"]).unwrap_or("");
    if !security.is_empty() && !["none", "tls", "reality"].contains(&security) {
        return Err("profile TLS security mode is unsupported".into());
    }
    if security == "reality" && kind != 5 {
        return Err("REALITY security is only mapped for VLESS profiles".into());
    }
    let method = string(profile, &["method"]).unwrap_or("none");
    if kind != 5 {
        reject_nonempty_fields(
            profile,
            &["flow", "publicKey", "shortId", "spiderX"],
            "flow/REALITY fields are only mapped for VLESS profiles",
        )?;
    }
    if kind == 1 {
        reject_nonempty_fields(
            profile,
            &[
                "serviceName",
                "authority",
                "xhttpMode",
                "xhttpExtra",
                "pinnedPeerCertSha256",
                "verifyPeerCertByName",
            ],
            "profile contains advanced transport/certificate settings that VMess conversion cannot represent",
        )?;
    }
    if let Some(extra) = field(profile, "xhttpExtra").filter(|value| !value.is_null()) {
        if kind != 5 || network != "xhttp" {
            return Err("XHTTP extra settings are only mapped for VLESS XHTTP profiles".into());
        }
        if !extra.is_object() {
            return Err("XHTTP extra settings must be a JSON object".into());
        }
    }
    if security == "reality" && (kind != 5 || string(profile, &["publicKey"]).is_none()) {
        return Err("REALITY requires a VLESS profile with its public key".into());
    }
    if security != "reality"
        && ["shortId", "spiderX"]
            .iter()
            .any(|key| string(profile, &[*key]).is_some())
    {
        return Err("REALITY short ID/spider path is present without REALITY security".into());
    }
    let sni = string(profile, &["sni"]).unwrap_or("");
    let alpn = string(profile, &["alpn"]).unwrap_or("");
    let path = string(profile, &["path"]).unwrap_or("");
    if kind == 3 && string(profile, &["method"]).is_none() {
        return Err("Shadowsocks profile is missing its cipher method".into());
    }
    if kind == 3
        && (insecure
            || [
                "security",
                "headerType",
                "sni",
                "alpn",
                "host",
                "path",
                "fingerPrint",
                "fingerprint",
                "flow",
                "publicKey",
                "shortId",
                "spiderX",
                "serviceName",
                "authority",
                "xhttpMode",
                "pinnedPeerCertSha256",
                "verifyPeerCertByName",
            ]
            .iter()
            .any(|key| {
                profile
                    .get(*key)
                    .is_some_and(|value| !value.is_null() && value != "")
            }))
    {
        return Err("Shadowsocks profile contains TLS or transport settings that cannot be represented by its URI".into());
    }
    let mut pairs = vec![("type", network.clone())];
    if matches!(kind, 5 | 6) && method != "none" {
        // Preserve emerging VLESS encryption/cipher metadata even when no
        // current core can apply it; compatibility checks report that limit.
        pairs.push(("encryption", method.to_owned()));
    }
    if header_type != "none" {
        pairs.push(("headerType", header_type.to_owned()));
    }
    if !security.is_empty() {
        pairs.push(("security", security.to_owned()));
    }
    if !sni.is_empty() {
        pairs.push(("sni", sni.to_owned()));
    }
    if !alpn.is_empty() {
        pairs.push(("alpn", alpn.to_owned()));
    }
    if insecure {
        pairs.push(("allowInsecure", "1".into()));
    }
    if !path.is_empty() {
        pairs.push(("path", path.to_owned()));
    }
    if let Some(host_header) = string(profile, &["host"]) {
        if network == "grpc" && string(profile, &["authority"]).is_none() {
            pairs.push(("authority", host_header.to_owned()));
        } else {
            // Preserve a host/header value even for transports where the
            // selected core may not apply it. The original profile remains
            // available in the imported profile archive.
            pairs.push(("host", host_header.to_owned()));
        }
    }
    if let Some(fp) = string(profile, &["fingerPrint", "fingerprint"]) {
        pairs.push(("fp", fp.to_owned()));
    }
    if let Some(flow) = string(profile, &["flow"]) {
        pairs.push(("flow", flow.to_owned()));
    }
    if let Some(public_key) = string(profile, &["publicKey"]) {
        if security != "reality" {
            return Err("REALITY public key is present without REALITY security".into());
        }
        pairs.push(("pbk", public_key.to_owned()));
    }
    if let Some(short_id) = string(profile, &["shortId"]) {
        pairs.push(("sid", short_id.to_owned()));
    }
    if let Some(spider_x) = string(profile, &["spiderX"]) {
        pairs.push(("spx", spider_x.to_owned()));
    }
    if let Some(service) = string(profile, &["serviceName"]) {
        if network != "grpc" {
            return Err("gRPC service name is present on a non-gRPC transport".into());
        }
        pairs.push(("serviceName", service.to_owned()));
    }
    if let Some(authority) = string(profile, &["authority"]) {
        if network != "grpc" {
            return Err("gRPC authority is present on a non-gRPC transport".into());
        }
        pairs.push(("authority", authority.to_owned()));
    }
    if let Some(pcs) = string(profile, &["pinnedPeerCertSha256"]) {
        pairs.push(("pcs", pcs.to_owned()));
    }
    if let Some(vcn) = string(profile, &["verifyPeerCertByName"]) {
        pairs.push(("vcn", vcn.to_owned()));
    }

    let authority = format!("{}:{}", host(server), port_number);
    if url::Url::parse(&format!("https://{authority}/")).is_err() {
        return Err("profile server host is invalid".into());
    }
    match kind {
        5 => {
            if !credential.contains('-') || credential.len() != 36 {
                return Err("VLESS credential is not UUID-shaped".into());
            }
            if network == "xhttp" {
                if let Some(mode) = string(profile, &["xhttpMode", "mode"]) {
                    pairs.push(("mode", mode.to_owned()));
                }
                if let Some(extra) = field(profile, "xhttpExtra") {
                    pairs.push(("extra", extra.to_string()));
                }
            }
            Ok(format!(
                "vless://{}@{}?{}#{}",
                fragment(credential),
                authority,
                query(&pairs),
                tag
            ))
        }
        1 => {
            if !uuid_shaped(credential) {
                return Err("VMess credential is not UUID-shaped".into());
            }
            let mut json = Map::new();
            json.insert("v".into(), json!("2"));
            json.insert("ps".into(), json!(name));
            json.insert("add".into(), json!(server));
            json.insert("port".into(), json!(port));
            json.insert("id".into(), json!(credential));
            json.insert(
                "aid".into(),
                json!(
                    string(profile, &["alterId", "aid"])
                        .map(str::to_owned)
                        .or_else(|| profile
                            .get("alterId")
                            .or_else(|| profile.get("aid"))
                            .and_then(Value::as_u64)
                            .map(|value| value.to_string()))
                        .unwrap_or_else(|| "0".into())
                ),
            );
            json.insert(
                "scy".into(),
                json!(if method == "none" { "auto" } else { method }),
            );
            json.insert("net".into(), json!(network));
            json.insert(
                "type".into(),
                json!(string(profile, &["headerType"]).unwrap_or("none")),
            );
            json.insert(
                "host".into(),
                json!(string(profile, &["host"]).unwrap_or("")),
            );
            json.insert("path".into(), json!(path));
            json.insert("tls".into(), json!(security));
            json.insert("sni".into(), json!(sni));
            json.insert(
                "fp".into(),
                json!(string(profile, &["fingerPrint", "fingerprint"]).unwrap_or("")),
            );
            json.insert("alpn".into(), json!(alpn));
            json.insert("insecure".into(), json!(if insecure { "1" } else { "0" }));
            Ok(format!(
                "vmess://{}",
                general_purpose::STANDARD.encode(Value::Object(json).to_string())
            ))
        }
        6 => Ok(format!(
            "trojan://{}@{}?{}#{}",
            fragment(credential),
            authority,
            query(&pairs),
            tag
        )),
        3 => {
            let auth = general_purpose::STANDARD.encode(format!("{method}:{credential}"));
            Ok(format!("ss://{auth}@{}#{}", authority, tag))
        }
        _ => Err("profile protocol type is unsupported".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxy_import_model::Protocol;
    fn input(text: &str) -> ImportInput<'_> {
        ImportInput {
            name: Some("open.npvs"),
            bytes: text.as_bytes(),
        }
    }
    fn enc(value: &str) -> String {
        format!("npvs1:{}", general_purpose::STANDARD.encode(value))
    }
    fn fixture(kind: u64) -> String {
        let mut profile = json!({"configType":kind,"server":enc("edge.example"),"serverPort":enc(if kind==3 {"8388"} else {"443"}),"password":enc(if kind==1 || kind==5 {"f47ac10b-58cc-4372-a567-0e02b2c3d4e5"} else {"synthetic-password"}),"remarks":enc("synthetic"),"network":enc("tcp"),"security":enc("tls"),"sni":enc("edge.example")});
        if kind == 3 {
            profile.as_object_mut().unwrap().remove("security");
            profile.as_object_mut().unwrap().remove("sni");
            profile["method"] = json!(enc("aes-256-gcm"));
        }
        if kind == 1 {
            profile["method"] = json!(enc("auto"));
        }
        format!(
            "NPVO1\n{}",
            json!({"configs":[{"name":"synthetic","v2rayProfile":profile}]})
        )
    }
    #[test]
    fn imports_supported_npvo1_protocol_types_without_marker_leakage() {
        for kind in [1, 3, 5, 6] {
            let source = fixture(kind);
            let document = import(&input(&source)).unwrap();
            assert_eq!(document.nodes.len(), 1);
            assert!(
                document.nodes[0]
                    .original_url
                    .expose()
                    .starts_with(match kind {
                        1 => "vmess://",
                        3 => "ss://",
                        5 => "vless://",
                        _ => "trojan://",
                    })
            );
            assert!(!document.nodes[0].original_url.expose().contains("npvs1:"));
            assert_eq!(
                document.source.as_ref().unwrap().format,
                "napsternetv-npvo1"
            );
        }
    }
    #[test]
    fn imports_large_mixed_npvo1_batch_and_preserves_every_supported_protocol() {
        let mut rows = Vec::new();
        for index in 0..68 {
            let kind = if index < 51 {
                3
            } else if index < 58 {
                5
            } else if index < 64 {
                6
            } else {
                1
            };
            let mut profile = json!({
                "configType": kind,
                "server": enc("example.org"),
                "serverPort": enc(if kind == 3 { "8388" } else { "443" }),
                "password": enc(if kind == 1 || kind == 5 { "f47ac10b-58cc-4372-a567-0e02b2c3d4e5" } else { "synthetic-only-password" }),
                "remarks": enc(&format!("Fixture {index}")),
                "tlsAllowInsecure": false,
            });
            if kind == 3 {
                profile["method"] = json!(enc("aes-256-gcm"));
            }
            if kind == 1 {
                profile["method"] = json!(enc("auto"));
            }
            if kind == 5 {
                profile["method"] = json!(enc("none"));
                profile["security"] = json!(enc("tls"));
            }
            if kind == 6 {
                profile["security"] = json!(enc("tls"));
            }
            rows.push(json!({"name":format!("Synthetic {index}"),"v2rayProfile":profile}));
        }
        let source = format!(
            "NPVO1\n{}",
            Value::Object(Map::from_iter([("configs".into(), Value::Array(rows))]))
        );
        let document = import(&input(&source)).unwrap();
        assert_eq!(document.nodes.len(), 68);
        assert_eq!(
            document
                .nodes
                .iter()
                .filter(|n| n.protocol == proxy_import_model::Protocol::Shadowsocks)
                .count(),
            51
        );
        assert_eq!(
            document
                .nodes
                .iter()
                .filter(|n| n.protocol == proxy_import_model::Protocol::Vless)
                .count(),
            7
        );
        assert_eq!(
            document
                .nodes
                .iter()
                .filter(|n| n.protocol == proxy_import_model::Protocol::Trojan)
                .count(),
            6
        );
        assert_eq!(
            document
                .nodes
                .iter()
                .filter(|n| n.protocol == proxy_import_model::Protocol::Vmess)
                .count(),
            4
        );
        assert_eq!(
            document.nodes[0].identity.as_ref().unwrap().expose(),
            "aes-256-gcm"
        );
        assert_eq!(
            document.nodes[0].secret.as_ref().unwrap().expose(),
            "synthetic-only-password"
        );
        assert_eq!(
            document.nodes[51].identity.as_ref().unwrap().expose(),
            "f47ac10b-58cc-4372-a567-0e02b2c3d4e5"
        );
        assert_eq!(
            document.nodes[57].identity.as_ref().unwrap().expose(),
            "f47ac10b-58cc-4372-a567-0e02b2c3d4e5"
        );
        assert_eq!(
            document.nodes[58].secret.as_ref().unwrap().expose(),
            "synthetic-only-password"
        );
        assert_eq!(
            document.nodes[64].identity.as_ref().unwrap().expose(),
            "f47ac10b-58cc-4372-a567-0e02b2c3d4e5"
        );
        assert!(
            document
                .nodes
                .iter()
                .all(|n| !n.original_url.expose().contains("npvs1:"))
        );
    }
    #[test]
    fn ignores_boolean_persist_json_metadata_without_losing_profile() {
        let source = fixture(5).replace("\"security\"", "\"persistJson\":true,\"security\"");
        let document = import(&input(&source)).unwrap();
        assert_eq!(document.nodes.len(), 1);
    }

    #[test]
    fn imports_napsternetv_ssh_direct_profile_as_ssh_node() {
        let value = json!({
            "configs": [{
                "name": "Synthetic SSH",
                "sshConfig": {
                    "sshConfigType": "SSH-Direct",
                    "sshHost": "ssh.fixture.invalid",
                    "sshPort": 22,
                    "sshUsername": "fixture-user",
                    "sshPassword": "s",
                    "publicKey": "",
                    "authenticateProxy": false,
                    "httpProxy": "",
                    "proxyUsername": "",
                    "proxyPassword": "",
                    "payload": "",
                    "dnsTTMode": "UDP",
                    "udpgwPort": 7300,
                    "udpgwTransparentDNS": true
                }
            }]
        });
        let input = ImportInput {
            name: Some("fixture.npvt"),
            bytes: b"NPVT1 fixture",
        };
        let document = import_decoded_with_metadata(&input, value, "napsternetv-npvt1", None)
            .expect("SSH-Direct profile should be importable");
        assert_eq!(document.nodes.len(), 1);
        assert_eq!(document.nodes[0].protocol, Protocol::Ssh);
        assert_eq!(document.nodes[0].server, "ssh.fixture.invalid");
        assert_eq!(document.nodes[0].port, 22);
        assert!(
            document.nodes[0]
                .identity
                .as_ref()
                .is_some_and(|identity| identity.expose() == "fixture-user")
        );
        assert!(document.nodes[0].secret.is_some());
        assert!(
            document
                .report
                .warnings
                .iter()
                .any(|warning| warning.message.contains("SSH-Direct"))
        );
    }

    #[test]
    fn imports_supported_npvt_profiles_and_reports_unsupported_entries_individually() {
        let valid = json!({
            "name": "supported",
            "v2rayProfile": {
                "configType": 5,
                "v2rayJson": {
                    "protocol": "vless",
                    "tag": "supported-vless",
                    "settings": {"vnext": [{"address": "edge.example", "port": 443, "users": [{"id": "f47ac10b-58cc-4372-a567-0e02b2c3d4e5", "encryption": "none"}]}]},
                    "streamSettings": {"network": "ws", "security": "tls", "tlsSettings": {"serverName": "edge.example"}, "wsSettings": {"path": "/proxy", "headers": {"Host": "cdn.example"}}}
                }
            }
        });
        let invalid = json!({
            "name": "unsupported",
            "v2rayProfile": {"configType": 5, "futureSecurityFlag": true}
        });
        let source = json!({"configs": [valid, invalid]});
        let document =
            import_decoded_with_metadata(&input("NPVO1\n{}"), source, "napsternetv-npvt1", None)
                .expect(
                    "supported profiles should import even when another profile is unsupported",
                );
        assert_eq!(document.nodes.len(), 1);
        assert_eq!(document.report.imported_entries, 1);
        assert_eq!(document.report.rejected_entries, 1);
        assert_eq!(document.report.skipped.len(), 1);
        assert_eq!(
            document.report.skipped[0]
                .location
                .as_ref()
                .and_then(|location| location.entry),
            Some(2)
        );
    }

    #[test]
    fn imports_embedded_v2ray_json_outbound_without_losing_transport_settings() {
        let embedded = json!({
            "outbounds": [{
                "tag": "embedded-vless",
                "protocol": "vless",
                "mux": {
                    "enabled": true,
                    "concurrency": 8,
                    "xudpConcurrency": 16,
                    "xudpProxyUDP443": ""
                },
                "settings": {
                    "vnext": [{
                        "address": "edge.example",
                        "port": 443,
                        "users": [{
                            "id": "f47ac10b-58cc-4372-a567-0e02b2c3d4e5",
                            "encryption": "none"
                        }]
                    }]
                },
                "streamSettings": {
                    "network": "ws",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "edge.example",
                        "show": false
                    },
                    "wsSettings": {
                        "path": "/proxy",
                        "headers": { "Host": "cdn.example" }
                    }
                }
            }]
        });
        let source = format!(
            "NPVO1\n{}",
            json!({
                "configs": [{
                    "name": "embedded VLESS",
                    "v2rayProfile": {
                        "configType": 5,
                        "server": "edge.example",
                        "serverPort": 443,
                        "password": "f47ac10b-58cc-4372-a567-0e02b2c3d4e5",
                        "v2rayJson": embedded.to_string()
                    }
                }]
            })
        );
        let document = import(&input(&source)).expect("embedded V2Ray JSON should import");
        assert_eq!(document.nodes.len(), 1);
        assert_eq!(
            document.nodes[0].protocol,
            proxy_import_model::Protocol::Vless
        );
        assert_eq!(document.nodes[0].server, "edge.example");
        assert_eq!(document.nodes[0].name.as_deref(), Some("embedded-vless"));
        assert!(
            document.nodes[0]
                .option_entries
                .iter()
                .any(|entry| entry.key == "xrayLegacyMux")
        );
        assert!(
            !document.nodes[0]
                .option_entries
                .iter()
                .any(|entry| entry.key == "tlsShow")
        );
        assert_eq!(
            document.nodes[0]
                .option("type")
                .and_then(serde_json::Value::as_str),
            Some("ws")
        );
    }

    #[test]
    fn rejects_unknown_profile_fields_instead_of_silently_dropping_them() {
        let source = fixture(5).replace(
            "\"security\"",
            "\"futureSecurityFlag\":\"secret\",\"security\"",
        );
        let error = import(&input(&source)).unwrap_err();
        assert!(matches!(&error, ImportError::InvalidInput(_)));
        assert!(error.to_string().contains("futureSecurityFlag"));
    }
    #[test]
    fn rejects_wrong_types_and_conflicting_tls_validation_aliases() {
        let source = fixture(5).replace("\"network\":\"npvs1:dGNw\"", "\"network\":true");
        assert!(matches!(
            import(&input(&source)),
            Err(ImportError::InvalidInput(_))
        ));

        let source = fixture(5).replace(
            "\"security\":",
            "\"insecure\":false,\"allowInsecure\":true,\"security\":",
        );
        assert!(matches!(
            import(&input(&source)),
            Err(ImportError::InvalidInput(_))
        ));
    }

    #[test]
    fn rejects_shadowsocks_tls_settings_instead_of_dropping_them() {
        let source = fixture(3).replace("\"method\":", "\"security\":\"npvs1:dGxz\",\"method\":");
        assert!(matches!(
            import(&input(&source)),
            Err(ImportError::InvalidInput(_))
        ));
    }

    #[test]
    fn preserves_numeric_vmess_alter_id_in_generated_share_link() {
        let source = fixture(1).replace("\"method\":", "\"alterId\":7,\"method\":");
        let mut decoded: Value =
            serde_json::from_str(source.strip_prefix("NPVO1\n").unwrap()).unwrap();
        decode_tree(&mut decoded, 0).unwrap();
        let profile = &decoded["configs"][0]["v2rayProfile"];
        let uri = profile_to_uri(profile, Some("synthetic")).unwrap();
        let encoded = uri.strip_prefix("vmess://").unwrap();
        let payload = general_purpose::STANDARD.decode(encoded).unwrap();
        let vmess: Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(vmess["aid"].as_str(), Some("7"));
    }

    #[test]
    fn rejects_conflicting_vmess_and_fingerprint_aliases() {
        let source = fixture(1).replace("\"method\":", "\"alterId\":7,\"aid\":8,\"method\":");
        assert!(matches!(
            import(&input(&source)),
            Err(ImportError::InvalidInput(_))
        ));

        let source = fixture(5).replace(
            "\"security\":",
            "\"fingerPrint\":\"npvs1:cXVpY2s=\",\"fingerprint\":\"npvs1:d29ya2Vy\",\"security\":",
        );
        assert!(matches!(
            import(&input(&source)),
            Err(ImportError::InvalidInput(_))
        ));
    }

    #[test]
    fn rejects_shadowsocks_profiles_without_a_cipher_method() {
        let source = fixture(3).replace("\"method\":\"npvs1:YWVzLTI1Ni1nY20=\",", "");
        assert!(matches!(
            import(&input(&source)),
            Err(ImportError::InvalidInput(_))
        ));
    }

    #[test]
    fn rejects_protocol_specific_fields_that_would_be_lost() {
        let source = fixture(1).replace("\"method\":", "\"flow\":\"npvs1:ZmlsZQ==\",\"method\":");
        assert!(matches!(
            import(&input(&source)),
            Err(ImportError::InvalidInput(_))
        ));

        let source = fixture(5).replace(
            "\"security\":",
            "\"method\":\"npvs1:YWVzLTI1Ni1nY20=\",\"security\":",
        );
        let document = import(&input(&source)).expect("cipher metadata should be preserved");
        assert_eq!(document.nodes.len(), 1);
        assert_eq!(
            document.nodes[0]
                .option("encryption")
                .and_then(Value::as_str),
            Some("aes-256-gcm")
        );

        let source = fixture(5).replace(
            "\"security\":",
            "\"xhttpExtra\":{\"mode\":\"packet-up\"},\"security\":",
        );
        assert!(matches!(
            import(&input(&source)),
            Err(ImportError::InvalidInput(_))
        ));
    }

    #[test]
    fn preserves_nonstandard_vless_and_trojan_cipher_metadata() {
        for kind in [5, 6] {
            let source = fixture(kind).replace(
                "\"security\":",
                "\"method\":\"future-cipher\",\"security\":",
            );
            let document =
                import(&input(&source)).expect("cipher metadata should not block import");
            assert_eq!(document.nodes.len(), 1);
            assert_eq!(
                document.nodes[0]
                    .option("encryption")
                    .and_then(Value::as_str),
                Some("future-cipher")
            );
        }
    }

    #[test]
    fn rejects_unknown_tls_security_and_xhttp_modes() {
        let source =
            fixture(5).replace("\"security\":\"npvs1:dGxz\"", "\"security\":\"npvs1:c3Ns\"");
        assert!(matches!(
            import(&input(&source)),
            Err(ImportError::InvalidInput(_))
        ));

        let source = fixture(5).replace(
            "\"security\":",
            "\"network\":\"npvs1:eGh0dHA=\",\"xhttpMode\":\"npvs1:bm90LWEtbW9kZQ==\",\"security\":",
        );
        assert!(matches!(
            import(&input(&source)),
            Err(ImportError::InvalidInput(_))
        ));
    }

    #[test]
    fn imports_unknown_tcp_header_modes_but_rejects_unmapped_xhttp_extras() {
        let source = fixture(1).replace("\"method\":", "\"headerType\":\"srtp\",\"method\":");
        let document = import(&input(&source)).expect("unknown TCP header mode remains importable");
        assert_eq!(document.nodes.len(), 1);
        assert_eq!(document.report.rejected_entries, 0);

        let source = fixture(5).replace(
            "\"security\":",
            "\"network\":\"npvs1:eGh0dHA=\",\"xhttpExtra\":[],\"security\":",
        );
        assert!(matches!(
            import(&input(&source)),
            Err(ImportError::InvalidInput(_))
        ));
    }

    #[test]
    fn malformed_markers_and_unknown_protocols_fail_closed() {
        let source = fixture(5).replace("npvs1:", "npvs1:????");
        assert!(matches!(
            import(&input(&source)),
            Err(ImportError::InvalidInput(_))
        ));
        let source = fixture(5).replace("\"configType\":5", "\"configType\":99");
        assert!(matches!(
            import(&input(&source)),
            Err(ImportError::InvalidInput(_))
        ));
    }
    #[test]
    fn bounds_profile_count_and_nesting() {
        let source = format!(
            "NPVO1\n{}",
            json!({"configs":vec![json!({"v2rayProfile":{"configType":5}}); MAX_PROFILES+1]})
        );
        assert!(matches!(
            import(&input(&source)),
            Err(ImportError::ResourceLimitExceeded(_))
        ));
    }
}
