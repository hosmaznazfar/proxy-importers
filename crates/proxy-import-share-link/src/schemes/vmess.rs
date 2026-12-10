use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose};
use serde_json::Value;

use proxy_import_model::{OptionEntry, Protocol, ProxyNode, SecretString};

use super::super::ParseError;

pub fn parse_with_warnings(input: &str) -> Result<(ProxyNode, Option<&'static str>), ParseError> {
    let payload = input
        .strip_prefix("vmess://")
        .ok_or(ParseError::MalformedUrl)?;
    let (encoded, fragment) = payload
        .split_once('#')
        .map_or((payload, None), |(encoded, fragment)| {
            (encoded, Some(fragment))
        });

    let decoded = decode_base64(encoded).ok_or(ParseError::InvalidCredentials)?;
    let (value, recovery_warning): (Value, Option<&'static str>) = match serde_json::from_slice(
        &decoded,
    ) {
        Ok(value) => (value, None),
        Err(_) => {
            let text =
                std::str::from_utf8(&decoded).map_err(|_| ParseError::InvalidVmessPayload)?;
            let value =
                recover_malformed_display_name(text).ok_or(ParseError::InvalidVmessPayload)?;
            (
                value,
                Some(
                    "VMess display-name field was malformed and omitted; the valid endpoint and proxy credentials were imported.",
                ),
            )
        }
    };

    let server = value
        .get("add")
        .and_then(value_as_string)
        .filter(|value| !value.is_empty())
        .ok_or(ParseError::MissingServerOrPort)?
        .to_ascii_lowercase();
    if server.chars().any(char::is_whitespace) {
        return Err(ParseError::MissingServerOrPort);
    }
    let port = value
        .get("port")
        .and_then(value_as_string)
        .ok_or(ParseError::MissingServerOrPort)?
        .parse::<u16>()
        .map_err(|_| ParseError::InvalidPort)?;
    if port == 0 {
        return Err(ParseError::InvalidPort);
    }
    let identity = value
        .get("id")
        .and_then(value_as_string)
        .filter(|value| !value.is_empty())
        .map(SecretString::new)
        .ok_or(ParseError::InvalidCredentials)?;
    let name = value
        .get("ps")
        .and_then(value_as_string)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            fragment
                .filter(|value| !value.is_empty())
                .and_then(|value| {
                    percent_encoding::percent_decode_str(value)
                        .decode_utf8()
                        .ok()
                })
                .map(|value| value.into_owned())
        });

    let entries = value
        .as_object()
        .into_iter()
        .flat_map(|object| object.iter())
        .filter(|(key, _)| !matches!(key.as_str(), "v" | "add" | "port" | "id" | "ps"))
        .map(|(key, value)| OptionEntry {
            key: key.clone(),
            value: value.clone(),
        })
        .collect::<Vec<_>>();
    let mut options = BTreeMap::new();
    for entry in &entries {
        if let Some(value) = value_as_string(&entry.value) {
            options.insert(entry.key.clone(), value);
        } else {
            options.insert(entry.key.clone(), entry.value.to_string());
        }
    }

    Ok((
        ProxyNode::new(
            Protocol::Vmess,
            server,
            port,
            name,
            Some(identity),
            None,
            options,
            SecretString::new(input),
        )
        .with_option_entries(entries),
        recovery_warning,
    ))
}

fn recover_malformed_display_name(text: &str) -> Option<Value> {
    let key_start = top_level_key_start(text, "ps")?;
    let key_tail = &text[key_start..];
    let colon = key_tail.find(':')? + key_start;
    let value_start = colon + 1 + text[colon + 1..].len() - text[colon + 1..].trim_start().len();
    if !text[value_start..].starts_with('[') {
        return None;
    }
    let closing_array = value_start + text[value_start..].find(']')?;
    let after_array = &text[closing_array + 1..];
    let comma = after_array
        .find(',')
        .map(|offset| closing_array + 1 + offset);
    let garbage_end = comma.unwrap_or(text.len());
    let malformed_name_suffix = text[closing_array + 1..garbage_end]
        .strip_suffix('"')
        .unwrap_or(&text[closing_array + 1..garbage_end]);
    if malformed_name_suffix.len() > 512
        || !malformed_name_suffix.chars().all(|character| {
            character.is_ascii_alphanumeric()
                || matches!(
                    character,
                    '.' | '/' | ':' | '_' | '-' | '?' | '&' | '=' | '%' | '+' | '@' | ' '
                )
        })
    {
        return None;
    }

    let prefix = text[..key_start].trim_end().strip_suffix(',')?.trim_end();
    let recovered = if let Some(comma) = comma {
        let next_member = text[comma + 1..].trim_start();
        if !next_member.starts_with('"') || !next_member.contains("\":") {
            return None;
        }
        format!("{prefix},\"ps\":\"\"{}", &text[comma..])
    } else {
        format!("{prefix},\"ps\":\"\"}}")
    };
    let value: Value = serde_json::from_str(&recovered).ok()?;
    let object = value.as_object()?;
    if !object.contains_key("add") || !object.contains_key("port") || !object.contains_key("id") {
        return None;
    }
    Some(value)
}

fn top_level_key_start(text: &str, target: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'{' | b'[' => {
                depth += 1;
                index += 1;
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                index += 1;
            }
            b'"' => {
                let start = index;
                index += 1;
                let mut escaped = false;
                while index < bytes.len() {
                    let byte = bytes[index];
                    index += 1;
                    if escaped {
                        escaped = false;
                    } else if byte == b'\\' {
                        escaped = true;
                    } else if byte == b'"' {
                        break;
                    }
                }
                if depth == 1 {
                    let key = serde_json::from_str::<String>(&text[start..index]).ok();
                    let mut after = index;
                    while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                        after += 1;
                    }
                    if key.as_deref() == Some(target)
                        && bytes.get(after) == Some(&b':')
                        && text[..start].trim_end().ends_with(['{', ','])
                    {
                        return Some(start);
                    }
                }
            }
            _ => index += 1,
        }
    }
    None
}

fn value_as_string(value: &Value) -> Option<String> {
    match value {
        Value::String(value) => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        Value::Bool(value) => Some(value.to_string()),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    }
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let normalized = input.trim();
    [
        &general_purpose::STANDARD,
        &general_purpose::STANDARD_NO_PAD,
        &general_purpose::URL_SAFE,
        &general_purpose::URL_SAFE_NO_PAD,
    ]
    .into_iter()
    .find_map(|engine| engine.decode(normalized).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(input: &str) -> Result<ProxyNode, ParseError> {
        parse_with_warnings(input).map(|(node, _)| node)
    }

    #[test]
    fn parses_vmess_json_payload() {
        let encoded = general_purpose::STANDARD.encode(
            br#"{"v":"2","ps":"test-node","add":"vmess.example","port":"8443","id":"uuid","aid":"0","net":"ws","tls":"tls"}"#,
        );
        let node = parse(&format!("vmess://{encoded}")).unwrap();

        assert_eq!(node.protocol, Protocol::Vmess);
        assert_eq!(node.server, "vmess.example");
        assert_eq!(node.port, 8443);
        assert_eq!(node.name.as_deref(), Some("test-node"));
        assert_eq!(node.options.get("net").map(String::as_str), Some("ws"));
    }

    #[test]
    fn recovers_valid_vmess_endpoint_when_only_final_display_name_is_corrupt() {
        let payload = r#"{"add":"edge.invalid","port":"443","id":"synthetic-id","net":"ws","path":"/ws","ps":[🏁]t.me/channel", "tls":"tls", "type":"none", "v":"2", "fp":"chrome"}"#.as_bytes();
        let encoded = general_purpose::STANDARD.encode(payload);
        let (node, warning) = parse_with_warnings(&format!("vmess://{encoded}")).unwrap();
        assert_eq!(node.server, "edge.invalid");
        assert_eq!(node.port, 443);
        assert_eq!(node.option("net").unwrap(), "ws");
        assert_eq!(node.option("path").unwrap(), "/ws");
        assert_eq!(node.option("tls").unwrap(), "tls");
        assert_eq!(node.option("fp").unwrap(), "chrome");
        assert!(node.name.is_none());
        assert!(warning.is_some_and(|value| value.contains("display-name")));
    }

    #[test]
    fn does_not_recover_corrupt_vmess_when_required_endpoint_fields_are_missing() {
        let payload = r#"{"v":"2","ps":[🏁]t.me/channel"}"#.as_bytes();
        let encoded = general_purpose::STANDARD.encode(payload);
        assert_eq!(
            parse_with_warnings(&format!("vmess://{encoded}")).unwrap_err(),
            ParseError::InvalidVmessPayload
        );
    }

    #[test]
    fn uses_decoded_fragment_as_name_when_json_name_is_absent() {
        let payload = br#"{"add":"vmess.example","port":"443","id":"uuid","net":"ws"}"#;
        let encoded = general_purpose::URL_SAFE_NO_PAD.encode(payload);
        let node = parse(&format!("vmess://{encoded}#backup%20node")).unwrap();
        assert_eq!(node.name.as_deref(), Some("backup node"));
    }

    #[test]
    fn preserves_structured_vmess_options() {
        let payload = br#"{"add":"vmess.example","port":"443","id":"uuid","ps":"test","net":"ws","headers":{"Host":"cdn.example"},"alpn":["h2","http/1.1"]}"#;
        let encoded = general_purpose::STANDARD.encode(payload);
        let node = parse(&format!("vmess://{encoded}")).unwrap();

        assert_eq!(node.option("headers").unwrap()["Host"], "cdn.example");
        assert_eq!(node.option("alpn").unwrap()[0], "h2");
    }
}
