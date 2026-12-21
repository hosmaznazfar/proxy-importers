use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose};
use serde_json::Value;

use proxy_import_model::{OptionEntry, Protocol, ProxyNode, SecretString};

use super::super::ParseError;

pub fn parse_with_warnings(input: &str) -> Result<(ProxyNode, Option<&'static str>), ParseError> {
    let (scheme, payload) = input.split_once("://").ok_or(ParseError::MalformedUrl)?;
    if !scheme.eq_ignore_ascii_case("vmess") {
        return Err(ParseError::MalformedUrl);
    }
    if payload
        .split('#')
        .next()
        .is_some_and(|authority| authority.contains('@'))
        && let Ok(node) = parse_standard_vmess(input)
    {
        return Ok((node, None));
    }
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

fn parse_standard_vmess(input: &str) -> Result<ProxyNode, ParseError> {
    let url = url::Url::parse(input).map_err(|error| match error {
        url::ParseError::InvalidPort => ParseError::InvalidPort,
        url::ParseError::EmptyHost => ParseError::MissingServerOrPort,
        _ => ParseError::MalformedUrl,
    })?;
    if !url.scheme().eq_ignore_ascii_case("vmess") || url.password().is_some() {
        return Err(ParseError::InvalidCredentials);
    }
    let server = url
        .host_str()
        .filter(|server| !server.is_empty())
        .ok_or(ParseError::MissingServerOrPort)?
        .to_ascii_lowercase();
    if server
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(ParseError::MissingServerOrPort);
    }
    let port = url
        .port()
        .filter(|port| *port != 0)
        .ok_or(ParseError::MissingServerOrPort)?;
    let identity = percent_encoding::percent_decode_str(url.username())
        .decode_utf8()
        .map_err(|_| ParseError::InvalidCredentials)?
        .into_owned();
    if identity.trim().is_empty() || identity.chars().any(char::is_control) {
        return Err(ParseError::InvalidCredentials);
    }
    let mut entries = parse_vmess_query(url.query().unwrap_or_default())?;
    let encryption = entries
        .iter()
        .rev()
        .find(|entry| entry.key == "encryption")
        .and_then(|entry| entry.value.as_str())
        .unwrap_or_default()
        .to_owned();
    let supported = ["aes-128-gcm", "chacha20-poly1305", "auto", "none", "zero"];
    if encryption.is_empty() || !supported.contains(&encryption.as_str()) {
        if !encryption.is_empty() {
            entries.push(OptionEntry {
                key: "source_encryption".into(),
                value: Value::String(encryption),
            });
        }
        entries.push(OptionEntry {
            key: "encryption".into(),
            value: Value::String("auto".into()),
        });
    }
    let name = url
        .fragment()
        .and_then(|fragment| {
            percent_encoding::percent_decode_str(fragment)
                .decode_utf8()
                .ok()
        })
        .map(|fragment| fragment.into_owned())
        .filter(|name| !name.is_empty());
    let mut options = BTreeMap::new();
    for entry in &entries {
        if let Some(value) = value_as_string(&entry.value) {
            options.insert(entry.key.clone(), value);
        } else {
            options.insert(entry.key.clone(), entry.value.to_string());
        }
    }
    Ok(ProxyNode::new(
        Protocol::Vmess,
        server,
        port,
        name,
        Some(SecretString::new(identity)),
        None,
        options,
        SecretString::new(input),
    )
    .with_option_entries(entries))
}

fn parse_vmess_query(query: &str) -> Result<Vec<OptionEntry>, ParseError> {
    query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (key, value) = part.split_once('=').unwrap_or((part, ""));
            let key = percent_encoding::percent_decode_str(key)
                .decode_utf8()
                .map_err(|_| ParseError::InvalidCredentials)?
                .into_owned();
            let value = percent_encoding::percent_decode_str(value)
                .decode_utf8()
                .map_err(|_| ParseError::InvalidCredentials)?
                .into_owned();
            Ok(OptionEntry {
                key,
                value: Value::String(value),
            })
        })
        .collect()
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
    fn parses_standard_vmess_uri_and_normalizes_encryption() {
        let cases = [
            ("", "auto"),
            ("?encryption=none", "none"),
            ("?encryption=aes-128-gcm", "aes-128-gcm"),
            (
                "?encryption=chacha20-poly1305&security=tls",
                "chacha20-poly1305",
            ),
        ];
        for (query, expected) in cases {
            let uri = format!(
                "vmess://99c80931-f3f1-4f84-bffd-6eed6030f53d@qv2ray.net:31415{query}#VMess%20standard"
            );
            let node = parse(&uri).unwrap();
            assert_eq!(node.protocol, Protocol::Vmess);
            assert_eq!(node.server, "qv2ray.net");
            assert_eq!(node.port, 31415);
            assert_eq!(
                node.identity.as_ref().map(SecretString::expose),
                Some("99c80931-f3f1-4f84-bffd-6eed6030f53d")
            );
            assert_eq!(node.name.as_deref(), Some("VMess standard"));
            assert_eq!(
                node.option("encryption"),
                Some(&serde_json::json!(expected))
            );
        }
    }

    #[test]
    fn standard_vmess_unknown_encryption_falls_back_but_is_preserved() {
        let node =
            parse("vmess://uuid@vmess.example:443?encryption=AES-128-GCM&security=tls").unwrap();
        assert_eq!(node.option("encryption"), Some(&serde_json::json!("auto")));
        assert_eq!(
            node.option("source_encryption"),
            Some(&serde_json::json!("AES-128-GCM"))
        );
        assert_eq!(node.option("security"), Some(&serde_json::json!("tls")));
    }

    #[test]
    fn standard_vmess_preserves_query_plus_and_ipv6() {
        let node =
            parse("vmess://uuid@[2001:db8::1]:443?host=cdn%2Bedge.example&path=%2Fws%2Btls#ipv6")
                .unwrap();
        assert_eq!(node.server, "[2001:db8::1]");
        assert_eq!(
            node.option("host"),
            Some(&serde_json::json!("cdn+edge.example"))
        );
        assert_eq!(node.option("path"), Some(&serde_json::json!("/ws+tls")));
    }

    #[test]
    fn rejects_standard_vmess_missing_or_invalid_port_and_userinfo_password() {
        for uri in [
            "vmess://uuid@vmess.example",
            "vmess://uuid@vmess.example:0",
            "vmess://uuid:password@vmess.example:443",
        ] {
            assert!(parse(uri).is_err(), "{uri}");
        }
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
