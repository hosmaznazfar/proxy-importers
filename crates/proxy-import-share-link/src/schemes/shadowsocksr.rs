use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose};
use url::form_urlencoded;

use proxy_import_model::{OptionEntry, Protocol, ProxyNode, SecretString};

use super::super::ParseError;

pub fn parse(input: &str) -> Result<ProxyNode, ParseError> {
    let (scheme, encoded) = input.split_once("://").ok_or(ParseError::MalformedUrl)?;
    if !scheme.eq_ignore_ascii_case("ssr") {
        return Err(ParseError::MalformedUrl);
    }
    let decoded = decode_base64(encoded).ok_or(ParseError::InvalidCredentials)?;
    let decoded = String::from_utf8(decoded).map_err(|_| ParseError::InvalidCredentials)?;
    let (endpoint, query) = decoded.split_once("/?").unwrap_or((&decoded, ""));
    let (server, rest) = if let Some(bracketed) = endpoint.strip_prefix('[') {
        let (host, rest) = bracketed.split_once("]:").ok_or(ParseError::MalformedUrl)?;
        (host.to_owned(), rest)
    } else {
        let (host, rest) = endpoint.split_once(':').ok_or(ParseError::MalformedUrl)?;
        (host.to_owned(), rest)
    };
    let mut fields = rest.splitn(5, ':');
    let port = fields
        .next()
        .ok_or(ParseError::MissingServerOrPort)?
        .parse::<u16>()
        .map_err(|_| ParseError::InvalidPort)?;
    let protocol = fields.next().ok_or(ParseError::InvalidCredentials)?;
    let protocol = if protocol.is_empty() {
        "origin"
    } else {
        protocol
    };
    let method = fields
        .next()
        .filter(|value| !value.is_empty())
        .ok_or(ParseError::InvalidCredentials)?;
    let obfs = fields.next().ok_or(ParseError::InvalidCredentials)?;
    let obfs = if obfs.is_empty() { "plain" } else { obfs };
    let password_field = fields.next().ok_or(ParseError::InvalidCredentials)?;
    let password_encoded = password_field.strip_suffix('/').unwrap_or(password_field);
    if server.is_empty()
        || server
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(ParseError::MissingServerOrPort);
    }
    if [protocol, method, obfs]
        .iter()
        .any(|value| value.chars().any(char::is_control))
    {
        return Err(ParseError::InvalidCredentials);
    }
    if port == 0 {
        return Err(ParseError::InvalidPort);
    }
    let password = decode_base64(password_encoded)
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .filter(|password| {
            !password.is_empty()
                && password.len() <= 4096
                && !password.chars().any(char::is_control)
        })
        .ok_or(ParseError::InvalidCredentials)?;
    if method.len() > 128 || method.chars().any(char::is_control) {
        return Err(ParseError::InvalidCredentials);
    }

    let mut entries = Vec::new();
    let mut options = BTreeMap::new();
    let mut name = None;
    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        let key = match key.as_ref() {
            "obfsparam" => "obfs-param",
            "protoparam" => "protocol-param",
            other => other,
        }
        .to_owned();
        let value = match key.as_str() {
            "remarks" | "obfs-param" | "protocol-param" | "group" | "ot_domain" | "ot_path" => {
                decode_base64(&value)
                    .and_then(|bytes| String::from_utf8(bytes).ok())
                    .unwrap_or_else(|| value.into_owned())
            }
            _ => value.into_owned(),
        };
        if key == "remarks" {
            name = Some(value.clone()).filter(|v| !v.is_empty());
        }
        if key != "remarks" && key != "group" {
            options.insert(key.clone(), value.clone());
            entries.push(OptionEntry {
                key,
                value: serde_json::Value::String(value),
            });
        }
    }
    options.insert("protocol".into(), protocol.into());
    options.insert("obfs".into(), obfs.into());
    entries.push(OptionEntry {
        key: "protocol".into(),
        value: protocol.into(),
    });
    entries.push(OptionEntry {
        key: "obfs".into(),
        value: obfs.into(),
    });

    Ok(ProxyNode::new(
        Protocol::ShadowsocksR,
        server.to_ascii_lowercase(),
        port,
        name,
        Some(SecretString::new(method)),
        Some(SecretString::new(password)),
        options,
        SecretString::new(input),
    )
    .with_option_entries(entries))
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    [
        &general_purpose::STANDARD,
        &general_purpose::STANDARD_NO_PAD,
        &general_purpose::URL_SAFE,
        &general_purpose::URL_SAFE_NO_PAD,
    ]
    .into_iter()
    .find_map(|engine| engine.decode(input.trim()).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_case_insensitive_ssr_scheme() {
        let password = general_purpose::URL_SAFE_NO_PAD.encode("password");
        let payload = format!("ssr.example:8388:origin:aes-128-ctr:plain:{password}");
        let uri = format!("SSR://{}", general_purpose::URL_SAFE_NO_PAD.encode(payload));
        let node = parse(&uri).unwrap();
        assert_eq!(node.protocol, Protocol::ShadowsocksR);
        assert_eq!(node.server, "ssr.example");
        assert_eq!(node.port, 8388);
    }

    #[test]
    fn rejects_empty_or_control_bearing_ssr_credentials() {
        for (method, password) in [
            ("", "password"),
            ("aes-128-ctr", ""),
            ("aes-128-ctr", "bad\npassword"),
        ] {
            let password = general_purpose::URL_SAFE_NO_PAD.encode(password);
            let payload = format!("ssr.example:8388:origin:{method}:plain:{password}");
            let uri = format!("ssr://{}", general_purpose::URL_SAFE_NO_PAD.encode(payload));
            assert_eq!(parse(&uri), Err(ParseError::InvalidCredentials));
        }
    }

    #[test]
    fn applies_ssr_defaults_for_empty_protocol_and_obfs() {
        let password = general_purpose::URL_SAFE_NO_PAD.encode("password");
        let payload = format!("ssr.example:8388::aes-128-ctr::{}", password);
        let uri = format!("ssr://{}", general_purpose::URL_SAFE_NO_PAD.encode(payload));
        let node = parse(&uri).unwrap();
        assert_eq!(node.option("protocol"), Some(&serde_json::json!("origin")));
        assert_eq!(node.option("obfs"), Some(&serde_json::json!("plain")));
    }

    #[test]
    fn preserves_standard_base64_password_with_trailing_slash() {
        let password = "ab?";
        let password_encoded = general_purpose::STANDARD.encode(password);
        assert!(password_encoded.ends_with('/'));
        let payload = format!("ssr.example:8388:origin:aes-128-ctr:plain:{password_encoded}/");
        let uri = format!("ssr://{}", general_purpose::URL_SAFE_NO_PAD.encode(payload));
        let node = parse(&uri).unwrap();
        assert_eq!(
            node.secret.as_ref().map(SecretString::expose),
            Some(password)
        );
    }

    #[test]
    fn decodes_ssr_over_tls_fields_once_and_preserves_extension_values() {
        let password = general_purpose::URL_SAFE_NO_PAD.encode("password");
        let params = form_urlencoded::Serializer::new(String::new())
            .append_pair(
                "remarks",
                &general_purpose::URL_SAFE_NO_PAD.encode("Over TLS"),
            )
            .append_pair("ot_enable", "true")
            .append_pair(
                "ot_domain",
                &general_purpose::URL_SAFE_NO_PAD.encode("cdn.example.invalid"),
            )
            .append_pair(
                "ot_path",
                &general_purpose::URL_SAFE_NO_PAD.encode("/tunnel"),
            )
            .append_pair("dangerous_mode", "false")
            .append_pair("client_id", "synthetic-client")
            .append_pair(
                "group",
                &general_purpose::URL_SAFE_NO_PAD.encode("fixture-group"),
            )
            .finish();
        let payload = format!("ssr.example:443:origin:aes-128-ctr:plain:{password}/?{params}");
        let uri = format!("ssr://{}", general_purpose::URL_SAFE_NO_PAD.encode(payload));
        let node = parse(&uri).unwrap();
        assert_eq!(node.name.as_deref(), Some("Over TLS"));
        assert_eq!(node.option("ot_enable"), Some(&serde_json::json!("true")));
        assert_eq!(
            node.option("ot_domain"),
            Some(&serde_json::json!("cdn.example.invalid"))
        );
        assert_eq!(node.option("ot_path"), Some(&serde_json::json!("/tunnel")));
        assert_eq!(
            node.option("dangerous_mode"),
            Some(&serde_json::json!("false"))
        );
        assert_eq!(
            node.option("client_id"),
            Some(&serde_json::json!("synthetic-client"))
        );
        assert!(node.option("group").is_none());
    }

    #[test]
    fn does_not_double_percent_decode_ssr_query_fallback_values() {
        let password = general_purpose::URL_SAFE_NO_PAD.encode("password");
        let payload =
            format!("ssr.example:8388:origin:aes-128-ctr:plain:{password}/?remarks=%2525");
        let uri = format!("ssr://{}", general_purpose::URL_SAFE_NO_PAD.encode(payload));
        let node = parse(&uri).unwrap();
        assert_eq!(node.name.as_deref(), Some("%25"));
    }

    #[test]
    fn rejects_zero_port_in_ssr_payload() {
        let password = general_purpose::STANDARD_NO_PAD.encode("password");
        let payload = format!("ssr.example:0:origin:aes-128-ctr:plain:{password}/");
        let uri = format!("ssr://{}", general_purpose::URL_SAFE_NO_PAD.encode(payload));
        assert_eq!(parse(&uri).unwrap_err(), ParseError::InvalidPort);
    }

    #[test]
    fn parses_ssr_uri_with_encoded_password_and_parameters() {
        let password = general_purpose::STANDARD_NO_PAD.encode("fixture-password");
        let params = form_urlencoded::Serializer::new(String::new())
            .append_pair(
                "remarks",
                &general_purpose::STANDARD_NO_PAD.encode("SSR fixture"),
            )
            .append_pair(
                "obfsparam",
                &general_purpose::STANDARD_NO_PAD.encode("front.example"),
            )
            .finish();
        let payload = format!("ssr.example:8388:origin: aes-128-ctr:plain:{password}/?{params}")
            .replace(": ", ":");
        let uri = format!("ssr://{}", general_purpose::URL_SAFE_NO_PAD.encode(payload));
        let node = parse(&uri).unwrap();
        assert_eq!(node.protocol, Protocol::ShadowsocksR);
        assert_eq!(node.server, "ssr.example");
        assert_eq!(node.port, 8388);
        assert_eq!(node.name.as_deref(), Some("SSR fixture"));
        assert_eq!(node.identity.as_ref().unwrap().expose(), "aes-128-ctr");
        assert_eq!(node.secret.as_ref().unwrap().expose(), "fixture-password");
        assert_eq!(node.option("obfs-param").unwrap(), "front.example");
    }
}
