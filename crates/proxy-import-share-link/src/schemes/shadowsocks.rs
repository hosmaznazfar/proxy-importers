use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose};
use percent_encoding::percent_decode_str;
use url::Url;

use proxy_import_model::{OptionEntry, Protocol, ProxyNode, SecretString};

use super::super::ParseError;

pub fn parse(input: &str) -> Result<ProxyNode, ParseError> {
    let (scheme, without_scheme) = input.split_once("://").ok_or(ParseError::MalformedUrl)?;
    if !scheme.eq_ignore_ascii_case("ss") {
        return Err(ParseError::MalformedUrl);
    }
    let (without_fragment, fragment) = split_once_or_all(without_scheme, '#');
    let (authority, query) = split_once_or_all(without_fragment, '?');
    let name = decode_component(fragment.unwrap_or_default())?.filter(|value| !value.is_empty());

    let (credentials, host_port) =
        if let Some((credentials, host_port)) = authority.rsplit_once('@') {
            (decode_credentials(credentials)?, host_port.to_owned())
        } else {
            let decoded = decode_base64(authority).ok_or(ParseError::InvalidCredentials)?;
            let decoded = String::from_utf8(decoded).map_err(|_| ParseError::InvalidCredentials)?;
            let (credentials, host_port) = decoded
                .rsplit_once('@')
                .ok_or(ParseError::InvalidCredentials)?;
            (decode_credentials(credentials)?, host_port.to_owned())
        };

    let parsed = Url::parse(&format!("ss://{host_port}")).map_err(|_| ParseError::MalformedUrl)?;
    let server = parsed
        .host_str()
        .filter(|host| !host.is_empty())
        .ok_or(ParseError::MissingServerOrPort)?
        .to_ascii_lowercase();
    let port = parsed
        .port_or_known_default()
        .ok_or(ParseError::MissingServerOrPort)?;
    if port == 0 {
        return Err(ParseError::InvalidPort);
    }

    let mut entries = query.map(parse_uri_query).transpose()?.unwrap_or_default();
    let plugin_values = entries
        .iter()
        .filter(|entry| entry.key == "plugin")
        .filter_map(|entry| entry.value.as_str())
        .map(parse_plugin_options)
        .collect::<Result<Vec<_>, _>>()?;
    for (plugin_name, plugin_options) in plugin_values {
        entries.push(OptionEntry {
            key: "plugin_name".into(),
            value: serde_json::Value::String(plugin_name),
        });
        entries.push(OptionEntry {
            key: "plugin_options".into(),
            value: serde_json::Value::Array(plugin_options),
        });
    }
    let mut options = BTreeMap::new();
    for entry in &entries {
        if let Some(value) = entry.value.as_str() {
            options.insert(entry.key.clone(), value.to_owned());
        }
    }

    let (method, password) = credentials
        .split_once(':')
        .ok_or(ParseError::InvalidCredentials)?;
    if method.trim().is_empty()
        || password.is_empty()
        || method.len() > 128
        || password.len() > 4096
        || method.chars().any(char::is_control)
        || password.chars().any(char::is_control)
    {
        return Err(ParseError::InvalidCredentials);
    }

    Ok(ProxyNode::new(
        Protocol::Shadowsocks,
        server,
        port,
        name,
        Some(SecretString::new(method)),
        Some(SecretString::new(password)),
        options,
        SecretString::new(input),
    )
    .with_option_entries(entries))
}

fn parse_uri_query(query: &str) -> Result<Vec<OptionEntry>, ParseError> {
    query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (key, value) = part.split_once('=').unwrap_or((part, ""));
            let key = percent_decode_str(key)
                .decode_utf8()
                .map_err(|_| ParseError::InvalidCredentials)?
                .into_owned();
            let value = percent_decode_str(value)
                .decode_utf8()
                .map_err(|_| ParseError::InvalidCredentials)?
                .into_owned();
            Ok(OptionEntry {
                key,
                value: serde_json::Value::String(value),
            })
        })
        .collect()
}

fn parse_plugin_options(value: &str) -> Result<(String, Vec<serde_json::Value>), ParseError> {
    let segments = split_plugin_segments(value)?;
    let Some((plugin_name, options)) = segments.split_first() else {
        return Err(ParseError::InvalidCredentials);
    };
    let plugin_name = unescape_plugin_component(plugin_name)?;
    if plugin_name.is_empty() {
        return Err(ParseError::InvalidCredentials);
    }
    let mut parsed_options = Vec::with_capacity(options.len());
    for option in options {
        if option.is_empty() {
            return Err(ParseError::InvalidCredentials);
        }
        let (key, value) = split_plugin_option(option)?;
        let key = unescape_plugin_component(key)?;
        if key.is_empty() {
            return Err(ParseError::InvalidCredentials);
        }
        let value = match value {
            Some(value) => serde_json::Value::String(unescape_plugin_component(value)?),
            None => serde_json::Value::Bool(true),
        };
        parsed_options.push(serde_json::json!({"key": key, "value": value}));
    }
    Ok((plugin_name, parsed_options))
}

fn split_plugin_segments(value: &str) -> Result<Vec<&str>, ParseError> {
    let mut segments = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    for (index, character) in value.char_indices() {
        if escaped {
            if !matches!(character, ':' | ';' | '=' | '\\') {
                return Err(ParseError::InvalidCredentials);
            }
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == ';' {
            segments.push(&value[start..index]);
            start = index + character.len_utf8();
        }
    }
    if escaped {
        return Err(ParseError::InvalidCredentials);
    }
    segments.push(&value[start..]);
    Ok(segments)
}

fn split_plugin_option(value: &str) -> Result<(&str, Option<&str>), ParseError> {
    let mut escaped = false;
    for (index, character) in value.char_indices() {
        if escaped {
            if !matches!(character, ':' | ';' | '=' | '\\') {
                return Err(ParseError::InvalidCredentials);
            }
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == '=' {
            return Ok((&value[..index], Some(&value[index + 1..])));
        }
    }
    if escaped {
        return Err(ParseError::InvalidCredentials);
    }
    Ok((value, None))
}

fn unescape_plugin_component(value: &str) -> Result<String, ParseError> {
    let mut result = String::with_capacity(value.len());
    let mut escaped = false;
    for character in value.chars() {
        if escaped {
            if !matches!(character, ':' | ';' | '=' | '\\') {
                return Err(ParseError::InvalidCredentials);
            }
            result.push(character);
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else {
            result.push(character);
        }
    }
    if escaped {
        return Err(ParseError::InvalidCredentials);
    }
    Ok(result)
}

fn decode_credentials(value: &str) -> Result<String, ParseError> {
    // Share-link producers commonly percent-encode base64 padding (`=` as `%3D`)
    // inside the userinfo component. Decode URI escaping before trying base64.
    let decoded_component = percent_decode_str(value)
        .decode_utf8()
        .map_err(|_| ParseError::InvalidCredentials)?;
    if let Some(decoded) = decode_base64(&decoded_component)
        .and_then(|decoded| String::from_utf8(decoded).ok())
        .filter(|decoded| decoded.contains(':'))
    {
        return Ok(decoded);
    }
    Ok(decoded_component.into_owned())
}

fn decode_component(value: &str) -> Result<Option<String>, ParseError> {
    if value.is_empty() {
        return Ok(None);
    }
    percent_decode_str(value)
        .decode_utf8()
        .map(|value| Some(value.into_owned()))
        .map_err(|_| ParseError::InvalidCredentials)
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

fn split_once_or_all(input: &str, separator: char) -> (&str, Option<&str>) {
    match input.split_once(separator) {
        Some((left, right)) => (left, Some(right)),
        None => (input, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supports_case_insensitive_ss_scheme_and_ipv6_authority() {
        let credentials =
            general_purpose::URL_SAFE_NO_PAD.encode("chacha20-ietf-poly1305:password:with:colons");
        let node = parse(&format!("SS://{credentials}@[2001:db8::1]:8388#plus+name")).unwrap();
        assert_eq!(node.server, "[2001:db8::1]");
        assert_eq!(node.port, 8388);
        assert_eq!(
            node.secret.as_ref().map(SecretString::expose),
            Some("password:with:colons")
        );
        assert_eq!(node.name.as_deref(), Some("plus+name"));
    }

    #[test]
    fn rejects_empty_or_control_bearing_ss_credentials() {
        for credentials in [":password", "method:", "method:\npassword"] {
            let encoded = general_purpose::URL_SAFE_NO_PAD.encode(credentials);
            assert_eq!(
                parse(&format!("ss://{encoded}@ss.example:8388")),
                Err(ParseError::InvalidCredentials)
            );
        }
    }

    #[test]
    fn parses_sip002_base64_userinfo() {
        let credentials =
            general_purpose::STANDARD_NO_PAD.encode("chacha20-ietf-poly1305:password");
        let node = parse(&format!("ss://{credentials}@ss.example:8388#office")).unwrap();

        assert_eq!(node.protocol, Protocol::Shadowsocks);
        assert_eq!(node.server, "ss.example");
        assert_eq!(node.port, 8388);
        assert_eq!(node.name.as_deref(), Some("office"));
        assert_eq!(
            node.identity.as_ref().map(|value| value.expose()),
            Some("chacha20-ietf-poly1305")
        );
        assert_eq!(
            node.secret.as_ref().map(|value| value.expose()),
            Some("password")
        );
    }

    #[test]
    fn decodes_percent_encoded_base64_padding_in_userinfo() {
        let credentials = general_purpose::STANDARD.encode("chacha20-ietf-poly1305:password");
        let escaped = credentials.replace('=', "%3D");
        let node = parse(&format!("ss://{escaped}@ss.example:8388#escaped-padding")).unwrap();
        assert_eq!(node.server, "ss.example");
        assert_eq!(node.port, 8388);
        assert_eq!(
            node.identity.as_ref().map(|value| value.expose()),
            Some("chacha20-ietf-poly1305")
        );
        assert_eq!(
            node.secret.as_ref().map(|value| value.expose()),
            Some("password")
        );
    }

    #[test]
    fn parses_sip003_plugin_name_and_escaped_options() {
        let credentials =
            general_purpose::STANDARD_NO_PAD.encode("chacha20-ietf-poly1305:password");
        let plugin = "obfs-local;obfs=http;obfs-host=cdn.example.com;header=a\\;b;equals=x\\=y;colon=x\\:y;backslash=x\\\\y;tls";
        let encoded_plugin =
            url::form_urlencoded::byte_serialize(plugin.as_bytes()).collect::<String>();
        let node = parse(&format!(
            "ss://{credentials}@ss.example:8388/?plugin={encoded_plugin}"
        ))
        .unwrap();

        assert_eq!(
            node.option("plugin_name"),
            Some(&serde_json::json!("obfs-local"))
        );
        let options = node.option("plugin_options").unwrap().as_array().unwrap();
        assert_eq!(options[0]["key"], "obfs");
        assert_eq!(options[0]["value"], "http");
        assert_eq!(options[1]["value"], "cdn.example.com");
        assert_eq!(options[2]["value"], "a;b");
        assert_eq!(options[3]["value"], "x=y");
        assert_eq!(options[4]["value"], "x:y");
        assert_eq!(options[5]["value"], "x\\y");
        assert_eq!(options[6]["value"], true);
        assert!(node.option("plugin").is_some());
    }

    #[test]
    fn preserves_literal_plus_in_sip002_query_values() {
        let credentials =
            general_purpose::STANDARD_NO_PAD.encode("chacha20-ietf-poly1305:password");
        let node = parse(&format!(
            "ss://{credentials}@ss.example:8388/?plugin=plugin;arg=a+b"
        ))
        .unwrap();
        let options = node.option("plugin_options").unwrap().as_array().unwrap();
        assert_eq!(options[0]["value"], "a+b");
    }

    #[test]
    fn rejects_malformed_sip003_plugin_escapes() {
        let credentials =
            general_purpose::STANDARD_NO_PAD.encode("chacha20-ietf-poly1305:password");
        for plugin in [
            "plugin;arg=trailing\\",
            "plugin;arg=bad\\q",
            "plugin;=empty-key",
        ] {
            let encoded_plugin =
                url::form_urlencoded::byte_serialize(plugin.as_bytes()).collect::<String>();
            let uri = format!("ss://{credentials}@ss.example:8388/?plugin={encoded_plugin}");
            assert_eq!(parse(&uri), Err(ParseError::InvalidCredentials));
        }
    }

    #[test]
    fn preserves_repeated_query_options() {
        let node = parse("ss://YWVzLTI1Ni1nY206cGFzcw@ss.example:8388?plugin=a&plugin=b").unwrap();
        let plugin_entries = node
            .option_entries
            .iter()
            .filter(|entry| entry.key == "plugin")
            .collect::<Vec<_>>();
        assert_eq!(plugin_entries.len(), 2);
        assert_eq!(plugin_entries[0].value, "a");
        assert_eq!(plugin_entries[1].value, "b");
    }
}
