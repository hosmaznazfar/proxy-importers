use std::collections::BTreeMap;

use base64::Engine as _;
use percent_encoding::percent_decode_str;
use serde_json::Value;
use url::Url;

use proxy_import_model::{OptionEntry, Protocol, ProxyNode, SecretString};

use super::super::ParseError;

const MAX_BINDINGS: usize = 128;

pub fn parse(input: &str) -> Result<Vec<ProxyNode>, ParseError> {
    let url = Url::parse(input).map_err(|error| match error {
        url::ParseError::InvalidPort => ParseError::InvalidPort,
        url::ParseError::EmptyHost => ParseError::MissingServerOrPort,
        _ => ParseError::MalformedUrl,
    })?;
    if !url.scheme().eq_ignore_ascii_case("mierus")
        || url.port().is_some()
        || !matches!(url.path(), "" | "/")
    {
        return Err(ParseError::MalformedUrl);
    }
    let server = url.host_str()
        .filter(|server| !server.is_empty())
        .ok_or(ParseError::MissingServerOrPort)?
        .to_ascii_lowercase();
    if server.chars().any(|character| character.is_whitespace() || character.is_control()) {
        return Err(ParseError::MissingServerOrPort);
    }

    let username = decode_component(url.username())?;
    let password = url.password().map(decode_component).transpose()?
        .ok_or(ParseError::InvalidCredentials)?;
    if username.is_empty() || password.is_empty() {
        return Err(ParseError::InvalidCredentials);
    }

    let query = parse_query(url.query().unwrap_or_default())?;
    let profile = single_value(&query, "profile")?
        .filter(|value| !value.is_empty())
        .ok_or(ParseError::InvalidCredentials)?;
    let ports = query.iter()
        .filter(|(key, _)| key == "port")
        .map(|(_, value)| parse_port_binding(value))
        .collect::<Result<Vec<_>, _>>()?;
    let protocols = query.iter()
        .filter(|(key, _)| key == "protocol")
        .map(|(_, value)| match value.to_ascii_uppercase().as_str() {
            "TCP" => Ok("TCP"),
            "UDP" => Ok("UDP"),
            _ => Err(ParseError::InvalidCredentials),
        })
        .collect::<Result<Vec<_>, _>>()?;
    if ports.is_empty() || ports.len() != protocols.len() || ports.len() > MAX_BINDINGS {
        return Err(ParseError::InvalidCredentials);
    }

    let mtu = single_value(&query, "mtu")?;
    if mtu.as_deref().is_some_and(|value| {
        value.parse::<u16>().ok().is_none_or(|value| !(1280..=1400).contains(&value))
    }) {
        return Err(ParseError::InvalidCredentials);
    }
    let multiplexing = single_value(&query, "multiplexing")?;
    if multiplexing.as_deref().is_some_and(|value| {
        !matches!(value, "MULTIPLEXING_OFF" | "MULTIPLEXING_LOW" | "MULTIPLEXING_MIDDLE" | "MULTIPLEXING_HIGH")
    }) {
        return Err(ParseError::InvalidCredentials);
    }
    let handshake_mode = single_value(&query, "handshake-mode")?;
    if handshake_mode.as_deref().is_some_and(|value| {
        !matches!(value, "HANDSHAKE_STANDARD" | "HANDSHAKE_NO_WAIT")
    }) {
        return Err(ParseError::InvalidCredentials);
    }
    let traffic_pattern = single_value(&query, "traffic-pattern")?;
    if traffic_pattern.as_deref().is_some_and(|value| {
        !value.is_empty() && decode_base64(value).is_none_or(|decoded| decoded.is_empty())
    }) {
        return Err(ParseError::InvalidCredentials);
    }

    let fragment_name = url.fragment()
        .map(decode_component)
        .transpose()?
        .filter(|value| !value.is_empty());
    let display_name = fragment_name.unwrap_or(profile.clone());
    let mut nodes = Vec::with_capacity(ports.len());
    for (index, ((port, port_range), protocol)) in ports.into_iter().zip(protocols).enumerate() {
        let mut entries = vec![
            OptionEntry { key: "profile".into(), value: Value::String(profile.clone()) },
            OptionEntry { key: "transport".into(), value: Value::String(protocol.into()) },
            OptionEntry { key: "binding_index".into(), value: Value::Number((index as u64).into()) },
        ];
        if let Some(range) = port_range {
            entries.push(OptionEntry { key: "port_range".into(), value: Value::String(range) });
        }
        if let Some(value) = &mtu {
            entries.push(OptionEntry { key: "mtu".into(), value: Value::String(value.clone()) });
        }
        if let Some(value) = &multiplexing {
            entries.push(OptionEntry { key: "multiplexing".into(), value: Value::String(value.clone()) });
        }
        if let Some(value) = &handshake_mode {
            entries.push(OptionEntry { key: "handshake_mode".into(), value: Value::String(value.clone()) });
        }
        if let Some(value) = &traffic_pattern {
            entries.push(OptionEntry { key: "traffic_pattern".into(), value: Value::String(value.clone()) });
        }
        for (key, value) in &query {
            if !matches!(key.as_str(), "profile" | "port" | "protocol" | "mtu" | "multiplexing" | "handshake-mode" | "traffic-pattern") {
                entries.push(OptionEntry {
                    key: format!("mieru_{key}"),
                    value: Value::String(value.clone()),
                });
            }
        }
        let mut options = BTreeMap::new();
        for entry in &entries {
            if let Some(value) = entry.value.as_str() {
                options.insert(entry.key.clone(), value.to_owned());
            }
        }
        nodes.push(ProxyNode::new(
            Protocol::Mieru,
            server.clone(),
            port,
            Some(display_name.clone()),
            Some(SecretString::new(username.clone())),
            Some(SecretString::new(password.clone())),
            options,
            SecretString::new(input),
        ).with_option_entries(entries));
    }
    Ok(nodes)
}

fn parse_query(query: &str) -> Result<Vec<(String, String)>, ParseError> {
    query.split('&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (key, value) = part.split_once('=').unwrap_or((part, ""));
            let key = decode_component(key)?;
            let value = decode_component(value)?;
            if key.is_empty() {
                return Err(ParseError::InvalidCredentials);
            }
            Ok((key, value))
        })
        .collect()
}

fn decode_component(value: &str) -> Result<String, ParseError> {
    percent_decode_str(value)
        .decode_utf8()
        .map(|value| value.into_owned())
        .map_err(|_| ParseError::InvalidCredentials)
}

fn single_value(query: &[(String, String)], key: &str) -> Result<Option<String>, ParseError> {
    let mut values = query.iter().filter(|(candidate, _)| candidate == key);
    let value = values.next().map(|(_, value)| value.clone());
    if values.next().is_some() {
        return Err(ParseError::InvalidCredentials);
    }
    Ok(value)
}

fn parse_port_binding(value: &str) -> Result<(u16, Option<String>), ParseError> {
    if let Some((start, end)) = value.split_once('-') {
        let start = parse_port(start)?;
        let end = parse_port(end)?;
        if start > end || u32::from(end) - u32::from(start) + 1 > 1000 {
            return Err(ParseError::InvalidPort);
        }
        Ok((start, Some(format!("{start}-{end}"))))
    } else {
        Ok((parse_port(value)?, None))
    }
}

fn parse_port(value: &str) -> Result<u16, ParseError> {
    value.parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or(ParseError::InvalidPort)
}

fn decode_base64(value: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(value)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(value))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(value))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(value))
        .ok()
}
