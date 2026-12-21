use std::collections::BTreeMap;

use base64::Engine as _;

use percent_encoding::percent_decode_str;
use url::Url;

use proxy_import_model::{OptionEntry, Protocol, ProxyNode, SecretString};

use super::super::ParseError;

pub fn parse(input: &str, protocol: Protocol) -> Result<ProxyNode, ParseError> {
    let (url, uri_server_ports) = parse_url_with_hysteria_ports(input, protocol)?;
    let server = url
        .host_str()
        .filter(|host| !host.is_empty())
        .ok_or(ParseError::MissingServerOrPort)?
        .to_ascii_lowercase();
    let port =
        url.port_or_known_default()
            .or_else(|| match url.scheme() {
                "naive+https" | "naive+quic" | "hysteria2" | "hy2" | "hysteria2+realm"
                | "anytls" => Some(443),
                "hysteria2+realm+http" => Some(80),
                _ => None,
            })
            .ok_or(ParseError::MissingServerOrPort)?;
    if port == 0 {
        return Err(ParseError::InvalidPort);
    }

    let username = decode_component(url.username())?;
    let password = url.password().map(decode_component).transpose()?;
    // URI query components are not application/x-www-form-urlencoded data:
    // a literal '+' is a plus unless it was explicitly percent-encoded.
    // `Url::query_pairs()` treats '+' as a space, which corrupts common
    // password, plugin, obfs, and transport values copied from clients.
    let mut entries = url
        .query()
        .map(parse_query_entries)
        .transpose()?
        .unwrap_or_default();
    if protocol == Protocol::Hysteria2 {
        normalize_hysteria2_uri_options(&mut entries);
    }
    if protocol == Protocol::Juicity {
        normalize_juicity_uri_options(&mut entries)?;
    }
    if protocol == Protocol::Naive {
        if input
            .split_once("://")
            .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("naive+quic"))
        {
            entries.push(OptionEntry {
                key: "naive_quic".into(),
                value: serde_json::Value::Bool(true),
            });
        }
        if let Some(value) = last_vless_value(&entries, "insecure-concurrency")
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|value| *value > 0)
        {
            entries.push(OptionEntry {
                key: "insecure_concurrency".into(),
                value: serde_json::Value::Number(value.into()),
            });
        }
    }
    // Preserve non-root URI paths as source-native data. Several client-specific
    // schemes attach settings to the path rather than query parameters; dropping
    // those segments would make a successful generic import silently lossy.
    if let Some(path) = source_uri_path(input).filter(|path| *path != "/") {
        entries.push(OptionEntry {
            key: "uri_path".into(),
            value: serde_json::Value::String(path.to_owned()),
        });
    }
    if let Some(server_ports) = uri_server_ports {
        entries.push(OptionEntry {
            key: "uri_server_ports".into(),
            value: serde_json::Value::String(server_ports),
        });
    }
    // Xray share links commonly use the short `fm` query alias for
    // FinalMask. Normalize it into the core-neutral option name and parse
    // its JSON payload so adapters receive the structured object, not a
    // JSON-encoded string. Keep malformed payloads intact for validation.
    if protocol == Protocol::Vless {
        for entry in &mut entries {
            if entry.key == "fm" {
                entry.key = "finalmask".into();
            }
            if entry.key == "finalmask"
                && let Some(raw) = entry.value.as_str()
                && let Ok(parsed) = serde_json::from_str(raw)
            {
                entry.value = parsed;
            }
        }
    }
    if matches!(
        protocol,
        Protocol::Vless | Protocol::Trojan | Protocol::Tuic | Protocol::Naive
    ) {
        normalize_basefmt_uri_options(&mut entries, protocol);
    }
    if protocol == Protocol::WireGuard {
        for entry in &mut entries {
            let key = entry.key.to_ascii_lowercase();
            entry.key = match key.as_str() {
                "publickey" => "public_key".into(),
                "privatekey" => "private_key".into(),
                "address" | "localaddress" => "local_address".into(),
                "presharedkey" => "pre_shared_key".into(),
                "keepalive" | "persistentkeepaliveinterval" => {
                    "persistent_keepalive_interval".into()
                }
                "fm" => "finalmask".into(),
                _ => entry.key.to_ascii_lowercase(),
            };
            if entry.key == "finalmask"
                && let Some(raw) = entry.value.as_str()
                && let Ok(parsed) = serde_json::from_str(raw)
            {
                entry.value = parsed;
            }
        }
    }
    if protocol == Protocol::Hysteria {
        for entry in &mut entries {
            entry.key = match entry.key.as_str() {
                "peer" => "sni".into(),
                "upmbps" => "up_mbps".into(),
                "downmbps" => "down_mbps".into(),
                "obfsParam" => "obfs_param".into(),
                other => other.to_owned(),
            };
        }
    }
    if protocol == Protocol::Hysteria {
        if last_vless_value(&entries, "protocol").is_none_or(|value| value.is_empty()) {
            entries.push(OptionEntry {
                key: "protocol".into(),
                value: serde_json::Value::String("udp".into()),
            });
        }
        if last_vless_value(&entries, "up_mbps").is_none_or(|value| value.is_empty())
            && let Some(value) = last_vless_value(&entries, "up")
        {
            entries.push(OptionEntry {
                key: "up_mbps".into(),
                value: serde_json::Value::String(value),
            });
        }
        if last_vless_value(&entries, "down_mbps").is_none_or(|value| value.is_empty())
            && let Some(value) = last_vless_value(&entries, "down")
        {
            entries.push(OptionEntry {
                key: "down_mbps".into(),
                value: serde_json::Value::String(value),
            });
        }
        if last_vless_value(&entries, "insecure").is_some_and(|value| value == "1") {
            entries.push(OptionEntry {
                key: "insecure".into(),
                value: serde_json::Value::Bool(true),
            });
        }
    }
    if protocol == Protocol::AnyTls {
        let has_sni = entries.iter().rev().any(|entry| {
            entry.key == "sni" && entry.value.as_str().is_some_and(|value| !value.is_empty())
        });
        if !has_sni
            && let Some(peer) = entries
                .iter()
                .rev()
                .find(|entry| entry.key == "peer")
                .and_then(|entry| entry.value.as_str())
                .filter(|peer| !peer.is_empty())
        {
            entries.push(OptionEntry {
                key: "sni".into(),
                value: serde_json::Value::String(peer.to_owned()),
            });
        }
    }
    if protocol == Protocol::AnyTls
        && last_vless_value(&entries, "insecure").is_some_and(|value| value == "1")
    {
        entries.push(OptionEntry {
            key: "insecure".into(),
            value: serde_json::Value::Bool(true),
        });
    }
    // Keep semantics encoded in non-canonical client schemes instead of
    // flattening every alias into an indistinguishable protocol node.
    let source_scheme = input
        .split_once("://")
        .map(|(scheme, _)| scheme.to_ascii_lowercase())
        .unwrap_or_default();
    let scheme_metadata = match source_scheme.as_str() {
        "http" => Some(("tls", "false")),
        "https" => Some(("tls", "true")),
        "naive+https" => Some(("transport", "https")),
        "naive+quic" => Some(("transport", "quic")),
        "socks4" => Some(("socks_version", "4")),
        "socks4a" => Some(("socks_version", "4a")),
        "socks" | "socks5" | "socks5h" => Some(("socks_version", "5")),
        "hysteria2+realm" => Some(("url_variant", "realm")),
        "hysteria2+realm+http" => Some(("url_variant", "realm+http")),
        _ => None,
    };
    if let Some((key, value)) = scheme_metadata
        && !entries.iter().any(|entry| entry.key == key)
    {
        entries.push(OptionEntry {
            key: key.into(),
            value: serde_json::Value::String(value.into()),
        });
    }
    if source_scheme == "socks5h" && !entries.iter().any(|entry| entry.key == "remote_dns") {
        entries.push(OptionEntry {
            key: "remote_dns".into(),
            value: serde_json::Value::String("true".into()),
        });
    }
    let hysteria2_realm = matches!(
        source_scheme.as_str(),
        "hysteria2+realm" | "hysteria2+realm+http"
    );
    if hysteria2_realm {
        entries.push(OptionEntry {
            key: "realm_token".into(),
            value: serde_json::Value::String(username.clone()),
        });
    }

    let mut options = BTreeMap::new();
    for entry in &entries {
        if let Some(value) = entry.value.as_str() {
            options.insert(entry.key.clone(), value.to_owned());
        }
    }

    let name = url
        .fragment()
        .map(decode_component)
        .transpose()?
        .filter(|value| !value.is_empty());

    let (identity, secret) = match protocol {
        Protocol::Vless | Protocol::Vmess => {
            (non_empty_secret(username), password.map(SecretString::new))
        }
        Protocol::Trojan => (None, non_empty_secret(combine_userinfo(username, password))),
        Protocol::Hysteria2 if hysteria2_realm => {
            if username.trim().is_empty() || password.is_some() || url.path() == "/" {
                return Err(ParseError::InvalidCredentials);
            }
            let auth = entries
                .iter()
                .rev()
                .find(|entry| entry.key == "auth")
                .and_then(|entry| entry.value.as_str())
                .filter(|auth| !auth.trim().is_empty())
                .ok_or(ParseError::InvalidCredentials)?;
            (None, Some(SecretString::new(auth)))
        }
        Protocol::Hysteria2 => (None, non_empty_secret(combine_userinfo(username, password))),
        Protocol::Hysteria => {
            let auth = entries
                .iter()
                .rev()
                .find(|entry| entry.key == "auth" || entry.key == "auth_str")
                .and_then(|entry| entry.value.as_str())
                .map(str::to_owned);
            (None, auth.map(SecretString::new))
        }
        Protocol::Tuic => (non_empty_secret(username), password.map(SecretString::new)),
        Protocol::Juicity => {
            if !valid_juicity_uuid(&username) || password.as_deref().is_none_or(str::is_empty) {
                return Err(ParseError::InvalidCredentials);
            }
            (
                Some(SecretString::new(username)),
                password.map(SecretString::new),
            )
        }
        Protocol::AnyTls => (None, non_empty_secret(combine_userinfo(username, password))),
        Protocol::Snell
        | Protocol::ShadowTls
        | Protocol::Ssh
        | Protocol::Mieru
        | Protocol::TrustTunnel
        | Protocol::Masque
        | Protocol::ShadowQuic
        | Protocol::Sudoku
        | Protocol::OpenVpn
        | Protocol::OpenConnect
        | Protocol::Dnstt
        | Protocol::VayDns
        | Protocol::MasterDns
        | Protocol::PingTunnel
        | Protocol::Chain => (non_empty_secret(username), password.map(SecretString::new)),
        Protocol::Socks | Protocol::Http => {
            (non_empty_secret(username), password.map(SecretString::new))
        }
        Protocol::Naive => match password {
            Some(password) => (non_empty_secret(username), non_empty_secret(password)),
            None => (None, non_empty_secret(username)),
        },
        Protocol::WireGuard => {
            let public_key = entries
                .iter()
                .rev()
                .find(|entry| entry.key == "public_key")
                .and_then(|entry| entry.value.as_str())
                .map(str::to_owned);
            let private_key = non_empty_secret(username)
                .or_else(|| password.map(SecretString::new))
                .or_else(|| {
                    entries
                        .iter()
                        .rev()
                        .find(|entry| entry.key == "private_key")
                        .and_then(|entry| entry.value.as_str())
                        .map(SecretString::new)
                });
            (public_key.map(SecretString::new), private_key)
        }
        Protocol::Shadowsocks | Protocol::ShadowsocksR => {
            return Err(ParseError::UnsupportedScheme);
        }
    };

    if protocol == Protocol::WireGuard {
        entries.retain(|entry| entry.key != "public_key" && entry.key != "private_key");
        options.remove("public_key");
        options.remove("private_key");
    }

    Ok(ProxyNode::new(
        protocol,
        server,
        port,
        name,
        identity,
        secret,
        options,
        SecretString::new(input),
    )
    .with_option_entries(entries))
}

/// Returns the path component exactly as supplied by the source URI.
///
/// Url::path() canonicalizes an authority-only URI to "/". That makes
/// it impossible to distinguish an omitted path from an explicit root path,
/// so source-path preservation must inspect the original URI text.
fn source_uri_path(input: &str) -> Option<&str> {
    let (_, remainder) = input.split_once("://")?;
    let boundary = remainder.find(['/', '?', '#'])?;
    if remainder.as_bytes()[boundary] != b'/' {
        return None;
    }
    let path_and_suffix = &remainder[boundary..];
    let path_end = path_and_suffix
        .find(['?', '#'])
        .unwrap_or(path_and_suffix.len());
    Some(&path_and_suffix[..path_end])
}

fn parse_url_with_hysteria_ports(
    input: &str,
    protocol: Protocol,
) -> Result<(Url, Option<String>), ParseError> {
    let parse = |value: &str| {
        Url::parse(value).map_err(|error| match error {
            url::ParseError::InvalidPort => ParseError::InvalidPort,
            url::ParseError::EmptyHost => ParseError::MissingServerOrPort,
            _ => ParseError::MalformedUrl,
        })
    };
    if protocol != Protocol::Hysteria2 {
        return parse(input).map(|url| (url, None));
    }
    let Some((scheme, remainder)) = input.split_once("://") else {
        return Err(ParseError::MalformedUrl);
    };
    if !matches!(scheme.to_ascii_lowercase().as_str(), "hysteria2" | "hy2") {
        return parse(input).map(|url| (url, None));
    }
    let authority_end = remainder.find(['/', '?', '#']).unwrap_or(remainder.len());
    let authority = &remainder[..authority_end];
    let suffix = &remainder[authority_end..];
    let (userinfo, host_port) = authority
        .rsplit_once('@')
        .map_or(("", authority), |(userinfo, host)| (userinfo, host));
    let (host, port_text) = if host_port.starts_with('[') {
        let closing = host_port.find(']').ok_or(ParseError::MalformedUrl)?;
        let host = &host_port[..=closing];
        let tail = &host_port[closing + 1..];
        if tail.is_empty() {
            (host, None)
        } else {
            (
                host,
                Some(tail.strip_prefix(':').ok_or(ParseError::InvalidPort)?),
            )
        }
    } else if let Some((host, port)) = host_port.rsplit_once(':') {
        (host, Some(port))
    } else {
        (host_port, None)
    };
    let Some(port_text) = port_text.filter(|port| port.contains(',') || port.contains('-')) else {
        return parse(input).map(|url| (url, None));
    };
    let first_port = parse_hysteria_port_list(port_text)?;
    let rewritten_authority = if userinfo.is_empty() {
        format!("{host}:{first_port}")
    } else {
        format!("{userinfo}@{host}:{first_port}")
    };
    let rewritten = format!("{scheme}://{rewritten_authority}{suffix}");
    parse(&rewritten).map(|url| (url, Some(port_text.to_owned())))
}

fn parse_hysteria_port_list(value: &str) -> Result<u16, ParseError> {
    let mut first_port = None;
    for item in value.split(',') {
        if item.is_empty() || item.trim() != item {
            return Err(ParseError::InvalidPort);
        }
        let (start, end) = match item.split_once('-') {
            Some((start, end)) if !end.contains('-') => (start, end),
            Some(_) => return Err(ParseError::InvalidPort),
            None => (item, item),
        };
        let start = start.parse::<u16>().map_err(|_| ParseError::InvalidPort)?;
        let end = end.parse::<u16>().map_err(|_| ParseError::InvalidPort)?;
        if start == 0 || end == 0 || start > end {
            return Err(ParseError::InvalidPort);
        }
        first_port.get_or_insert(start);
    }
    first_port.ok_or(ParseError::InvalidPort)
}

fn normalize_juicity_uri_options(entries: &mut Vec<OptionEntry>) -> Result<(), ParseError> {
    let congestion = last_vless_value(entries, "congestion_control")
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "bbr".into());
    if !matches!(congestion.as_str(), "bbr" | "cubic" | "new_reno") {
        return Err(ParseError::InvalidCredentials);
    }
    if last_vless_value(entries, "congestion_control").is_none_or(|value| value.is_empty()) {
        entries.push(OptionEntry {
            key: "congestion_control".into(),
            value: serde_json::Value::String("bbr".into()),
        });
    }

    let allow_insecure = last_vless_value(entries, "allow_insecure");
    if allow_insecure
        .as_deref()
        .is_some_and(|value| !matches!(value, "0" | "1"))
    {
        return Err(ParseError::InvalidCredentials);
    }
    entries.push(OptionEntry {
        key: "insecure".into(),
        value: serde_json::Value::Bool(allow_insecure.as_deref() == Some("1")),
    });

    let has_sni = entries.iter().rev().any(|entry| {
        entry.key == "sni" && entry.value.as_str().is_some_and(|value| !value.is_empty())
    });
    if !has_sni
        && let Some(peer) = last_vless_value(entries, "peer").filter(|peer| !peer.is_empty())
    {
        entries.push(OptionEntry {
            key: "sni".into(),
            value: serde_json::Value::String(peer),
        });
    }

    if let Some(pin) = last_vless_value(entries, "pinned_certchain_sha256")
        && !valid_juicity_sha256_pin(&pin)
    {
        return Err(ParseError::InvalidCredentials);
    }
    Ok(())
}

fn valid_juicity_uuid(value: &str) -> bool {
    value.len() == 36
        && value.chars().enumerate().all(|(index, character)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                character == '-'
            } else {
                character.is_ascii_hexdigit()
            }
        })
}

fn valid_juicity_sha256_pin(value: &str) -> bool {
    if value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return true;
    }
    base64::engine::general_purpose::STANDARD
        .decode(value)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(value))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(value))
        .is_ok_and(|bytes| bytes.len() == 32)
}

fn normalize_hysteria2_uri_options(entries: &mut Vec<OptionEntry>) {
    let insecure = last_vless_value(entries, "insecure").is_some_and(|value| value == "1");
    let existing_pin = last_vless_value(entries, "pcs").filter(|value| !value.is_empty());
    let pin = existing_pin
        .or_else(|| last_vless_value(entries, "pinSHA256").filter(|value| !value.is_empty()));
    if let Some(pin) = pin {
        entries.push(OptionEntry {
            key: "cert_sha256".into(),
            value: serde_json::Value::String(pin),
        });
    }
    let pin_requires_insecure = last_vless_value(entries, "pcs")
        .is_none_or(|value| value.is_empty())
        && last_vless_value(entries, "pinSHA256").is_some_and(|value| !value.is_empty());
    if insecure || pin_requires_insecure {
        entries.push(OptionEntry {
            key: "insecure".into(),
            value: serde_json::Value::Bool(true),
        });
    }
    if let Some(password) = last_vless_value(entries, "obfs-password") {
        entries.push(OptionEntry {
            key: "obfs_password".into(),
            value: serde_json::Value::String(password),
        });
    }
    if let Some(ports) = last_vless_value(entries, "mport") {
        entries.push(OptionEntry {
            key: "uri_hop_ports".into(),
            value: serde_json::Value::String(ports.replace(':', "-")),
        });
    }
    for (source, target) in [
        ("minPacketSize", "gecko_min_packet_size"),
        ("maxPacketSize", "gecko_max_packet_size"),
    ] {
        if let Some(value) = last_vless_value(entries, source) {
            entries.push(OptionEntry {
                key: target.into(),
                value: serde_json::Value::String(value),
            });
        }
    }
    if last_vless_value(entries, "obfs").as_deref() == Some("gecko") {
        if last_vless_value(entries, "minPacketSize").is_none_or(|value| value.is_empty()) {
            entries.push(OptionEntry {
                key: "gecko_min_packet_size".into(),
                value: serde_json::Value::String("512".into()),
            });
        }
        if last_vless_value(entries, "maxPacketSize").is_none_or(|value| value.is_empty()) {
            entries.push(OptionEntry {
                key: "gecko_max_packet_size".into(),
                value: serde_json::Value::String("1200".into()),
            });
        }
    }
}

fn last_vless_value(entries: &[OptionEntry], key: &str) -> Option<String> {
    entries
        .iter()
        .rev()
        .find(|entry| entry.key == key)
        .and_then(|entry| entry.value.as_str())
        .map(str::to_owned)
}

fn normalize_basefmt_uri_options(entries: &mut Vec<OptionEntry>, protocol: Protocol) {
    if protocol == Protocol::Vless
        && last_vless_value(entries, "encryption").is_none_or(|value| value.is_empty())
    {
        entries.push(OptionEntry {
            key: "encryption".into(),
            value: serde_json::Value::String("none".into()),
        });
    }
    if protocol == Protocol::Trojan
        && ["allowInsecure", "insecure"]
            .iter()
            .any(|key| last_vless_value(entries, key).is_some_and(|value| value == "1"))
    {
        entries.push(OptionEntry {
            key: "insecure".into(),
            value: serde_json::Value::Bool(true),
        });
    }
    if protocol == Protocol::Tuic
        && last_vless_value(entries, "allow_insecure").is_some_and(|value| value == "1")
    {
        entries.push(OptionEntry {
            key: "insecure".into(),
            value: serde_json::Value::Bool(true),
        });
    }

    let source_type_value = last_vless_value(entries, "type");
    let source_type = source_type_value.clone().unwrap_or_else(|| "raw".into());
    let network = match source_type.as_str() {
        "tcp" | "raw" => "raw",
        "xhttp" | "kcp" | "grpc" | "ws" | "httpupgrade" | "xdrive" => source_type.as_str(),
        _ => {
            if source_type_value.is_some() {
                entries.push(OptionEntry {
                    key: "source_type".into(),
                    value: serde_json::Value::String(source_type),
                });
            }
            "raw"
        }
    };
    entries.push(OptionEntry {
        key: "network".into(),
        value: serde_json::Value::String(network.into()),
    });

    if matches!(network, "raw" | "kcp") && last_vless_value(entries, "headerType").is_none() {
        entries.push(OptionEntry {
            key: "headerType".into(),
            value: serde_json::Value::String("none".into()),
        });
    }
    if matches!(network, "ws" | "httpupgrade" | "xhttp")
        && last_vless_value(entries, "path").is_none()
    {
        entries.push(OptionEntry {
            key: "path".into(),
            value: serde_json::Value::String("/".into()),
        });
    }
    if network == "grpc" && last_vless_value(entries, "mode").is_none() {
        entries.push(OptionEntry {
            key: "mode".into(),
            value: serde_json::Value::String("gun".into()),
        });
    }
    for (source, target) in [
        ("headerType", "header_type"),
        ("serviceName", "grpc_service_name"),
        ("authority", "grpc_authority"),
        ("seed", "kcp_seed"),
        ("mtu", "kcp_mtu"),
    ] {
        if let Some(value) = last_vless_value(entries, source) {
            entries.push(OptionEntry {
                key: target.into(),
                value: serde_json::Value::String(value),
            });
        }
    }
    if let Some(mode) = last_vless_value(entries, "mode") {
        let target = if network == "grpc" {
            "grpc_mode"
        } else if network == "xhttp" {
            "xhttp_mode"
        } else {
            ""
        };
        if !target.is_empty() {
            entries.push(OptionEntry {
                key: target.into(),
                value: serde_json::Value::String(mode),
            });
        }
    }
    if network == "xhttp"
        && let Some(extra) = last_vless_value(entries, "extra")
        && let Ok(parsed) = serde_json::from_str(&extra)
    {
        entries.push(OptionEntry {
            key: "xhttp_extra".into(),
            value: parsed,
        });
    }
}

fn parse_query_entries(query: &str) -> Result<Vec<OptionEntry>, ParseError> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            Ok(OptionEntry {
                key: decode_component(key)?,
                value: serde_json::Value::String(decode_component(value)?),
            })
        })
        .collect()
}

fn decode_component(value: &str) -> Result<String, ParseError> {
    percent_decode_str(value)
        .decode_utf8()
        .map(|value| value.into_owned())
        .map_err(|_| ParseError::InvalidCredentials)
}

fn combine_userinfo(username: String, password: Option<String>) -> String {
    match password {
        Some(password) => format!("{username}:{password}"),
        None => username,
    }
}

fn non_empty_secret(value: String) -> Option<SecretString> {
    (!value.is_empty()).then(|| SecretString::new(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hysteria2_multi_port_authorities_and_preserves_full_range() {
        for (input, first_port, expected) in [
            (
                "hysteria2://password@example.com:1234,5678,9012",
                1234,
                "1234,5678,9012",
            ),
            (
                "hy2://password@example.com:20000-50000",
                20000,
                "20000-50000",
            ),
            (
                "hysteria2://password@example.com:1234,5000-6000,7044,8000-9000",
                1234,
                "1234,5000-6000,7044,8000-9000",
            ),
            (
                "hysteria2://password@[2001:db8::1]:1234,5000-6000",
                1234,
                "1234,5000-6000",
            ),
        ] {
            let node = parse(input, Protocol::Hysteria2).unwrap();
            assert_eq!(node.port, first_port, "{input}");
            assert_eq!(
                node.option("uri_server_ports"),
                Some(&serde_json::json!(expected))
            );
        }
    }

    #[test]
    fn rejects_invalid_hysteria2_multi_port_authorities() {
        for input in [
            "hysteria2://password@example.com:0,80",
            "hysteria2://password@example.com:80,",
            "hysteria2://password@example.com:,80",
            "hysteria2://password@example.com:9000-8000",
            "hysteria2://password@example.com:80-",
            "hysteria2://password@example.com:-80",
            "hysteria2://password@example.com:80-65536",
            "hysteria2://password@example.com:65536,80",
            "hysteria2+realm://token@realm.example.com:123,456/realm?auth=password",
        ] {
            assert_eq!(
                parse(input, Protocol::Hysteria2),
                Err(ParseError::InvalidPort),
                "{input}"
            );
        }
    }

    #[test]
    fn applies_hysteria2_default_port_and_preserves_explicit_port() {
        for scheme in ["hysteria2", "hy2"] {
            let input = format!("{scheme}://password@example.com?sni=example.com#hy2");
            let node = parse(&input, Protocol::Hysteria2).unwrap();
            assert_eq!(node.port, 443, "{scheme}");
            assert_eq!(
                node.secret.as_ref().map(SecretString::expose),
                Some("password")
            );
        }

        let explicit = parse(
            "hysteria2://password@example.com:8443#hy2",
            Protocol::Hysteria2,
        )
        .unwrap();
        assert_eq!(explicit.port, 8443);
        assert_eq!(
            parse("hysteria2://password@example.com:0", Protocol::Hysteria2),
            Err(ParseError::InvalidPort)
        );
    }

    #[test]
    fn normalizes_hysteria_v1_uri_auth_peer_bandwidth_and_obfs() {
        let node = parse(
            "hysteria://host.example:443?auth=secret&protocol=faketcp&peer=cdn.example.com&insecure=1&upmbps=100&downmbps=200&alpn=hysteria&obfs=xplus&obfsParam=obfs-secret",
            Protocol::Hysteria,
        ).unwrap();
        assert_eq!(
            node.secret.as_ref().map(SecretString::expose),
            Some("secret")
        );
        assert_eq!(node.option("protocol"), Some(&serde_json::json!("faketcp")));
        assert_eq!(
            node.option("sni"),
            Some(&serde_json::json!("cdn.example.com"))
        );
        assert_eq!(node.option("insecure"), Some(&serde_json::json!(true)));
        assert_eq!(node.option("up_mbps"), Some(&serde_json::json!("100")));
        assert_eq!(node.option("down_mbps"), Some(&serde_json::json!("200")));
        assert_eq!(
            node.option("obfs_param"),
            Some(&serde_json::json!("obfs-secret"))
        );
    }

    #[test]
    fn applies_hysteria_v1_udp_default_and_legacy_bandwidth_aliases() {
        let node = parse(
            "hysteria://host.example:443?auth=secret&up=50&down=80&insecure=0",
            Protocol::Hysteria,
        )
        .unwrap();
        assert_eq!(node.option("protocol"), Some(&serde_json::json!("udp")));
        assert_eq!(node.option("up_mbps"), Some(&serde_json::json!("50")));
        assert_eq!(node.option("down_mbps"), Some(&serde_json::json!("80")));
        assert_eq!(node.option("insecure"), Some(&serde_json::json!("0")));
    }

    #[test]
    fn normalizes_juicity_uri_credentials_tls_pin_and_congestion() {
        let pin = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        let node = parse(
            &format!("juicity://00000000-0000-4000-8000-000000000001:password@example.com:443?congestion_control=cubic&sni=cdn.example.com&allow_insecure=0&pinned_certchain_sha256={pin}"),
            Protocol::Juicity,
        ).unwrap();
        assert_eq!(
            node.identity.as_ref().map(SecretString::expose),
            Some("00000000-0000-4000-8000-000000000001")
        );
        assert_eq!(
            node.secret.as_ref().map(SecretString::expose),
            Some("password")
        );
        assert_eq!(
            node.option("congestion_control"),
            Some(&serde_json::json!("cubic"))
        );
        assert_eq!(
            node.option("sni"),
            Some(&serde_json::json!("cdn.example.com"))
        );
        assert_eq!(node.option("insecure"), Some(&serde_json::json!(false)));
        assert_eq!(
            node.option("pinned_certchain_sha256"),
            Some(&serde_json::json!(pin))
        );
    }

    #[test]
    fn applies_juicity_defaults_and_peer_alias() {
        let node = parse(
            "juicity://00000000-0000-4000-8000-000000000001:password@example.com:443?peer=cdn.example.com&allow_insecure=1",
            Protocol::Juicity,
        ).unwrap();
        assert_eq!(
            node.option("congestion_control"),
            Some(&serde_json::json!("bbr"))
        );
        assert_eq!(
            node.option("sni"),
            Some(&serde_json::json!("cdn.example.com"))
        );
        assert_eq!(node.option("insecure"), Some(&serde_json::json!(true)));
    }

    #[test]
    fn rejects_invalid_juicity_uuid_password_congestion_and_pin() {
        for uri in [
            "juicity://not-a-uuid:password@example.com:443",
            "juicity://00000000-0000-4000-8000-000000000001@example.com:443",
            "juicity://00000000-0000-4000-8000-000000000001:password@example.com:443?congestion_control=reno",
            "juicity://00000000-0000-4000-8000-000000000001:password@example.com:443?allow_insecure=yes",
            "juicity://00000000-0000-4000-8000-000000000001:password@example.com:443?pinned_certchain_sha256=bad",
        ] {
            assert!(parse(uri, Protocol::Juicity).is_err(), "{uri}");
        }
    }

    #[test]
    fn parses_naive_https_and_quic_defaults_and_credentials() {
        let https = parse(
            "naive+https://what:happened@test.someone.cf?padding=false#Naive",
            Protocol::Naive,
        )
        .unwrap();
        assert_eq!(https.port, 443);
        assert_eq!(
            https.identity.as_ref().map(SecretString::expose),
            Some("what")
        );
        assert_eq!(
            https.secret.as_ref().map(SecretString::expose),
            Some("happened")
        );
        assert!(https.option("naive_quic").is_none());
        assert_eq!(https.option("padding"), Some(&serde_json::json!("false")));

        let quic = parse(
            "naive+quic://manhole:114514@quic.test.me?insecure-concurrency=8",
            Protocol::Naive,
        )
        .unwrap();
        assert_eq!(quic.port, 443);
        assert_eq!(
            quic.identity.as_ref().map(SecretString::expose),
            Some("manhole")
        );
        assert_eq!(
            quic.secret.as_ref().map(SecretString::expose),
            Some("114514")
        );
        assert_eq!(quic.option("naive_quic"), Some(&serde_json::json!(true)));
        assert_eq!(
            quic.option("insecure_concurrency"),
            Some(&serde_json::json!(8))
        );
    }

    #[test]
    fn treats_single_component_naive_userinfo_as_password() {
        let node = parse(
            "naive+https://user%3Apassword@test.example",
            Protocol::Naive,
        )
        .unwrap();
        assert_eq!(node.port, 443);
        assert!(node.identity.is_none());
        assert_eq!(
            node.secret.as_ref().map(SecretString::expose),
            Some("user:password")
        );
    }

    #[test]
    fn preserves_colon_credentials_for_hysteria2_trojan_and_anytls() {
        let hysteria2 = parse(
            "hysteria2://username:password@example.com",
            Protocol::Hysteria2,
        )
        .unwrap();
        assert_eq!(hysteria2.port, 443);
        assert_eq!(
            hysteria2.secret.as_ref().map(SecretString::expose),
            Some("username:password")
        );

        let trojan = parse(
            "trojan://password:with:colons@example.com:443",
            Protocol::Trojan,
        )
        .unwrap();
        assert_eq!(
            trojan.secret.as_ref().map(SecretString::expose),
            Some("password:with:colons")
        );

        let anytls = parse(
            "anytls://username:password@example.com?insecure=1",
            Protocol::AnyTls,
        )
        .unwrap();
        assert_eq!(anytls.port, 443);
        assert_eq!(
            anytls.secret.as_ref().map(SecretString::expose),
            Some("username:password")
        );
        assert_eq!(anytls.option("insecure"), Some(&serde_json::json!(true)));
    }

    #[test]
    fn accepts_percent_encoded_colon_in_single_component_auth() {
        let node = parse(
            "hysteria2://username%3Apassword@example.com:443",
            Protocol::Hysteria2,
        )
        .unwrap();
        assert_eq!(
            node.secret.as_ref().map(SecretString::expose),
            Some("username:password")
        );
    }

    #[test]
    fn normalizes_hysteria2_uri_insecure_pin_obfs_and_port_hopping_options() {
        let node = parse(
            "hysteria2://password@example.com:443?insecure=1&pinSHA256=sha256-pin&ech=ech-config&obfs=gecko&obfs-password=secret&mport=1234%3A5678&minPacketSize=600",
            Protocol::Hysteria2,
        ).unwrap();
        assert_eq!(node.option("insecure"), Some(&serde_json::json!(true)));
        assert_eq!(
            node.option("cert_sha256"),
            Some(&serde_json::json!("sha256-pin"))
        );
        assert_eq!(
            node.option("obfs_password"),
            Some(&serde_json::json!("secret"))
        );
        assert_eq!(
            node.option("uri_hop_ports"),
            Some(&serde_json::json!("1234-5678"))
        );
        assert_eq!(
            node.option("gecko_min_packet_size"),
            Some(&serde_json::json!("600"))
        );
        assert_eq!(
            node.option("gecko_max_packet_size"),
            Some(&serde_json::json!("1200"))
        );
        assert_eq!(node.option("ech"), Some(&serde_json::json!("ech-config")));
    }

    #[test]
    fn hysteria2_explicit_pcs_pin_takes_precedence_over_pinsha256() {
        let node = parse(
            "hysteria2://password@example.com:443?pcs=primary-pin&pinSHA256=secondary-pin",
            Protocol::Hysteria2,
        )
        .unwrap();
        assert_eq!(
            node.option("cert_sha256"),
            Some(&serde_json::json!("primary-pin"))
        );
        assert!(node.option("insecure").is_none());
    }

    #[test]
    fn parses_hysteria2_realm_token_auth_path_and_scheme_default_ports() {
        let https = parse(
            "hysteria2+realm://my%2Btoken@realm.example.com/my-realm?auth=hysteria-password&stun=one.example%3A3478&stun=two.example%3A3478#realm",
            Protocol::Hysteria2,
        ).unwrap();
        assert_eq!(https.port, 443);
        assert_eq!(
            https.secret.as_ref().map(SecretString::expose),
            Some("hysteria-password")
        );
        assert_eq!(
            https.option("realm_token"),
            Some(&serde_json::json!("my+token"))
        );
        assert_eq!(
            https.option("uri_path"),
            Some(&serde_json::json!("/my-realm"))
        );
        assert_eq!(
            https.option("url_variant"),
            Some(&serde_json::json!("realm"))
        );
        assert_eq!(
            https
                .option_entries
                .iter()
                .filter(|entry| entry.key == "stun")
                .count(),
            2
        );

        let http = parse(
            "hysteria2+realm+http://token@realm.example.com/my-realm?auth=password",
            Protocol::Hysteria2,
        )
        .unwrap();
        assert_eq!(http.port, 80);
        assert_eq!(
            http.secret.as_ref().map(SecretString::expose),
            Some("password")
        );
        assert_eq!(
            http.option("url_variant"),
            Some(&serde_json::json!("realm+http"))
        );
    }

    #[test]
    fn rejects_incomplete_hysteria2_realm_uris() {
        for input in [
            "hysteria2+realm://realm.example.com/my-realm?auth=password",
            "hysteria2+realm://token@realm.example.com/?auth=password",
            "hysteria2+realm://token@realm.example.com/my-realm",
            "hysteria2+realm://token:unexpected@realm.example.com/my-realm?auth=password",
        ] {
            assert_eq!(
                parse(input, Protocol::Hysteria2),
                Err(ParseError::InvalidCredentials),
                "{input}"
            );
        }
    }

    #[test]
    fn parses_http_and_https_proxy_uri_defaults_and_tls_scheme() {
        let http = parse("http://user:pass@proxy.example.com#plain", Protocol::Http).unwrap();
        assert_eq!(http.port, 80);
        assert_eq!(http.option("tls"), Some(&serde_json::json!("false")));
        assert_eq!(
            http.identity.as_ref().map(SecretString::expose),
            Some("user")
        );
        assert_eq!(http.secret.as_ref().map(SecretString::expose), Some("pass"));

        let https = parse("https://user:pass@proxy.example.com#secure", Protocol::Http).unwrap();
        assert_eq!(https.port, 443);
        assert_eq!(https.option("tls"), Some(&serde_json::json!("true")));
        assert_eq!(
            https.identity.as_ref().map(SecretString::expose),
            Some("user")
        );
        assert_eq!(
            https.secret.as_ref().map(SecretString::expose),
            Some("pass")
        );

        let override_tls =
            parse("https://proxy.example.com:8443?tls=false", Protocol::Http).unwrap();
        assert_eq!(override_tls.port, 8443);
        assert_eq!(
            override_tls.option("tls"),
            Some(&serde_json::json!("false"))
        );
    }

    #[test]
    fn normalizes_tuic_uri_credentials_tls_and_insecure_alias() {
        let node = parse(
            "tuic://11111111-1111-4111-8111-111111111111:password@example.com:443?security=tls&sni=cdn.example.com&alpn=h3&allow_insecure=1&congestion_control=bbr#tuic",
            Protocol::Tuic,
        ).unwrap();
        assert_eq!(
            node.identity.as_ref().map(SecretString::expose),
            Some("11111111-1111-4111-8111-111111111111")
        );
        assert_eq!(
            node.secret.as_ref().map(SecretString::expose),
            Some("password")
        );
        assert_eq!(node.option("insecure"), Some(&serde_json::json!(true)));
        assert_eq!(
            node.option("congestion_control"),
            Some(&serde_json::json!("bbr"))
        );
        assert_eq!(node.option("security"), Some(&serde_json::json!("tls")));
        assert_eq!(
            node.option("sni"),
            Some(&serde_json::json!("cdn.example.com"))
        );
        assert_eq!(node.option("alpn"), Some(&serde_json::json!("h3")));

        let secure = parse(
            "tuic://uuid:password@example.com:443?allow_insecure=0",
            Protocol::Tuic,
        )
        .unwrap();
        assert!(secure.option("insecure").is_none());
    }

    #[test]
    fn normalizes_trojan_uri_insecure_alias_and_transport_options() {
        let node = parse(
            "trojan://password@example.com:443?security=tls&sni=cdn.example.com&alpn=h2%2Chttp%2F1.1&allowInsecure=1&type=ws&host=cdn.example.com#trojan",
            Protocol::Trojan,
        ).unwrap();
        assert_eq!(
            node.secret.as_ref().map(SecretString::expose),
            Some("password")
        );
        assert_eq!(node.option("insecure"), Some(&serde_json::json!(true)));
        assert_eq!(node.option("network"), Some(&serde_json::json!("ws")));
        assert_eq!(node.option("security"), Some(&serde_json::json!("tls")));
        assert_eq!(
            node.option("sni"),
            Some(&serde_json::json!("cdn.example.com"))
        );
        assert_eq!(node.option("alpn"), Some(&serde_json::json!("h2,http/1.1")));
        assert_eq!(node.option("path"), Some(&serde_json::json!("/")));

        let insecure_alias = parse(
            "trojan://password@example.com:443?insecure=1",
            Protocol::Trojan,
        )
        .unwrap();
        assert_eq!(
            insecure_alias.option("insecure"),
            Some(&serde_json::json!(true))
        );
    }

    #[test]
    fn normalizes_vless_uri_encryption_tls_reality_and_transport_fields() {
        let node = parse(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=cdn.example.com&fp=chrome&pbk=public-key&sid=abcd&spx=%2Freality&pqv=verify&type=tcp&headerType=none#vless",
            Protocol::Vless,
        ).unwrap();
        assert_eq!(node.option("encryption"), Some(&serde_json::json!("none")));
        assert_eq!(node.option("network"), Some(&serde_json::json!("raw")));
        assert_eq!(
            node.option("flow"),
            Some(&serde_json::json!("xtls-rprx-vision"))
        );
        assert_eq!(node.option("security"), Some(&serde_json::json!("reality")));
        assert_eq!(node.option("pbk"), Some(&serde_json::json!("public-key")));
        assert_eq!(node.option("sid"), Some(&serde_json::json!("abcd")));
        assert_eq!(node.option("spx"), Some(&serde_json::json!("/reality")));
        assert_eq!(node.option("pqv"), Some(&serde_json::json!("verify")));
        assert_eq!(node.option("header_type"), Some(&serde_json::json!("none")));
    }

    #[test]
    fn applies_vless_defaults_and_transport_aliases() {
        let ws = parse("vless://uuid@example.com:443?type=ws", Protocol::Vless).unwrap();
        assert_eq!(ws.option("encryption"), Some(&serde_json::json!("none")));
        assert_eq!(ws.option("network"), Some(&serde_json::json!("ws")));
        assert_eq!(ws.option("path"), Some(&serde_json::json!("/")));

        let tcp = parse("vless://uuid@example.com:443?type=tcp", Protocol::Vless).unwrap();
        assert_eq!(tcp.option("network"), Some(&serde_json::json!("raw")));

        let unknown = parse(
            "vless://uuid@example.com:443?type=unknown-transport",
            Protocol::Vless,
        )
        .unwrap();
        assert_eq!(unknown.option("network"), Some(&serde_json::json!("raw")));
        assert_eq!(
            unknown.option("source_type"),
            Some(&serde_json::json!("unknown-transport"))
        );
    }

    #[test]
    fn normalizes_vless_grpc_and_xhttp_transport_options() {
        let grpc = parse(
            "vless://uuid@example.com:443?type=grpc&authority=grpc.example.com&serviceName=proxy",
            Protocol::Vless,
        )
        .unwrap();
        assert_eq!(
            grpc.option("grpc_authority"),
            Some(&serde_json::json!("grpc.example.com"))
        );
        assert_eq!(
            grpc.option("grpc_service_name"),
            Some(&serde_json::json!("proxy"))
        );
        assert_eq!(grpc.option("grpc_mode"), Some(&serde_json::json!("gun")));

        let xhttp = parse(
            "vless://uuid@example.com:443?type=xhttp&mode=packet-up&extra=%7B%22xPaddingBytes%22%3A%2250-100%22%7D",
            Protocol::Vless,
        ).unwrap();
        assert_eq!(
            xhttp.option("xhttp_mode"),
            Some(&serde_json::json!("packet-up"))
        );
        assert_eq!(
            xhttp.option("xhttp_extra").unwrap()["xPaddingBytes"],
            "50-100"
        );
    }

    #[test]
    fn normalizes_wireguard_query_aliases_case_insensitively() {
        let node = parse(
            "wireguard://private-key@example.com:51820?PublicKey=public-key&PreSharedKey=psk&Address=10.0.0.2%2F32&LocalAddress=10.0.0.3%2F32&DNS=1.1.1.1&MTU=1280&Reserved=1%2C2%2C3&KeepAlive=25&fm=%7B%22enabled%22%3Atrue%7D",
            Protocol::WireGuard,
        ).unwrap();

        assert_eq!(
            node.identity.as_ref().map(SecretString::expose),
            Some("public-key")
        );
        assert_eq!(
            node.secret.as_ref().map(SecretString::expose),
            Some("private-key")
        );
        assert_eq!(
            node.option("pre_shared_key"),
            Some(&serde_json::json!("psk"))
        );
        assert_eq!(
            node.option("local_address"),
            Some(&serde_json::json!("10.0.0.3/32"))
        );
        assert_eq!(node.option("dns"), Some(&serde_json::json!("1.1.1.1")));
        assert_eq!(node.option("mtu"), Some(&serde_json::json!("1280")));
        assert_eq!(node.option("reserved"), Some(&serde_json::json!("1,2,3")));
        assert_eq!(
            node.option("persistent_keepalive_interval"),
            Some(&serde_json::json!("25"))
        );
        assert_eq!(
            node.option("finalmask"),
            Some(&serde_json::json!({"enabled": true}))
        );
        assert!(node.option("public_key").is_none());
        assert!(node.option("private_key").is_none());
    }

    #[test]
    fn maps_anytls_peer_alias_to_sni_without_losing_source_value() {
        let node = parse(
            "anytls://password@example.com:443?peer=cdn.example.com#anytls",
            Protocol::AnyTls,
        )
        .unwrap();
        assert_eq!(
            node.secret.as_ref().map(SecretString::expose),
            Some("password")
        );
        assert_eq!(
            node.option("peer"),
            Some(&serde_json::json!("cdn.example.com"))
        );
        assert_eq!(
            node.option("sni"),
            Some(&serde_json::json!("cdn.example.com"))
        );

        let explicit = parse(
            "anytls://password@example.com:443?peer=peer.example.com&sni=sni.example.com",
            Protocol::AnyTls,
        )
        .unwrap();
        assert_eq!(
            explicit.option("sni"),
            Some(&serde_json::json!("sni.example.com"))
        );
        assert_eq!(
            explicit.option("peer"),
            Some(&serde_json::json!("peer.example.com"))
        );
    }

    #[test]
    fn applies_naive_uri_spec_default_port_for_https_and_quic() {
        for scheme in ["naive+https", "naive+quic"] {
            let input = format!("{scheme}://user:pass@example.com?padding=true#naive");
            let node = parse(&input, Protocol::Naive).unwrap();
            assert_eq!(node.port, 443, "{scheme}");
            assert_eq!(node.name.as_deref(), Some("naive"));
            assert_eq!(node.option("padding"), Some(&serde_json::json!("true")));
        }

        let explicit = parse(
            "naive+quic://user:pass@example.com:8443#quic",
            Protocol::Naive,
        )
        .unwrap();
        assert_eq!(explicit.port, 8443);
    }

    #[test]
    fn preserves_non_root_uri_path_as_source_native_option() {
        let node = parse(
            "vless://uuid@example.com:443/custom%2Fpath?mode=fixture",
            Protocol::Vless,
        )
        .unwrap();

        assert_eq!(
            node.option("uri_path"),
            Some(&serde_json::json!("/custom%2Fpath"))
        );
        assert_eq!(node.option("mode"), Some(&serde_json::json!("fixture")));

        let authority_only =
            parse("vless://uuid@example.com:443?mode=fixture", Protocol::Vless).unwrap();
        assert!(authority_only.option("uri_path").is_none());

        let explicit_root = parse(
            "vless://uuid@example.com:443/?mode=fixture",
            Protocol::Vless,
        )
        .unwrap();
        assert!(explicit_root.option("uri_path").is_none());
    }

    #[test]
    fn normalizes_vless_finalmask_alias_and_parses_its_json_payload() {
        let node = parse(
            "vless://uuid@example.com:443?fm=%7B%22tcp%22%3A%7B%22fragment%22%3A%7B%22packets%22%3A%221%22%7D%7D%7D",
            Protocol::Vless,
        )
        .unwrap();

        assert_eq!(node.option_entries[0].key, "finalmask");
        assert_eq!(
            node.option("finalmask"),
            Some(&serde_json::json!({
                "tcp": {
                    "fragment": {
                        "packets": "1"
                    }
                }
            }))
        );
    }

    #[test]
    fn preserves_malformed_vless_finalmask_payload_for_adapter_validation() {
        let node = parse(
            "vless://uuid@example.com:443?fm=%7Bnot-json%7D",
            Protocol::Vless,
        )
        .unwrap();

        assert_eq!(node.option_entries[0].key, "finalmask");
        assert_eq!(
            node.option("finalmask").and_then(|value| value.as_str()),
            Some("{not-json}")
        );
    }

    #[test]
    fn reports_out_of_range_or_malformed_ports_as_invalid_port() {
        for input in [
            "vless://uuid@example.com:65536",
            "vless://uuid@example.com:not-a-port",
        ] {
            assert_eq!(parse(input, Protocol::Vless), Err(ParseError::InvalidPort));
        }
    }

    #[test]
    fn accepts_client_scheme_aliases_without_losing_protocol_identity() {
        for (scheme, expected) in [
            ("socks", Protocol::Socks),
            ("socks4", Protocol::Socks),
            ("socks4a", Protocol::Socks),
            ("socks5", Protocol::Socks),
            ("socks5h", Protocol::Socks),
            ("hy2", Protocol::Hysteria2),
            ("hysteria2+realm", Protocol::Hysteria2),
            ("hysteria2+realm+http", Protocol::Hysteria2),
            ("naive+https", Protocol::Naive),
            ("naive+quic", Protocol::Naive),
            ("wg", Protocol::WireGuard),
        ] {
            let url = match scheme {
                "hysteria2+realm" => {
                    format!("{scheme}://user@example.com:443/realm?auth=pass&mode=fixture")
                }
                "hysteria2+realm+http" => {
                    format!("{scheme}://user@example.com:443/realm?auth=pass&mode=fixture")
                }
                _ => format!("{scheme}://user:pass@example.com:443?mode=fixture"),
            };
            let node = parse(&url, expected).unwrap_or_else(|error| panic!("{scheme}: {error:?}"));
            assert_eq!(node.protocol, expected, "{scheme}");
            assert_eq!(node.option("mode").unwrap(), "fixture", "{scheme}");
            match scheme {
                "socks" => assert_eq!(
                    node.options.get("socks_version").map(String::as_str),
                    Some("5")
                ),
                "socks4" => assert_eq!(
                    node.options.get("socks_version").map(String::as_str),
                    Some("4")
                ),
                "socks4a" => assert_eq!(
                    node.options.get("socks_version").map(String::as_str),
                    Some("4a")
                ),
                "socks5" => assert_eq!(
                    node.options.get("socks_version").map(String::as_str),
                    Some("5")
                ),
                "socks5h" => {
                    assert_eq!(
                        node.options.get("socks_version").map(String::as_str),
                        Some("5")
                    );
                    assert_eq!(
                        node.options.get("remote_dns").map(String::as_str),
                        Some("true")
                    );
                }
                "hysteria2+realm" => assert_eq!(
                    node.options.get("url_variant").map(String::as_str),
                    Some("realm")
                ),
                "hysteria2+realm+http" => {
                    assert_eq!(
                        node.options.get("url_variant").map(String::as_str),
                        Some("realm+http")
                    )
                }
                "naive+https" => assert_eq!(
                    node.options.get("transport").map(String::as_str),
                    Some("https")
                ),
                "naive+quic" => assert_eq!(
                    node.options.get("transport").map(String::as_str),
                    Some("quic")
                ),
                _ => {}
            }
        }
    }

    #[test]
    fn accepts_ipv6_endpoints_and_percent_encoded_credentials() {
        let node = parse(
            "trojan://p%40ss%3Aword@[2001:db8::1]:443?sni=cdn.example#edge%20node",
            Protocol::Trojan,
        )
        .unwrap();
        assert_eq!(node.server, "[2001:db8::1]");
        assert_eq!(node.secret.as_ref().unwrap().expose(), "p@ss:word");
        assert_eq!(node.name.as_deref(), Some("edge node"));
    }

    #[test]
    fn preserves_literal_plus_and_percent_encoded_query_values() {
        let node = parse(
            "vless://uuid@example.com:443?password=a+b%2Bc&plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example",
            Protocol::Vless,
        )
        .unwrap();

        assert_eq!(node.option_entries[0].value, "a+b+c");
        assert_eq!(
            node.option_entries[1].value,
            "obfs-local;obfs=http;obfs-host=cdn.example"
        );
    }

    #[test]
    fn preserves_empty_and_repeated_query_parameters() {
        let node = parse(
            "vless://uuid@example.com:443?flag&empty=&alpn=h2&alpn=http%2F1.1",
            Protocol::Vless,
        )
        .unwrap();

        let source_entries = node
            .option_entries
            .iter()
            .filter(|entry| ["flag", "empty", "alpn"].contains(&entry.key.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(source_entries.len(), 4);
        assert_eq!(source_entries[0].key, "flag");
        assert_eq!(source_entries[0].value, "");
        assert_eq!(source_entries[1].key, "empty");
        assert_eq!(source_entries[2].value, "h2");
        assert_eq!(source_entries[3].value, "http/1.1");
    }

    #[test]
    fn preserves_repeated_query_parameters_in_order() {
        let node = parse(
            "vless://uuid@example.com:443?alpn=h2&alpn=http%2F1.1",
            Protocol::Vless,
        )
        .unwrap();

        let alpn_entries = node
            .option_entries
            .iter()
            .filter(|entry| entry.key == "alpn")
            .collect::<Vec<_>>();
        assert_eq!(alpn_entries.len(), 2);
        assert_eq!(alpn_entries[0].value, "h2");
        assert_eq!(alpn_entries[1].value, "http/1.1");
        assert_eq!(
            node.options.get("alpn").map(String::as_str),
            Some("http/1.1")
        );
    }
}
