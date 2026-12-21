//! Protocol URL and structured-profile parsing.

mod schemes;

use base64::Engine as _;
use serde_json::Value;
use thiserror::Error;

use proxy_import_model::{OptionEntry, Protocol, ProxyNode, SecretString};

/// Errors returned while parsing a proxy URL.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum ParseError {
    #[error("the URL is malformed")]
    MalformedUrl,
    #[error("the URL scheme is not supported")]
    UnsupportedScheme,
    #[error("the URL is missing a valid server or port")]
    MissingServerOrPort,
    #[error("the URL contains invalid credentials or encoded data")]
    InvalidCredentials,
    #[error("the VMess payload is not valid JSON")]
    InvalidVmessPayload,
    #[error("the URL contains an invalid port")]
    InvalidPort,
    #[error("the v2rayN profile type cannot be represented as a proxy node")]
    UnsupportedProfileType,
}

/// Parse one supported proxy URL into a normalized node.
pub fn parse_proxy_url(input: &str) -> Result<ProxyNode, ParseError> {
    parse_proxy_url_with_warnings(input).map(|(node, _)| node)
}

pub fn parse_proxy_url_with_warnings(
    input: &str,
) -> Result<(ProxyNode, Option<&'static str>), ParseError> {
    let input = input.trim();
    if input.is_empty() {
        return Err(ParseError::MalformedUrl);
    }

    let scheme = input
        .split_once("://")
        .map(|(scheme, _)| scheme)
        .ok_or(ParseError::MalformedUrl)?;

    if scheme.eq_ignore_ascii_case("v2rayn") {
        return parse_v2rayn_internal_url(input);
    }
    let protocol = Protocol::from_scheme(scheme).ok_or(ParseError::UnsupportedScheme)?;

    match protocol {
        Protocol::Vmess => schemes::vmess::parse_with_warnings(input),
        Protocol::Shadowsocks => match schemes::shadowsocks::parse(input) {
            Ok(node) => Ok((node, None)),
            Err(shadowsocks_error) => {
                // Some Telegram channel exports label a Base64-encoded VMess JSON
                // object as ss://. Recover only when the complete VMess schema validates;
                // never reinterpret arbitrary malformed Shadowsocks credentials.
                let payload = input.strip_prefix("ss://").unwrap_or_default();
                match schemes::vmess::parse_with_warnings(&format!("vmess://{payload}")) {
                    Ok((mut node, vmess_warning)) => {
                        // SNI has no effect without TLS. Some exported VMess JSON
                        // incorrectly leaves SNI populated while tls is empty; preserve
                        // the original URL but omit this unusable option with a warning.
                        let tls_enabled = node.options.get("tls").is_some_and(|value| {
                            let value = value.trim().to_ascii_lowercase();
                            !value.is_empty() && !matches!(value.as_str(), "none" | "false" | "0")
                        });
                        let ignored_sni = !tls_enabled
                            && node
                                .options
                                .get("sni")
                                .is_some_and(|value| !value.trim().is_empty());
                        if ignored_sni {
                            node.options.remove("sni");
                            node.option_entries.retain(|entry| entry.key != "sni");
                        }
                        let warning = match (ignored_sni, vmess_warning.is_some()) {
                            (true, true) => {
                                "The ss:// prefix was incorrect; recovered as VMess. SNI was omitted because TLS is disabled, and the malformed display-name field was omitted."
                            }
                            (true, false) => {
                                "The ss:// prefix was incorrect; recovered as VMess. SNI was omitted because TLS is disabled."
                            }
                            (false, true) => {
                                "The ss:// prefix was incorrect; recovered as VMess. The malformed display-name field was omitted."
                            }
                            (false, false) => {
                                "The ss:// prefix was incorrect; its Base64 payload was valid VMess JSON and was imported as VMess."
                            }
                        };
                        Ok((node, Some(warning)))
                    }
                    Err(_) => Err(shadowsocks_error),
                }
            }
        },
        Protocol::Vless
        | Protocol::Trojan
        | Protocol::Hysteria2
        | Protocol::Hysteria
        | Protocol::Tuic
        | Protocol::AnyTls
        | Protocol::Http
        | Protocol::Naive
        | Protocol::WireGuard
        | Protocol::Juicity
        | Protocol::Snell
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
        | Protocol::Chain => schemes::uri::parse(input, protocol).map(|node| (node, None)),
        Protocol::Socks => match schemes::uri::parse(input, protocol) {
            Ok(node) => Ok((node, None)),
            Err(uri_error) => parse_v2rayn_legacy_socks(input)
                .map(|node| (node, None))
                .map_err(|_| uri_error),
        },
        Protocol::ShadowsocksR => schemes::shadowsocksr::parse(input).map(|node| (node, None)),
    }
}

use proxy_import_api::{
    DetectionConfidence, DetectionResult, ImportDocument, ImportError, ImportInput, ImportOptions, Importer,
    ImporterMetadata,
};
use proxy_import_report::{
    ImportLocation, ImportWarning, SkippedEntry, WarningCategory, WarningSeverity, WarningSource,
    analyze_node_security,
};

fn report_nodes(nodes: &[ProxyNode], report: &mut proxy_import_report::ImportReport, id: &str) {
    for (index, node) in nodes.iter().enumerate() {
        if matches!(
            node.protocol,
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
                | Protocol::Chain
        ) {
            report.push_warning(proxy_import_report::ImportWarning {
                source: proxy_import_report::WarningSource::Conversion,
                category: proxy_import_report::WarningCategory::UnsupportedSettings,
                severity: proxy_import_report::WarningSeverity::Warning,
                message: format!("{} URL imported with generic URL-field preservation; validate protocol-specific settings and core compatibility before use.", node.protocol),
                developer_detail: Some("The URL endpoint, credentials, query parameters, and fragment were retained, but this importer does not yet have a dedicated protocol schema/conversion path for this protocol. A successful import does not guarantee runnable settings in every target core.".into()),
                location: Some(ImportLocation { entry: Some(index + 1), path: None, label: Some(format!("line/node {}", index + 1)) }),
                importer_id: Some(id.to_owned()),
            });
        }
        if node.protocol == Protocol::Hysteria2 && node.options.contains_key("uri_server_ports") {
            report.push_warning(proxy_import_report::ImportWarning {
                source: proxy_import_report::WarningSource::Conversion,
                category: proxy_import_report::WarningCategory::UnsupportedSettings,
                severity: proxy_import_report::WarningSeverity::Warning,
                message: "Hysteria2 multi-port range was preserved as source-native data".into(),
                developer_detail: Some("The first port is used for the normalized ProxyNode port field, while the complete port list/range is retained in uri_server_ports. Target adapters must explicitly consume uri_server_ports to preserve Hysteria2 port hopping; otherwise only the first port is usable.".into()),
                location: Some(ImportLocation { entry: Some(index + 1), path: None, label: Some(format!("line/node {}", index + 1)) }),
                importer_id: Some(id.to_owned()),
            });
        }
        if node.protocol == Protocol::Hysteria {
            let incomplete_bandwidth = ["up_mbps", "down_mbps"].iter().any(|key| {
                node.options
                    .get(*key)
                    .and_then(|value| value.parse::<u32>().ok())
                    .is_none_or(|value| value == 0)
            });
            let unsupported_protocol = node
                .options
                .get("protocol")
                .is_some_and(|value| !matches!(value.as_str(), "udp" | "wechat-video" | "faketcp"));
            let unsupported_obfs = node
                .options
                .get("obfs")
                .is_some_and(|value| !value.is_empty() && value != "xplus");
            if incomplete_bandwidth || unsupported_protocol || unsupported_obfs {
                report.push_warning(proxy_import_report::ImportWarning {
                    source: proxy_import_report::WarningSource::Conversion,
                    category: proxy_import_report::WarningCategory::UnsupportedSettings,
                    severity: proxy_import_report::WarningSeverity::Warning,
                    message: "Hysteria v1 URI has incomplete or unrecognized protocol options".into(),
                    developer_detail: Some("The Hysteria v1 URI specification requires positive upmbps/downmbps and defines udp, wechat-video or faketcp protocols plus optional xplus obfuscation. Values are preserved, but the importer does not certify target-core support.".into()),
                    location: Some(ImportLocation { entry: Some(index + 1), path: None, label: Some(format!("line/node {}", index + 1)) }),
                    importer_id: Some(id.to_owned()),
                });
            }
        }
        let omitted_standard_http_port = url::Url::parse(node.original_url.expose())
            .is_ok_and(|url| url.port().is_none() && matches!(url.scheme(), "http" | "https"));
        if node.protocol == Protocol::Http && omitted_standard_http_port {
            report.push_warning(proxy_import_report::ImportWarning {
                source: proxy_import_report::WarningSource::Conversion,
                category: proxy_import_report::WarningCategory::Other,
                severity: proxy_import_report::WarningSeverity::Info,
                message: "HTTP proxy URL imported using its standard port".into(),
                developer_detail: Some("The source URL omitted its port; the URL parser supplied the scheme's standard port (80 for http, 443 for https).".into()),
                location: Some(ImportLocation { entry: Some(index + 1), path: None, label: Some(format!("line/node {}", index + 1)) }),
                importer_id: Some(id.to_owned()),
            });
        }
        for mut warning in analyze_node_security(node) {
            warning.importer_id = Some(id.to_owned());
            warning.location = Some(ImportLocation {
                entry: Some(index + 1),
                path: None,
                label: Some(format!("profile node #{}", index + 1)),
            });
            report.push_warning(warning);
        }
    }
}

fn parse_v2rayn_legacy_socks(input: &str) -> Result<ProxyNode, ParseError> {
    let (scheme, payload) = input.split_once("://").ok_or(ParseError::MalformedUrl)?;
    if !scheme.eq_ignore_ascii_case("socks") {
        return Err(ParseError::MalformedUrl);
    }
    let (payload, fragment) = payload
        .split_once('#')
        .map_or((payload, None), |(payload, fragment)| (payload, Some(fragment)));
    if payload.contains('?') || payload.is_empty() {
        return Err(ParseError::MalformedUrl);
    }
    let decoded = base64::engine::general_purpose::URL_SAFE
        .decode(payload)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(payload))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(payload))
        .map_err(|_| ParseError::InvalidCredentials)?;
    let decoded = String::from_utf8(decoded).map_err(|_| ParseError::InvalidCredentials)?;
    let (userinfo, endpoint) = decoded
        .split_once('@')
        .ok_or(ParseError::InvalidCredentials)?;
    if endpoint.contains('@') {
        return Err(ParseError::InvalidCredentials);
    }
    let (username, password) = userinfo
        .split_once(':')
        .ok_or(ParseError::InvalidCredentials)?;
    if username.contains(':') || password.contains(':') {
        return Err(ParseError::InvalidCredentials);
    }
    let (server, port) = endpoint
        .rsplit_once(':')
        .ok_or(ParseError::MissingServerOrPort)?;
    if server.is_empty()
        || server
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(ParseError::MissingServerOrPort);
    }
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or(ParseError::InvalidPort)?;
    let name = fragment
        .and_then(|fragment| {
            percent_encoding::percent_decode_str(fragment)
                .decode_utf8()
                .ok()
        })
        .map(|fragment| fragment.into_owned())
        .filter(|name| !name.is_empty());
    let mut options = std::collections::BTreeMap::new();
    options.insert("socks_version".into(), "5".into());
    Ok(ProxyNode::new(
        Protocol::Socks,
        server.to_ascii_lowercase(),
        port,
        name,
        (!username.is_empty()).then(|| SecretString::new(username.to_owned())),
        (!password.is_empty()).then(|| SecretString::new(password.to_owned())),
        options,
        SecretString::new(input),
    )
    .with_option_entries(vec![OptionEntry {
        key: "socks_version".into(),
        value: Value::String("5".into()),
    }]))
}

fn parse_v2rayn_internal_url(input: &str) -> Result<(ProxyNode, Option<&'static str>), ParseError> {
    let (_, payload) = input.split_once("://").ok_or(ParseError::MalformedUrl)?;
    let (type_name, encoded) = payload.split_once('/').ok_or(ParseError::MalformedUrl)?;
    if type_name.is_empty()
        || encoded.is_empty()
        || encoded.contains(|character| matches!(character, '?' | '#' | '/'))
    {
        return Err(ParseError::MalformedUrl);
    }
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(encoded)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(encoded))
        .map_err(|_| ParseError::InvalidCredentials)?;
    let value: Value =
        serde_json::from_slice(&decoded).map_err(|_| ParseError::InvalidCredentials)?;
    let object = value.as_object().ok_or(ParseError::InvalidCredentials)?;

    const ALLOWED: &[&str] = &[
        "IndexId",
        "ConfigType",
        "CoreType",
        "ConfigVersion",
        "Subid",
        "IsSub",
        "PreSocksPort",
        "DisplayLog",
        "Remarks",
        "Address",
        "Port",
        "Password",
        "Username",
        "Network",
        "HeaderType",
        "RequestHost",
        "Path",
        "StreamSecurity",
        "AllowInsecure",
        "Sni",
        "Alpn",
        "Fingerprint",
        "PublicKey",
        "ShortId",
        "SpiderX",
        "Mldsa65Verify",
        "Extra",
        "MuxEnabled",
        "Cert",
        "CertSha",
        "EchConfigList",
        "VerifyPeerCertByName",
        "Finalmask",
        "ProtoExtra",
        "TransportExtra",
        "Ports",
        "AlterId",
        "Flow",
        "Id",
        "Security",
        "ProtoExtraObj",
        "TransportExtraObj",
        "CustomOutboundObj",
    ];
    if object.keys().any(|key| !ALLOWED.contains(&key.as_str())) {
        return Err(ParseError::InvalidCredentials);
    }
    for key in [
        "IndexId",
        "Subid",
        "Remarks",
        "Address",
        "Password",
        "Username",
        "Network",
        "HeaderType",
        "RequestHost",
        "Path",
        "StreamSecurity",
        "AllowInsecure",
        "Sni",
        "Alpn",
        "Fingerprint",
        "PublicKey",
        "ShortId",
        "SpiderX",
        "Mldsa65Verify",
        "Extra",
        "Cert",
        "CertSha",
        "EchConfigList",
        "VerifyPeerCertByName",
        "Finalmask",
        "ProtoExtra",
        "TransportExtra",
        "Ports",
        "Flow",
        "Id",
        "Security",
    ] {
        if object.get(key).is_some_and(|field| !field.is_string()) {
            return Err(ParseError::InvalidCredentials);
        }
    }
    for key in ["ConfigType", "ConfigVersion", "Port", "AlterId"] {
        if object
            .get(key)
            .is_some_and(|field| field.as_i64().is_none())
        {
            return Err(ParseError::InvalidCredentials);
        }
    }
    for key in ["CoreType", "PreSocksPort"] {
        if object
            .get(key)
            .is_some_and(|field| !field.is_null() && field.as_i64().is_none())
        {
            return Err(ParseError::InvalidCredentials);
        }
    }
    for key in ["IsSub", "DisplayLog"] {
        if object.get(key).is_some_and(|field| !field.is_boolean()) {
            return Err(ParseError::InvalidCredentials);
        }
    }
    if object
        .get("MuxEnabled")
        .is_some_and(|field| !field.is_null() && !field.is_boolean())
    {
        return Err(ParseError::InvalidCredentials);
    }
    if object
        .get("ProtoExtraObj")
        .is_some_and(|field| !field.is_object())
        || object
            .get("TransportExtraObj")
            .is_some_and(|field| !field.is_object())
        || object
            .get("CustomOutboundObj")
            .is_some_and(|field| !field.is_object() && !field.is_array())
        || (object.contains_key("ProtoExtraObj") && object.contains_key("ProtoExtra"))
        || (object.contains_key("TransportExtraObj") && object.contains_key("TransportExtra"))
    {
        return Err(ParseError::InvalidCredentials);
    }

    let config_version = object.get("ConfigVersion").and_then(Value::as_i64);
    if config_version != Some(4) {
        return Err(ParseError::UnsupportedProfileType);
    }
    let config_type = object
        .get("ConfigType")
        .and_then(Value::as_i64)
        .ok_or(ParseError::InvalidCredentials)?;
    let protocol = match (type_name.to_ascii_lowercase().as_str(), config_type) {
        ("vmess", 1) => Protocol::Vmess,
        ("shadowsocks", 3) => Protocol::Shadowsocks,
        ("socks", 4) => Protocol::Socks,
        ("vless", 5) => Protocol::Vless,
        ("trojan", 6) => Protocol::Trojan,
        ("hysteria2", 7) => Protocol::Hysteria2,
        ("tuic", 8) => Protocol::Tuic,
        ("wireguard", 9) => Protocol::WireGuard,
        ("http", 10) => Protocol::Http,
        ("anytls", 11) => Protocol::AnyTls,
        ("naive", 12) => Protocol::Naive,
        ("masque", 14) => Protocol::Masque,
        ("custom" | "outbound" | "policygroup" | "proxychain", _) => {
            return Err(ParseError::UnsupportedProfileType);
        }
        _ => return Err(ParseError::InvalidCredentials),
    };
    if object
        .get("CoreType")
        .is_some_and(|core| !core.is_null() && !matches!(core.as_i64(), Some(2 | 24)))
    {
        return Err(ParseError::UnsupportedProfileType);
    }
    if object.contains_key("CustomOutboundObj") {
        return Err(ParseError::UnsupportedProfileType);
    }

    let server = object
        .get("Address")
        .and_then(Value::as_str)
        .filter(|server| !server.trim().is_empty() && !server.chars().any(char::is_whitespace))
        .ok_or(ParseError::MissingServerOrPort)?
        .to_owned();
    let port = object
        .get("Port")
        .and_then(Value::as_i64)
        .filter(|port| (1..=u16::MAX as i64).contains(port))
        .ok_or(ParseError::InvalidPort)? as u16;
    let name = object
        .get("Remarks")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .map(str::to_owned);
    let username = object
        .get("Username")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let password = object
        .get("Password")
        .and_then(Value::as_str)
        .unwrap_or_default();

    let proto_extra = parse_v2rayn_extra(object, "ProtoExtraObj", "ProtoExtra")?;
    let transport_extra = parse_v2rayn_extra(object, "TransportExtraObj", "TransportExtra")?;
    match protocol {
        Protocol::Vmess if !is_v2rayn_uuid(password) => return Err(ParseError::InvalidCredentials),
        Protocol::Vless
            if password.is_empty() || (password.len() > 30 && !is_v2rayn_uuid(password)) =>
        {
            return Err(ParseError::InvalidCredentials);
        }
        Protocol::Shadowsocks
            if password.is_empty() || proto_extra_method(proto_extra.as_ref()).is_none() =>
        {
            return Err(ParseError::InvalidCredentials);
        }
        Protocol::Tuic if username.is_empty() || password.is_empty() => {
            return Err(ParseError::InvalidCredentials);
        }
        Protocol::Trojan | Protocol::Hysteria2 | Protocol::AnyTls if password.is_empty() => {
            return Err(ParseError::InvalidCredentials);
        }
        _ => {}
    }
    if matches!(protocol, Protocol::Vless | Protocol::Trojan)
        && object.get("StreamSecurity").and_then(Value::as_str) == Some("reality")
        && object
            .get("PublicKey")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
    {
        return Err(ParseError::InvalidCredentials);
    }
    let mut entries = Vec::new();
    push_v2rayn_string_option(&mut entries, object, "Network", "network");
    push_v2rayn_string_option(&mut entries, object, "StreamSecurity", "security");
    push_v2rayn_string_option(&mut entries, object, "Sni", "sni");
    push_v2rayn_string_option(&mut entries, object, "Alpn", "alpn");
    push_v2rayn_string_option(&mut entries, object, "Fingerprint", "fp");
    push_v2rayn_string_option(&mut entries, object, "PublicKey", "pbk");
    push_v2rayn_string_option(&mut entries, object, "ShortId", "sid");
    push_v2rayn_string_option(&mut entries, object, "SpiderX", "spx");
    push_v2rayn_string_option(&mut entries, object, "Mldsa65Verify", "pqv");
    push_v2rayn_string_option(&mut entries, object, "AllowInsecure", "insecure");
    push_v2rayn_string_option(&mut entries, object, "HeaderType", "headerType");
    push_v2rayn_string_option(&mut entries, object, "RequestHost", "host");
    push_v2rayn_string_option(&mut entries, object, "Path", "path");
    push_v2rayn_string_option(&mut entries, object, "Extra", "extra");
    push_v2rayn_string_option(&mut entries, object, "Cert", "certificate");
    push_v2rayn_string_option(&mut entries, object, "CertSha", "certificate_sha256");
    push_v2rayn_string_option(&mut entries, object, "EchConfigList", "ech");
    push_v2rayn_string_option(
        &mut entries,
        object,
        "VerifyPeerCertByName",
        "verify_peer_cert_by_name",
    );
    push_v2rayn_string_option(&mut entries, object, "Ports", "ports");
    push_v2rayn_string_option(&mut entries, object, "Flow", "flow");
    push_v2rayn_string_option(&mut entries, object, "Security", "legacy_security");
    push_v2rayn_string_option(&mut entries, object, "Id", "legacy_id");
    if let Some(finalmask) = object
        .get("Finalmask")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
    {
        let value =
            serde_json::from_str(finalmask).unwrap_or_else(|_| Value::String(finalmask.to_owned()));
        entries.push(OptionEntry {
            key: "finalmask".into(),
            value,
        });
    }
    for (source, target) in [
        ("AlterId", "alter_id"),
        ("CoreType", "core_type"),
        ("PreSocksPort", "pre_socks_port"),
        ("MuxEnabled", "mux_enabled"),
    ] {
        if let Some(value) = object.get(source) {
            entries.push(OptionEntry {
                key: target.into(),
                value: value.clone(),
            });
        }
    }
    entries.push(OptionEntry {
        key: "v2rayn_config_type".into(),
        value: Value::String(type_name.to_ascii_lowercase()),
    });
    entries.push(OptionEntry {
        key: "v2rayn_config_version".into(),
        value: Value::Number(config_version.unwrap_or_default().into()),
    });
    if let Some(extra) = &proto_extra {
        entries.push(OptionEntry {
            key: "v2rayn_proto_extra".into(),
            value: extra.clone(),
        });
    }
    if let Some(extra) = &transport_extra {
        entries.push(OptionEntry {
            key: "v2rayn_transport_extra".into(),
            value: extra.clone(),
        });
    }

    let (identity, secret) = match protocol {
        Protocol::Vmess | Protocol::Vless => (v2rayn_secret(password), None),
        Protocol::Shadowsocks => {
            let method = proto_extra_method(proto_extra.as_ref());
            (method.map(SecretString::new), v2rayn_secret(password))
        }
        Protocol::Socks | Protocol::Http | Protocol::Naive => {
            (v2rayn_secret(username), v2rayn_secret(password))
        }
        Protocol::Tuic => (v2rayn_secret(username), v2rayn_secret(password)),
        Protocol::WireGuard => (
            proto_extra
                .as_ref()
                .and_then(|extra| extra.get("WgPublicKey"))
                .and_then(Value::as_str)
                .map(|key| SecretString::new(key.to_owned())),
            v2rayn_secret(password),
        ),
        Protocol::Trojan | Protocol::Hysteria2 | Protocol::AnyTls | Protocol::Masque => {
            (None, v2rayn_secret(password))
        }
        _ => (v2rayn_secret(username), v2rayn_secret(password)),
    };
    let mut options = std::collections::BTreeMap::new();
    for entry in &entries {
        if let Some(value) = entry.value.as_str() {
            options.insert(entry.key.clone(), value.to_owned());
        }
    }
    let node = ProxyNode::new(
        protocol,
        server,
        port,
        name,
        identity,
        secret,
        options,
        SecretString::new(input),
    )
    .with_option_entries(entries);
    Ok((
        node,
        Some(
            "v2rayN internal profile imported; protocol and transport extension objects are retained as source-native data and require destination-core compatibility checks.",
        ),
    ))
}

fn parse_v2rayn_extra(
    object: &serde_json::Map<String, Value>,
    object_key: &str,
    string_key: &str,
) -> Result<Option<Value>, ParseError> {
    if let Some(value) = object.get(object_key) {
        return value
            .is_object()
            .then(|| value.clone())
            .map(Some)
            .ok_or(ParseError::InvalidCredentials);
    }
    let Some(value) = object
        .get(string_key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
    else {
        return Ok(None);
    };
    let parsed: Value = serde_json::from_str(value).map_err(|_| ParseError::InvalidCredentials)?;
    parsed
        .is_object()
        .then_some(Some(parsed))
        .ok_or(ParseError::InvalidCredentials)
}

fn proto_extra_method(extra: Option<&Value>) -> Option<String> {
    extra
        .and_then(|extra| extra.get("SsMethod"))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn is_v2rayn_uuid(value: &str) -> bool {
    value.len() == 36
        && value.chars().enumerate().all(|(index, character)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                character == '-'
            } else {
                character.is_ascii_hexdigit()
            }
        })
}

fn v2rayn_secret(value: &str) -> Option<SecretString> {
    (!value.is_empty()).then(|| SecretString::new(value.to_owned()))
}

fn push_v2rayn_string_option(
    entries: &mut Vec<OptionEntry>,
    object: &serde_json::Map<String, Value>,
    source: &str,
    target: &str,
) {
    if let Some(value) = object
        .get(source)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
    {
        entries.push(OptionEntry {
            key: target.into(),
            value: Value::String(value.to_owned()),
        });
    }
}

fn has_supported_scheme(text: &str) -> bool {
    text.lines()
        .map(|line| line.trim().trim_start_matches('\u{feff}'))
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| line.split_once("://").map(|(scheme, _)| scheme))
        .any(|scheme| {
            scheme.eq_ignore_ascii_case("v2rayn") || Protocol::from_scheme(scheme).is_some()
        })
}

fn has_parseable_share_link(text: &str) -> bool {
    text.lines()
        .map(|line| line.trim().trim_start_matches('\u{feff}'))
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .any(|line| parse_proxy_url(line).is_ok())
}

fn decode_base64_subscription(text: &str) -> Option<String> {
    const MAX_BASE64_SUBSCRIPTION_BYTES: usize = 32 * 1024 * 1024;
    if text.len() > MAX_BASE64_SUBSCRIPTION_BYTES {
        return None;
    }
    let compact = text
        .chars()
        .filter(|character| !character.is_ascii_whitespace())
        .collect::<String>();
    if compact.is_empty() {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&compact)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&compact))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(&compact))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&compact))
        .ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    let decoded = decoded.trim_start_matches('\u{feff}').to_owned();
    has_supported_scheme(&decoded).then_some(decoded)
}

pub struct ShareLinkImporter;
impl Importer for ShareLinkImporter {
    fn metadata(&self) -> ImporterMetadata {
        ImporterMetadata {
            id: "share-link".into(),
            display_name: "Proxy share links and subscriptions".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            extensions: vec!["txt".into(), "list".into(), "uri".into()],
            mime_types: vec!["text/plain".into()],
            formats: vec![
                "vless://".into(),
                "vmess://".into(),
                "trojan://".into(),
                "ss://".into(),
                "ssr://".into(),
                "hysteria://".into(),
                "hysteria2://".into(),
                "hy2://".into(),
                "tuic://".into(),
                "anytls://".into(),
                "socks://".into(),
                "http://".into(),
                "https://".into(),
                "naive://".into(),
                "wireguard://".into(),
                "mieru://".into(),
                "shadowtls://".into(),
                "snell://".into(),
                "ssh://".into(),
                "base64-encoded share-link subscription".into(),
                "v2rayn://".into(),
            ],
        }
    }
    fn detect(&self, input: &ImportInput<'_>) -> DetectionResult {
        let Ok(text) = input.text() else {
            return DetectionResult::none();
        };
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        if has_supported_scheme(text) {
            return if has_parseable_share_link(text) {
                DetectionResult::certain("share-link-list")
            } else {
                DetectionResult::probable("share-link-list")
            };
        }
        let Some(decoded) = decode_base64_subscription(text) else {
            return DetectionResult::none();
        };
        if has_parseable_share_link(&decoded) {
            DetectionResult::certain("share-link-base64-subscription")
        } else {
            DetectionResult::probable("share-link-base64-subscription")
        }
    }
    fn import(
        &self,
        input: &ImportInput<'_>,
        options: &ImportOptions,
    ) -> Result<ImportDocument, ImportError> {
        let text = input.text()?;
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        if options
            .max_input_bytes
            .is_some_and(|m| input.bytes.len() > m)
        {
            return Err(ImportError::ResourceLimitExceeded(
                "input exceeds the configured size limit".into(),
            ));
        }
        let decoded;
        let (text, format) = if has_supported_scheme(text) {
            (text, "share-link-list")
        } else if let Some(value) = decode_base64_subscription(text) {
            decoded = value;
            (decoded.as_str(), "share-link-base64-subscription")
        } else {
            (text, "share-link-list")
        };
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut doc = ImportDocument {
            source: Some(proxy_import_model::ImportSource {
                importer_id: "share-link".into(),
                format: format.into(),
                format_version: None,
                display_name: input.name.map(str::to_owned),
            }),
            ..ImportDocument::default()
        };
        for (i, line) in text.lines().enumerate() {
            let line = line.trim().trim_start_matches('\u{feff}');
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match parse_proxy_url_with_warnings(line) {
                Ok((node, warning)) => {
                    doc.nodes.push(node);
                    if let Some(message) = warning {
                        doc.report.push_warning(ImportWarning {
                            source: WarningSource::Conversion,
                            category: WarningCategory::LossyConversion,
                            severity: WarningSeverity::Warning,
                            message: message.into(),
                            developer_detail: Some("Only a malformed trailing VMess display-name field was omitted. The server, port, identity, and all fields preceding the display name were parsed normally. The importer does not repair malformed endpoint or credential data.".into()),
                            location: Some(ImportLocation {
                                entry: Some(i + 1),
                                path: None,
                                label: Some(format!("line {}", i + 1)),
                            }),
                            importer_id: Some("share-link".into()),
                        });
                    }
                }
                Err(error) => doc.report.skipped.push(SkippedEntry {
                    location: Some(ImportLocation {
                        entry: Some(i + 1),
                        path: None,
                        label: Some(format!("line {}", i + 1)),
                    }),
                    reason: match error {
                        ParseError::MalformedUrl => "URL is malformed or missing its scheme".into(),
                        ParseError::UnsupportedScheme => {
                            "URL scheme is not recognized by the importer".into()
                        }
                        ParseError::MissingServerOrPort => {
                            "URL is missing a server or required endpoint information".into()
                        }
                        ParseError::InvalidCredentials => {
                            "URL credentials or encoded data could not be decoded".into()
                        }
                        ParseError::InvalidVmessPayload => {
                            "VMess payload could not be decoded as valid JSON".into()
                        }
                        ParseError::InvalidPort => "URL contains an invalid port".into(),
                        ParseError::UnsupportedProfileType => "v2rayN internal profile type or core cannot be represented by a standalone proxy node".into(),
                    },
                }),
            }
        }
        if doc.nodes.is_empty() && doc.report.skipped.is_empty() {
            return Err(ImportError::InvalidInput(
                "share-link input contains no entries".into(),
            ));
        }
        doc.report.imported_entries = doc.nodes.len();
        doc.report.rejected_entries = doc.report.skipped.len();
        report_nodes(&doc.nodes, &mut doc.report, "share-link");
        Ok(doc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_bom_crlf_and_comment_share_link_lists() {
        let text = "\u{feff}# subscription header\r\nvless://11111111-1111-4111-8111-111111111111@vless.example:443\r\n\u{feff}trojan://password@trojan.example:443\r\n";
        let input = ImportInput {
            name: Some("bom-list.txt"),
            bytes: text.as_bytes(),
        };
        assert_eq!(
            ShareLinkImporter.detect(&input).confidence,
            DetectionConfidence::Certain
        );
        let document = ShareLinkImporter
            .import(&input, &ImportOptions::default())
            .unwrap();
        assert_eq!(document.nodes.len(), 2);
        assert_eq!(document.nodes[0].protocol, Protocol::Vless);
        assert_eq!(document.nodes[1].protocol, Protocol::Trojan);
        assert_eq!(document.report.imported_entries, 2);
    }

    #[test]
    fn imports_base64_subscription_with_decoded_bom_and_crlf() {
        let text = "\u{feff}# provider subscription\r\nvless://11111111-1111-4111-8111-111111111111@vless.example:443\r\n";
        let encoded = base64::engine::general_purpose::STANDARD.encode(text);
        let input = ImportInput {
            name: Some("bom-subscription.txt"),
            bytes: encoded.as_bytes(),
        };
        assert_eq!(
            ShareLinkImporter.detect(&input).format.as_deref(),
            Some("share-link-base64-subscription")
        );
        let document = ShareLinkImporter
            .import(&input, &ImportOptions::default())
            .unwrap();
        assert_eq!(document.nodes.len(), 1);
        assert_eq!(
            document.source.as_ref().unwrap().format,
            "share-link-base64-subscription"
        );
    }

    #[test]
    fn imports_v2rayn_legacy_base64_socks_uri() {
        let payload = "username:password@socks.example.invalid:1080";
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(payload);
        let uri = format!("socks://{encoded}#legacy%20socks");
        let (node, warning) = parse_proxy_url_with_warnings(&uri).unwrap();
        assert_eq!(node.protocol, Protocol::Socks);
        assert_eq!(node.server, "socks.example.invalid");
        assert_eq!(node.port, 1080);
        assert_eq!(node.name.as_deref(), Some("legacy socks"));
        assert_eq!(
            node.identity.as_ref().map(SecretString::expose),
            Some("username")
        );
        assert_eq!(
            node.secret.as_ref().map(SecretString::expose),
            Some("password")
        );
        assert_eq!(node.option("socks_version"), Some(&serde_json::json!("5")));
        assert!(warning.is_none());
    }

    #[test]
    fn rejects_malformed_v2rayn_legacy_socks_payloads() {
        for payload in [
            "missing-at",
            "username:password@socks.example.invalid",
            "username:password@socks.example.invalid:0",
            "username:password@host:1080@extra",
            "username:password:extra@host:1080",
        ] {
            let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload);
            let uri = format!("socks://{encoded}");
            assert!(parse_v2rayn_legacy_socks(&uri).is_err(), "{payload}");
        }
    }

    #[test]
    fn imports_v2rayn_internal_http_profile() {
        let payload = serde_json::json!({
            "IndexId": "AIy0Iw",
            "ConfigType": 10,
            "ConfigVersion": 4,
            "Remarks": "office-http",
            "Address": "127.0.0.1",
            "Port": 8080,
            "Password": "pass",
            "Username": "user",
            "CoreType": null,
            "PreSocksPort": null,
            "MuxEnabled": null
        });
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.to_string());
        let uri = format!("v2rayn://http/{encoded}");
        let (node, warning) = parse_proxy_url_with_warnings(&uri).unwrap();

        assert_eq!(node.protocol, Protocol::Http);
        assert_eq!(node.server, "127.0.0.1");
        assert_eq!(node.port, 8080);
        assert_eq!(node.name.as_deref(), Some("office-http"));
        assert_eq!(
            node.identity.as_ref().map(SecretString::expose),
            Some("user")
        );
        assert_eq!(node.secret.as_ref().map(SecretString::expose), Some("pass"));
        assert_eq!(
            node.option("v2rayn_config_type"),
            Some(&serde_json::json!("http"))
        );
        assert!(warning.is_some());
    }

    #[test]
    fn preserves_v2rayn_protocol_and_transport_extra_objects() {
        let payload = serde_json::json!({
            "ConfigType": 5,
            "ConfigVersion": 4,
            "CoreType": 24,
            "Remarks": "vless-extra",
            "Address": "node.example.invalid",
            "Port": 443,
            "Password": "11111111-1111-4111-8111-111111111111",
            "StreamSecurity": "reality",
            "Sni": "cdn.example.invalid",
            "PublicKey": "synthetic-public-key",
            "ShortId": "abcd",
            "ProtoExtraObj": {"Flow": "xtls-rprx-vision", "VlessEncryption": "none"},
            "TransportExtraObj": {"XhttpMode": "packet-up", "Path": "/upload"}
        });
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.to_string());
        let uri = format!("v2rayn://vless/{encoded}");
        let node = parse_proxy_url(&uri).unwrap();

        assert_eq!(node.protocol, Protocol::Vless);
        assert_eq!(
            node.identity.as_ref().map(SecretString::expose),
            Some("11111111-1111-4111-8111-111111111111")
        );
        assert_eq!(node.option("security"), Some(&serde_json::json!("reality")));
        assert_eq!(
            node.option("v2rayn_proto_extra").unwrap()["Flow"],
            "xtls-rprx-vision"
        );
        assert_eq!(
            node.option("v2rayn_transport_extra").unwrap()["XhttpMode"],
            "packet-up"
        );
    }

    #[test]
    fn rejects_unsupported_or_mismatched_v2rayn_internal_profiles() {
        let base = serde_json::json!({
            "ConfigType": 10,
            "ConfigVersion": 4,
            "Address": "127.0.0.1",
            "Port": 8080
        });
        let cases = [
            (
                "vless",
                serde_json::json!({"ConfigType": 10, "ConfigVersion": 4, "Address": "127.0.0.1", "Port": 443}),
            ),
            (
                "http",
                serde_json::json!({"ConfigType": 10, "ConfigVersion": 3, "Address": "127.0.0.1", "Port": 8080}),
            ),
            (
                "http",
                serde_json::json!({"ConfigType": 10, "ConfigVersion": 4, "CoreType": 1, "Address": "127.0.0.1", "Port": 8080}),
            ),
            (
                "policygroup",
                serde_json::json!({"ConfigType": 101, "ConfigVersion": 4}),
            ),
            (
                "proxychain",
                serde_json::json!({"ConfigType": 102, "ConfigVersion": 4}),
            ),
            (
                "custom",
                serde_json::json!({"ConfigType": 2, "ConfigVersion": 4}),
            ),
            (
                "outbound",
                serde_json::json!({"ConfigType": 13, "ConfigVersion": 4, "CustomOutboundObj": {}}),
            ),
        ];
        for (type_name, payload) in cases {
            let encoded =
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.to_string());
            let uri = format!("v2rayn://{type_name}/{encoded}");
            let result = parse_proxy_url(&uri);
            if matches!(
                type_name,
                "policygroup" | "proxychain" | "custom" | "outbound"
            ) {
                assert_eq!(
                    result,
                    Err(ParseError::UnsupportedProfileType),
                    "{type_name}"
                );
            } else {
                assert!(result.is_err(), "{type_name}");
            }
        }
        let mut unknown = base;
        unknown["Unexpected"] = serde_json::json!(true);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(unknown.to_string());
        assert_eq!(
            parse_proxy_url(&format!("v2rayn://http/{encoded}")),
            Err(ParseError::InvalidCredentials)
        );
    }

    #[test]
    fn imports_v2rayn_shadowsocks_and_parses_flattened_extra_json() {
        let payload = serde_json::json!({
            "ConfigType": 3,
            "ConfigVersion": 4,
            "Address": "ss.example.invalid",
            "Port": 443,
            "Password": "synthetic-password",
            "ProtoExtra": "{\"SsMethod\":\"aes-128-gcm\"}",
            "TransportExtra": "{\"Path\":\"/ignored-by-ss\"}"
        });
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.to_string());
        let node = parse_proxy_url(&format!("v2rayn://shadowsocks/{encoded}")).unwrap();
        assert_eq!(node.protocol, Protocol::Shadowsocks);
        assert_eq!(
            node.identity.as_ref().map(SecretString::expose),
            Some("aes-128-gcm")
        );
        assert_eq!(
            node.secret.as_ref().map(SecretString::expose),
            Some("synthetic-password")
        );
        assert_eq!(
            node.option("v2rayn_proto_extra").unwrap()["SsMethod"],
            "aes-128-gcm"
        );
    }

    #[test]
    fn rejects_invalid_v2rayn_vmess_and_shadowsocks_credentials() {
        for (type_name, payload) in [
            (
                "vmess",
                serde_json::json!({
                    "ConfigType": 1, "ConfigVersion": 4, "Address": "node.example.invalid",
                    "Port": 443, "Password": "not-a-guid"
                }),
            ),
            (
                "shadowsocks",
                serde_json::json!({
                    "ConfigType": 3, "ConfigVersion": 4, "Address": "node.example.invalid",
                    "Port": 443, "Password": "password"
                }),
            ),
        ] {
            let encoded =
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.to_string());
            assert!(
                parse_proxy_url(&format!("v2rayn://{type_name}/{encoded}")).is_err(),
                "{type_name}"
            );
        }
    }

    #[test]
    fn detects_v2rayn_internal_share_links() {
        let payload = serde_json::json!({
            "ConfigType": 10,
            "ConfigVersion": 4,
            "Address": "127.0.0.1",
            "Port": 8080
        });
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.to_string());
        let uri = format!("v2rayn://http/{encoded}");
        let input = ImportInput {
            name: Some("v2rayn.txt"),
            bytes: uri.as_bytes(),
        };
        assert_eq!(
            ShareLinkImporter.detect(&input).format.as_deref(),
            Some("share-link-list")
        );
        let document = ShareLinkImporter
            .import(&input, &ImportOptions::default())
            .unwrap();
        assert_eq!(document.nodes.len(), 1);
        assert_eq!(document.nodes[0].protocol, Protocol::Http);
        assert!(
            document
                .report
                .warnings
                .iter()
                .any(|warning| warning.message.contains("v2rayN internal profile imported"))
        );
    }

    #[test]
    fn detects_and_imports_base64_subscription_payloads() {
        let links = concat!(
            "# exported subscription\n",
            "vless://11111111-1111-4111-8111-111111111111@example.invalid:443?security=tls#vless\n",
            "trojan://password@example.invalid:8443#trojan\n"
        );
        let encoded = base64::engine::general_purpose::STANDARD.encode(links);
        let input = ImportInput {
            name: Some("subscription.txt"),
            bytes: encoded.as_bytes(),
        };

        assert_eq!(
            ShareLinkImporter.detect(&input).format.as_deref(),
            Some("share-link-base64-subscription")
        );
        let document = ShareLinkImporter
            .import(&input, &ImportOptions::default())
            .unwrap();
        assert_eq!(document.nodes.len(), 2);
        assert_eq!(
            document.source.as_ref().unwrap().format,
            "share-link-base64-subscription"
        );
        assert_eq!(document.nodes[0].protocol, Protocol::Vless);
        assert_eq!(document.nodes[1].protocol, Protocol::Trojan);
    }

    #[test]
    fn base64_subscription_can_mix_standard_and_v2rayn_internal_links() {
        let payload = serde_json::json!({
            "ConfigType": 10,
            "ConfigVersion": 4,
            "Address": "127.0.0.1",
            "Port": 8080,
            "Remarks": "internal"
        });
        let internal = format!(
            "v2rayn://http/{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.to_string())
        );
        let links = format!("vless://uuid@example.invalid:443#standard\n{internal}");
        let encoded = base64::engine::general_purpose::STANDARD.encode(links);
        let input = ImportInput {
            name: Some("mixed-subscription.txt"),
            bytes: encoded.as_bytes(),
        };
        let document = ShareLinkImporter
            .import(&input, &ImportOptions::default())
            .unwrap();
        assert_eq!(document.nodes.len(), 2);
        assert_eq!(document.nodes[0].protocol, Protocol::Vless);
        assert_eq!(document.nodes[1].protocol, Protocol::Http);
    }

    #[test]
    fn accepts_url_safe_unpadded_base64_subscription_payloads() {
        let links =
            "vless://uuid@example.invalid:443#one\ntrojan://password@example.invalid:443#two";
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(links);
        let input = ImportInput {
            name: Some("subscription.list"),
            bytes: encoded.as_bytes(),
        };
        let document = ShareLinkImporter
            .import(&input, &ImportOptions::default())
            .unwrap();
        assert_eq!(document.nodes.len(), 2);
        assert_eq!(
            document.source.as_ref().unwrap().format,
            "share-link-base64-subscription"
        );
    }

    #[test]
    fn keeps_plain_share_link_lists_on_the_direct_path() {
        let links =
            "vless://uuid@example.invalid:443#one\ntrojan://password@example.invalid:443#two";
        let input = ImportInput {
            name: Some("links.txt"),
            bytes: links.as_bytes(),
        };
        let document = ShareLinkImporter
            .import(&input, &ImportOptions::default())
            .unwrap();
        assert_eq!(document.nodes.len(), 2);
        assert_eq!(document.source.as_ref().unwrap().format, "share-link-list");
    }

    #[test]
    fn does_not_treat_arbitrary_base64_text_as_a_subscription() {
        let encoded =
            base64::engine::general_purpose::STANDARD.encode("ordinary text without links");
        let input = ImportInput {
            name: Some("text.txt"),
            bytes: encoded.as_bytes(),
        };
        assert_eq!(
            ShareLinkImporter.detect(&input).confidence,
            proxy_import_api::DetectionConfidence::None
        );
    }

    #[test]
    fn reports_hysteria2_port_hopping_as_source_native_compatibility_data() {
        let link = "hysteria2://password@example.invalid:1234,5000-6000#hopping";
        let document = ShareLinkImporter
            .import(
                &ImportInput {
                    name: Some("hysteria2-hopping.txt"),
                    bytes: link.as_bytes(),
                },
                &ImportOptions::default(),
            )
            .unwrap();

        assert_eq!(document.nodes.len(), 1);
        assert_eq!(document.nodes[0].port, 1234);
        assert_eq!(
            document.nodes[0].option("uri_server_ports"),
            Some(&serde_json::json!("1234,5000-6000"))
        );
        assert!(
            document
                .report
                .warnings
                .iter()
                .any(|warning| { warning.message.contains("multi-port range was preserved") })
        );
    }

    #[test]
    fn parses_vless_uri_and_name() {
        let node = parse_proxy_url(
            "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls&type=ws#edge",
        )
        .unwrap();

        assert_eq!(node.protocol, Protocol::Vless);
        assert_eq!(node.server, "example.com");
        assert_eq!(node.port, 443);
        assert_eq!(node.name.as_deref(), Some("edge"));
        assert_eq!(
            node.options.get("security").map(String::as_str),
            Some("tls")
        );
        assert_eq!(
            node.identity.as_ref().map(|value| value.expose()),
            Some("11111111-1111-4111-8111-111111111111")
        );
    }

    #[test]
    fn parses_vless_reality_native_mlkem_zero_rtt_configuration() {
        let link = concat!(
            "vless://11111111-1111-4111-8111-111111111111@example.com:5856?",
            "encryption=mlkem768x25519plus.native.0rtt.synthetic-public-key",
            "&flow=xtls-rprx-vision&security=reality&sni=play.google.com",
            "&fp=chrome&pbk=synthetic-reality-key&sid=f4d2522dc36529d1",
            "&type=tcp&headerType=none#native-mlkem-reality"
        );
        let node = parse_proxy_url(link).unwrap();

        assert_eq!(node.protocol, Protocol::Vless);
        assert_eq!(node.server, "example.com");
        assert_eq!(node.port, 5856);
        assert_eq!(node.name.as_deref(), Some("native-mlkem-reality"));
        for (key, expected) in [
            (
                "encryption",
                "mlkem768x25519plus.native.0rtt.synthetic-public-key",
            ),
            ("flow", "xtls-rprx-vision"),
            ("security", "reality"),
            ("sni", "play.google.com"),
            ("fp", "chrome"),
            ("pbk", "synthetic-reality-key"),
            ("sid", "f4d2522dc36529d1"),
            ("type", "tcp"),
            ("headerType", "none"),
        ] {
            assert_eq!(
                node.options.get(key).map(String::as_str),
                Some(expected),
                "{key}"
            );
        }
    }

    #[test]
    fn recovers_base64_vmess_json_mislabeled_with_ss_scheme() {
        use base64::Engine as _;

        let payload = serde_json::json!({
            "v": "2",
            "ps": "fixture-vmess",
            "add": "example.invalid",
            "port": "443",
            "id": "11111111-1111-4111-8111-111111111111",
            "aid": "0",
            "net": "tcp",
            "type": "none",
            "tls": "",
            "sni": "community.example.invalid",
            "scy": "auto"
        });
        let encoded = base64::engine::general_purpose::STANDARD.encode(payload.to_string());
        let link = format!("ss://{encoded}#mislabeled-vmess");

        let (node, warning) = parse_proxy_url_with_warnings(&link).unwrap();
        assert_eq!(node.protocol, Protocol::Vmess);
        assert_eq!(node.server, "example.invalid");
        assert_eq!(node.port, 443);
        assert_eq!(node.name.as_deref(), Some("fixture-vmess"));
        assert!(!node.options.contains_key("sni"));
        assert!(!node.option_entries.iter().any(|entry| entry.key == "sni"));
        assert!(
            warning
                .is_some_and(|message| message.contains("SNI was omitted because TLS is disabled"))
        );

        let document = ShareLinkImporter
            .import(
                &ImportInput {
                    name: Some("mislabeled.txt"),
                    bytes: link.as_bytes(),
                },
                &ImportOptions::default(),
            )
            .unwrap();
        assert_eq!(document.nodes.len(), 1);
        assert!(
            document
                .report
                .warnings
                .iter()
                .any(|item| item.message.contains("ss:// prefix was incorrect"))
        );
    }

    #[test]
    fn parses_trojan_password() {
        let node = parse_proxy_url("trojan://secret@example.com:443?sni=cdn.example#node").unwrap();
        assert_eq!(node.protocol, Protocol::Trojan);
        assert_eq!(
            node.secret.as_ref().map(|value| value.expose()),
            Some("secret")
        );
        assert_eq!(
            node.options.get("sni").map(String::as_str),
            Some("cdn.example")
        );
    }

    #[test]
    fn parses_hysteria2_scheme_alias() {
        let node = parse_proxy_url("hy2://password@example.com:443?sni=example.com").unwrap();
        assert_eq!(node.protocol, Protocol::Hysteria2);
        assert_eq!(node.port, 443);
    }

    #[test]
    fn parses_every_conventional_scheme_advertised_by_installed_clients() {
        let links = [
            (
                "anytls://synthetic-password@example.invalid:443",
                Protocol::AnyTls,
            ),
            ("http://user:pass@example.invalid:8080", Protocol::Http),
            ("https://user:pass@example.invalid", Protocol::Http),
            (
                "hy2://synthetic-password@example.invalid:443",
                Protocol::Hysteria2,
            ),
            (
                "hysteria://example.invalid:443?auth=synthetic-password",
                Protocol::Hysteria,
            ),
            (
                "hysteria2://synthetic-password@example.invalid:443",
                Protocol::Hysteria2,
            ),
            (
                "mieru://user:pass@example.invalid:443?transport=TCP",
                Protocol::Mieru,
            ),
            ("naive://user:pass@example.invalid:443", Protocol::Naive),
            (
                "shadowtls://user:pass@example.invalid:443",
                Protocol::ShadowTls,
            ),
            (
                "snell://synthetic-password@example.invalid:443",
                Protocol::Snell,
            ),
            ("socks://user:pass@example.invalid:1080", Protocol::Socks),
            ("ssh://user:pass@example.invalid:22", Protocol::Ssh),
            (
                "trojan://synthetic-password@example.invalid:443",
                Protocol::Trojan,
            ),
            (
                "tuic://00000000-0000-4000-8000-000000000001:synthetic-password@example.invalid:443",
                Protocol::Tuic,
            ),
            (
                "vless://00000000-0000-4000-8000-000000000001@example.invalid:443",
                Protocol::Vless,
            ),
            (
                "wireguard://synthetic-private@example.invalid:51820?publickey=synthetic-public&address=10.0.0.2%2F32",
                Protocol::WireGuard,
            ),
        ];
        for (link, expected) in links {
            let node = parse_proxy_url(link).unwrap_or_else(|error| panic!("{link}: {error:?}"));
            assert_eq!(node.protocol, expected, "{link}");
            assert_eq!(node.server, "example.invalid", "{link}");
        }
    }

    #[test]
    fn metadata_advertises_all_schemes_found_in_installed_clients() {
        let formats = ShareLinkImporter.metadata().formats;
        for scheme in [
            "anytls://",
            "http://",
            "hy2://",
            "hysteria://",
            "hysteria2://",
            "mieru://",
            "naive://",
            "shadowtls://",
            "snell://",
            "socks://",
            "ss://",
            "ssh://",
            "trojan://",
            "tuic://",
            "vless://",
            "vmess://",
            "wireguard://",
        ] {
            assert!(formats.iter().any(|format| format == scheme), "{scheme}");
        }
    }

    #[test]
    fn accepts_additional_client_url_schemes_with_generic_preservation_and_warnings() {
        for scheme in [
            "snell",
            "shadowtls",
            "ssh",
            "mieru",
            "trusttunnel",
            "masque",
            "shadowquic",
            "sudoku",
            "openvpn",
            "openconnect",
            "dnstt",
            "vaydns",
            "masterdns",
            "ping",
            "chain",
        ] {
            let url = format!("{scheme}://user:pass@example.invalid:443?mode=fixture#name");
            let node = parse_proxy_url(&url).unwrap_or_else(|error| panic!("{scheme}: {error:?}"));
            assert_eq!(node.server, "example.invalid", "{scheme}");
            assert_eq!(node.port, 443, "{scheme}");
            assert_eq!(node.name.as_deref(), Some("name"), "{scheme}");
            assert_eq!(node.option("mode").unwrap(), "fixture", "{scheme}");
            let document = ShareLinkImporter
                .import(
                    &ImportInput {
                        name: Some("links.txt"),
                        bytes: url.as_bytes(),
                    },
                    &ImportOptions::default(),
                )
                .unwrap();
            assert!(
                document
                    .report
                    .warnings
                    .iter()
                    .any(|warning| warning.category
                        == proxy_import_report::WarningCategory::UnsupportedSettings
                        && warning.message.contains("generic URL-field preservation")),
                "{scheme}"
            );
        }
    }

    #[test]
    fn accepts_http_proxy_urls_with_implicit_standard_ports() {
        let http = parse_proxy_url("http://user:pass@example.com").unwrap();
        assert_eq!(http.port, 80);
        let https = parse_proxy_url("https://user:pass@example.com").unwrap();
        assert_eq!(https.port, 443);
    }

    #[test]
    fn rejects_unknown_scheme() {
        assert_eq!(
            parse_proxy_url("ftp://example.com:21").unwrap_err(),
            ParseError::UnsupportedScheme
        );
    }

    #[test]
    fn rejects_missing_port() {
        assert_eq!(
            parse_proxy_url("vless://uuid@example.com").unwrap_err(),
            ParseError::MissingServerOrPort
        );
    }
}

#[cfg(test)]
mod importer_contract_tests {
    use super::*;
    use proxy_import_api::DetectionConfidence;
    #[test]
    fn detection_finds_valid_links_after_more_than_one_hundred_lines() {
        let mut text = (0..150)
            .map(|index| format!("invalid-line-{index}"))
            .collect::<Vec<_>>()
            .join("\n");
        text.push_str(
            "\nvless://11111111-1111-4111-8111-111111111111@late.invalid:443?security=tls",
        );
        let importer = ShareLinkImporter;
        let input = ImportInput {
            name: Some("large-subscription.txt"),
            bytes: text.as_bytes(),
        };
        assert_eq!(
            importer.detect(&input).confidence,
            DetectionConfidence::Certain
        );
        let document = importer.import(&input, &ImportOptions::default()).unwrap();
        assert_eq!(document.nodes.len(), 1);
        assert_eq!(document.nodes[0].server, "late.invalid");
    }

    #[test]
    fn detection_scans_past_malformed_lines_and_keeps_partial_import_diagnostics() {
        let text = "not-a-proxy-url\nvless://11111111-1111-4111-8111-111111111111@edge.invalid:443?security=tls";
        let importer = ShareLinkImporter;
        let input = ImportInput {
            name: Some("nodes.txt"),
            bytes: text.as_bytes(),
        };
        assert_eq!(
            importer.detect(&input).confidence,
            DetectionConfidence::Certain
        );
        let document = importer.import(&input, &ImportOptions::default()).unwrap();
        assert_eq!(document.nodes.len(), 1);
        assert_eq!(document.report.rejected_entries, 1);
        assert_eq!(
            document.report.skipped[0]
                .location
                .as_ref()
                .and_then(|l| l.entry),
            Some(1)
        );
        assert_eq!(
            document.report.skipped[0].reason,
            "URL is malformed or missing its scheme"
        );
    }
}
