//! Mihomo protocol, plugin, TLS, and transport conversion into normalized proxy nodes.
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use proxy_import_model::{OptionEntry, Protocol, ProxyNode, SecretString};
use serde_json::Value as JsonValue;
use serde_yaml::Value;
use std::collections::BTreeMap;

use super::{
    common::{has_only_keys, push_option, push_string_option},
    yaml::values_conflict,
};

/// Normalize common Mihomo TLS and transport containers into the shared adapter vocabulary.
fn set_transport_type(
    entries: &mut Vec<OptionEntry>,
    protocol: Protocol,
    kind: &str,
) -> Option<()> {
    let key = if protocol == Protocol::Vmess {
        "net"
    } else {
        "type"
    };
    if let Some(existing) = entries.iter().find(|entry| entry.key == key) {
        return (existing.value.as_str()? == kind).then_some(());
    }
    entries.push(OptionEntry {
        key: key.into(),
        value: JsonValue::String(kind.into()),
    });
    Some(())
}

fn valid_mkcp_options(value: &Value) -> Option<()> {
    let options = value.as_mapping()?;
    if !has_only_keys(
        value,
        &[
            "mtu",
            "tti",
            "uplink-capacity",
            "downlink-capacity",
            "congestion",
            "write-buffer",
            "read-buffer",
            "seed",
            "header",
        ],
    ) {
        return None;
    }
    for key in [
        "mtu",
        "tti",
        "uplink-capacity",
        "downlink-capacity",
        "write-buffer",
        "read-buffer",
    ] {
        if options
            .get(Value::String(key.into()))
            .is_some_and(|item| item.as_u64().is_none_or(|number| number > u32::MAX as u64))
        {
            return None;
        }
    }
    if options
        .get(Value::String("congestion".into()))
        .is_some_and(|item| !item.is_bool())
        || options
            .get(Value::String("seed".into()))
            .is_some_and(|item| {
                item.as_str()
                    .is_none_or(|text| text.chars().any(char::is_control))
            })
        || options
            .get(Value::String("header".into()))
            .is_some_and(|item| {
                item.as_str().is_none_or(|header| {
                    !header.is_empty()
                        && !["none", "srtp", "utp", "wechat-video", "dtls", "wireguard"]
                            .contains(&header)
                })
            })
    {
        return None;
    }
    Some(())
}

fn valid_mekya_options(value: &Value) -> Option<()> {
    let options = value.as_mapping()?;
    if !has_only_keys(
        value,
        &[
            "url",
            "max-write-delay",
            "max-request-size",
            "polling-interval-initial",
            "h2-pool-size",
            "kcp",
        ],
    ) {
        return None;
    }
    let url = options.get(Value::String("url".into()))?.as_str()?;
    let (scheme, authority) = url.split_once("://")?;
    if !["http", "https"].contains(&scheme)
        || authority.is_empty()
        || authority
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
        || url.chars().any(char::is_control)
    {
        return None;
    }
    for key in [
        "max-write-delay",
        "max-request-size",
        "polling-interval-initial",
        "h2-pool-size",
    ] {
        if options
            .get(Value::String(key.into()))
            .is_some_and(|item| item.as_u64().is_none_or(|number| number > i64::MAX as u64))
        {
            return None;
        }
    }
    if let Some(kcp) = options.get(Value::String("kcp".into())) {
        valid_mkcp_options(kcp)?;
    }
    Some(())
}

fn valid_mihomo_websocket_plugin_options(options: &Value, v2ray: bool) -> Option<()> {
    let allowed = if v2ray {
        &[
            "mode",
            "tls",
            "host",
            "path",
            "mux",
            "headers",
            "fingerprint",
            "certificate",
            "private-key",
            "skip-cert-verify",
            "name-cert-verify",
            "ech-opts",
            "v2ray-http-upgrade",
            "v2ray-http-upgrade-fast-open",
        ][..]
    } else {
        &[
            "mode",
            "tls",
            "host",
            "path",
            "mux",
            "headers",
            "fingerprint",
            "certificate",
            "private-key",
            "skip-cert-verify",
            "name-cert-verify",
            "ech-opts",
        ][..]
    };
    if options.as_mapping().is_none() || !has_only_keys(options, allowed) {
        return None;
    }
    if options.get("mode").and_then(Value::as_str) != Some("websocket") {
        return None;
    }
    for key in [
        "tls",
        "mux",
        "skip-cert-verify",
        "v2ray-http-upgrade",
        "v2ray-http-upgrade-fast-open",
    ] {
        if options
            .get(key)
            .is_some_and(|value| mihomo_weak_bool(Some(value), false).is_none())
        {
            return None;
        }
    }
    for key in [
        "host",
        "path",
        "fingerprint",
        "certificate",
        "private-key",
        "name-cert-verify",
    ] {
        if options
            .get(key)
            .is_some_and(|value| !value.is_null() && !value.is_string())
        {
            return None;
        }
    }
    let host = options
        .get("host")
        .and_then(Value::as_str)
        .unwrap_or("bing.com");
    let path = options
        .get("path")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if host.is_empty()
        || host.contains(';')
        || !valid_http_host_header(host)
        || !valid_http_request_path(path, "GET")
        || path
            .chars()
            .any(|character| matches!(character, ';' | '\\'))
    {
        return None;
    }
    if let Some(headers) = options.get("headers").filter(|value| !value.is_null()) {
        let headers = headers.as_mapping()?;
        if headers.len() > 128 {
            return None;
        }
        let mut total_bytes = 0usize;
        for (name, value) in headers {
            let name = name.as_str()?;
            let value = value.as_str().or_else(|| value.is_null().then_some(""))?;
            if !valid_http_token(name)
                || value.len() > 8192
                || !valid_http_header_value(value)
                || (name.eq_ignore_ascii_case("host")
                    && !value.is_empty()
                    && !valid_http_host_header(value))
            {
                return None;
            }
            total_bytes = total_bytes.checked_add(name.len() + value.len())?;
            if total_bytes > 32_768 {
                return None;
            }
        }
    }
    valid_ech_opts_shape(options)?;
    let tls = mihomo_weak_bool(options.get("tls"), false)?;
    if tls {
        if !valid_tls_certificate_fingerprint(options.get("fingerprint"))
            || valid_client_certificate_pair(options).is_none()
            || !valid_tls_name(options.get("name-cert-verify"))
        {
            return None;
        }
        if options
            .get("ech-opts")
            .is_some_and(|value| !value.is_null())
        {
            valid_ech_opts(options)?;
        }
    }
    Some(())
}

fn mihomo_plugin_option(v: &Value) -> Option<OptionEntry> {
    let plugin = v.get("plugin")?.as_str()?;
    let options = v.get("plugin-opts");
    let Some(options) = options else {
        if plugin != "kcptun" {
            return None;
        }
        return Some(OptionEntry {
            key: "plugin".into(),
            value: JsonValue::String(plugin.into()),
        });
    };
    let options = options.as_mapping()?;
    let value = match plugin {
        "obfs" => {
            if !options.keys().all(|key| {
                key.as_str()
                    .is_some_and(|key| ["mode", "host"].contains(&key))
            }) {
                return None;
            }
            let mode = options.get(Value::String("mode".into()))?.as_str()?;
            if !["http", "tls"].contains(&mode) {
                return None;
            }
            let mut value = format!("obfs-local;obfs={mode}");
            if let Some(host) = options.get(Value::String("host".into())) {
                let host = host.as_str()?;
                if host.is_empty()
                    || host
                        .chars()
                        .any(|ch| ch.is_control() || ch == ';' || ch == '\\')
                {
                    return None;
                }
                value.push_str(&format!(";obfs-host={host}"));
            }
            value
        }
        "shadow-tls" => {
            const ALLOWED: &[&str] = &[
                "host",
                "password",
                "version",
                "fingerprint",
                "certificate",
                "private-key",
                "skip-cert-verify",
                "name-cert-verify",
                "alpn",
            ];
            if !options
                .keys()
                .all(|key| key.as_str().is_some_and(|key| ALLOWED.contains(&key)))
            {
                return None;
            }
            let host = options
                .get(Value::String("host".into()))
                .and_then(Value::as_str)
                .unwrap_or_default();
            let password = options
                .get(Value::String("password".into()))
                .and_then(Value::as_str)
                .unwrap_or_default();
            let version = match options.get("version") {
                None | Some(Value::Null) => 2,
                Some(Value::Number(number)) => number.as_i64()?,
                Some(Value::String(value)) => value.parse::<i64>().ok()?,
                _ => return None,
            };
            let unsafe_atom = |value: &str| {
                value
                    .chars()
                    .any(|ch| ch.is_control() || ch == ';' || ch == '\\')
            };
            if unsafe_atom(host) || unsafe_atom(password) || !(1..=3).contains(&version) {
                return None;
            }
            for key in [
                "fingerprint",
                "certificate",
                "private-key",
                "name-cert-verify",
            ] {
                if options
                    .get(key)
                    .is_some_and(|value| !value.is_null() && !value.is_string())
                {
                    return None;
                }
            }
            if options
                .get("fingerprint")
                .is_some_and(|value| !valid_tls_certificate_fingerprint(Some(value)))
            {
                return None;
            }
            if options
                .get("name-cert-verify")
                .is_some_and(|value| !valid_tls_name(Some(value)))
            {
                return None;
            }
            if mihomo_weak_bool(options.get("skip-cert-verify"), false).is_none()
                || valid_client_certificate_pair(&Value::Mapping(options.clone())).is_none()
            {
                return None;
            }
            if let Some(alpn) = options.get("alpn").filter(|value| !value.is_null()) {
                let protocols = alpn.as_sequence()?;
                if protocols.iter().any(|item| item.as_str().is_none()) {
                    return None;
                }
            }
            let mut value = "shadow-tls".to_owned();
            if !host.is_empty() {
                value.push_str(&format!(";host={host}"));
            }
            value.push_str(&format!(";version={version}"));
            if !password.is_empty() {
                value.push_str(&format!(";password={password}"));
            }
            value
        }
        "kcptun" => {
            const ALLOWED: &[&str] = &[
                "key",
                "crypt",
                "mode",
                "conn",
                "autoexpire",
                "scavengettl",
                "mtu",
                "ratelimit",
                "sndwnd",
                "rcvwnd",
                "datashard",
                "parityshard",
                "dscp",
                "nocomp",
                "acknodelay",
                "nodelay",
                "interval",
                "resend",
                "nc",
                "sockbuf",
                "smuxver",
                "smuxbuf",
                "framesize",
                "streambuf",
                "keepalive",
            ];
            if !options
                .keys()
                .all(|key| key.as_str().is_some_and(|key| ALLOWED.contains(&key)))
            {
                return None;
            }
            for key in ["key", "crypt", "mode"] {
                if options
                    .get(key)
                    .is_some_and(|value| !value.is_null() && !value.is_string())
                {
                    return None;
                }
            }
            for key in ["nocomp", "acknodelay"] {
                mihomo_weak_bool(options.get(key), false)?;
            }
            for key in [
                "conn",
                "autoexpire",
                "scavengettl",
                "mtu",
                "ratelimit",
                "sndwnd",
                "rcvwnd",
                "datashard",
                "parityshard",
                "dscp",
                "nodelay",
                "interval",
                "resend",
                "nc",
                "sockbuf",
                "smuxver",
                "smuxbuf",
                "framesize",
                "streambuf",
                "keepalive",
            ] {
                if options.get(key).is_some_and(|value| {
                    !value.is_null()
                        && value.as_i64().is_none()
                        && value.as_str().and_then(|s| s.parse::<i64>().ok()).is_none()
                }) {
                    return None;
                }
            }
            // Mihomo forces UDP-over-TCP on for kcptun; preserve plugin options
            // separately instead of flattening its secret key into the plugin string.
            "kcptun".to_owned()
        }
        "restls" => {
            if !options.keys().all(|key| {
                key.as_str().is_some_and(|key| {
                    ["host", "password", "version-hint", "restls-script"].contains(&key)
                })
            }) {
                return None;
            }
            let host = options.get(Value::String("host".into()))?.as_str()?;
            let password = options.get(Value::String("password".into()))?.as_str()?;
            let unsafe_atom = |value: &str| {
                value
                    .chars()
                    .any(|ch| ch.is_control() || ch == ';' || ch == '\\')
            };
            if host.is_empty() || password.is_empty() || unsafe_atom(host) || unsafe_atom(password)
            {
                return None;
            }
            let mut value = format!("restls;host={host};password={password}");
            for key in ["version-hint", "restls-script"] {
                if let Some(item) = options.get(Value::String(key.into())) {
                    let item = item.as_str()?;
                    if item
                        .chars()
                        .any(|ch| ch.is_control() || ch == ';' || ch == '\\')
                    {
                        return None;
                    }
                    value.push_str(&format!(";{key}={item}"));
                }
            }
            value
        }
        "jls" => {
            if !options.keys().all(|key| {
                key.as_str()
                    .is_some_and(|key| ["host", "username", "password", "alpn"].contains(&key))
            }) {
                return None;
            }
            let host = options.get(Value::String("host".into()))?.as_str()?;
            let username = options.get(Value::String("username".into()))?.as_str()?;
            let password = options.get(Value::String("password".into()))?.as_str()?;
            let unsafe_atom = |value: &str| {
                value
                    .chars()
                    .any(|ch| ch.is_control() || ch == ';' || ch == '\\')
            };
            if host.is_empty()
                || username.is_empty()
                || password.is_empty()
                || unsafe_atom(host)
                || unsafe_atom(username)
                || unsafe_atom(password)
            {
                return None;
            }
            let mut value = format!("jls;host={host};username={username};password={password}");
            if let Some(alpn) = options.get(Value::String("alpn".into())) {
                let protocols = alpn
                    .as_sequence()?
                    .iter()
                    .map(Value::as_str)
                    .collect::<Option<Vec<_>>>()?;
                if protocols.is_empty()
                    || protocols.iter().any(|item| {
                        item.is_empty()
                            || item.contains(',')
                            || item
                                .chars()
                                .any(|ch| ch.is_control() || ch == ';' || ch == '\\')
                    })
                {
                    return None;
                }
                value.push_str(&format!(";alpn={}", protocols.join(",")));
            }
            value
        }
        "v2ray-plugin" | "gost-plugin" => {
            let v2ray = plugin == "v2ray-plugin";
            valid_mihomo_websocket_plugin_options(&Value::Mapping(options.clone()), v2ray)?;
            let host = options
                .get(Value::String("host".into()))
                .and_then(Value::as_str)
                .unwrap_or("bing.com");
            let path = options
                .get(Value::String("path".into()))
                .and_then(Value::as_str)
                .unwrap_or_default();
            let mux = mihomo_weak_bool(options.get("mux"), true)?;
            let tls = mihomo_weak_bool(options.get("tls"), false)?;
            let mut value = format!("{plugin};mode=websocket");
            if tls {
                value.push_str(";tls");
            }
            value.push_str(&format!(";host={host}"));
            if !path.is_empty() {
                value.push_str(&format!(";path={path}"));
            }
            value.push_str(&format!(";mux={mux}"));
            value
        }
        _ => return None,
    };
    Some(OptionEntry {
        key: "plugin".into(),
        value: JsonValue::String(value),
    })
}

fn mihomo_field<'a>(value: &'a Value, field: &str) -> Option<Option<&'a Value>> {
    let mapping = value.as_mapping()?;
    let mut matched = None;
    for (key, value) in mapping {
        let Some(key) = key.as_str() else {
            continue;
        };
        if key.replace('_', "-").eq_ignore_ascii_case(field) && matched.replace(value).is_some() {
            return None;
        }
    }
    Some(matched)
}

fn mihomo_weak_bool(value: Option<&Value>, default: bool) -> Option<bool> {
    match value {
        None | Some(Value::Null) => Some(default),
        Some(Value::Bool(value)) => Some(*value),
        Some(Value::Number(value)) => value
            .as_i64()
            .map(|number| number != 0)
            .or_else(|| value.as_u64().map(|number| number != 0)),
        _ => None,
    }
}

fn mihomo_weak_string(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(value) => Some(value.clone()),
        Value::Number(number) => number
            .as_i64()
            .map(|value| value.to_string())
            .or_else(|| number.as_u64().map(|value| value.to_string()))
            .or_else(|| number.as_f64().map(|value| format!("{value:E}"))),
        _ => None,
    }
}

fn mihomo_weak_int(value: Option<&Value>) -> Option<i64> {
    match value? {
        Value::Null => None,
        Value::Number(number) => number
            .as_i64()
            .or_else(|| number.as_u64().map(|number| number as i64))
            .or_else(|| number.as_f64().map(|number| number as i64)),
        Value::String(value) => {
            if value.is_empty() {
                return None;
            }
            let (negative, unsigned) = if let Some(value) = value.strip_prefix('-') {
                (true, value)
            } else {
                (false, value.strip_prefix('+').unwrap_or(value))
            };
            let (radix, digits) = if let Some(value) = unsigned
                .strip_prefix("0x")
                .or_else(|| unsigned.strip_prefix("0X"))
            {
                (16, value)
            } else if let Some(value) = unsigned
                .strip_prefix("0o")
                .or_else(|| unsigned.strip_prefix("0O"))
            {
                (8, value)
            } else if let Some(value) = unsigned
                .strip_prefix("0b")
                .or_else(|| unsigned.strip_prefix("0B"))
            {
                (2, value)
            } else if unsigned.len() > 1 && unsigned.starts_with('0') {
                (8, &unsigned[1..])
            } else {
                (10, unsigned)
            };
            let parsed = i64::from_str_radix(digits, radix).ok()?;
            Some(if negative {
                parsed.checked_neg()?
            } else {
                parsed
            })
        }
        _ => None,
    }
}

fn valid_tls_name(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        value.is_null()
            || value.as_str().is_some_and(|name| {
                name.len() <= 253 && !name.chars().any(|ch| ch.is_control() || ch.is_whitespace())
            })
    })
}

fn valid_tls_certificate_fingerprint(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        value.is_null()
            || value.as_str().is_some_and(|fingerprint| {
                if fingerprint.is_empty() {
                    return true;
                }
                let normalized = fingerprint.replace(':', "");
                let normalized = normalized.trim();
                normalized.len() == 64 && normalized.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
    })
}

fn valid_client_fingerprint_value(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        value.is_null()
            || value.as_str().is_some_and(|fingerprint| {
                matches!(
                    fingerprint,
                    "" | "none"
                        | "chrome"
                        | "firefox"
                        | "safari"
                        | "ios"
                        | "android"
                        | "edge"
                        | "360"
                        | "qq"
                        | "random"
                        | "chrome120"
                        | "firefox120"
                        | "safari16"
                        | "chrome_psk"
                        | "chrome_psk_shuffle"
                        | "chrome_padding_psk_shuffle"
                        | "chrome_pq"
                        | "chrome_pq_psk"
                        | "randomized"
                )
            })
            || value.as_u64() == Some(360)
            || value.as_f64() == Some(360.0)
    })
}

fn push_client_fingerprint(entries: &mut Vec<OptionEntry>, value: Option<&Value>) {
    if value.is_some_and(|value| {
        value.is_null()
            || value
                .as_str()
                .is_some_and(|fingerprint| fingerprint.is_empty() || fingerprint == "none")
    }) {
        return;
    }
    if value.is_some_and(|value| value.as_f64() == Some(360.0)) {
        entries.push(OptionEntry {
            key: "fp".into(),
            value: JsonValue::String("360".into()),
        });
        return;
    }
    push_string_option(entries, "fp", value);
}

fn optional_string(value: Option<&Value>) -> bool {
    value.is_none_or(Value::is_string)
}

fn optional_string_or_sequence(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        value.is_null()
            || value
                .as_sequence()
                .is_some_and(|items| items.iter().all(Value::is_string))
    })
}

fn normalized_options(v: &Value, protocol: Protocol) -> Option<Vec<OptionEntry>> {
    if v.get("reality-opts").is_some()
        && !matches!(
            protocol,
            Protocol::Vless | Protocol::Vmess | Protocol::Trojan | Protocol::AnyTls
        )
    {
        return None;
    }
    valid_reality_opts(v)?;
    if v.get("ca").is_some_and(|value| {
        value
            .as_str()
            .is_none_or(|path| path.len() > 4096 || path.chars().any(char::is_control))
    }) || v.get("ca-str").is_some_and(|value| {
        value.as_str().is_none_or(|pem| {
            pem.len() > 256 * 1024
                || pem
                    .chars()
                    .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
        })
    }) {
        return None;
    }
    let udp = mihomo_field(v, "udp")?;
    if udp.is_some()
        && !matches!(
            protocol,
            Protocol::Vless
                | Protocol::Vmess
                | Protocol::Trojan
                | Protocol::Shadowsocks
                | Protocol::ShadowsocksR
                | Protocol::WireGuard
                | Protocol::Snell
                | Protocol::Mieru
                | Protocol::TrustTunnel
                | Protocol::Masque
                | Protocol::OpenVpn
                | Protocol::AnyTls
                | Protocol::Socks
        )
    {
        return None;
    }
    if udp.is_some_and(|value| mihomo_weak_bool(Some(value), false).is_none()) {
        return None;
    }
    if mihomo_field(v, "dialer-proxy")?.is_some_and(|value| {
        !value.is_null()
            && value
                .as_str()
                .is_none_or(|name| name.trim().is_empty() || name.chars().any(char::is_control))
    }) {
        return None;
    }
    if let Some(smux) = v.get("smux")
        && (!has_only_keys(
            smux,
            &[
                "enabled",
                "protocol",
                "max-connections",
                "min-streams",
                "max-streams",
                "statistic",
                "only-tcp",
                "padding",
                "brutal-opts",
            ],
        ) || smux.as_mapping().is_none()
            || smux.get("enabled").is_some_and(|value| !value.is_bool())
            || smux.get("protocol").is_some_and(|value| {
                value
                    .as_str()
                    .is_none_or(|protocol| !matches!(protocol, "smux" | "yamux" | "h2mux"))
            })
            || ["statistic", "only-tcp", "padding"]
                .into_iter()
                .any(|key| smux.get(key).is_some_and(|value| !value.is_bool()))
            || smux.get("brutal-opts").is_some_and(|brutal| {
                !has_only_keys(brutal, &["enabled", "up", "down"])
                    || brutal.as_mapping().is_none()
                    || brutal.get("enabled").is_some_and(|value| !value.is_bool())
                    || ["up", "down"].into_iter().any(|key| {
                        brutal.get(key).is_some_and(|value| {
                            !(value.as_u64().is_some_and(|number| number > 0)
                                || value.as_str().is_some_and(|text| {
                                    !text.trim().is_empty()
                                        && text.len() <= 64
                                        && !text.chars().any(char::is_control)
                                }))
                        })
                    })
            })
            || ["max-connections", "min-streams", "max-streams"]
                .into_iter()
                .any(|key| {
                    smux.get(key).is_some_and(|value| {
                        value.as_u64().is_none_or(|number| number > u32::MAX as u64)
                    })
                })
            || ["max-connections", "min-streams"]
                .into_iter()
                .any(|key| smux.get(key).is_some_and(|value| value.as_u64() == Some(0)))
            || (smux.get("max-streams").is_some()
                && (smux.get("max-connections").is_some() || smux.get("min-streams").is_some())))
    {
        return None;
    }
    if (v.get("remote-dns-resolve").is_some() || v.get("dns").is_some())
        && (!matches!(
            protocol,
            Protocol::WireGuard | Protocol::Masque | Protocol::OpenVpn
        ) || v.get("remote-dns-resolve").is_some_and(|value| {
            !value.is_null() && mihomo_weak_bool(Some(value), false).is_none()
        }) || v.get("dns").is_some_and(|value| {
            !value.is_null()
                && value.as_sequence().is_none_or(|servers| {
                    servers.iter().any(|server| {
                        server.as_str().is_none_or(|text| {
                            text.trim().is_empty() || text.chars().any(char::is_control)
                        })
                    })
                })
        }))
    {
        return None;
    }
    let interface_name = mihomo_field(v, "interface-name")?;
    let routing_mark = mihomo_field(v, "routing-mark")?;
    let tfo = mihomo_field(v, "tfo")?;
    let mptcp = mihomo_field(v, "mptcp")?;
    if interface_name.is_some_and(|value| {
        !value.is_null()
            && value
                .as_str()
                .is_none_or(|name| name.trim().is_empty() || name.chars().any(char::is_control))
    }) || (routing_mark.is_some_and(|value| !value.is_null())
        && mihomo_weak_int(routing_mark).is_none())
        || mihomo_weak_bool(tfo, false).is_none()
        || mihomo_weak_bool(mptcp, false).is_none()
    {
        return None;
    }
    // AnyTLS has inherent TLS and no tls selector in AnyTLSOption. Keep
    // an unknown source tls value opaque; it must not activate VLESS/VMess
    // TLS-specific validation or change AnyTLS security-mode semantics.
    let tls_enabled = matches!(
        protocol,
        Protocol::Vless | Protocol::Vmess | Protocol::Socks | Protocol::Http
    ) && mihomo_weak_bool(v.get("tls"), false)?;
    let shadowsocks_tls_plugin = protocol == Protocol::Shadowsocks
        && v.get("plugin")
            .and_then(Value::as_str)
            .is_some_and(|plugin| matches!(plugin, "shadow-tls" | "restls" | "jls"));
    let snell_tls_obfs = protocol == Protocol::Snell
        && v.get("obfs-opts")
            .and_then(|options| options.get("mode"))
            .and_then(Value::as_str)
            .is_some_and(|mode| matches!(mode, "shadow-tls" | "restls" | "jls"));
    let client_fingerprint_field_supported = matches!(
        protocol,
        Protocol::Vless
            | Protocol::Vmess
            | Protocol::Trojan
            | Protocol::AnyTls
            | Protocol::Snell
            | Protocol::TrustTunnel
            | Protocol::Shadowsocks
    );
    let client_fingerprint_active = match protocol {
        Protocol::Vless | Protocol::Vmess => tls_enabled,
        Protocol::Trojan | Protocol::AnyTls | Protocol::TrustTunnel => true,
        Protocol::Snell => snell_tls_obfs,
        Protocol::Shadowsocks => shadowsocks_tls_plugin,
        _ => false,
    };
    let certificate_fingerprint_active = matches!(
        protocol,
        Protocol::Trojan
            | Protocol::Hysteria
            | Protocol::Hysteria2
            | Protocol::Tuic
            | Protocol::AnyTls
            | Protocol::TrustTunnel
    ) || (matches!(
        protocol,
        Protocol::Vless | Protocol::Vmess | Protocol::Socks | Protocol::Http
    ) && tls_enabled);
    if certificate_fingerprint_active && !valid_tls_certificate_fingerprint(v.get("fingerprint")) {
        return None;
    }
    if let Some(value) = v.get("client-fingerprint").filter(|value| !value.is_null())
        && (!client_fingerprint_field_supported
            || (client_fingerprint_active && !valid_client_fingerprint_value(Some(value))))
    {
        return None;
    }
    let name_cert_verify_supported = matches!(
        protocol,
        Protocol::Vless
            | Protocol::Vmess
            | Protocol::Trojan
            | Protocol::Hysteria
            | Protocol::Hysteria2
            | Protocol::Tuic
            | Protocol::AnyTls
            | Protocol::Socks
            | Protocol::Http
            | Protocol::TrustTunnel
            | Protocol::Masque
    );
    if (name_cert_verify_supported && !valid_tls_name(v.get("name-cert-verify")))
        || (matches!(protocol, Protocol::Vless | Protocol::Vmess)
            && !valid_tls_name(v.get("servername")))
        || (!matches!(
            protocol,
            Protocol::WireGuard | Protocol::Ssh | Protocol::Masque
        ) && (!matches!(
            protocol,
            Protocol::Vless | Protocol::Vmess | Protocol::Socks | Protocol::Http
        ) || tls_enabled)
            && valid_client_certificate_pair(v).is_none())
    {
        return None;
    }
    if mihomo_field(v, "ip-version")?.is_some_and(|value| {
        !value.is_null()
            && value.as_str().is_none_or(|version| {
                !["dual", "ipv4", "ipv6", "ipv4-prefer", "ipv6-prefer"]
                    .iter()
                    .any(|supported| version.eq_ignore_ascii_case(supported))
            })
    }) {
        return None;
    }
    // These fields have concrete scalar/container types in Mihomo's schema.
    // Do not let a YAML number, boolean, or mapping be silently coerced into a
    // string option (or dropped and interpreted as a default transport).
    if protocol != Protocol::Vless && v.get("network").and_then(Value::as_str) == Some("xhttp")
        || (protocol != Protocol::Vmess
            && matches!(
                v.get("network").and_then(Value::as_str),
                Some("mkcp" | "mekya")
            ))
        || !optional_string(v.get("network"))
        || !optional_string(v.get("servername"))
        || !v.get("client-fingerprint").is_none_or(|value| {
            value.is_null()
                || value.is_string()
                || value.as_u64() == Some(360)
                || value.as_f64() == Some(360.0)
        })
        || !optional_string_or_sequence(v.get("alpn"))
        || v.get("skip-cert-verify").is_some_and(|value| {
            !value.is_null()
                && matches!(
                    protocol,
                    Protocol::Vless
                        | Protocol::Vmess
                        | Protocol::Trojan
                        | Protocol::Hysteria
                        | Protocol::Hysteria2
                        | Protocol::Tuic
                        | Protocol::AnyTls
                        | Protocol::Socks
                        | Protocol::Http
                        | Protocol::TrustTunnel
                        | Protocol::Masque
                )
                && mihomo_weak_bool(Some(value), false).is_none()
        })
    {
        return None;
    }

    let mut entries = Vec::new();
    if protocol == Protocol::Vmess {
        push_string_option(&mut entries, "scy", v.get("cipher"));
        push_string_option(&mut entries, "aid", v.get("alterId"));
    }
    if v.get("network").and_then(Value::as_str) == Some("mekya") && v.get("mekya-opts").is_none() {
        return None;
    }
    if let Some(network) = v.get("network").and_then(Value::as_str) {
        set_transport_type(&mut entries, protocol, network)?;
    }
    if let Some(mkcp) = v.get("mkcp-opts") {
        if protocol != Protocol::Vmess || v.get("network").and_then(Value::as_str) != Some("mkcp") {
            return None;
        }
        valid_mkcp_options(mkcp)?;
        push_option(&mut entries, "mkcp_opts", mkcp);
    }
    if let Some(mekya) = v.get("mekya-opts") {
        if protocol != Protocol::Vmess || v.get("network").and_then(Value::as_str) != Some("mekya")
        {
            return None;
        }
        valid_mekya_options(mekya)?;
        push_option(&mut entries, "mekya_opts", mekya);
    }
    if tls_enabled {
        entries.push(OptionEntry {
            key: "security".into(),
            value: JsonValue::String("tls".into()),
        });
    } else if !matches!(
        protocol,
        Protocol::Vless | Protocol::Vmess | Protocol::Socks | Protocol::Http
    ) {
        if let Some(value) = v.get("tls").filter(|value| !value.is_null()) {
            // Preserve a non-native field without treating it as a TLS
            // selector for protocols whose native option struct has none.
            push_option(&mut entries, "tls", value);
        }
    }
    if matches!(protocol, Protocol::Vless | Protocol::Vmess)
        && !entries.iter().any(|entry| entry.key == "sni")
    {
        push_string_option(&mut entries, "sni", v.get("servername"));
    }
    if !entries.iter().any(|entry| entry.key == "alpn") {
        push_string_option(&mut entries, "alpn", v.get("alpn"));
    }
    if client_fingerprint_active && !entries.iter().any(|entry| entry.key == "fp") {
        push_client_fingerprint(&mut entries, v.get("client-fingerprint"));
    } else if !client_fingerprint_active && let Some(value) = v.get("client-fingerprint") {
        push_option(&mut entries, "client-fingerprint", value);
    }
    if let Some(value) = v.get("skip-cert-verify").filter(|value| !value.is_null()) {
        if matches!(
            protocol,
            Protocol::Vless
                | Protocol::Vmess
                | Protocol::Trojan
                | Protocol::Hysteria
                | Protocol::Hysteria2
                | Protocol::Tuic
                | Protocol::AnyTls
                | Protocol::Socks
                | Protocol::Http
                | Protocol::TrustTunnel
                | Protocol::Masque
        ) {
            let normalized = Value::Bool(mihomo_weak_bool(Some(value), false)?);
            push_string_option(&mut entries, "insecure", Some(&normalized));
        } else {
            // Keep fields that are not declared by this outbound opaque.
            push_option(&mut entries, "skip-cert-verify", value);
        }
    }
    let udp_option_supported = matches!(
        protocol,
        Protocol::Vless
            | Protocol::Vmess
            | Protocol::Trojan
            | Protocol::Shadowsocks
            | Protocol::ShadowsocksR
            | Protocol::WireGuard
            | Protocol::Snell
            | Protocol::Mieru
            | Protocol::TrustTunnel
            | Protocol::Masque
            | Protocol::OpenVpn
            | Protocol::AnyTls
            | Protocol::Socks
    );
    for key in ["udp", "remote-dns-resolve", "dns"] {
        if let Some(value) = v.get(key) {
            if key == "udp" && udp_option_supported {
                // Validate using Mihomo's weak bool conversion, but retain
                // the original scalar in OptionEntry for source fidelity.
                mihomo_weak_bool(Some(value), false)?;
                push_option(&mut entries, key, value);
            } else if key == "remote-dns-resolve"
                && matches!(protocol, Protocol::WireGuard | Protocol::Masque | Protocol::OpenVpn)
            {
                mihomo_weak_bool(Some(value), false)?;
                push_option(&mut entries, key, value);
            } else {
                push_option(&mut entries, key, value);
            }
        }
    }
    let reality_enabled = v
        .get("reality-opts")
        .and_then(|options| options.get("public-key"))
        .and_then(Value::as_str)
        .is_some_and(|key| !key.is_empty());
    let shadow_tls_active = shadow_tls_options_active(v.get("shadow-tls-opts"));
    let restls_active = restls_options_active(v.get("restls-opts"));
    let jls_active = jls_options_active(v.get("jls-opts"));
    let tlsmirror_active = tlsmirror_options_active(v.get("tlsmirror-opts"));
    let other_security_mode = shadow_tls_active || restls_active || jls_active || tlsmirror_active;
    if reality_enabled
        && (protocol == Protocol::AnyTls
            || (protocol != Protocol::Trojan && !tls_enabled)
            || other_security_mode)
    {
        return None;
    }
    let vmess_security_mode_count = usize::from(reality_enabled)
        + usize::from(shadow_tls_active)
        + usize::from(restls_active)
        + usize::from(jls_active)
        + usize::from(tlsmirror_active);
    if protocol == Protocol::Vmess && vmess_security_mode_count > 1 {
        return None;
    }
    if let Some(options) = v.get("tlsmirror-opts").filter(|options| !options.is_null()) {
        let primary_key = match options.get("primary-key") {
            None | Some(Value::Null) => "",
            Some(Value::String(key)) => key.as_str(),
            _ => return None,
        };
        let tlsmirror_active = !primary_key.is_empty();
        let primary_key_valid = !tlsmirror_active
            || (primary_key.len() <= 256
                && STANDARD
                    .decode(primary_key.replace(['\r', '\n'], ""))
                    .is_ok_and(|decoded| decoded.len() == 32));
        if protocol != Protocol::Vmess
            || (tlsmirror_active && !tls_enabled)
            || !has_only_keys(
                options,
                &[
                    "primary-key",
                    "explicit-nonce-ciphersuites",
                    "defer-instance-derived-write-time",
                    "transport-layer-padding",
                    "connection-enrolment",
                    "sequence-watermarking-enabled",
                    "embedded-traffic-generator",
                ],
            )
            || options.as_mapping().is_none()
            || !primary_key_valid
            || options
                .get("explicit-nonce-ciphersuites")
                .filter(|value| !value.is_null())
                .is_some_and(|value| {
                    value.as_sequence().is_none_or(|items| {
                        items.len() > 256
                            || items.iter().any(|item| {
                                item.as_u64().is_none_or(|suite| suite > u16::MAX as u64)
                            })
                    })
                })
            || options
                .get("sequence-watermarking-enabled")
                .is_some_and(|value| !value.is_null() && mihomo_weak_bool(Some(value), false).is_none())
            || options
                .get("defer-instance-derived-write-time")
                .is_some_and(|value| !value.is_null() && !valid_tlsmirror_time_spec(value))
            || options.get("transport-layer-padding").is_some_and(|value| {
                !value.is_null()
                    && (!has_only_keys(value, &["enabled"])
                        || value.as_mapping().is_none()
                        || value
                            .get("enabled")
                            .is_some_and(|enabled| !enabled.is_null() && mihomo_weak_bool(Some(enabled), false).is_none()))
            })
            || options.get("connection-enrolment").is_some_and(|value| {
                !value.is_null() && {
                    !has_only_keys(
                        value,
                        &["primary-ingress-outbound", "primary-egress-outbound"],
                    ) || value.as_mapping().is_none()
                        || ["primary-ingress-outbound", "primary-egress-outbound"]
                            .into_iter()
                            .any(|key| {
                                value.get(key).is_some_and(|name| {
                                    !name.is_null() && {
                                        name.as_str().is_none_or(|name| {
                                            name.len() > 256 || name.chars().any(char::is_control)
                                        })
                                    }
                                })
                            })
                }
            })
            || options
                .get("embedded-traffic-generator")
                .is_some_and(|value| {
                    !value.is_null()
                        && !valid_tlsmirror_traffic_generator(
                            value,
                            if tlsmirror_active {
                                v.get("alpn")
                                    .filter(|value| !value.is_null())
                                    .or_else(|| v.get("tls").and_then(|tls| tls.get("alpn")))
                            } else {
                                None
                            },
                        )
                })
        {
            return None;
        }
    }
    if let Some(options) = v.get("tlsmirror-opts") {
        push_option(&mut entries, "tlsmirror_opts", options);
    }
    for (key, options_active, validate) in [
        (
            "jls-opts",
            jls_active,
            valid_jls_options as fn(&Value) -> Option<()>,
        ),
        (
            "restls-opts",
            restls_active,
            valid_restls_options as fn(&Value) -> Option<()>,
        ),
        (
            "shadow-tls-opts",
            shadow_tls_active,
            valid_shadow_tls_options as fn(&Value) -> Option<()>,
        ),
    ] {
        if let Some(options) = v.get(key).filter(|options| !options.is_null())
            && (!matches!(
                protocol,
                Protocol::Vless | Protocol::Vmess | Protocol::Trojan | Protocol::AnyTls
            ) || validate(options).is_none()
                || (options_active && !tls_enabled && protocol != Protocol::AnyTls))
        {
            return None;
        }
    }
    for (source, target, allowed) in [
        (
            "shadow-tls-opts",
            "shadow_tls_opts",
            &["version", "password"][..],
        ),
        (
            "restls-opts",
            "restls_opts",
            &["password", "version-hint", "restls-script"][..],
        ),
        ("jls-opts", "jls_opts", &["username", "password"][..]),
    ] {
        if let Some(options) = v.get(source) {
            if !matches!(
                protocol,
                Protocol::Vless | Protocol::Vmess | Protocol::Trojan | Protocol::AnyTls
            ) {
                return None;
            }
            if options.is_null() {
                entries.push(OptionEntry {
                    key: target.into(),
                    value: JsonValue::Null,
                });
                continue;
            }
            if !has_only_keys(options, allowed) {
                return None;
            }
            options.as_mapping()?;
            let normalized = serde_json::to_value(options).ok()?;
            entries.push(OptionEntry {
                key: target.into(),
                value: normalized,
            });
        }
    }
    if let Some(reality) = v.get("reality-opts") {
        if reality
            .get("public-key")
            .and_then(Value::as_str)
            .is_some_and(|key| !key.is_empty())
        {
            entries.retain(|entry| entry.key != "security");
            entries.push(OptionEntry {
                key: "security".into(),
                value: JsonValue::String("reality".into()),
            });
            push_string_option(&mut entries, "pbk", reality.get("public-key"));
            push_string_option(&mut entries, "sid", reality.get("short-id"));
            if let Some(support) = reality.get("support-x25519mlkem768") {
                push_option(&mut entries, "support-x25519mlkem768", support);
            }
            push_client_fingerprint(&mut entries, v.get("client-fingerprint"));
        } else {
            // Mihomo's RealityOptions.Parse returns no config when public-key
            // is empty. Preserve the inert source object without advertising
            // REALITY as the active security mode to downstream adapters.
            push_option(&mut entries, "reality_opts", reality);
        }
    }
    if let Some(http) = v.get("http-opts") {
        if v.get("network").and_then(Value::as_str) != Some("http") || !valid_http_options(http) {
            return None;
        }
        push_option(&mut entries, "http_opts", http);
    }
    if let Some(ws) = v.get("ws-opts") {
        if v.get("network").and_then(Value::as_str) != Some("ws") || !valid_ws_options(ws) {
            return None;
        }
        set_transport_type(&mut entries, protocol, "ws")?;
        if let Some(path) = ws.get("path").and_then(Value::as_str) {
            if let Some((path, early_data)) = ws_path_early_data_override(path) {
                entries.push(OptionEntry {
                    key: "path".into(),
                    value: JsonValue::String(path),
                });
                entries.push(OptionEntry {
                    key: "ed".into(),
                    value: JsonValue::String(early_data.to_string()),
                });
                entries.push(OptionEntry {
                    key: "eh".into(),
                    value: JsonValue::String("Sec-WebSocket-Protocol".into()),
                });
            } else {
                push_string_option(&mut entries, "path", ws.get("path"));
                push_string_option(&mut entries, "ed", ws.get("max-early-data"));
                push_string_option(&mut entries, "eh", ws.get("early-data-header-name"));
            }
        } else {
            push_string_option(&mut entries, "ed", ws.get("max-early-data"));
            push_string_option(&mut entries, "eh", ws.get("early-data-header-name"));
        }
        if let Some(headers) = ws.get("headers").filter(|value| !value.is_null()) {
            let headers = headers.as_mapping()?;
            if let Some(host) = headers
                .iter()
                .find(|(key, _)| {
                    key.as_str()
                        .is_some_and(|name| name.eq_ignore_ascii_case("host"))
                })
                .map(|(_, value)| value)
            {
                push_string_option(&mut entries, "host", Some(host));
            }
            let headers = Value::Mapping(headers.clone());
            push_option(&mut entries, "ws_headers", &headers);
        }
        for (source, target) in [
            ("v2ray-http-upgrade", "v2ray-http-upgrade"),
            (
                "v2ray-http-upgrade-fast-open",
                "v2ray-http-upgrade-fast-open",
            ),
        ] {
            if let Some(value) = ws.get(source).filter(|value| !value.is_null()) {
                push_option(&mut entries, target, value);
            }
        }
        push_option(&mut entries, "ws_opts", ws);
    }
    if let Some(grpc) = v.get("grpc-opts") {
        if v.get("network").and_then(Value::as_str) != Some("grpc") || !valid_grpc_options(grpc) {
            return None;
        }
        set_transport_type(&mut entries, protocol, "grpc")?;
        push_string_option(&mut entries, "serviceName", grpc.get("grpc-service-name"));
        push_option(&mut entries, "grpc_opts", grpc);
    }
    if let Some(h2) = v.get("h2-opts") {
        if v.get("network").and_then(Value::as_str) != Some("h2") {
            return None;
        }
        let hosts = valid_h2_options(h2)?;
        // The top-level network field already selected "h2"; do not attempt
        // to overwrite it with the generic "http" transport alias here.
        push_string_option(&mut entries, "path", h2.get("path"));
        entries.push(OptionEntry {
            key: "host".into(),
            value: JsonValue::String(hosts.join(",")),
        });
        entries.push(OptionEntry {
            key: "h2_hosts".into(),
            value: JsonValue::Array(hosts.iter().cloned().map(JsonValue::String).collect()),
        });
        push_option(&mut entries, "h2_opts", h2);
    }
    if let Some(xhttp) = v.get("xhttp-opts") {
        if protocol != Protocol::Vless {
            return None;
        }
        valid_xhttp_options(xhttp, v, tls_enabled)?;
        set_transport_type(&mut entries, protocol, "xhttp")?;
        push_string_option(&mut entries, "host", xhttp.get("host"));
        push_string_option(&mut entries, "path", xhttp.get("path"));
        push_string_option(&mut entries, "mode", xhttp.get("mode"));
        if let Some(extra) = xhttp.get("extra") {
            push_option(&mut entries, "extra", extra);
        }
        if let Some(buffer) = xhttp.get("max-receive-buffer-per-stream") {
            push_option(&mut entries, "max-receive-buffer-per-stream", buffer);
        }
        if let Some(headers) = xhttp.get("headers") {
            push_option(&mut entries, "headers", headers);
        }
        push_option(&mut entries, "xhttp_opts", xhttp);
    }
    Some(entries)
}

fn parse_wireguard_port(value: &Value) -> Option<u16> {
    let port = u16::try_from(mihomo_weak_int(Some(value))?).ok()?;
    (port != 0).then_some(port)
}

fn parse_port(value: &Value) -> Option<u16> {
    let value = if let Some(value) = value.as_u64() {
        value
    } else if let Some(value) = value.as_str() {
        value.parse::<u64>().ok()?
    } else {
        let value = value.as_f64()?;
        if !value.is_finite() || value.fract() != 0.0 || value < 1.0 {
            return None;
        }
        value as u64
    };
    let port = u16::try_from(value).ok()?;
    (port != 0).then_some(port)
}

fn valid_port_ranges(value: &str) -> bool {
    value.is_empty()
        || (value.len() <= 4096
        && value.split(',').all(|range| {
            if range.is_empty() {
                return false;
            }
            let (start, end) = match range.split_once('-') {
                Some((start, end)) => (start.parse::<u16>().ok(), end.parse::<u16>().ok()),
                None => {
                    let port = range.parse::<u16>().ok();
                    (port, port)
                }
            };
            matches!((start, end), (Some(start), Some(end)) if (1..=65535).contains(&start) && (1..=65535).contains(&end))
        }))
}

// Mihomo v1.19.34 Hysteria2 uses common/utils.NewUnsignedRanges:
// commas and slashes are separators, empty list entries are ignored,
// ranges are inclusive, and reversed endpoints are normalized.
fn valid_hysteria2_port_ranges(value: &str) -> bool {
    let value = value.trim();
    if value.is_empty() || value == "*" {
        return true;
    }

    let ranges = value.replace(',', "/");
    let ranges = ranges.split('/').collect::<Vec<_>>();
    ranges.len() <= 28
        && ranges.iter().all(|range| {
            if range.is_empty() {
                return true;
            }
            let endpoints = range.trim().split('-').collect::<Vec<_>>();
            endpoints.len() <= 2
                && endpoints.iter().all(|endpoint| {
                    endpoint
                        .trim_matches(|character| matches!(character, '[' | ']' | ' '))
                        .parse::<u16>()
                        .is_ok_and(|port| port != 0)
                })
        })
}

fn valid_client_certificate_pair(v: &Value) -> Option<()> {
    for key in ["certificate", "private-key"] {
        if v.get(key)
            .is_some_and(|value| !value.is_null() && !value.is_string())
        {
            return None;
        }
    }
    let certificate = v.get("certificate").and_then(Value::as_str);
    let private_key = v.get("private-key").and_then(Value::as_str);
    // Mihomo checks byte-string emptiness, not trimmed whitespace.
    // The importer deliberately does not open paths or parse PEM material.
    let certificate_set = certificate.is_some_and(|value| !value.is_empty());
    let private_key_set = private_key.is_some_and(|value| !value.is_empty());
    (certificate_set == private_key_set).then_some(())
}

fn valid_ech_opts_shape(v: &Value) -> Option<()> {
    let Some(ech) = v.get("ech-opts").filter(|value| !value.is_null()) else {
        return Some(());
    };
    if ech.as_mapping().is_none()
        || !has_only_keys(ech, &["enable", "config", "query-server-name"])
        || ech
            .get("enable")
            .is_some_and(|value| mihomo_weak_bool(Some(value), false).is_none())
        || ech
            .get("config")
            .is_some_and(|value| !value.is_null() && !value.is_string())
        || ech
            .get("query-server-name")
            .is_some_and(|value| !value.is_null() && !value.is_string())
    {
        return None;
    }
    Some(())
}

fn valid_ech_opts(v: &Value) -> Option<()> {
    valid_ech_opts_shape(v)?;
    let Some(ech) = v.get("ech-opts").filter(|value| !value.is_null()) else {
        return Some(());
    };
    let enabled = mihomo_weak_bool(ech.get("enable"), false)?;
    let config = ech
        .get("config")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if enabled && !config.is_empty() {
        let config = config.replace(['\r', '\n'], "");
        STANDARD.decode(config).ok()?;
    } else if enabled && !valid_tls_name(ech.get("query-server-name")) {
        return None;
    }
    Some(())
}

fn valid_reality_opts(v: &Value) -> Option<()> {
    let Some(reality) = v.get("reality-opts").filter(|value| !value.is_null()) else {
        return Some(());
    };
    if ["public-key", "short-id"]
        .into_iter()
        .any(|key| {
            reality
                .get(key)
                .is_some_and(|value| !value.is_null() && !value.is_string())
        })
        || reality
            .get("support-x25519mlkem768")
            .is_some_and(|value| {
                !value.is_null() && mihomo_weak_bool(Some(value), false).is_none()
            })
        || !has_only_keys(
            reality,
            &["public-key", "short-id", "support-x25519mlkem768"],
        )
    {
        return None;
    }
    let public_key = reality
        .get("public-key")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if public_key.is_empty() {
        // RealityOptions.Parse returns no config before decoding any other
        // field when public-key is empty.
        return Some(());
    }
    // Go's base64 decoder ignores embedded CR/LF even for RawURLEncoding.
    let encoded_public_key = public_key.replace(['\\r', '\\n'], "");
    if !URL_SAFE_NO_PAD
        .decode(encoded_public_key)
        .is_ok_and(|decoded| decoded.len() == 32)
    {
        return None;
    }
    if reality
        .get("short-id")
        .and_then(Value::as_str)
        .is_some_and(|id| {
            id.len() > 16 || id.len() % 2 != 0 || !id.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
    {
        return None;
    }
    Some(())
}

fn shadow_tls_options_active(options: Option<&Value>) -> bool {
    let Some(options) = options.filter(|options| !options.is_null()) else {
        return false;
    };
    options
        .get("password")
        .and_then(Value::as_str)
        .is_some_and(|password| !password.is_empty())
        || options.get("version").is_some_and(|version| match version {
            Value::Null => false,
            Value::Number(number) => {
                number.as_i64().is_some_and(|version| version != 0)
                    || number.as_u64().is_some_and(|version| version != 0)
            }
            Value::String(version) => !matches!(version.as_str(), "" | "0"),
            Value::Bool(value) => *value,
            _ => true,
        })
}

fn restls_options_active(options: Option<&Value>) -> bool {
    let Some(options) = options.filter(|options| !options.is_null()) else {
        return false;
    };
    ["password", "version-hint", "restls-script"]
        .into_iter()
        .any(|key| {
            options
                .get(key)
                .and_then(Value::as_str)
                .is_some_and(|value| !value.is_empty())
        })
}

fn jls_options_active(options: Option<&Value>) -> bool {
    let Some(options) = options.filter(|options| !options.is_null()) else {
        return false;
    };
    ["username", "password"].into_iter().any(|key| {
        options
            .get(key)
            .and_then(Value::as_str)
            .is_some_and(|value| !value.is_empty())
    })
}

fn reality_options_active(options: Option<&Value>) -> bool {
    options
        .filter(|options| !options.is_null())
        .and_then(|options| options.get("public-key"))
        .and_then(Value::as_str)
        .is_some_and(|key| !key.is_empty())
}

fn tlsmirror_options_active(options: Option<&Value>) -> bool {
    options
        .filter(|options| !options.is_null())
        .and_then(|options| options.get("primary-key"))
        .and_then(Value::as_str)
        .is_some_and(|key| !key.is_empty())
}

fn valid_shadow_tls_options(value: &Value) -> Option<()> {
    if value.is_null() {
        return Some(());
    }
    if !has_only_keys(value, &["version", "password"])
        || value.as_mapping().is_none()
        || value
            .get("password")
            .is_some_and(|password| !password.is_null() && !password.is_string())
    {
        return None;
    }
    let version_valid = value
        .get("version")
        .is_none_or(|version| version.is_null() || matches!(version.as_u64(), Some(0..=3)));
    version_valid.then_some(())
}

fn restls_integer(bytes: &[u8], index: &mut usize) -> Option<u32> {
    let mut value = 0u32;
    while let Some(byte) = bytes.get(*index).copied() {
        if !byte.is_ascii_digit() {
            break;
        }
        value = value.checked_mul(10)?.checked_add(u32::from(byte - b'0'))?;
        if value > 32768 {
            return None;
        }
        *index += 1;
    }
    Some(value)
}

// Mirrors restls-client-go v0.1.9 parseRecordScript after the importer's
// source-size and control-character limits have been applied.
fn valid_restls_script(script: &str) -> bool {
    let compact = script.replace(' ', "");
    for line in compact.split(',') {
        if line.is_empty() {
            continue;
        }
        let bytes = line.as_bytes();
        let mut index = 0usize;
        let Some(target) = restls_integer(bytes, &mut index) else {
            return false;
        };
        if target > 32767 {
            return false;
        }
        if index == bytes.len() {
            continue;
        }
        if matches!(bytes[index], b'~' | b'?') {
            index += 1;
            let Some(random_range) = restls_integer(bytes, &mut index) else {
                return false;
            };
            if random_range > 32767 || random_range + target > 32768 {
                return false;
            }
            if index == bytes.len() {
                continue;
            }
        }
        if bytes[index] != b'<' {
            return false;
        }
        index += 1;
        let Some(responses) = restls_integer(bytes, &mut index) else {
            return false;
        };
        if index != bytes.len() || responses >= 255 {
            return false;
        }
    }
    true
}

fn valid_restls_options(value: &Value) -> Option<()> {
    if value.is_null() {
        return Some(());
    }
    if !has_only_keys(value, &["password", "version-hint", "restls-script"])
        || value.as_mapping().is_none()
        || ["password", "version-hint", "restls-script"]
            .into_iter()
            .any(|key| {
                value
                    .get(key)
                    .is_some_and(|item| !item.is_null() && !item.is_string())
            })
    {
        return None;
    }
    if restls_options_active(Some(value)) {
        let hint = value.get("version-hint").and_then(Value::as_str);
        if hint.is_none_or(|hint| {
            !hint.eq_ignore_ascii_case("tls12") && !hint.eq_ignore_ascii_case("tls13")
        }) {
            return None;
        }
        if value.get("restls-script").is_some_and(|script| {
            !script.is_null()
                && script.as_str().is_none_or(|script| {
                    script.len() > 4096
                        || script.chars().any(char::is_control)
                        || !valid_restls_script(script)
                })
        }) {
            return None;
        }
    }
    Some(())
}

fn valid_jls_options(value: &Value) -> Option<()> {
    if value.is_null() {
        return Some(());
    }
    if !has_only_keys(value, &["username", "password"])
        || value.as_mapping().is_none()
        || ["username", "password"].into_iter().any(|key| {
            value
                .get(key)
                .is_some_and(|item| !item.is_null() && !item.is_string())
        })
    {
        return None;
    }
    if jls_options_active(Some(value))
        && ["username", "password"].into_iter().any(|key| {
            value
                .get(key)
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
        })
    {
        return None;
    }
    Some(())
}

fn valid_hysteria2_realm_opts(v: &Value) -> Option<()> {
    let Some(realm) = v.get("realm-opts") else {
        return Some(());
    };
    if !has_only_keys(
        realm,
        &[
            "enable",
            "server-url",
            "token",
            "realm-id",
            "stun-servers",
            "sni",
            "skip-cert-verify",
            "name-cert-verify",
            "fingerprint",
            "certificate",
            "private-key",
            "alpn",
        ],
    ) {
        return None;
    }
    for key in [
        "server-url",
        "token",
        "realm-id",
        "sni",
        "name-cert-verify",
        "fingerprint",
        "certificate",
        "private-key",
    ] {
        if realm.get(key).is_some_and(|value| {
            !value.is_string()
                && !((key == "fingerprint" || key == "certificate" || key == "private-key")
                    && value.is_null())
        }) {
            return None;
        }
    }
    let realm_enabled = realm.get("enable").and_then(Value::as_bool) == Some(true);
    if realm_enabled && !valid_tls_certificate_fingerprint(realm.get("fingerprint")) {
        return None;
    }
    if realm.get("enable").is_some_and(|value| !value.is_bool())
        || realm
            .get("skip-cert-verify")
            .is_some_and(|value| !value.is_bool())
        || realm.get("stun-servers").is_some_and(|value| {
            !value
                .as_sequence()
                .is_some_and(|items| items.iter().all(Value::is_string))
        })
        || realm.get("alpn").is_some_and(|value| {
            !value
                .as_sequence()
                .is_some_and(|items| items.iter().all(Value::is_string))
        })
    {
        return None;
    }
    if realm_enabled {
        valid_client_certificate_pair(realm)?;
    }
    Some(())
}

fn valid_hysteria2_fields(v: &Value) -> Option<()> {
    valid_client_certificate_pair(v)?;
    valid_ech_opts(v)?;
    valid_hysteria2_realm_opts(v)?;
    if v.get("ca").is_some() || v.get("ca-str").is_some() {
        return None;
    }
    for key in [
        "ports",
        "up",
        "down",
        "obfs",
        "obfs-password",
        "sni",
        "name-cert-verify",
        "fingerprint",
        "bbr-profile",
    ] {
        if v
            .get(key)
            .is_some_and(|value| !value.is_null() && !value.is_string())
        {
            return None;
        }
    }
    if v.get("ports")
        .and_then(Value::as_str)
        .is_some_and(|ports| !valid_hysteria2_port_ranges(ports))
    {
        return None;
    }
    if ["up", "down"].into_iter().any(|key| {
        v.get(key).is_some_and(|value| {
            value.as_str().is_none_or(|text| {
                text.trim().is_empty() || text.len() > 64 || text.chars().any(char::is_control)
            })
        })
    }) || ["cwnd", "udp-mtu", "handshake-timeout"]
        .into_iter()
        .any(|key| v.get(key).is_some_and(|value| value.as_i64().is_none()))
    {
        return None;
    }
    if v.get("obfs")
        .and_then(Value::as_str)
        .is_some_and(|kind| !matches!(kind, "" | "salamander" | "gecko"))
    {
        return None;
    }
    if v.get("bbr-profile")
        .and_then(Value::as_str)
        .is_some_and(|profile| !matches!(profile, "standard" | "conservative" | "aggressive"))
    {
        return None;
    }
    let obfs = v.get("obfs").and_then(Value::as_str).unwrap_or("");
    let obfs_password = v.get("obfs-password").and_then(Value::as_str).unwrap_or("");
    if (!obfs.is_empty() && obfs_password.is_empty())
        || (obfs.is_empty() && !obfs_password.is_empty())
    {
        return None;
    }
    let min = v.get("obfs-min-packet-size");
    let max = v.get("obfs-max-packet-size");
    if (min.is_some() || max.is_some()) && obfs != "gecko" {
        return None;
    }
    let packet_size = |value: &Value| value.as_u64().filter(|size| (1..=2048).contains(size));
    let min = match min {
        Some(value) => Some(packet_size(value)?),
        None => None,
    };
    let max = match max {
        Some(value) => Some(packet_size(value)?),
        None => None,
    };
    if min.zip(max).is_some_and(|(min, max)| min > max) {
        return None;
    }
    if v.get("hop-interval").is_some_and(|value| {
        if value.is_null() {
            return false;
        }
        let Some(range) = value
            .as_u64()
            .map(|seconds| seconds.to_string())
            .or_else(|| value.as_str().map(str::to_owned))
        else {
            return true;
        };
        let range = range.trim();
        if range.is_empty() {
            return false;
        }
        let endpoints = range.split('-').collect::<Vec<_>>();
        endpoints.len() > 2
            || endpoints.iter().any(|endpoint| {
                endpoint
                    .trim_matches(|character| matches!(character, '[' | ']' | ' '))
                    .parse::<u64>()
                    .is_err()
            })
    }) {
        return None;
    }
    for key in [
        "initial-stream-receive-window",
        "max-stream-receive-window",
        "initial-connection-receive-window",
        "max-connection-receive-window",
    ] {
        if v.get(key).is_some_and(|value| value.as_u64().is_none()) {
            return None;
        }
    }
    Some(())
}

fn hysteria_speed_bps(value: &str) -> u64 {
    if let Ok(number) = value.parse::<i64>() {
        if number <= 0 {
            return 0;
        }
        return (number as u64).wrapping_mul(1_000_000) / 8;
    }

    let digits_end = value
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(value.len());
    if digits_end == 0 {
        return 0;
    }
    let Ok(number) = value[..digits_end].parse::<u64>() else {
        return 0;
    };
    let suffix =
        value[digits_end..].trim_start_matches(|character: char| character.is_ascii_whitespace());
    let (unit, measure) = match suffix.as_bytes() {
        [measure, b'p', b's'] if matches!(*measure, b'B' | b'b') => (None, *measure),
        [unit @ (b'K' | b'M' | b'G' | b'T'), measure, b'p', b's']
            if matches!(*measure, b'B' | b'b') =>
        {
            (Some(*unit), *measure)
        }
        _ => return 0,
    };
    let mut multiplier = 1_u64;
    let exponent = match unit {
        Some(b'K') => 1,
        Some(b'M') => 2,
        Some(b'G') => 3,
        Some(b'T') => 4,
        _ => 0,
    };
    for _ in 0..exponent {
        multiplier = multiplier.wrapping_mul(1_000);
    }
    let bytes_per_second = number.wrapping_mul(multiplier);
    if measure == b'b' {
        bytes_per_second / 8
    } else {
        bytes_per_second
    }
}

fn valid_hysteria_fields(v: &Value) -> Option<()> {
    valid_client_certificate_pair(v)?;
    valid_ech_opts(v)?;
    // v1.19.34 HysteriaOption does not expose CA/CA-string fields.
    if v.get("ca").is_some() || v.get("ca-str").is_some() {
        return None;
    }
    // The tagged constructor gives non-empty Base64 auth precedence over auth-str.
    for key in [
        "ports",
        "up",
        "down",
        "protocol",
        "obfs-protocol",
        "auth",
        "auth-str",
        "obfs",
        "sni",
        "name-cert-verify",
        "fingerprint",
        "certificate",
        "private-key",
    ] {
        if v
            .get(key)
            .is_some_and(|value| !value.is_null() && !value.is_string())
        {
            return None;
        }
    }
    if v.get("ports")
        .and_then(Value::as_str)
        .is_some_and(|ports| !valid_port_ranges(ports))
    {
        return None;
    }
    let effective_protocol = v
        .get("obfs-protocol")
        .and_then(Value::as_str)
        .filter(|protocol| !protocol.is_empty())
        .or_else(|| v.get("protocol").and_then(Value::as_str))
        .filter(|protocol| !protocol.is_empty())
        .unwrap_or("udp");
    if !matches!(effective_protocol, "udp" | "wechat-video" | "faketcp") {
        return None;
    }
    if let Some(auth) = v.get("auth").and_then(Value::as_str)
        && !auth.is_empty()
    {
        // Go's base64.StdEncoding ignores CR/LF while decoding.
        let encoded = auth.replace(['\r', '\n'], "");
        STANDARD.decode(encoded).ok()?;
    }
    for key in ["disable-mtu-discovery", "fast-open"] {
        if v.get(key).is_some_and(|value| {
            !value.is_null() && mihomo_weak_bool(Some(value), false).is_none()
        }) {
            return None;
        }
    }
    for key in ["up-speed", "down-speed"] {
        if v.get(key).is_some_and(|value| {
            !value.is_null()
                && mihomo_weak_int(Some(value))
                    .is_none_or(|speed| !(0..=i64::MAX / 125_000).contains(&speed))
        }) {
            return None;
        }
    }
    for key in ["up", "down"] {
        if v.get(key)
            .and_then(Value::as_str)
            .is_none_or(|value| hysteria_speed_bps(value) == 0)
        {
            return None;
        }
    }
    if ["up", "down", "auth", "auth-str", "obfs", "obfs-protocol"]
        .into_iter()
        .any(|key| {
            v.get(key).is_some_and(|value| {
                !value.is_null() && value.as_str().is_none_or(|text| {
                    text.len() > 4096
                        || text.chars().any(|character| {
                            character.is_control()
                                && !((matches!(key, "up" | "down")
                                    && character.is_ascii_whitespace())
                                    || (key == "auth" && matches!(character, '\r' | '\n')))
                        })
                        || (matches!(key, "up" | "down") && text.trim().is_empty())
                })
            })
        })
    {
        return None;
    }
    if v.get("hop-interval").is_some_and(|value| {
        !value.is_null()
            && mihomo_weak_int(Some(value))
                .is_none_or(|seconds| !(0..=i64::MAX / 1_000_000_000).contains(&seconds))
    }) {
        return None;
    }
    for key in ["recv-window-conn", "recv-window"] {
        if v.get(key).is_some_and(|value| {
            !value.is_null() && mihomo_weak_int(Some(value)).is_none_or(|bytes| bytes < 0)
        }) {
            return None;
        }
    }
    Some(())
}

fn valid_vless_encryption_padding(value: &str) -> bool {
    if value.is_empty() {
        return true;
    }
    let mut total_padding = 0_i128;
    for (index, part) in value.split('.').enumerate() {
        let values = part.split('-').collect::<Vec<_>>();
        if values.len() < 3 || values[..3].iter().any(|value| value.is_empty()) {
            return false;
        }
        let Ok(probability) = values[0].parse::<i64>() else {
            return false;
        };
        let Ok(minimum) = values[1].parse::<i64>() else {
            return false;
        };
        let Ok(maximum) = values[2].parse::<i64>() else {
            return false;
        };
        if !(0..=100).contains(&probability) || minimum < 0 || maximum < 0 {
            return false;
        }
        // Mihomo's ParsePadding requires the first padding probability to
        // be at least 100, in addition to the 35-byte minimum bounds.
        if index == 0 && (probability < 100 || minimum < 35 || maximum < 35) {
            return false;
        }
        if index % 2 == 0 {
            total_padding += i128::from(minimum.max(maximum));
        } else if minimum > i64::MAX / 1_000_000 || maximum > i64::MAX / 1_000_000 {
            return false;
        }
        if total_padding > 65_553 {
            return false;
        }
    }
    true
}

fn valid_vless_encryption(value: &str) -> bool {
    if matches!(value, "" | "none") {
        return true;
    }
    let parts = value.split('.').collect::<Vec<_>>();
    if parts.len() < 4
        || parts[0] != "mlkem768x25519plus"
        || !matches!(parts[1], "native" | "xorpub" | "random")
        || !matches!(parts[2], "1rtt" | "0rtt")
    {
        return false;
    }

    let mut keys = 0_usize;
    let mut padding = Vec::new();
    for part in &parts[3..] {
        if part.len() < 20 {
            padding.push(*part);
            continue;
        }
        let encoded = part.replace(['\r', '\n'], "");
        let Ok(decoded) = URL_SAFE_NO_PAD.decode(encoded) else {
            return false;
        };
        if !matches!(decoded.len(), 32 | 1184) {
            return false;
        }
        keys += 1;
    }
    keys > 0 && valid_vless_encryption_padding(&padding.join("."))
}

fn valid_vless_vmess_fields(v: &Value, protocol: Protocol) -> Option<()> {
    valid_ech_opts(v)?;
    if v.get("packet-encoding").is_some_and(|value| {
        value
            .as_str()
            .is_none_or(|encoding| !matches!(encoding, "" | "packetaddr" | "xudp"))
    }) {
        return None;
    }
    if protocol == Protocol::Vless {
        if v.get("flow")
            .is_some_and(|value| value.as_str().is_none_or(|flow| flow != "xtls-rprx-vision"))
            || v.get("encryption").is_some_and(|value| {
                value
                    .as_str()
                    .is_none_or(|encryption| !valid_vless_encryption(encryption))
            })
            || v.get("alterId").is_some()
            || v.get("cipher").is_some()
            || v.get("global-padding").is_some()
            || v.get("authenticated-length").is_some()
        {
            return None;
        }
    } else {
        if v.get("flow").is_some() || v.get("encryption").is_some() {
            return None;
        }
        if v.get("cipher").is_some_and(|value| {
            value.as_str().is_none_or(|cipher| {
                !matches!(
                    cipher,
                    "auto" | "none" | "zero" | "aes-128-gcm" | "chacha20-poly1305"
                )
            })
        }) || v.get("alterId").is_some_and(|value| {
            value
                .as_u64()
                .is_none_or(|alter_id| alter_id > u16::MAX as u64)
        }) || v
            .get("global-padding")
            .is_some_and(|value| !value.is_bool())
            || v.get("authenticated-length")
                .is_some_and(|value| !value.is_bool())
        {
            return None;
        }
    }
    Some(())
}

fn valid_ip_prefix(value: &str, expected_v6: Option<bool>) -> bool {
    let (address, prefix) = value.split_once('/').unwrap_or((value, ""));
    let Ok(address) = address.parse::<std::net::IpAddr>() else {
        return false;
    };
    let is_v6 = address.is_ipv6();
    if expected_v6.is_some_and(|expected| expected != is_v6) {
        return false;
    }
    if prefix.is_empty() {
        return !value.contains('/');
    }
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    prefix <= if is_v6 { 128 } else { 32 }
}

fn parse_allowed_ip_list(value: &Value) -> Option<Vec<String>> {
    // Mihomo declares AllowedIPs as []string; its weak structure decoder
    // does not convert comma-separated scalar strings into a slice.
    let values = value
        .as_sequence()?
        .iter()
        .map(|value| value.as_str().map(str::to_owned))
        .collect::<Option<Vec<_>>>()?;
    values
        .iter()
        .all(|value| value.contains('/') && valid_ip_prefix(value, None))
        .then_some(values)
}

fn valid_wireguard_reserved(value: &Value) -> bool {
    match value {
        // []uint8 is the one slice type for which Mihomo's structure decoder
        // accepts a scalar: it decodes that scalar as standard Base64 bytes.
        Value::String(value) => STANDARD
            .decode(value.replace(['\\r', '\\n'], ""))
            .is_ok_and(|bytes| bytes.is_empty() || bytes.len() == 3),
        Value::Sequence(items) => {
            items.is_empty()
                || (items.len() == 3
                    && items.iter().all(|item| {
                        item.is_null()
                            || mihomo_weak_int(Some(item))
                                .is_some_and(|number| (0..=u8::MAX as i64).contains(&number))
                    }))
        }
        _ => false,
    }
}
fn valid_tlsmirror_time_spec(value: &Value) -> bool {
    if value.is_null() {
        return true;
    }
    if value.as_mapping().is_none()
        || !has_only_keys(
            value,
            &["base-nanoseconds", "uniform-random-multiplier-nanoseconds"],
        )
    {
        return false;
    }
    let base = value
        .get("base-nanoseconds")
        .filter(|item| !item.is_null())
        .map(Value::as_u64)
        .unwrap_or(Some(0));
    let multiplier = value
        .get("uniform-random-multiplier-nanoseconds")
        .filter(|item| !item.is_null())
        .map(Value::as_u64)
        .unwrap_or(Some(0));
    let (Some(base), Some(multiplier)) = (base, multiplier) else {
        return false;
    };
    base.checked_add(multiplier.saturating_sub(1))
        .is_some_and(|maximum| maximum <= i64::MAX as u64)
}

fn valid_tlsmirror_http_host(value: &str) -> bool {
    if !valid_http_host_header(value) {
        return false;
    }
    if let Some(bracketed) = value.strip_prefix('[') {
        let Some((address, _suffix)) = bracketed.split_once(']') else {
            return false;
        };
        return address.parse::<std::net::Ipv6Addr>().is_ok();
    }

    let host = value.rsplit_once(':').map_or(value, |(host, _port)| host);
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    let hostname = host.strip_suffix('.').unwrap_or(host);
    !hostname.is_empty()
        && hostname.len() <= 253
        && hostname.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.chars().next().is_some_and(char::is_alphanumeric)
                && label.chars().last().is_some_and(char::is_alphanumeric)
                && label
                    .chars()
                    .all(|character| character.is_alphanumeric() || character == '-')
        })
}

fn valid_http_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.bytes().all(|byte| {
            matches!(
                byte,
                b'!'
                    | b'#'..=b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'0'..=b'9'
                    | b'A'..=b'Z'
                    | b'^'
                    | b'_'
                    | 0x60
                    | b'a'..=b'z'
                    | b'|'
                    | b'~'
            )
        })
}

fn valid_http_host_header(value: &str) -> bool {
    if value.is_empty()
        || value.len() > 300
        || value.chars().any(|character| {
            character.is_control()
                || character.is_whitespace()
                || matches!(character, '/' | '\\' | '?' | '#' | '@')
        })
    {
        return false;
    }
    if let Some(bracketed) = value.strip_prefix('[') {
        let Some((address, suffix)) = bracketed.split_once(']') else {
            return false;
        };
        if address.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        return suffix.is_empty()
            || suffix.strip_prefix(':').is_some_and(|port| {
                !port.is_empty()
                    && port.bytes().all(|byte| byte.is_ascii_digit())
                    && port.parse::<u16>().is_ok_and(|port| port > 0)
            });
    }
    if value.parse::<std::net::Ipv6Addr>().is_ok() {
        return false;
    }
    if let Some((host, port)) = value.rsplit_once(':') {
        return !host.is_empty()
            && !host.contains(':')
            && !port.is_empty()
            && port.bytes().all(|byte| byte.is_ascii_digit())
            && port.parse::<u16>().is_ok_and(|port| port > 0);
    }
    !value.contains(':') && !value.contains('[') && !value.contains(']')
}

fn valid_http_request_path(value: &str, method: &str) -> bool {
    value.len() <= 4096
        && !value.chars().any(char::is_control)
        && (value.is_empty() || value.starts_with('/') || (value == "*" && method == "OPTIONS"))
}

fn decode_form_component(value: &str) -> Option<Vec<u8>> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                decoded.push(b' ');
                index += 1;
            }
            b'%' => {
                if index + 2 >= bytes.len() {
                    return None;
                }
                let high = (bytes[index + 1] as char).to_digit(16)?;
                let low = (bytes[index + 2] as char).to_digit(16)?;
                decoded.push(((high << 4) | low) as u8);
                index += 3;
            }
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    Some(decoded)
}

fn encode_form_component(value: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut encoded = String::with_capacity(value.len());
    for byte in value.iter().copied() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(char::from(byte));
        } else if byte == b' ' {
            encoded.push('+');
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

fn ws_path_early_data_override(path: &str) -> Option<(String, i64)> {
    let (without_fragment, fragment) = path
        .split_once('#')
        .map_or((path, ""), |(before, after)| (before, after));
    let (path_part, query) = without_fragment.split_once('?')?;
    let mut first_early_data = None;
    let mut remaining_pairs = BTreeMap::<Vec<u8>, Vec<Vec<u8>>>::new();
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        if pair.contains(';') {
            continue;
        }
        let (raw_key, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
        let Some(key) = decode_form_component(raw_key) else {
            continue;
        };
        let Some(value) = decode_form_component(raw_value) else {
            continue;
        };
        if key.as_slice() == b"ed" {
            if first_early_data.is_none() {
                first_early_data = Some(value);
            }
        } else {
            remaining_pairs.entry(key).or_default().push(value);
        }
    }
    let early_data = first_early_data?;
    if early_data.is_empty() {
        return None;
    }
    let early_data = std::str::from_utf8(&early_data).ok()?.parse::<i64>().ok()?;
    let encoded_query = remaining_pairs
        .into_iter()
        .flat_map(|(key, values)| {
            values.into_iter().map(move |value| {
                format!(
                    "{}={}",
                    encode_form_component(&key),
                    encode_form_component(&value)
                )
            })
        })
        .collect::<Vec<_>>()
        .join("&");
    let mut normalized_path = path_part.to_owned();
    if !encoded_query.is_empty() {
        normalized_path.push('?');
        normalized_path.push_str(&encoded_query);
    }
    if !fragment.is_empty() {
        normalized_path.push('#');
        normalized_path.push_str(fragment);
    }
    Some((normalized_path, early_data))
}

fn valid_percent_escapes(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return false;
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    true
}

fn valid_ws_path(value: &str) -> bool {
    if value.len() > 4096 || value.chars().any(char::is_control) {
        return false;
    }
    let (without_fragment, fragment) = value
        .split_once('#')
        .map_or((value, ""), |(before, after)| (before, after));
    let (path, _) = without_fragment
        .split_once('?')
        .map_or((without_fragment, ""), |(path, query)| (path, query));
    valid_percent_escapes(path) && valid_percent_escapes(fragment)
}

fn valid_http_options(value: &Value) -> bool {
    if value.is_null() {
        return true;
    }
    if value.as_mapping().is_none() || !has_only_keys(value, &["method", "path", "headers"]) {
        return false;
    }
    let method = value
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if value.get("method").is_some_and(|method| {
        !method.is_null()
            && method.as_str().is_none_or(|method| {
                method.len() > 32 || (!method.is_empty() && !valid_http_token(method))
            })
    }) {
        return false;
    }
    if let Some(path) = value.get("path").filter(|path| !path.is_null()) {
        // HTTPOptions.Path is []string in Mihomo; the weak structure
        // decoder does not coerce a scalar string into a slice.
        let valid_path = match path {
            Value::Sequence(paths) => {
                paths.len() <= 256
                    && paths.iter().all(|path| {
                        path.as_str()
                            .is_some_and(|path| valid_http_request_path(path, method))
                    })
            }
            _ => false,
        };
        if !valid_path {
            return false;
        }
    }
    if let Some(headers_value) = value.get("headers").filter(|headers| !headers.is_null()) {
        let Some(headers) = headers_value.as_mapping() else {
            return false;
        };
        if headers.len() > 256 {
            return false;
        }
        for (key, item) in headers {
            let Some(name) = key.as_str() else {
                return false;
            };
            if !valid_http_token(name) {
                return false;
            }
            let is_host = name.eq_ignore_ascii_case("host");
            let valid_values = match item {
                Value::String(value) => {
                    value.len() <= 8192
                        && valid_http_header_value(value)
                        && (!is_host || valid_http_host_header(value))
                }
                Value::Sequence(values) => {
                    values.len() <= 256
                        && values.iter().all(|value| {
                            value.is_null()
                                || value.as_str().is_some_and(|value| {
                                    value.len() <= 8192
                                        && valid_http_header_value(value)
                                        && (!is_host || valid_http_host_header(value))
                                })
                        })
                }
                Value::Null => true,
                _ => false,
            };
            if !valid_values {
                return false;
            }
        }
    }
    true
}

fn valid_ws_options(value: &Value) -> bool {
    if value.is_null() {
        return true;
    }
    if value.as_mapping().is_none()
        || !has_only_keys(
            value,
            &[
                "path",
                "headers",
                "max-early-data",
                "early-data-header-name",
                "v2ray-http-upgrade",
                "v2ray-http-upgrade-fast-open",
            ],
        )
        || value.get("path").is_some_and(|path| {
            !path.is_null() && path.as_str().is_none_or(|path| !valid_ws_path(path))
        })
        || value.get("early-data-header-name").is_some_and(|name| {
            !name.is_null()
                && name.as_str().is_none_or(|name| {
                    name.len() > 256 || (!name.is_empty() && !valid_http_token(name))
                })
        })
        || value.get("max-early-data").is_some_and(|early_data| {
            !early_data.is_null()
                && early_data
                    .as_u64()
                    .is_none_or(|early_data| early_data > u32::MAX as u64)
        })
        || ["v2ray-http-upgrade", "v2ray-http-upgrade-fast-open"]
            .into_iter()
            .any(|key| {
                value
                    .get(key)
                    .is_some_and(|flag| !flag.is_null() && mihomo_weak_bool(Some(flag), false).is_none())
            })
    {
        return false;
    }
    if let Some(headers_value) = value.get("headers").filter(|headers| !headers.is_null()) {
        let Some(headers) = headers_value.as_mapping() else {
            return false;
        };
        if headers.len() > 256 {
            return false;
        }
        for (key, item) in headers {
            let Some(name) = key.as_str() else {
                return false;
            };
            if !valid_http_token(name) {
                return false;
            }
            if item.is_null() {
                continue;
            }
            let Some(text) = item.as_str() else {
                return false;
            };
            if text.len() > 8192
                || !valid_http_header_value(text)
                || (name.eq_ignore_ascii_case("host")
                    && !text.is_empty()
                    && !valid_http_host_header(text))
            {
                return false;
            }
        }
    }
    true
}

fn valid_grpc_options(value: &Value) -> bool {
    value.is_null()
        || (value.as_mapping().is_some()
            && has_only_keys(
                value,
                &[
                    "grpc-service-name",
                    "grpc-user-agent",
                    "ping-interval",
                    "max-connections",
                    "min-streams",
                    "max-streams",
                ],
            )
            && value.get("grpc-service-name").is_none_or(|name| {
                name.is_null()
                    || name.as_str().is_some_and(|name| {
                        name.len() <= 4096 && !name.chars().any(char::is_control)
                    })
            })
            && value.get("grpc-user-agent").is_none_or(|agent| {
                agent.is_null()
                    || agent
                        .as_str()
                        .is_some_and(|agent| agent.len() <= 8192 && valid_http_header_value(agent))
            })
            && [
                "ping-interval",
                "max-connections",
                "min-streams",
                "max-streams",
            ]
            .into_iter()
            .all(|key| {
                value.get(key).is_none_or(|number| {
                    number.is_null()
                        || number
                            .as_u64()
                            .is_some_and(|number| number <= u32::MAX as u64)
                })
            }))
}

fn valid_h2_options(value: &Value) -> Option<Vec<String>> {
    if value.is_null() {
        return Some(vec!["www.example.com".to_owned()]);
    }
    if value.as_mapping().is_none()
        || !has_only_keys(value, &["path", "host"])
        || value.get("path").is_some_and(|path| {
            !path.is_null()
                && path
                    .as_str()
                    .is_none_or(|path| !valid_http_request_path(path, ""))
        })
    {
        return None;
    }
    // HTTP2Options.Host is []string; scalar strings are not decoded as
    // slices by Mihomo's weak structure decoder.
    let hosts = match value.get("host") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Sequence(hosts)) => hosts
            .iter()
            .map(Value::as_str)
            .map(|host| host.map(str::to_owned))
            .collect::<Option<Vec<_>>>()?,
        _ => return None,
    };
    if hosts.len() > 256 || hosts.iter().any(|host| !valid_http_host_header(host)) {
        return None;
    }
    if hosts.is_empty() {
        Some(vec!["www.example.com".to_owned()])
    } else {
        Some(hosts)
    }
}

fn valid_http_header_value(value: &str) -> bool {
    !value
        .chars()
        .any(|character| character.is_control() && character != '\t')
}

fn optional_tlsmirror_integer(value: &Value, key: &str, default: i64) -> Option<i64> {
    match value.get(key) {
        Some(item) if item.is_null() => Some(default),
        Some(item) => item
            .as_i64()
            .or_else(|| item.as_u64().and_then(|number| i64::try_from(number).ok())),
        None => Some(default),
    }
}

fn valid_tlsmirror_traffic_generator(value: &Value, alpn: Option<&Value>) -> bool {
    if value.is_null() {
        return true;
    }
    if value.as_mapping().is_none() || !has_only_keys(value, &["steps"]) {
        return false;
    }
    let Some(steps_value) = value.get("steps") else {
        return true;
    };
    if steps_value.is_null() {
        return true;
    }
    let Some(steps) = steps_value.as_sequence() else {
        return false;
    };
    if steps.len() > 256 {
        return false;
    }
    if steps.is_empty() {
        return true;
    }

    // An absent/null ALPN list yields no negotiated ALPN (the HTTP/1.1
    // fallback); an explicit empty string is not a valid ALPN protocol ID.
    let supported_alpn = |protocol: &str| matches!(protocol, "h2" | "http/1.1");
    let alpn_supported = match alpn {
        None | Some(Value::Null) => true,
        Some(Value::Sequence(protocols)) => {
            protocols.len() <= 32
                && protocols
                    .iter()
                    .all(|protocol| protocol.as_str().is_some_and(supported_alpn))
        }
        _ => false,
    };
    if !alpn_supported {
        return false;
    }

    for step in steps {
        if step.as_mapping().is_none()
            || !has_only_keys(
                step,
                &[
                    "name",
                    "host",
                    "path",
                    "method",
                    "headers",
                    "next-step",
                    "connection-ready",
                    "connection-recall-exit",
                    "h2-do-not-wait-for-download-finish",
                    "wait-time",
                ],
            )
            || step
                .get("host")
                .and_then(Value::as_str)
                .is_none_or(|host| !valid_tlsmirror_http_host(host))
            || step.get("name").is_some_and(|name| {
                !name.is_null() && {
                    name.as_str()
                        .is_none_or(|name| name.len() > 256 || name.chars().any(char::is_control))
                }
            })
            || step.get("path").is_some_and(|path| {
                !path.is_null() && {
                    path.as_str().is_none_or(|path| {
                        path.len() > 4096
                            || path.chars().any(char::is_control)
                            || (!path.is_empty()
                                && !path.starts_with('/')
                                && !(path == "*"
                                    && step.get("method").and_then(Value::as_str)
                                        == Some("OPTIONS")))
                    })
                }
            })
            || step.get("method").is_some_and(|method| {
                !method.is_null() && {
                    method.as_str().is_none_or(|method| {
                        method.len() > 32 || (!method.is_empty() && !valid_http_token(method))
                    })
                }
            })
            || [
                "connection-ready",
                "connection-recall-exit",
                "h2-do-not-wait-for-download-finish",
            ]
            .into_iter()
            .any(|key| {
                step.get(key)
                    .is_some_and(|flag| !flag.is_null() && !flag.is_bool())
            })
            || step
                .get("wait-time")
                .is_some_and(|wait| !wait.is_null() && !valid_tlsmirror_time_spec(wait))
        {
            return false;
        }

        if let Some(headers_value) = step.get("headers").filter(|value| !value.is_null()) {
            let Some(headers) = headers_value.as_sequence() else {
                return false;
            };
            if headers.len() > 256 {
                return false;
            }
            for header in headers {
                if header.as_mapping().is_none()
                    || !has_only_keys(header, &["name", "value", "values"])
                {
                    return false;
                }
                let Some(name) = header.get("name").and_then(Value::as_str) else {
                    return false;
                };
                if !valid_http_token(name) {
                    return false;
                }
                if let Some(value) = header.get("value").filter(|value| !value.is_null())
                    && value.as_str().is_none_or(|value| {
                        value.len() > 8192
                            || !valid_http_header_value(value)
                            || (name.eq_ignore_ascii_case("host")
                                && !value.is_empty()
                                && !valid_http_host_header(value))
                    })
                {
                    return false;
                }
                if let Some(values_value) = header.get("values").filter(|value| !value.is_null()) {
                    let Some(values) = values_value.as_sequence() else {
                        return false;
                    };
                    if values.len() > 256
                        || values.iter().any(|value| {
                            !value.is_null()
                                && value.as_str().is_none_or(|value| {
                                    value.len() > 8192
                                        || !valid_http_header_value(value)
                                        || (name.eq_ignore_ascii_case("host")
                                            && !value.is_empty()
                                            && !valid_http_host_header(value))
                                })
                        })
                    {
                        return false;
                    }
                }
                if header.get("value").is_none() && header.get("values").is_none() {
                    return false;
                }
            }
        }

        if let Some(next_value) = step.get("next-step").filter(|value| !value.is_null()) {
            let Some(candidates) = next_value.as_sequence() else {
                return false;
            };
            if candidates.len() > 256 {
                return false;
            }
            let mut total_weight = 0_i64;
            for candidate in candidates {
                if candidate.as_mapping().is_none()
                    || !has_only_keys(candidate, &["weight", "goto-location"])
                {
                    return false;
                }
                let Some(weight) = optional_tlsmirror_integer(candidate, "weight", 0) else {
                    return false;
                };
                let Some(location) = optional_tlsmirror_integer(candidate, "goto-location", 0)
                else {
                    return false;
                };
                if !(1..=i32::MAX as i64).contains(&weight)
                    || !(0..steps.len() as i64).contains(&location)
                {
                    return false;
                }
                let Some(next_total) = total_weight.checked_add(weight) else {
                    return false;
                };
                if next_total > i32::MAX as i64 {
                    return false;
                }
                total_weight = next_total;
            }
        }
    }

    true
}

fn valid_wireguard_host(value: &str) -> bool {
    if value.trim().is_empty() || value.len() > 253 {
        return false;
    }
    if value.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if let Some((address, zone)) = value.split_once('%') {
        return address.parse::<std::net::Ipv6Addr>().is_ok()
            && !zone.is_empty()
            && zone
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'));
    }
    if value.contains(':')
        || value
            .bytes()
            .any(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-')))
    {
        return false;
    }
    let hostname = value.strip_suffix('.').unwrap_or(value);
    !hostname.is_empty()
        && hostname.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
        })
}

fn valid_wireguard_key(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    let encoded = value.replace(['\r', '\n'], "");
    STANDARD
        .decode(encoded)
        .is_ok_and(|decoded| decoded.len() == 32)
}

fn parse_amnezia_u32_range(value: &str, allow_range: bool) -> Option<(u32, u32)> {
    if let Some((minimum, maximum)) = value.split_once('-') {
        if !allow_range {
            return None;
        }
        let minimum = minimum.parse::<u32>().ok()?;
        let maximum = maximum.parse::<u32>().ok()?;
        (minimum <= maximum).then_some((minimum, maximum))
    } else {
        let value = value.parse::<u32>().ok()?;
        Some((value, value))
    }
}

fn valid_amnezia_hex_payload(value: &str, legacy: bool) -> Option<usize> {
    let value = if legacy {
        value
            .strip_prefix("0x")
            .or_else(|| value.strip_prefix("0X"))?
    } else {
        value.strip_prefix("0x")?
    };
    if (!legacy && (value.is_empty() || value.len() % 2 != 0))
        || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    Some(if legacy {
        value.len().div_ceil(2)
    } else {
        value.len() / 2
    })
}

fn valid_amnezia_tag_spec(value: &str, version: i64) -> bool {
    if value.is_empty() {
        return true;
    }
    if value.len() > 4096 || value.chars().any(char::is_control) {
        return false;
    }

    let legacy = version != 3;
    let mut remaining = value;
    let mut tag_count = 0_usize;
    let mut generated_size = 0_usize;
    let mut saw_counter = false;
    let mut saw_timestamp = false;

    while !remaining.trim().is_empty() {
        let Some(start) = remaining.find('<') else {
            return false;
        };
        if !remaining[..start].trim().is_empty() {
            return false;
        }
        let Some(relative_end) = remaining[start + 1..].find('>') else {
            return false;
        };
        let end = start + 1 + relative_end;
        let body = &remaining[start + 1..end];
        if body.contains('<') {
            return false;
        }
        let parts = body.split_ascii_whitespace().collect::<Vec<_>>();
        if parts.is_empty() || parts.len() > 2 {
            return false;
        }
        tag_count += 1;
        if tag_count > 256 {
            return false;
        }

        let size = match parts[0] {
            "b" => {
                if parts.len() != 2 {
                    return false;
                }
                let Some(size) = valid_amnezia_hex_payload(parts[1], legacy) else {
                    return false;
                };
                size
            }
            "c" if legacy => {
                if parts.len() != 1 || saw_counter {
                    return false;
                }
                saw_counter = true;
                8
            }
            "t" => {
                if parts.len() != 1 || (legacy && saw_timestamp) {
                    return false;
                }
                if legacy {
                    saw_timestamp = true;
                    8
                } else {
                    4
                }
            }
            "r" | "rc" | "rd" => {
                if parts.len() != 2 {
                    return false;
                }
                let Ok(size) = parts[1].parse::<i64>() else {
                    return false;
                };
                let maximum = if legacy { 1000 } else { 4096 };
                if !(0..=maximum).contains(&size) {
                    return false;
                }
                size as usize
            }
            "wt" if legacy => {
                if parts.len() != 2 {
                    return false;
                }
                let Ok(milliseconds) = parts[1].parse::<i64>() else {
                    return false;
                };
                if !(0..=5000).contains(&milliseconds) {
                    return false;
                }
                0
            }
            "d" | "ds" if !legacy => {
                if parts.len() != 1 {
                    return false;
                }
                0
            }
            "dz" if !legacy => {
                if parts.len() != 2 {
                    return false;
                }
                let Ok(size) = parts[1].parse::<i64>() else {
                    return false;
                };
                if !(0..=4096).contains(&size) {
                    return false;
                }
                size as usize
            }
            _ => return false,
        };
        generated_size = generated_size.saturating_add(size);
        if generated_size > 4096 {
            return false;
        }
        remaining = &remaining[end + 1..];
    }

    tag_count > 0
}

fn valid_amnezia_generator_group(value: &Value, keys: &[&str], version: i64) -> Option<()> {
    for key in keys {
        if let Some(item) = value.get(*key).filter(|item| !item.is_null()) {
            let text = mihomo_weak_string(Some(item))?;
            let text = text.as_deref()?;
            if !text.is_empty() && !valid_amnezia_tag_spec(text, version) {
                return None;
            }
        }
    }
    // Mihomo emits each non-empty field independently in fixed key order.
    // The legacy UAPI appends each parsed generator; it does not require
    // I/J field numbers to be contiguous.
    Some(())
}

fn optional_amnezia_integer(value: &Value, key: &str) -> Option<i64> {
    match value.get(key) {
        Some(item) if item.is_null() => Some(0),
        Some(item) => mihomo_weak_int(Some(item)),
        None => Some(0),
    }
}

fn valid_amnezia_wg_option(value: &Value) -> Option<()> {
    const ALLOWED: &[&str] = &[
        "version",
        "jc",
        "jmin",
        "jmax",
        "s1",
        "s2",
        "s3",
        "s4",
        "h1",
        "h2",
        "h3",
        "h4",
        "i1",
        "i2",
        "i3",
        "i4",
        "i5",
        "j1",
        "j2",
        "j3",
        "itime",
        "header-protection-key",
        "content-padding-addition",
        "rekey-after-time",
        "rekey-timeout",
        "reject-after-time",
        "keepalive-timeout",
        "max-handshake-attempts",
        "random-trailers",
        "disable-cookies",
    ];
    if !has_only_keys(value, ALLOWED) {
        return None;
    }
    let version = match value.get("version") {
        Some(version) if !version.is_null() => mihomo_weak_int(Some(version))?,
        _ => 0,
    };
    // Mihomo selects the v3 implementation only for exactly version 3;
    // every other integer selects the legacy implementation.
    // These are importer resource ceilings, not upstream protocol maxima.
    const MAX_AMNEZIA_JUNK_COUNT: i64 = 4096;
    const MAX_AMNEZIA_SEGMENT_SIZE: i64 = if cfg!(target_os = "windows") {
        2016
    } else if cfg!(target_os = "ios") {
        1700
    } else {
        65_535
    };
    const MAX_AMNEZIA_JUNK_PACKET_SIZE: i64 = if MAX_AMNEZIA_SEGMENT_SIZE - 1 < 4096 {
        MAX_AMNEZIA_SEGMENT_SIZE - 1
    } else {
        4096
    };

    let junk_count = optional_amnezia_integer(value, "jc")?;
    let junk_min = optional_amnezia_integer(value, "jmin")?;
    let junk_max = optional_amnezia_integer(value, "jmax")?;
    if !(0..=MAX_AMNEZIA_JUNK_COUNT).contains(&junk_count)
        || !(0..=MAX_AMNEZIA_JUNK_PACKET_SIZE).contains(&junk_min)
        || !(0..=MAX_AMNEZIA_JUNK_PACKET_SIZE).contains(&junk_max)
        || ((version != 3 || junk_count > 0) && junk_min > junk_max)
        || (version != 3
            && junk_count > 0
            && junk_min == junk_max
            && junk_max == MAX_AMNEZIA_JUNK_PACKET_SIZE)
    {
        return None;
    }

    const MAX_AMNEZIA_JUNK_TOTAL_BYTES: i64 = 1_048_576;
    let effective_junk_max = if version != 3 && junk_count > 0 && junk_min == junk_max {
        junk_max + 1
    } else {
        junk_max
    };
    if junk_count * effective_junk_max > MAX_AMNEZIA_JUNK_TOTAL_BYTES {
        return None;
    }

    let paddings = [
        optional_amnezia_integer(value, "s1")?,
        optional_amnezia_integer(value, "s2")?,
        optional_amnezia_integer(value, "s3")?,
        optional_amnezia_integer(value, "s4")?,
    ];
    if paddings
        .iter()
        .any(|padding| !(0..=u16::MAX as i64).contains(padding))
    {
        return None;
    }
    let message_sizes = [
        148_i64 + paddings[0],
        92_i64 + paddings[1],
        64_i64 + paddings[2],
        32_i64 + paddings[3],
    ];
    if message_sizes
        .iter()
        .any(|size| *size >= MAX_AMNEZIA_SEGMENT_SIZE)
        || (version != 3
            && message_sizes
                .iter()
                .enumerate()
                .any(|(index, size)| message_sizes[index + 1..].contains(size)))
    {
        return None;
    }
    let header_protection_enabled = value
        .get("header-protection-key")
        .filter(|key| !key.is_null())
        .and_then(|key| mihomo_weak_string(Some(key)))
        .filter(|key| !key.is_empty())
        .and_then(|key| STANDARD.decode(key.replace(['\r', '\n'], "")).ok())
        .is_some_and(|decoded| decoded.iter().any(|byte| *byte != 0));
    if version == 3 && header_protection_enabled && paddings.iter().any(|padding| *padding < 12) {
        return None;
    }
    if value
        .get("itime")
        .filter(|item| !item.is_null())
        .is_some_and(|item| {
            mihomo_weak_int(Some(item))
                .is_none_or(|seconds| !(0..=i64::MAX / 1_000_000_000).contains(&seconds))
        })
    {
        return None;
    }
    let mut magic_headers = [(1_u32, 1_u32), (2, 2), (3, 3), (4, 4)];
    for (index, key) in ["h1", "h2", "h3", "h4"].into_iter().enumerate() {
        if let Some(item) = value.get(key).filter(|item| !item.is_null()) {
            let text = mihomo_weak_string(Some(item))?;
            let parsed = parse_amnezia_u32_range(&text, version >= 2)?;
            if parsed.0 > 4 {
                magic_headers[index] = parsed;
            }
        }
    }
    let mut sorted_headers = magic_headers;
    sorted_headers.sort_unstable_by_key(|header| header.0);
    if sorted_headers
        .windows(2)
        .any(|headers| headers[0].1 >= headers[1].0)
    {
        return None;
    }
    // Every version other than exactly 3 selects the legacy implementation.
    // J1/J2/J3/itime were removed starting with AmneziaWG v2.
    for key in ["j1", "j2", "j3", "itime"] {
        if value.get(key).is_some_and(|item| !item.is_null()) && version >= 2 {
            return None;
        }
    }
    valid_amnezia_generator_group(value, &["i1", "i2", "i3", "i4", "i5"], version)?;
    valid_amnezia_generator_group(value, &["j1", "j2", "j3"], 1)?;

    let v3_only = [
        "header-protection-key",
        "content-padding-addition",
        "rekey-after-time",
        "rekey-timeout",
        "reject-after-time",
        "keepalive-timeout",
        "max-handshake-attempts",
        "random-trailers",
        "disable-cookies",
    ];
    if version != 3
        && v3_only
            .iter()
            .any(|key| value.get(key).is_some_and(|item| !item.is_null()))
    {
        return None;
    }
    if value
        .get("header-protection-key")
        .filter(|item| !item.is_null())
        .is_some_and(|item| {
            mihomo_weak_string(Some(item)).is_none_or(|key| {
                !key.is_empty()
                    && !STANDARD
                        .decode(key.replace(['\r', '\n'], ""))
                        .is_ok_and(|decoded| decoded.len() == 32)
            })
        })
        || ["random-trailers", "disable-cookies"].iter().any(|key| {
            value.get(key).is_some_and(|item| {
                !item.is_null() && mihomo_weak_bool(Some(item), false).is_none()
            })
        })
    {
        return None;
    }
    for key in [
        "content-padding-addition",
        "rekey-after-time",
        "rekey-timeout",
        "reject-after-time",
        "keepalive-timeout",
        "max-handshake-attempts",
    ] {
        if value.get(key).is_some_and(|item| {
            !item.is_null() && {
                mihomo_weak_string(Some(item)).is_none_or(|text| {
                    !text.is_empty() && parse_amnezia_u32_range(&text, true).is_none()
                })
            }
        }) {
            return None;
        }
    }
    Some(())
}

fn valid_wireguard_simple(v: &Value) -> Option<()> {
    let server = v.get("server")?.as_str()?;
    let port = parse_wireguard_port(v.get("port")?)?;
    if !valid_wireguard_host(server)
        || port == 0
        || v.get("public-key")
            .and_then(Value::as_str)
            .is_none_or(|key| !valid_wireguard_key(key))
        || v.get("pre-shared-key").is_some_and(|value| {
            !value.is_null()
                && value
                    .as_str()
                    .is_none_or(|key| !key.is_empty() && !valid_wireguard_key(key))
        })
        || v
            .get("allowed-ips")
            .filter(|value| !value.is_null())
            .is_some_and(|value| parse_allowed_ip_list(value).is_none())
        || v.get("reserved")
            .filter(|value| !value.is_null())
            .is_some_and(|reserved| !valid_wireguard_reserved(reserved))
    {
        return None;
    }
    Some(())
}

fn valid_wireguard_fields(v: &Value) -> Option<()> {
    // Embedded WireGuardPeerOption fields are decoded even when peers make
    // some top-level values inactive.
    if v.get("server")
        .is_some_and(|value| !value.is_null() && !value.is_string())
        || v.get("port")
            .is_some_and(|value| !value.is_null() && mihomo_weak_int(Some(value)).is_none())
        || ["public-key", "pre-shared-key"]
            .into_iter()
            .any(|key| v.get(key).is_some_and(|value| !value.is_null() && !value.is_string()))
        || v.get("allowed-ips").is_some_and(|value| {
            !value.is_null()
                && value
                    .as_sequence()
                    .is_none_or(|items| items.iter().any(|item| !item.is_string()))
        })
        || v.get("reserved")
            .filter(|value| !value.is_null())
            .is_some_and(|reserved| !valid_wireguard_reserved(reserved))
    {
        return None;
    }
    if let Some(amnezia) = v.get("amnezia-wg-option").filter(|value| !value.is_null()) {
        valid_amnezia_wg_option(amnezia)?;
    }
    if v.get("private-key")
        .and_then(Value::as_str)
        .is_none_or(|key| !valid_wireguard_key(key))
        || v.get("private-key").is_some_and(|value| !value.is_string())
        || v.get("ip").is_some_and(|value| {
            !value.is_null()
                && value
                    .as_str()
                    .is_none_or(|address| !valid_ip_prefix(address, Some(false)))
        })
        || v.get("ipv6").is_some_and(|value| {
            !value.is_null()
                && value
                    .as_str()
                    .is_none_or(|address| !valid_ip_prefix(address, Some(true)))
        })
        || v
            .get("udp")
            .is_some_and(|value| !value.is_null() && mihomo_weak_bool(Some(value), false).is_none())
        || v
            .get("remote-dns-resolve")
            .is_some_and(|value| !value.is_null() && mihomo_weak_bool(Some(value), false).is_none())
        || v.get("dns").is_some_and(|value| {
            !value.is_null()
                && value
                    .as_sequence()
                    .is_none_or(|items| items.iter().any(|item| !item.is_string()))
        })
        || v
            .get("reserved")
            .filter(|value| !value.is_null())
            .is_some_and(|reserved| !valid_wireguard_reserved(reserved))
        || v.get("mtu").is_some_and(|value| {
            !value.is_null()
                && mihomo_weak_int(Some(value)).is_none_or(|mtu| !(0..=65535).contains(&mtu))
        })
        || v.get("workers").is_some_and(|value| {
            !value.is_null()
                && mihomo_weak_int(Some(value)).is_none_or(|workers| workers < 0)
        })
        || v.get("persistent-keepalive").is_some_and(|value| {
            !value.is_null()
                && mihomo_weak_int(Some(value)).is_none_or(|seconds| !(0..=65535).contains(&seconds))
        })
        || v.get("refresh-server-ip-interval").is_some_and(|value| {
            !value.is_null()
                && mihomo_weak_int(Some(value)).is_none_or(|seconds| !(0..=i64::MAX / 1_000_000_000).contains(&seconds))
        })
    {
        return None;
    }
    if let Some(ip_stack) = v.get("ip-stack").filter(|value| !value.is_null()) {
        if !has_only_keys(ip_stack, &["mode", "congestion-controller"]) {
            return None;
        }
        let mode = ip_stack
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase();
        let congestion = ip_stack
            .get("congestion-controller")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase();
        if ip_stack
            .get("mode")
            .is_some_and(|value| !value.is_null() && !value.is_string())
            || ip_stack
                .get("congestion-controller")
                .is_some_and(|value| !value.is_null() && !value.is_string())
            || !matches!(mode.as_str(), "" | "auto" | "mips" | "gvisor")
            || !matches!(congestion.as_str(), "" | "cubic" | "reno" | "bbr" | "bbr3")
        {
            return None;
        }
    }
    let peers = match v.get("peers") {
        None | Some(Value::Null) => return valid_wireguard_simple(v),
        Some(value) => {
            let peers = value.as_sequence()?;
            if peers.is_empty() {
                return valid_wireguard_simple(v);
            }
            peers
        }
    };
    if peers.len() > 64 {
        return None;
    }
    let mut allowed_ip_sets = std::collections::BTreeSet::new();
    for peer in peers {
        if !has_only_keys(
            peer,
            &[
                "server",
                "port",
                "public-key",
                "allowed-ips",
                "pre-shared-key",
                "reserved",
            ],
        ) {
            return None;
        }
        let server = peer.get("server")?.as_str()?;
        let public_key = peer.get("public-key")?.as_str()?;
        let port = parse_wireguard_port(peer.get("port")?)?;
        if !valid_wireguard_host(server) || !valid_wireguard_key(public_key) || port == 0 {
            return None;
        }
        let allowed = parse_allowed_ip_list(peer.get("allowed-ips")?)?;
        if allowed.is_empty() {
            return None;
        }
        let canonical = serde_json::to_string(&allowed).ok()?;
        if !allowed_ip_sets.insert(canonical) {
            return None;
        }
        if peer.get("pre-shared-key").is_some_and(|value| {
            !value.is_null()
                && value
                    .as_str()
                    .is_none_or(|key| !key.is_empty() && !valid_wireguard_key(key))
        }) {
            return None;
        }
        if peer
            .get("reserved")
            .filter(|value| !value.is_null())
            .is_some_and(|reserved| !valid_wireguard_reserved(reserved))
        {
            return None;
        }
    }
    Some(())
}

fn wireguard_endpoint(v: &Value) -> Option<(String, u16)> {
    if let Some(first) = v
        .get("peers")
        .and_then(Value::as_sequence)
        .filter(|peers| !peers.is_empty())
        .and_then(|peers| peers.first())
    {
        let server = first.get("server")?.as_str()?.to_owned();
        let port = parse_wireguard_port(first.get("port")?)?;
        Some((server, port))
    } else {
        let server = v.get("server")?.as_str()?.to_owned();
        let port = parse_wireguard_port(v.get("port")?)?
        Some((server, port))
    }
}

fn valid_trojan_ss_cipher(value: &str) -> bool {
    const METHODS: &[&str] = &[
        "DUMMY",
        "AEAD_AES_128_GCM",
        "AEAD_AES_192_GCM",
        "AEAD_AES_256_GCM",
        "AEAD_CHACHA20_POLY1305",
        "AEAD_XCHACHA20_POLY1305",
        "AEAD_CHACHA8_POLY1305",
        "AEAD_XCHACHA8_POLY1305",
        "AEAD_AES_128_CCM",
        "AEAD_AES_192_CCM",
        "AEAD_AES_256_CCM",
        "CHACHA20-IETF-POLY1305",
        "XCHACHA20-IETF-POLY1305",
        "CHACHA8-IETF-POLY1305",
        "XCHACHA8-IETF-POLY1305",
        "AES-128-GCM",
        "AES-192-GCM",
        "AES-256-GCM",
        "AES-128-CCM",
        "AES-192-CCM",
        "AES-256-CCM",
        "RC4-MD5",
        "AES-128-CTR",
        "AES-192-CTR",
        "AES-256-CTR",
        "AES-128-CFB",
        "AES-192-CFB",
        "AES-256-CFB",
        "CHACHA20",
        "CHACHA20-IETF",
        "XCHACHA20",
    ];
    let normalized = value.to_ascii_uppercase();
    METHODS.contains(&normalized.as_str())
}

fn valid_trojan_fields(v: &Value) -> Option<()> {
    let Some(options) = v.get("ss-opts") else {
        return Some(());
    };
    if options.is_null() {
        return Some(());
    }
    if !has_only_keys(options, &["enabled", "method", "password"]) {
        return None;
    }

    let enabled = mihomo_weak_bool(options.get("enabled"), false)?;
    for key in ["method", "password"] {
        if options
            .get(key)
            .is_some_and(|value| !value.is_null() && !value.is_string())
        {
            return None;
        }
    }

    if enabled {
        let password = options.get("password").and_then(Value::as_str)?;
        if password.is_empty() {
            return None;
        }
        let method = options
            .get("method")
            .and_then(Value::as_str)
            .filter(|method| !method.is_empty())
            .unwrap_or("AES-128-GCM");
        if !valid_trojan_ss_cipher(method) {
            return None;
        }
    }
    Some(())
}

fn valid_anytls_fields(v: &Value) -> Option<()> {
    if v.get("password")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
    {
        return None;
    }
    valid_ech_opts(v)?;
    valid_reality_opts(v)?;
    valid_client_certificate_pair(v)?;

    if v.get("alpn").is_some_and(|value| {
        !value.is_null()
            && value.as_sequence().is_none_or(|items| {
                items.len() > 32
                    || items.iter().any(|item| {
                        item.as_str().is_none_or(|protocol| {
                            protocol.len() > 255 || protocol.chars().any(char::is_control)
                        })
                    })
            })
    }) || v
        .get("sni")
        .is_some_and(|value| !value.is_null() && !value.is_string())
        || v.get("skip-cert-verify")
            .is_some_and(|value| !value.is_null() && !value.is_bool())
        || v.get("udp")
            .is_some_and(|value| !value.is_null() && !value.is_bool())
        || v.get("disable-reuse")
            .is_some_and(|value| !value.is_null() && !value.is_bool())
        || v.get("client-metadata").is_some_and(|value| {
            !value.is_null()
                && value.as_str().is_none_or(|metadata| {
                    metadata.len() > 1024 || metadata.chars().any(char::is_control)
                })
        })
        || !valid_tls_name(v.get("sni"))
        || !valid_tls_name(v.get("name-cert-verify"))
        || !valid_tls_certificate_fingerprint(v.get("fingerprint"))
        || !valid_client_fingerprint_value(v.get("client-fingerprint"))
    {
        return None;
    }

    for key in ["idle-session-check-interval", "idle-session-timeout"] {
        if let Some(value) = v.get(key).filter(|value| !value.is_null()) {
            let seconds = value
                .as_i64()
                .or_else(|| value.as_u64().and_then(|number| i64::try_from(number).ok()))?;
            seconds.checked_mul(1_000_000_000)?;
        }
    }
    if let Some(value) = v.get("min-idle-session").filter(|value| !value.is_null()) {
        let count = value
            .as_i64()
            .or_else(|| value.as_u64().and_then(|number| i64::try_from(number).ok()))?;
        if count > 4096 {
            return None;
        }
    }

    if let Some(options) = v.get("shadow-tls-opts") {
        valid_shadow_tls_options(options)?;
    }
    if let Some(options) = v.get("restls-opts") {
        valid_restls_options(options)?;
    }
    if let Some(options) = v.get("jls-opts") {
        valid_jls_options(options)?;
    }
    let shadow_tls = shadow_tls_options_active(v.get("shadow-tls-opts"));
    let restls = restls_options_active(v.get("restls-opts"));
    let jls = jls_options_active(v.get("jls-opts"));
    if usize::from(shadow_tls) + usize::from(restls) + usize::from(jls) > 1
        || reality_options_active(v.get("reality-opts"))
    {
        return None;
    }
    Some(())
}

fn valid_tuic_fields(v: &Value) -> Option<()> {
    valid_client_certificate_pair(v)?;
    valid_ech_opts(v)?;

    let token = v
        .get("token")
        .and_then(Value::as_str)
        .filter(|token| !token.is_empty());
    let uuid = v.get("uuid");
    let password = v.get("password");
    if let Some(token) = token {
        if token.trim().is_empty() || uuid.is_some() || password.is_some() {
            return None;
        }
    } else {
        let uuid = uuid?.as_str()?;
        let password = password?.as_str()?;
        if uuid.trim().is_empty() || password.trim().is_empty() {
            return None;
        }
    }

    for key in [
        "ip",
        "udp-relay-mode",
        "congestion-controller",
        "bbr-profile",
        "name-cert-verify",
        "fingerprint",
        "certificate",
        "private-key",
        "sni",
    ] {
        if v.get(key).is_some_and(|value| {
            !value.is_string()
                && !((key == "fingerprint" || key == "certificate" || key == "private-key")
                    && value.is_null())
        }) {
            return None;
        }
    }
    if v.get("alpn").is_some_and(|value| {
        !value
            .as_sequence()
            .is_some_and(|items| items.iter().all(Value::is_string))
    }) {
        return None;
    }
    for key in [
        "disable-sni",
        "reduce-rtt",
        "fast-open",
        "skip-cert-verify",
        "disable-mtu-discovery",
        "udp-over-stream",
    ] {
        if v.get(key).is_some_and(|value| !value.is_bool()) {
            return None;
        }
    }
    // YAML positive integers may be represented as u64 even when they
    // fit Mihomo's signed Go int fields. Accept either representation while
    // rejecting values outside the source int64 range.
    for key in [
        "heartbeat-interval",
        "request-timeout",
        "max-udp-relay-packet-size",
        "max-open-streams",
        "cwnd",
        "recv-window-conn",
        "recv-window",
        "max-datagram-frame-size",
        "udp-over-stream-version",
    ] {
        if v.get(key).is_some_and(|value| {
            value.as_i64().is_none() && value.as_u64().is_none_or(|number| number > i64::MAX as u64)
        }) {
            return None;
        }
    }
    if v.get("udp-over-stream-version")
        .and_then(|value| value.as_i64().or_else(|| value.as_u64().map(|n| n as i64)))
        .is_some_and(|version| !matches!(version, 0..=2))
    {
        return None;
    }
    // These signed Go-int values are passed into QUIC configuration or
    // duration/packet-size calculations. Negative values can wrap when
    // receive windows are converted to uint64 or produce invalid limits.
    // Zero remains meaningful because the constructor applies defaults.
    for key in [
        "request-timeout",
        "max-udp-relay-packet-size",
        "max-open-streams",
        "cwnd",
        "recv-window-conn",
        "recv-window",
        "max-datagram-frame-size",
    ] {
        if v.get(key)
            .and_then(Value::as_i64)
            .is_some_and(|value| value < 0)
        {
            return None;
        }
    }
    if v.get("udp-relay-mode")
        .and_then(Value::as_str)
        .is_some_and(|mode| !matches!(mode, "native" | "quic"))
        || v.get("congestion-controller")
            .and_then(Value::as_str)
            .is_some_and(|controller| !matches!(controller, "cubic" | "new_reno" | "bbr"))
        || v.get("bbr-profile")
            .and_then(Value::as_str)
            .is_some_and(|profile| !matches!(profile, "standard" | "conservative" | "aggressive"))
    {
        return None;
    }
    Some(())
}

fn valid_snell_fields(v: &Value) -> Option<()> {
    let version = match v.get("version") {
        Some(value) => u8::try_from(value.as_u64()?).ok()?,
        None => 1,
    };
    if !(1..=6).contains(&version) {
        return None;
    }
    // Mihomo v1.19.34's SnellOption has no userkey field. It was added
    // after this pinned schema, so do not accept the newer v1.19.35 option.
    if v.get("userkey").is_some()
        || v.get("password").is_some()
        || !v
            .get("psk")
            .and_then(Value::as_str)
            .is_some_and(|psk| !psk.is_empty())
    {
        return None;
    }
    if version == 6 {
        let psk = v.get("psk")?.as_str()?;
        if !(12..=255).contains(&psk.len()) {
            return None;
        }
    }
    if v.get("mode").is_some() {
        let mode = v.get("mode")?.as_str()?;
        if version != 6 || !matches!(mode, "default" | "unshaped" | "unsafe-raw") {
            return None;
        }
    }
    if let Some(udp) = v.get("udp")
        && udp.as_bool()?
        && version < 3
    {
        return None;
    }
    if let Some(reuse) = v.get("reuse")
        && reuse.as_bool()?
        && version < 4
    {
        return None;
    }
    if let Some(options) = v.get("obfs-opts") {
        let object = options.as_mapping()?;
        if object.keys().any(|key| {
            !matches!(
                key.as_str(),
                Some(
                    "mode"
                        | "host"
                        | "password"
                        | "version"
                        | "alpn"
                        | "username"
                        | "version-hint"
                        | "restls-script"
                )
            )
        }) {
            return None;
        }
        let mode = object
            .get(Value::String("mode".into()))
            .and_then(Value::as_str)?;
        if !matches!(mode, "http" | "tls" | "shadow-tls" | "restls" | "jls") {
            return None;
        }
        if version == 6 && matches!(mode, "http" | "tls") {
            return None;
        }
        for key in [
            "host",
            "password",
            "username",
            "version-hint",
            "restls-script",
        ] {
            if object
                .get(Value::String(key.into()))
                .is_some_and(|value| !value.is_string())
            {
                return None;
            }
        }
        let get = |key: &str| object.get(Value::String(key.to_owned()));
        match mode {
            "http" | "tls" => {
                if [
                    "password",
                    "version",
                    "alpn",
                    "username",
                    "version-hint",
                    "restls-script",
                ]
                .into_iter()
                .any(|key| get(key).is_some())
                {
                    return None;
                }
            }
            "shadow-tls" => {
                if !get("password")
                    .and_then(Value::as_str)
                    .is_some_and(|value| !value.is_empty())
                    || get("version").is_some_and(|value| !matches!(value.as_u64(), Some(1..=3)))
                    || ["username", "version-hint", "restls-script"]
                        .into_iter()
                        .any(|key| get(key).is_some())
                {
                    return None;
                }
                if let Some(alpn) = get("alpn")
                    && !alpn.as_sequence().is_some_and(|items| {
                        !items.is_empty()
                            && items.iter().all(|item| {
                                item.as_str()
                                    .is_some_and(|value| matches!(value, "h2" | "http/1.1"))
                            })
                    })
                {
                    return None;
                }
            }
            "restls" => {
                if !get("password")
                    .and_then(Value::as_str)
                    .is_some_and(|value| !value.is_empty())
                    || get("version").is_some()
                    || get("alpn").is_some()
                    || get("username").is_some()
                    || get("version-hint")
                        .is_some_and(|value| !matches!(value.as_str(), Some("tls12" | "tls13")))
                {
                    return None;
                }
            }
            "jls" => {
                if !get("username")
                    .and_then(Value::as_str)
                    .is_some_and(|value| !value.is_empty())
                    || !get("password")
                        .and_then(Value::as_str)
                        .is_some_and(|value| !value.is_empty())
                    || ["version", "alpn", "version-hint", "restls-script"]
                        .into_iter()
                        .any(|key| get(key).is_some())
                {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(())
}

fn valid_mieru_fields(v: &Value) -> Option<()> {
    if v.get("port-range").is_some() {
        let range = v.get("port-range")?.as_str()?;
        let (start, end) = range.split_once('-')?;
        let start = start.parse::<u16>().ok()?;
        let end = end.parse::<u16>().ok()?;
        if start == 0 || end < start {
            return None;
        }
    }
    if v.get("transport")
        .and_then(Value::as_str)
        .is_some_and(|value| !matches!(value, "TCP" | "UDP"))
        || v.get("multiplexing")
            .and_then(Value::as_str)
            .is_some_and(|value| {
                !matches!(
                    value,
                    "MULTIPLEXING_OFF"
                        | "MULTIPLEXING_LOW"
                        | "MULTIPLEXING_MIDDLE"
                        | "MULTIPLEXING_HIGH"
                )
            })
        || v.get("handshake-mode")
            .and_then(Value::as_str)
            .is_some_and(|value| !matches!(value, "HANDSHAKE_STANDARD" | "HANDSHAKE_NO_WAIT"))
    {
        return None;
    }
    for key in [
        "transport",
        "multiplexing",
        "handshake-mode",
        "traffic-pattern",
    ] {
        if v.get(key).is_some_and(|value| !value.is_string()) {
            return None;
        }
    }
    if let Some(pattern) = v.get("traffic-pattern").and_then(Value::as_str)
        && (pattern.len() > 4096 || (!pattern.is_empty() && STANDARD.decode(pattern).is_err()))
    {
        return None;
    }
    Some(())
}

fn valid_ssh_fields(v: &Value) -> Option<()> {
    for key in [
        "username",
        "password",
        "private-key",
        "private-key-passphrase",
    ] {
        if v.get(key).is_some_and(|value| !value.is_string()) {
            return None;
        }
    }
    if v.get("private-key-passphrase").is_some()
        && !v
            .get("private-key")
            .and_then(Value::as_str)
            .is_some_and(|key| !key.is_empty())
    {
        return None;
    }
    let has_password = v
        .get("password")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.trim().is_empty());
    let has_private_key = v
        .get("private-key")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.trim().is_empty());
    if !has_password && !has_private_key {
        return None;
    }
    if v.get("username")
        .and_then(Value::as_str)
        .is_some_and(|value| value.trim().is_empty())
    {
        return None;
    }
    for key in ["host-key", "host-key-algorithms"] {
        if let Some(value) = v.get(key) {
            let items = value.as_sequence()?;
            if items.len() > 64
                || items.iter().any(|item| {
                    item.as_str().is_none_or(|text| {
                        text.trim().is_empty()
                            || text.len() > 8192
                            || text.chars().any(char::is_control)
                    })
                })
            {
                return None;
            }
        }
    }
    Some(())
}

fn valid_masque_fields(v: &Value) -> Option<()> {
    for key in ["private-key", "public-key"] {
        let encoded = v.get(key).and_then(Value::as_str)?;
        if encoded.trim().is_empty() || STANDARD.decode(encoded).is_err() {
            return None;
        }
    }
    if v.get("ip").is_some_and(|value| {
        value
            .as_str()
            .is_none_or(|address| !valid_ip_prefix(address, Some(false)))
    }) || v.get("ipv6").is_some_and(|value| {
        value
            .as_str()
            .is_none_or(|address| !valid_ip_prefix(address, Some(true)))
    }) {
        return None;
    }
    if v.get("network").is_some_and(|value| {
        value
            .as_str()
            .is_none_or(|network| !matches!(network, "quic" | "h2" | "h3-l4proxy"))
    }) || v.get("udp").is_some_and(|value| !value.is_bool())
        || (v.get("network").and_then(Value::as_str) == Some("h3-l4proxy")
            && v.get("udp").and_then(Value::as_bool) == Some(true))
    {
        return None;
    }
    if v.get("mtu").is_some_and(|value| {
        value
            .as_u64()
            .is_none_or(|mtu| !(576..=9000).contains(&mtu))
    }) || v.get("handshake-timeout").is_some_and(|value| {
        value
            .as_u64()
            .is_none_or(|seconds| seconds > u32::MAX as u64)
    }) {
        return None;
    }
    if v.get("congestion-controller")
        .is_some_and(|value| value.as_str().is_none_or(|controller| controller != "bbr"))
        || v.get("bbr-profile").is_some_and(|value| {
            value.as_str().is_none_or(|profile| {
                !matches!(profile, "standard" | "conservative" | "aggressive")
            })
        })
    {
        return None;
    }
    if let Some(stack) = v.get("ip-stack")
        && (!has_only_keys(stack, &["mode", "congestion-controller"])
            || stack.as_mapping().is_none()
            || stack.get("mode").is_some_and(|value| {
                value
                    .as_str()
                    .is_none_or(|mode| !matches!(mode, "auto" | "gvisor" | "mips"))
            })
            || stack.get("congestion-controller").is_some_and(|value| {
                value.as_str().is_none_or(|controller| {
                    !matches!(controller, "cubic" | "reno" | "bbr" | "bbr3")
                })
            }))
    {
        return None;
    }
    Some(())
}

fn valid_sudoku_table(value: &str) -> bool {
    value.len() == 8
        && value.chars().filter(|ch| *ch == 'x').count() == 2
        && value.chars().filter(|ch| *ch == 'p').count() == 2
        && value.chars().filter(|ch| *ch == 'v').count() == 4
        && value.chars().all(|ch| matches!(ch, 'x' | 'p' | 'v'))
}

fn valid_sudoku_fields(v: &Value) -> Option<()> {
    if v.get("key")
        .and_then(Value::as_str)
        .is_none_or(|key| key.trim().is_empty())
        || v.get("aead-method").is_some_and(|value| {
            value.as_str().is_none_or(|method| {
                !matches!(method, "chacha20-poly1305" | "aes-128-gcm" | "none")
            })
        })
        || v.get("table-type").is_some_and(|value| {
            value.as_str().is_none_or(|kind| {
                !matches!(
                    kind,
                    "prefer_ascii"
                        | "prefer_entropy"
                        | "up_ascii_down_entropy"
                        | "up_entropy_down_ascii"
                )
            })
        })
        || v.get("multiplex").is_some_and(|value| {
            value
                .as_str()
                .is_none_or(|mode| !matches!(mode, "off" | "auto" | "on"))
        })
        || v.get("enable-pure-downlink")
            .is_some_and(|value| !value.is_bool())
    {
        return None;
    }
    for key in ["padding-min", "padding-max"] {
        if v.get(key)
            .is_some_and(|value| value.as_u64().is_none_or(|number| number > 100))
        {
            return None;
        }
    }
    if v.get("padding-min")
        .and_then(Value::as_u64)
        .zip(v.get("padding-max").and_then(Value::as_u64))
        .is_some_and(|(minimum, maximum)| minimum > maximum)
    {
        return None;
    }
    if v.get("custom-table").is_some_and(|value| {
        value
            .as_str()
            .is_none_or(|table| !valid_sudoku_table(table))
    }) || v.get("custom-tables").is_some_and(|value| {
        value.as_sequence().is_none_or(|tables| {
            tables.len() > 64
                || tables
                    .iter()
                    .any(|item| item.as_str().is_none_or(|table| !valid_sudoku_table(table)))
        })
    }) {
        return None;
    }
    if let Some(httpmask) = v.get("httpmask")
        && (!has_only_keys(
            httpmask,
            &["disable", "mode", "tls", "host", "path-root", "multiplex"],
        ) || httpmask.as_mapping().is_none()
            || httpmask
                .get("disable")
                .is_some_and(|value| !value.is_bool())
            || httpmask.get("tls").is_some_and(|value| !value.is_bool())
            || httpmask.get("mode").is_some_and(|value| {
                value.as_str().is_none_or(|mode| {
                    !matches!(mode, "legacy" | "stream" | "poll" | "auto" | "ws")
                })
            })
            || httpmask.get("multiplex").is_some_and(|value| {
                value
                    .as_str()
                    .is_none_or(|mode| !matches!(mode, "off" | "auto" | "on"))
            })
            || ["host", "path-root"].into_iter().any(|key| {
                httpmask.get(key).is_some_and(|value| {
                    value
                        .as_str()
                        .is_none_or(|text| text.chars().any(char::is_control))
                })
            }))
    {
        return None;
    }
    Some(())
}

fn valid_shadowquic_fields(v: &Value) -> Option<()> {
    for key in ["username", "password"] {
        if v.get(key)
            .and_then(Value::as_str)
            .is_none_or(|value| value.trim().is_empty())
        {
            return None;
        }
    }
    if v.get("quic-versions").is_some_and(|value| {
        value.as_sequence().is_none_or(|versions| {
            versions.is_empty()
                || versions.iter().any(|version| {
                    version
                        .as_str()
                        .is_none_or(|version| !matches!(version, "v1" | "v2"))
                })
        })
    }) {
        return None;
    }
    for key in ["udp-over-stream", "zero-rtt", "disable-mtu-discovery"] {
        if v.get(key).is_some_and(|value| !value.is_bool()) {
            return None;
        }
    }
    if v.get("congestion-controller").is_some_and(|value| {
        value
            .as_str()
            .is_none_or(|controller| !matches!(controller, "cubic" | "new_reno" | "bbr"))
    }) || v.get("bbr-profile").is_some_and(|value| {
        value
            .as_str()
            .is_none_or(|profile| !matches!(profile, "standard" | "conservative" | "aggressive"))
    }) {
        return None;
    }
    for key in ["up", "down"] {
        if v.get(key).is_some_and(|value| {
            value.as_str().is_none_or(|text| {
                text.trim().is_empty() || text.len() > 64 || text.chars().any(char::is_control)
            })
        }) {
            return None;
        }
    }
    for key in [
        "keep-alive-interval",
        "cwnd",
        "max-datagram-frame-size",
        "max-open-streams",
        "recv-window-conn",
        "recv-window",
    ] {
        if v.get(key).is_some_and(|value| {
            value.as_u64().is_none_or(|number| {
                number > u32::MAX as u64
                    || (number == 0 && key != "recv-window-conn" && key != "recv-window")
            })
        }) {
            return None;
        }
    }
    Some(())
}

fn valid_trusttunnel_fields(v: &Value) -> Option<()> {
    if v.get("quic").is_some_and(|value| !value.is_bool())
        || v.get("congestion-controller").is_some_and(|value| {
            value
                .as_str()
                .is_none_or(|controller| !matches!(controller, "cubic" | "new_reno" | "bbr"))
        })
        || v.get("bbr-profile").is_some_and(|value| {
            value.as_str().is_none_or(|profile| {
                !matches!(profile, "standard" | "conservative" | "aggressive")
            })
        })
    {
        return None;
    }
    for key in ["max-connections", "min-streams", "max-streams"] {
        if v.get(key)
            .is_some_and(|value| value.as_u64().is_none_or(|number| number > u32::MAX as u64))
        {
            return None;
        }
    }
    for key in ["max-connections", "min-streams"] {
        if v.get(key).is_some_and(|value| value.as_u64() == Some(0)) {
            return None;
        }
    }
    if v.get("max-streams").is_some()
        && (v.get("max-connections").is_some() || v.get("min-streams").is_some())
    {
        return None;
    }
    Some(())
}

fn valid_openvpn_fields(v: &Value) -> Option<()> {
    for key in [
        "ca",
        "cert",
        "key",
        "tls-auth",
        "tls-crypt",
        "tls-crypt-v2",
        "username",
        "password",
    ] {
        if v.get(key).is_some_and(|value| !value.is_string()) {
            return None;
        }
    }
    let has_username = v
        .get("username")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.is_empty());
    let has_password = v
        .get("password")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.is_empty());
    let has_cert = v
        .get("cert")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.trim().is_empty());
    let has_key = v
        .get("key")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.trim().is_empty());
    if has_username != has_password || has_cert != has_key || (has_username && has_cert) {
        return None;
    }
    if !has_username && !has_cert {
        return None;
    }
    if v.get("proto").is_some_and(|value| !value.is_string())
        || v.get("proto")
            .and_then(Value::as_str)
            .is_some_and(|proto| !matches!(proto, "udp" | "tcp"))
    {
        return None;
    }
    let tls_key_count = ["tls-auth", "tls-crypt", "tls-crypt-v2"]
        .into_iter()
        .filter(|key| {
            v.get(*key)
                .and_then(Value::as_str)
                .is_some_and(|value| !value.trim().is_empty())
        })
        .count();
    if tls_key_count > 1 {
        return None;
    }
    if let Some(direction) = v.get("key-direction")
        && (!matches!(direction.as_str(), Some("0" | "1")) || v.get("tls-auth").is_none())
    {
        return None;
    }
    for key in ["ping", "ping-restart", "tran-window", "handshake-timeout"] {
        if v.get(key)
            .is_some_and(|value| value.as_u64().is_none_or(|number| number == 0))
        {
            return None;
        }
    }
    if v.get("udp").is_some_and(|value| !value.is_bool())
        || v.get("cipher").is_some_and(|value| !value.is_string())
        || v.get("auth").is_some_and(|value| !value.is_string())
        || v.get("data-ciphers").is_some_and(|value| {
            !(value.is_string()
                || value
                    .as_sequence()
                    .is_some_and(|items| items.iter().all(Value::is_string)))
        })
    {
        return None;
    }
    Some(())
}

fn valid_xhttp_headers(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        value.is_null()
            || value.as_mapping().is_some_and(|headers| {
                headers.iter().all(|(key, value)| {
                    let Some(name) = key.as_str() else {
                        return false;
                    };
                    if name.is_empty() || name.chars().any(char::is_control) {
                        return false;
                    }
                    value.is_null()
                        || value.as_str().is_some_and(|text| {
                            !text.chars().any(|character| {
                                character == '\r' || character == '\n' || character == '\0'
                            }) && (!name.eq_ignore_ascii_case("host")
                                || text.is_empty()
                                || valid_http_host_header(text))
                        })
                })
            })
    })
}

fn valid_xhttp_range(value: &str, require_positive: bool) -> bool {
    if value.trim().is_empty() {
        return true;
    }
    let parts = value.split('-').collect::<Vec<_>>();
    let (minimum, maximum) = match parts.as_slice() {
        [single] => {
            let Ok(number) = single.trim().parse::<i64>() else {
                return false;
            };
            (number, number)
        }
        [minimum, maximum] => {
            let (Ok(minimum), Ok(maximum)) =
                (minimum.trim().parse::<i64>(), maximum.trim().parse::<i64>())
            else {
                return false;
            };
            (minimum, maximum)
        }
        _ => return false,
    };
    minimum >= 0 && maximum >= minimum && (!require_positive || maximum > 0)
}

fn valid_xhttp_range_start_positive(value: &str) -> bool {
    valid_xhttp_range(value, true)
        && value
            .trim()
            .split('-')
            .next()
            .and_then(|minimum| minimum.trim().parse::<i64>().ok())
            .is_some_and(|minimum| minimum > 0)
}

fn xhttp_range_max(value: Option<&Value>) -> Option<i64> {
    let Some(value) = value.and_then(Value::as_str) else {
        return Some(0);
    };
    if value.trim().is_empty() {
        return Some(0);
    }
    let parts = value.split('-').collect::<Vec<_>>();
    match parts.as_slice() {
        [single] => single.trim().parse::<i64>().ok(),
        [_, maximum] => maximum.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn valid_xhttp_session_id_space(value: &Value) -> Option<()> {
    let table = value
        .get("session-table")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if table.is_empty() {
        return Some(());
    }
    let Some(length) = value.get("session-length").and_then(Value::as_str) else {
        return Some(());
    };
    if !valid_xhttp_range_start_positive(length) {
        return None;
    }
    if table == "uuid" {
        return Some(());
    }
    let minimum = length
        .trim()
        .split('-')
        .next()?
        .trim()
        .parse::<u32>()
        .ok()?;
    let alphabet_size = match table {
        "ALPHABET" | "alphabet" => 26_u128,
        "Alphabet" => 52,
        "BASE36" | "base36" => 36,
        "Base62" => 62,
        "HEX" | "hex" => 16,
        "number" => 10,
        _ => return None,
    };
    let mut combinations = 1_u128;
    for _ in 0..minimum.min(128) {
        combinations = combinations.saturating_mul(alphabet_size);
        if combinations > 2_147_483_647 {
            break;
        }
    }
    (combinations > 2_147_483_647).then_some(())
}

fn valid_xhttp_reuse_settings(value: &Value) -> Option<()> {
    if value.is_null() {
        return Some(());
    }
    if !has_only_keys(
        value,
        &[
            "max-concurrency",
            "max-connections",
            "c-max-reuse-times",
            "h-max-request-times",
            "h-max-reusable-secs",
            "h-keep-alive-period",
        ],
    ) {
        return None;
    }
    for key in [
        "max-concurrency",
        "max-connections",
        "c-max-reuse-times",
        "h-max-request-times",
        "h-max-reusable-secs",
    ] {
        if value.get(key).is_some_and(|item| {
            !item.is_null()
                && item
                    .as_str()
                    .is_none_or(|range| !valid_xhttp_range(range, false))
        }) {
            return None;
        }
    }
    if value
        .get("h-keep-alive-period")
        .is_some_and(|item| !item.is_null() && item.as_i64().is_none())
        || (xhttp_range_max(value.get("max-concurrency"))? > 0
            && xhttp_range_max(value.get("max-connections"))? > 0)
    {
        return None;
    }
    Some(())
}

fn effective_tls_value<'a>(
    override_value: Option<&'a Value>,
    parent_value: Option<&'a Value>,
) -> Option<Option<&'a Value>> {
    Some(
        override_value
            .filter(|value| !value.is_null())
            .or_else(|| parent_value.filter(|value| !value.is_null())),
    )
}

fn effective_tls_string<'a>(
    override_value: Option<&'a Value>,
    parent_value: Option<&'a Value>,
) -> Option<Option<&'a str>> {
    match effective_tls_value(override_value, parent_value)? {
        Some(Value::String(value)) => Some(Some(value)),
        None => Some(None),
        _ => None,
    }
}

fn valid_xhttp_download_settings(
    value: &Value,
    parent: &Value,
    parent_tls_enabled: bool,
) -> Option<()> {
    if value.is_null() {
        return Some(());
    }
    if !has_only_keys(
        value,
        &[
            "path",
            "host",
            "headers",
            "reuse-settings",
            "server",
            "port",
            "tls",
            "alpn",
            "ech-opts",
            "shadow-tls-opts",
            "restls-opts",
            "jls-opts",
            "reality-opts",
            "skip-cert-verify",
            "name-cert-verify",
            "fingerprint",
            "certificate",
            "private-key",
            "servername",
            "client-fingerprint",
        ],
    ) {
        return None;
    }
    for key in [
        "path",
        "host",
        "server",
        "name-cert-verify",
        "fingerprint",
        "certificate",
        "private-key",
        "servername",
    ] {
        if value
            .get(key)
            .is_some_and(|item| !item.is_null() && !item.is_string())
        {
            return None;
        }
    }
    if value.get("client-fingerprint").is_some_and(|item| {
        !item.is_null()
            && !item.is_string()
            && item.as_u64() != Some(360)
            && item.as_f64() != Some(360.0)
    }) {
        return None;
    }

    let download_tls_enabled = match value.get("tls") {
        Some(Value::Bool(enabled)) => *enabled,
        Some(Value::Null) | None => parent_tls_enabled,
        _ => return None,
    };
    let effective_fingerprint =
        effective_tls_value(value.get("fingerprint"), parent.get("fingerprint"))?;
    let effective_client_fingerprint = effective_tls_value(
        value.get("client-fingerprint"),
        parent.get("client-fingerprint"),
    )?;
    let effective_certificate =
        effective_tls_string(value.get("certificate"), parent.get("certificate"))?;
    let effective_private_key =
        effective_tls_string(value.get("private-key"), parent.get("private-key"))?;
    let effective_shadow_tls = value
        .get("shadow-tls-opts")
        .filter(|item| !item.is_null())
        .or_else(|| parent.get("shadow-tls-opts").filter(|item| !item.is_null()));
    let effective_restls = value
        .get("restls-opts")
        .filter(|item| !item.is_null())
        .or_else(|| parent.get("restls-opts").filter(|item| !item.is_null()));
    let effective_jls = value
        .get("jls-opts")
        .filter(|item| !item.is_null())
        .or_else(|| parent.get("jls-opts").filter(|item| !item.is_null()));
    let effective_reality = value
        .get("reality-opts")
        .filter(|item| !item.is_null())
        .or_else(|| parent.get("reality-opts").filter(|item| !item.is_null()));
    let download_security_mode_count = usize::from(shadow_tls_options_active(effective_shadow_tls))
        + usize::from(restls_options_active(effective_restls))
        + usize::from(jls_options_active(effective_jls))
        + usize::from(reality_options_active(effective_reality));

    if download_security_mode_count > 1
        || (download_security_mode_count > 0 && !download_tls_enabled)
    {
        return None;
    }

    if download_tls_enabled
        && (!valid_tls_certificate_fingerprint(effective_fingerprint)
            || !valid_client_fingerprint_value(effective_client_fingerprint)
            || effective_certificate.is_some_and(|certificate| !certificate.is_empty())
                != effective_private_key.is_some_and(|private_key| !private_key.is_empty()))
    {
        return None;
    }

    if value
        .get("port")
        .filter(|item| !item.is_null())
        .is_some_and(|item| {
            item.as_i64()
                .is_none_or(|port| !(1..=u16::MAX as i64).contains(&port))
        })
        || value
            .get("skip-cert-verify")
            .is_some_and(|item| !item.is_null() && !item.is_bool())
        || value.get("alpn").is_some_and(|item| {
            !item.is_null()
                && !item
                    .as_sequence()
                    .is_some_and(|values| values.iter().all(Value::is_string))
        })
        || !valid_xhttp_headers(value.get("headers"))
    {
        return None;
    }
    valid_ech_opts(value)?;
    valid_reality_opts(value)?;
    if let Some(reuse) = value.get("reuse-settings").filter(|item| !item.is_null()) {
        valid_xhttp_reuse_settings(reuse)?;
    }
    if let Some(shadow_tls) = value.get("shadow-tls-opts").filter(|item| !item.is_null()) {
        valid_shadow_tls_options(shadow_tls)?;
    }
    if let Some(restls) = value.get("restls-opts").filter(|item| !item.is_null()) {
        valid_restls_options(restls)?;
    }
    if let Some(jls) = value.get("jls-opts").filter(|item| !item.is_null()) {
        valid_jls_options(jls)?;
    }
    for key in ["ech-opts", "reality-opts"] {
        if value
            .get(key)
            .is_some_and(|item| !item.is_null() && !item.is_mapping())
        {
            return None;
        }
    }
    Some(())
}

fn valid_xhttp_options(value: &Value, parent: &Value, parent_tls_enabled: bool) -> Option<()> {
    if value.is_null() {
        return Some(());
    }
    if !has_only_keys(
        value,
        &[
            "host",
            "path",
            "mode",
            "extra",
            "max-receive-buffer-per-stream",
            "headers",
            "no-grpc-header",
            "x-padding-bytes",
            "x-padding-obfs-mode",
            "x-padding-key",
            "x-padding-header",
            "x-padding-placement",
            "x-padding-method",
            "uplink-http-method",
            "session-placement",
            "session-key",
            "session-table",
            "session-length",
            "seq-placement",
            "seq-key",
            "uplink-data-placement",
            "uplink-data-key",
            "uplink-chunk-size",
            "sc-max-each-post-bytes",
            "sc-min-posts-interval-ms",
            "reuse-settings",
            "download-settings",
        ],
    ) {
        return None;
    }
    for key in [
        "host",
        "path",
        "mode",
        "x-padding-bytes",
        "x-padding-key",
        "x-padding-header",
        "x-padding-placement",
        "x-padding-method",
        "uplink-http-method",
        "session-placement",
        "session-key",
        "session-table",
        "session-length",
        "seq-placement",
        "seq-key",
        "uplink-data-placement",
        "uplink-data-key",
        "uplink-chunk-size",
        "sc-max-each-post-bytes",
        "sc-min-posts-interval-ms",
    ] {
        if value
            .get(key)
            .is_some_and(|item| !item.is_null() && !item.is_string())
        {
            return None;
        }
    }
    for (key, positive) in [
        ("x-padding-bytes", false),
        ("uplink-chunk-size", false),
        ("sc-max-each-post-bytes", true),
        ("sc-min-posts-interval-ms", true),
    ] {
        if value.get(key).is_some_and(|item| {
            !item.is_null()
                && item
                    .as_str()
                    .is_none_or(|range| !valid_xhttp_range(range, positive))
        }) {
            return None;
        }
    }
    valid_xhttp_session_id_space(value)?;
    if value
        .get("max-receive-buffer-per-stream")
        .is_some_and(|item| {
            !item.is_null() && item.as_u64().is_none_or(|number| number > i32::MAX as u64)
        })
        || value
            .get("no-grpc-header")
            .is_some_and(|item| !item.is_null() && !item.is_bool())
        || value
            .get("x-padding-obfs-mode")
            .is_some_and(|item| !item.is_null() && !item.is_bool())
        || !valid_xhttp_headers(value.get("headers"))
    {
        return None;
    }
    if value
        .get("mode")
        .and_then(Value::as_str)
        .is_some_and(|mode| !matches!(mode, "auto" | "stream-one" | "stream-up" | "packet-up"))
        || value
            .get("x-padding-placement")
            .and_then(Value::as_str)
            .is_some_and(|placement| {
                !matches!(placement, "queryInHeader" | "cookie" | "header" | "query")
            })
        || value
            .get("x-padding-method")
            .and_then(Value::as_str)
            .is_some_and(|method| !matches!(method, "repeat-x" | "tokenish"))
        || value
            .get("session-table")
            .and_then(Value::as_str)
            .is_some_and(|table| {
                !matches!(
                    table,
                    "" | "uuid"
                        | "ALPHABET"
                        | "Alphabet"
                        | "BASE36"
                        | "Base62"
                        | "HEX"
                        | "alphabet"
                        | "base36"
                        | "hex"
                        | "number"
                )
            })
        || value
            .get("session-placement")
            .and_then(Value::as_str)
            .is_some_and(|placement| !matches!(placement, "path" | "query" | "cookie" | "header"))
        || value
            .get("seq-placement")
            .and_then(Value::as_str)
            .is_some_and(|placement| !matches!(placement, "path" | "query" | "cookie" | "header"))
        || value
            .get("uplink-data-placement")
            .and_then(Value::as_str)
            .is_some_and(|placement| !matches!(placement, "body" | "cookie" | "header"))
    {
        return None;
    }
    let padding_obfuscation =
        value.get("x-padding-obfs-mode").and_then(Value::as_bool) == Some(true);
    if value
        .get("x-padding-placement")
        .is_some_and(|item| !item.is_null())
        && !padding_obfuscation
    {
        return None;
    }
    if value
        .get("x-padding-header")
        .is_some_and(|item| !item.is_null())
        && !matches!(
            value.get("x-padding-placement").and_then(Value::as_str),
            Some("header" | "queryInHeader")
        )
    {
        return None;
    }
    if let Some(reuse) = value.get("reuse-settings") {
        valid_xhttp_reuse_settings(reuse)?;
    }
    if let Some(download) = value.get("download-settings") {
        valid_xhttp_download_settings(download, parent, parent_tls_enabled)?;
    }
    Some(())
}

fn valid_mihomo_shadowsocksr_fields(value: &Value) -> Option<()> {
    // Mihomo v1.19.34 rewrites the exact spelling "none" to "dummy",
    // then requires either DUMMY or one of the registered stream ciphers.
    const STREAM_CIPHERS: &[&str] = &[
        "RC4-MD5",
        "AES-128-CTR",
        "AES-192-CTR",
        "AES-256-CTR",
        "AES-128-CFB",
        "AES-192-CFB",
        "AES-256-CFB",
        "CHACHA20",
        "CHACHA20-IETF",
        "XCHACHA20",
    ];
    let cipher = value.get("cipher")?.as_str()?;
    if cipher != "none"
        && !cipher.eq_ignore_ascii_case("dummy")
        && !STREAM_CIPHERS
            .iter()
            .any(|name| cipher.eq_ignore_ascii_case(name))
    {
        return None;
    }

    // These are exact, case-sensitive constructor registry keys.
    const PROTOCOLS: &[&str] = &[
        "origin",
        "auth_sha1_v4",
        "auth_aes128_md5",
        "auth_aes128_sha1",
        "auth_chain_a",
        "auth_chain_b",
    ];
    const OBFS: &[&str] = &[
        "plain",
        "http_simple",
        "http_post",
        "random_head",
        "tls1.2_ticket_auth",
        "tls1.2_ticket_fastauth",
    ];
    if !PROTOCOLS.contains(&value.get("protocol")?.as_str()?)
        || !OBFS.contains(&value.get("obfs")?.as_str()?)
    {
        return None;
    }

    // Empty and null password/parameter values decode to Go string zero values.
    // Protocol-specific parameter grammars are deliberately not reimplemented:
    // constructors preserve/fallback on malformed auth user-id prefixes.
    for key in ["password", "protocol-param", "obfs-param"] {
        if value
            .get(key)
            .is_some_and(|item| !item.is_null() && !item.is_string())
        {
            return None;
        }
    }
    if value
        .get("udp")
        .is_some_and(|item| !item.is_null() && mihomo_weak_bool(Some(item), false).is_none())
    {
        return None;
    }
    Some(())
}

fn valid_mihomo_socks_fields(value: &Value) -> Option<()> {
    for key in [
        "username",
        "password",
        "name-cert-verify",
        "fingerprint",
        "certificate",
        "private-key",
    ] {
        if value
            .get(key)
            .is_some_and(|item| !item.is_null() && !item.is_string())
        {
            return None;
        }
    }
    for key in ["tls", "udp", "skip-cert-verify"] {
        mihomo_weak_bool(value.get(key), false)?;
    }

    let tls = mihomo_weak_bool(value.get("tls"), false)?;
    if tls {
        if !valid_tls_name(value.get("name-cert-verify"))
            || !valid_tls_certificate_fingerprint(value.get("fingerprint"))
        {
            return None;
        }
        let certificate = value
            .get("certificate")
            .and_then(Value::as_str)
            .is_some_and(|item| !item.is_empty());
        let private_key = value
            .get("private-key")
            .and_then(Value::as_str)
            .is_some_and(|item| !item.is_empty());
        if certificate != private_key {
            return None;
        }
    }
    Some(())
}

fn valid_mihomo_http_fields(value: &Value) -> Option<()> {
    for key in [
        "username",
        "password",
        "sni",
        "name-cert-verify",
        "fingerprint",
        "certificate",
        "private-key",
    ] {
        if value
            .get(key)
            .is_some_and(|item| !item.is_null() && !item.is_string())
        {
            return None;
        }
    }
    for key in ["tls", "skip-cert-verify"] {
        mihomo_weak_bool(value.get(key), false)?;
    }
    let tls = mihomo_weak_bool(value.get("tls"), false)?;
    if tls {
        if !valid_tls_name(value.get("sni"))
            || !valid_tls_name(value.get("name-cert-verify"))
            || !valid_tls_certificate_fingerprint(value.get("fingerprint"))
        {
            return None;
        }
        let certificate = value
            .get("certificate")
            .and_then(Value::as_str)
            .is_some_and(|item| !item.is_empty());
        let private_key = value
            .get("private-key")
            .and_then(Value::as_str)
            .is_some_and(|item| !item.is_empty());
        if certificate != private_key {
            return None;
        }
    }

    if let Some(headers) = value.get("headers").filter(|item| !item.is_null()) {
        let headers = headers.as_mapping()?;
        if headers.len() > 128 {
            return None;
        }
        let mut total_bytes = 0usize;
        for (name, header_value) in headers {
            let name = name.as_str()?;
            let header_value = header_value.as_str()?;
            if !valid_http_token(name)
                || header_value.len() > 8192
                || !valid_http_header_value(header_value)
                || (name.eq_ignore_ascii_case("host")
                    && !header_value.is_empty()
                    && !valid_http_host_header(header_value))
            {
                return None;
            }
            total_bytes = total_bytes.checked_add(name.len() + header_value.len())?;
            if total_bytes > 32_768 {
                return None;
            }
        }
    }
    Some(())
}

fn valid_mihomo_shadowsocks_fields(value: &Value) -> Option<()> {
    // Mihomo v1.19.34 delegates cipher lookup to sing-shadowsocks2 v0.2.8.
    // Its method registry is case-sensitive and includes classic AEAD,
    // stream, and Shadowsocks 2022 methods.
    const CIPHERS: &[&str] = &[
        "aes-128-gcm",
        "aes-192-gcm",
        "aes-256-gcm",
        "chacha20-ietf-poly1305",
        "xchacha20-ietf-poly1305",
        "chacha8-ietf-poly1305",
        "xchacha8-ietf-poly1305",
        "rabbit128-poly1305",
        "aes-128-ccm",
        "aes-192-ccm",
        "aes-256-ccm",
        "aes-128-gcm-siv",
        "aes-256-gcm-siv",
        "aegis-128l",
        "aegis-256",
        "aez-384",
        "deoxys-ii-256-128",
        "lea-128-gcm",
        "lea-192-gcm",
        "lea-256-gcm",
        "ascon128",
        "ascon128a",
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305",
        "2022-blake3-chacha8-poly1305",
        "2022-blake3-aes-128-ccm",
        "2022-blake3-aes-256-ccm",
        "aes-128-ctr",
        "aes-192-ctr",
        "aes-256-ctr",
        "aes-128-cfb",
        "aes-192-cfb",
        "aes-256-cfb",
        "rc4-md5",
        "chacha20-ietf",
        "xchacha20",
        "chacha20",
        "none",
    ];
    let cipher = value.get("cipher")?.as_str()?;
    let password = match value.get("password") {
        None | Some(Value::Null) => "",
        Some(Value::String(password)) => password.as_str(),
        _ => return None,
    };
    // sing-shadowsocks2's registered "none" method is a no-encryption
    // passthrough and does not require or inspect a password.
    if !CIPHERS.contains(&cipher) || (cipher != "none" && password.is_empty()) {
        return None;
    }
    for key in ["udp", "udp-over-tcp"] {
        if value
            .get(key)
            .is_some_and(|item| !item.is_null() && mihomo_weak_bool(Some(item), false).is_none())
        {
            return None;
        }
    }
    if value.get("udp-over-tcp-version").is_some_and(|item| {
        !item.is_null()
            && mihomo_weak_int(Some(item)).is_none_or(|version| !matches!(version, 0 | 1 | 2))
    }) {
        return None;
    }
    Some(())
}

pub(super) fn parse_proxy(v: &Value) -> Option<ProxyNode> {
    if v.get("network")
        .and_then(Value::as_str)
        .is_some_and(|network| network.eq_ignore_ascii_case("xdrive"))
    {
        return None;
    }
    let p = match v.get("type")?.as_str()? {
        "vless" => Protocol::Vless,
        "vmess" => Protocol::Vmess,
        "trojan" => Protocol::Trojan,
        "ss" => Protocol::Shadowsocks,
        "ssr" => Protocol::ShadowsocksR,
        "wireguard" => Protocol::WireGuard,
        "snell" => Protocol::Snell,
        "ssh" => Protocol::Ssh,
        "mieru" => Protocol::Mieru,
        "trusttunnel" => Protocol::TrustTunnel,
        "masque" => Protocol::Masque,
        "shadowquic" => Protocol::ShadowQuic,
        "sudoku" => Protocol::Sudoku,
        "openvpn" => Protocol::OpenVpn,
        "hysteria2" => Protocol::Hysteria2,
        "hysteria" => Protocol::Hysteria,
        "tuic" => Protocol::Tuic,
        "anytls" => Protocol::AnyTls,
        "socks5" => Protocol::Socks,
        "http" => Protocol::Http,
        _ => return None,
    };
    if v.get("name")
        .is_some_and(|value| !value.is_null() && !value.is_string())
    {
        return None;
    }
    if matches!(p, Protocol::Vless | Protocol::Vmess) {
        valid_vless_vmess_fields(v, p)?;
    }
    if p == Protocol::WireGuard {
        valid_wireguard_fields(v)?;
    }
    if p == Protocol::AnyTls {
        valid_anytls_fields(v)?;
    }
    if p == Protocol::Trojan {
        valid_trojan_fields(v)?;
    }
    if p == Protocol::Shadowsocks {
        valid_mihomo_shadowsocks_fields(v)?;
    }
    if p == Protocol::ShadowsocksR {
        valid_mihomo_shadowsocksr_fields(v)?;
    }
    if p == Protocol::Socks {
        valid_mihomo_socks_fields(v)?;
    }
    if p == Protocol::Http {
        valid_mihomo_http_fields(v)?;
    }
    let (server, port): (String, u16) = if p == Protocol::WireGuard {
        wireguard_endpoint(v)?
    } else {
        let server = v.get("server")?.as_str()?.to_owned();
        let port = if let Some(value) = v.get("port") {
            parse_port(value)?
        } else if p == Protocol::OpenVpn {
            1194
        } else if p == Protocol::Mieru {
            let range = v.get("port-range")?.as_str()?;
            let (start, end) = range.split_once("-")?;
            let start: u16 = start.parse().ok()?;
            let end: u16 = end.parse().ok()?;
            if start == 0 || end < start {
                return None;
            }
            start
        } else {
            return None;
        };
        (server, port)
    };
    if p == Protocol::Mieru && v.get("port").is_some() && v.get("port-range").is_some() {
        return None;
    }
    if server.trim().is_empty() || port == 0 {
        return None;
    }
    if matches!(p, Protocol::WireGuard | Protocol::Masque)
        && !["ip", "ipv6"].into_iter().any(|key| {
            v.get(key)
                .and_then(Value::as_str)
                .is_some_and(|address| !address.trim().is_empty())
        })
    {
        return None;
    }
    if p == Protocol::Mieru
        && !v
            .get("transport")
            .and_then(Value::as_str)
            .is_some_and(|transport| !transport.trim().is_empty())
    {
        return None;
    }
    if p == Protocol::Hysteria {
        valid_hysteria_fields(v)?;
    }
    if p == Protocol::Hysteria2 {
        valid_hysteria2_fields(v)?;
    }
    match p {
        Protocol::Tuic => valid_tuic_fields(v)?,
        Protocol::Snell => valid_snell_fields(v)?,
        Protocol::Mieru => valid_mieru_fields(v)?,
        Protocol::Ssh => valid_ssh_fields(v)?,
        Protocol::OpenVpn => valid_openvpn_fields(v)?,
        Protocol::TrustTunnel => valid_trusttunnel_fields(v)?,
        Protocol::ShadowQuic => valid_shadowquic_fields(v)?,
        Protocol::Sudoku => valid_sudoku_fields(v)?,
        Protocol::Masque => valid_masque_fields(v)?,
        _ => {}
    }
    if p == Protocol::OpenVpn
        && !v
            .get("ca")
            .and_then(Value::as_str)
            .is_some_and(|certificate| !certificate.trim().is_empty())
    {
        return None;
    }
    let name = v.get("name").and_then(Value::as_str).map(str::to_owned);
    let identity = match p {
        Protocol::Shadowsocks => v.get("cipher"),
        Protocol::Vless | Protocol::Vmess | Protocol::Juicity => v.get("uuid"),
        Protocol::Tuic => v
            .get("token")
            .filter(|value| value.as_str().is_some_and(|token| !token.is_empty()))
            .or_else(|| v.get("uuid")),
        Protocol::ShadowsocksR => v.get("cipher"),
        Protocol::WireGuard => v
            .get("peers")
            .and_then(Value::as_sequence)
            .and_then(|peers| peers.first())
            .and_then(|peer| peer.get("public-key"))
            .or_else(|| v.get("public-key")),
        Protocol::Snell => None,
        Protocol::Ssh | Protocol::Mieru | Protocol::TrustTunnel => v.get("username"),
        Protocol::Masque => v.get("public-key"),
        Protocol::ShadowQuic => v.get("username"),
        Protocol::Sudoku => v.get("key"),
        Protocol::OpenVpn => v.get("username"),
        Protocol::Socks | Protocol::Http | Protocol::Naive => v.get("username"),
        _ => None,
    }
    .and_then(Value::as_str);
    let secret = match p {
        Protocol::Hysteria => v
            .get("auth")
            .and_then(Value::as_str)
            .filter(|auth| !auth.is_empty())
            .and_then(|_| v.get("auth"))
            .or_else(|| v.get("auth-str")),
        Protocol::ShadowsocksR => v.get("password"),
        Protocol::WireGuard => v.get("private-key"),
        Protocol::Trojan
        | Protocol::Hysteria2
        | Protocol::Tuic
        | Protocol::AnyTls
        | Protocol::Juicity
        | Protocol::Shadowsocks
        | Protocol::Socks
        | Protocol::Http
        | Protocol::Naive
        | Protocol::Snell => v.get("password").or_else(|| v.get("psk")),
        Protocol::Ssh | Protocol::Mieru | Protocol::TrustTunnel => v.get("password"),
        Protocol::Masque => v.get("private-key"),
        Protocol::ShadowQuic | Protocol::OpenVpn => v.get("password"),
        _ => None,
    }
    .and_then(Value::as_str);

    // Do not manufacture incomplete authentication data. For these supported
    // protocols the credential is part of the source node's identity.
    let credentials_valid = match p {
        Protocol::Vless | Protocol::Vmess => identity.is_some_and(|value| !value.trim().is_empty()),
        Protocol::Shadowsocks => {
            identity.is_some_and(|value| !value.trim().is_empty())
                && secret.is_some_and(|value| !value.is_empty())
        }
        // Mihomo's SSR constructor accepts an empty/absent password; cipher,
        // protocol and obfs admission is handled by the pinned schema validator.
        Protocol::ShadowsocksR => true,
        Protocol::Socks | Protocol::Http => true,
        Protocol::Snell => secret.is_some_and(|value| !value.trim().is_empty()),
        Protocol::Ssh => {
            identity.is_some_and(|value| !value.trim().is_empty())
                && (secret.is_some_and(|value| !value.is_empty())
                    || v.get("private-key")
                        .and_then(Value::as_str)
                        .is_some_and(|value| !value.is_empty()))
        }
        Protocol::Mieru | Protocol::TrustTunnel => {
            identity.is_some_and(|value| !value.trim().is_empty())
                && secret.is_some_and(|value| !value.trim().is_empty())
        }
        Protocol::Masque | Protocol::ShadowQuic => {
            identity.is_some_and(|value| !value.trim().is_empty())
                && secret.is_some_and(|value| !value.trim().is_empty())
        }
        Protocol::Sudoku => identity.is_some_and(|value| !value.trim().is_empty()),
        Protocol::OpenVpn
        | Protocol::OpenConnect
        | Protocol::Dnstt
        | Protocol::VayDns
        | Protocol::MasterDns
        | Protocol::PingTunnel
        | Protocol::Chain
        | Protocol::ShadowTls => true,
        Protocol::Naive | Protocol::WireGuard | Protocol::Juicity => {
            identity.is_some_and(|value| !value.trim().is_empty())
                && secret.is_some_and(|value| !value.trim().is_empty())
        }
        Protocol::Tuic => {
            if v.get("token").is_some() {
                identity.is_some_and(|value| !value.trim().is_empty())
            } else {
                identity.is_some_and(|value| !value.trim().is_empty())
                    && secret.is_some_and(|value| !value.trim().is_empty())
            }
        }
        Protocol::Hysteria => true,
        Protocol::Trojan | Protocol::Hysteria2 => {
            secret.is_some_and(|value| !value.trim().is_empty())
        }
        // Mihomo hashes AnyTLS password bytes directly; it does not trim them.
        Protocol::AnyTls => secret.is_some_and(|value| !value.is_empty()),
    };
    if !credentials_valid {
        return None;
    }

    let excluded = [
        "name",
        "type",
        "server",
        "port",
        "port-range",
        "uuid",
        "username",
        "password",
        "psk",
        "userkey",
        "obfs-opts",
        "plugin",
        "plugin-opts",
        "network",
        "tls",
        "servername",
        "alpn",
        "skip-cert-verify",
        "reality-opts",
        "shadow-tls-opts",
        "restls-opts",
        "jls-opts",
        "client-fingerprint",
        "ws-opts",
        "grpc-opts",
        "h2-opts",
        "xhttp-opts",
        "mkcp-opts",
        "mekya-opts",
        "congestion-controller",
        "udp-relay-mode",
        "heartbeat-interval",
        "disable-sni",
        "reduce-rtt",
        "fast-open",
        "idle-session-check-interval",
        "idle-session-timeout",
        "min-idle-session",
        "protocol-param",
        "obfs-param",
        "protocol",
        "obfs",
        "udp",
        "uot",
        "auth",
        "auth-str",
        "up",
        "down",
        "obfs",
        "recv-window-conn",
        "recv-window",
        "disable-mtu-discovery",
        "public-key",
        "private-key",
        "pre-shared-key",
        "ip",
        "ipv6",
        "mtu",
        "reserved",
        "persistent-keepalive",
    ];
    let mut excluded = excluded.to_vec();
    if p == Protocol::Hysteria2 {
        // Hysteria2 obfuscation mode is a meaningful option, not a generic
        // transport marker; retain it alongside the other Hysteria2 fields.
        excluded.retain(|key| *key != "obfs");
    }
    if matches!(p, Protocol::Vless | Protocol::Vmess) {
        // These native structs use servername, not sni; do not let an
        // unrelated scalar alias override the normalized server name.
        excluded.push("sni");
    } else {
        // Other outbound structs do not declare servername. Keep it opaque
        // rather than translating it into their native sni field.
        excluded.retain(|key| *key != "servername");
    }
    if p == Protocol::Ssh {
        excluded.retain(|key| {
            !matches!(
                *key,
                "private-key" | "private-key-passphrase" | "host-key" | "host-key-algorithms"
            )
        });
    }
    match p {
        Protocol::Mieru => excluded.extend([
            "transport",
            "multiplexing",
            "handshake-mode",
            "traffic-pattern",
        ]),
        Protocol::TrustTunnel => excluded.extend(["sni", "quic", "skip-cert-verify", "alpn"]),
        Protocol::ShadowQuic => excluded.extend([
            "sni",
            "alpn",
            "quic-versions",
            "udp-over-stream",
            "zero-rtt",
            "keep-alive-interval",
            "congestion-controller",
            "up",
            "down",
            "cwnd",
            "bbr-profile",
            "max-datagram-frame-size",
            "max-open-streams",
            "recv-window-conn",
            "recv-window",
            "disable-mtu-discovery",
        ]),
        Protocol::Sudoku => excluded.extend([
            "key",
            "aead-method",
            "padding-min",
            "padding-max",
            "table-type",
            "custom-table",
            "custom-tables",
            "multiplex",
            "httpmask",
            "enable-pure-downlink",
        ]),
        Protocol::Masque => excluded.extend([
            "uri",
            "sni",
            "network",
            "congestion-controller",
            "cwnd",
            "bbr-profile",
            "remote-dns-resolve",
            "dns",
            "handshake-timeout",
        ]),
        _ => {}
    }
    if p == Protocol::Vmess {
        excluded.extend(["cipher", "alterId"]);
    } else if matches!(p, Protocol::Shadowsocks | Protocol::ShadowsocksR) {
        excluded.push("cipher");
    }
    let mut entries = v
        .as_mapping()
        .map(|m| {
            m.iter()
                .filter_map(|(k, val)| {
                    let key = k.as_str()?;
                    if excluded.contains(&key) {
                        return None;
                    }
                    Some(OptionEntry {
                        key: key.to_owned(),
                        value: serde_json::to_value(val).ok()?,
                    })
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    entries.extend(normalized_options(v, p)?);
    // These protocol-specific fields are deliberately excluded from generic
    // option collection above. Re-add them here as typed JSON values so
    // validation does not silently discard settings needed by downstream adapters.
    let preserved_fields: &[&str] = match p {
        Protocol::TrustTunnel => &[
            "sni",
            "quic",
            "skip-cert-verify",
            "alpn",
            "congestion-controller",
        ],
        Protocol::ShadowQuic => &[
            "sni",
            "alpn",
            "quic-versions",
            "udp-over-stream",
            "zero-rtt",
            "keep-alive-interval",
            "congestion-controller",
            "up",
            "down",
            "cwnd",
            "bbr-profile",
            "max-datagram-frame-size",
            "max-open-streams",
            "recv-window-conn",
            "recv-window",
            "disable-mtu-discovery",
        ],
        Protocol::Sudoku => &[
            "key",
            "aead-method",
            "padding-min",
            "padding-max",
            "table-type",
            "custom-table",
            "custom-tables",
            "multiplex",
            "httpmask",
            "enable-pure-downlink",
        ],
        Protocol::Masque => &[
            "ip",
            "ipv6",
            "mtu",
            "network",
            "congestion-controller",
            "cwnd",
            "handshake-timeout",
        ],
        Protocol::AnyTls => &["private-key", "tls"],
        Protocol::Socks | Protocol::Http => &["private-key"],
        _ => &[],
    };
    for key in preserved_fields {
        if let Some(value) = v.get(*key) {
            push_option(&mut entries, key, value);
        }
    }
    if p == Protocol::Tuic {
        for (source, target) in [
            ("congestion-controller", "congestion_control"),
            ("udp-relay-mode", "udp_relay_mode"),
            ("heartbeat-interval", "heartbeat"),
            ("disable-sni", "disable_sni"),
            ("reduce-rtt", "reduce_rtt"),
        ] {
            if let Some(value) = v.get(source) {
                entries.retain(|entry| entry.key != target);
                entries.push(OptionEntry {
                    key: target.into(),
                    value: serde_json::Value::String(
                        value.as_str().map(str::to_owned).unwrap_or_else(|| {
                            serde_json::to_value(value)
                                .map(|v| v.to_string())
                                .unwrap_or_default()
                        }),
                    ),
                });
            }
        }
        for (source, target) in [
            ("udp-over-stream", "udp_over_stream"),
            ("udp-over-stream-version", "udp_over_stream_version"),
        ] {
            if let Some(value) = v.get(source) {
                entries.retain(|entry| entry.key != target);
                entries.push(OptionEntry {
                    key: target.into(),
                    value: serde_json::to_value(value).ok()?,
                });
            }
        }
        if let Some(value) = v.get("fast-open") {
            entries.push(OptionEntry {
                key: "zero_rtt_handshake".into(),
                value: serde_json::Value::String(value.as_str().map(str::to_owned).unwrap_or_else(
                    || {
                        serde_json::to_value(value)
                            .map(|v| v.to_string())
                            .unwrap_or_default()
                    },
                )),
            });
        }
    }
    if v.get("plugin").is_some() {
        if p != Protocol::Shadowsocks {
            return None;
        }
        let plugin = v.get("plugin").and_then(Value::as_str)?;
        entries.push(mihomo_plugin_option(v)?);
        if plugin == "kcptun" {
            entries.retain(|entry| entry.key != "udp-over-tcp");
            entries.push(OptionEntry {
                key: "udp-over-tcp".into(),
                value: JsonValue::Bool(true),
            });
        }
        if let Some(options) = v.get("plugin-opts") {
            push_option(&mut entries, "plugin_opts", options);
        }
    } else if v.get("plugin-opts").is_some() {
        return None;
    }
    if p == Protocol::Snell {
        entries.retain(|entry| entry.key != "mode" && entry.key != "udp");
        if let Some(value) = v.get("obfs-opts") {
            let object = value.as_mapping()?;
            if object.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    Some(
                        "mode"
                            | "host"
                            | "password"
                            | "version"
                            | "alpn"
                            | "username"
                            | "version-hint"
                            | "restls-script"
                    )
                )
            }) {
                return None;
            }
            for (source, target) in [
                ("mode", "obfs_mode"),
                ("host", "obfs_host"),
                ("password", "obfs_password"),
                ("version", "obfs_version"),
                ("username", "obfs_username"),
                ("version-hint", "obfs_version_hint"),
                ("restls-script", "obfs_restls_script"),
            ] {
                if let Some(value) = value.get(source) {
                    let normalized = if source == "version" {
                        serde_json::Value::String(value.as_u64()?.to_string())
                    } else {
                        serde_json::Value::String(value.as_str()?.to_owned())
                    };
                    entries.push(OptionEntry {
                        key: target.into(),
                        value: normalized,
                    });
                }
            }
            if let Some(value) = value.get("alpn") {
                let alpn = value
                    .as_sequence()?
                    .iter()
                    .map(|item| item.as_str().map(str::to_owned))
                    .collect::<Option<Vec<_>>>()?;
                entries.push(OptionEntry {
                    key: "obfs_alpn".into(),
                    value: serde_json::json!(alpn),
                });
            }
        }
        for key in ["version", "reuse", "mode", "udp"] {
            if let Some(value) = v.get(key) {
                let normalized = if key == "udp" {
                    (
                        "network",
                        if value.as_bool()? {
                            "tcp,udp".to_owned()
                        } else {
                            "tcp".to_owned()
                        },
                    )
                } else {
                    (
                        if key == "mode" { "snell_mode" } else { key },
                        value.as_str().map(str::to_owned).unwrap_or_else(|| {
                            serde_json::to_value(value)
                                .map(|v| v.to_string())
                                .unwrap_or_default()
                        }),
                    )
                };
                entries.retain(|entry| entry.key != normalized.0);
                entries.push(OptionEntry {
                    key: normalized.0.into(),
                    value: serde_json::Value::String(normalized.1),
                });
            }
        }
    }
    if p == Protocol::Mieru {
        for (source, target) in [
            ("port-range", "port_range"),
            ("transport", "transport"),
            ("multiplexing", "multiplexing"),
            ("handshake-mode", "handshake_mode"),
            ("traffic-pattern", "traffic_pattern"),
        ] {
            if let Some(value) = v.get(source) {
                entries.push(OptionEntry {
                    key: target.into(),
                    value: serde_json::Value::String(
                        value.as_str().map(str::to_owned).unwrap_or_else(|| {
                            serde_json::to_value(value)
                                .map(|v| v.to_string())
                                .unwrap_or_default()
                        }),
                    ),
                });
            }
        }
    }
    if p == Protocol::TrustTunnel {
        for (source, target) in [
            ("sni", "sni"),
            ("quic", "quic"),
            ("skip-cert-verify", "insecure"),
        ] {
            if let Some(value) = v.get(source) {
                entries.push(OptionEntry {
                    key: target.into(),
                    value: serde_json::to_value(value).ok()?,
                });
            }
        }
    }
    if p == Protocol::Masque {
        for key in [
            "ip",
            "ipv6",
            "mtu",
            "udp",
            "uri",
            "sni",
            "skip-cert-verify",
            "network",
            "congestion-controller",
            "cwnd",
            "bbr-profile",
            "remote-dns-resolve",
            "dns",
            "handshake-timeout",
        ] {
            if let Some(value) = v.get(key) {
                entries.push(OptionEntry {
                    key: key.replace('-', "_"),
                    value: serde_json::to_value(value).ok()?,
                });
            }
        }
    }
    if p == Protocol::ShadowQuic {
        for key in [
            "sni",
            "quic-versions",
            "udp-over-stream",
            "zero-rtt",
            "keep-alive-interval",
            "congestion-controller",
            "up",
            "down",
            "cwnd",
            "bbr-profile",
            "max-datagram-frame-size",
            "max-open-streams",
            "recv-window-conn",
            "recv-window",
            "disable-mtu-discovery",
        ] {
            if let Some(value) = v.get(key) {
                entries.push(OptionEntry {
                    key: key.replace('-', "_"),
                    value: serde_json::to_value(value).ok()?,
                });
            }
        }
    }
    if p == Protocol::Sudoku {
        for (source, target) in [
            ("aead-method", "aead_method"),
            ("padding-min", "padding_min"),
            ("padding-max", "padding_max"),
            ("table-type", "table_type"),
            ("custom-table", "custom_table"),
            ("custom-tables", "custom_tables"),
            ("multiplex", "multiplex"),
            ("enable-pure-downlink", "enable_pure_downlink"),
        ] {
            if let Some(value) = v.get(source) {
                entries.push(OptionEntry {
                    key: target.into(),
                    value: serde_json::to_value(value).ok()?,
                });
            }
        }
        if let Some(mask) = v.get("httpmask") {
            if !has_only_keys(
                mask,
                &["disable", "mode", "tls", "host", "path-root", "multiplex"],
            ) {
                return None;
            }
            for (source, target) in [
                ("disable", "httpmask_disable"),
                ("mode", "httpmask_mode"),
                ("tls", "httpmask_tls"),
                ("host", "httpmask_host"),
                ("path-root", "httpmask_path_root"),
                ("multiplex", "httpmask_multiplex"),
            ] {
                if let Some(value) = mask.get(source) {
                    entries.push(OptionEntry {
                        key: target.into(),
                        value: serde_json::to_value(value).ok()?,
                    });
                }
            }
        }
    }
    if p == Protocol::Juicity
        && let Some(value) = v.get("congestion-controller")
    {
        entries.push(OptionEntry {
            key: "congestion_control".into(),
            value: serde_json::Value::String(value.as_str().map(str::to_owned).unwrap_or_else(
                || {
                    serde_json::to_value(value)
                        .map(|value| value.to_string())
                        .unwrap_or_default()
                },
            )),
        });
    }
    if p == Protocol::WireGuard {
        let local = [v.get("ip"), v.get("ipv6")]
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(",");
        if !local.is_empty() {
            entries.push(OptionEntry {
                key: "local_address".into(),
                value: serde_json::Value::String(local),
            });
        }
        let peers_nonempty = v
            .get("peers")
            .and_then(Value::as_sequence)
            .is_some_and(|peers| !peers.is_empty());
        let mut wireguard_fields = vec![
            ("persistent-keepalive", "persistent_keepalive_interval"),
            ("mtu", "mtu"),
            // Top-level reserved bytes configure the endpoint bind even when
            // the profile uses the multi-peer form.
            ("reserved", "reserved"),
        ];
        if !peers_nonempty {
            wireguard_fields.push(("pre-shared-key", "pre_shared_key"));
        }
        for (source, target) in wireguard_fields {
            if let Some(value) = v.get(source) {
                if matches!(source, "mtu" | "persistent-keepalive") {
                    push_option(&mut entries, target, value);
                } else {
                    let value = if let Some(values) = value.as_sequence() {
                        values
                            .iter()
                            .map(|value| {
                                serde_json::to_value(value)
                                    .map(|value| value.to_string())
                                    .unwrap_or_default()
                            })
                            .collect::<Vec<_>>()
                            .join(",")
                    } else {
                        value.as_str().map(str::to_owned).unwrap_or_else(|| {
                            serde_json::to_value(value)
                                .map(|value| value.to_string())
                                .unwrap_or_default()
                        })
                    };
                    entries.push(OptionEntry {
                        key: target.into(),
                        value: serde_json::Value::String(value),
                    });
                }
            }
        }
    }
    if p == Protocol::ShadowsocksR {
        for key in [
            "protocol",
            "obfs",
            "protocol-param",
            "obfs-param",
            "udp",
            "uot",
        ] {
            if let Some(value) = v.get(key) {
                entries.retain(|entry| entry.key != key);
                let value = if key == "udp" && !value.is_null() {
                    JsonValue::Bool(mihomo_weak_bool(Some(value), false)?)
                } else {
                    serde_json::to_value(value).ok()?
                };
                entries.push(OptionEntry {
                    key: key.into(),
                    value,
                });
            }
        }
    }
    if p == Protocol::Hysteria2 {
        // These fields are shared with Hysteria v1 and excluded from generic
        // option collection, but are native Hysteria2 client settings too.
        for key in ["up", "down", "obfs"] {
            if let Some(value) = v.get(key) {
                entries.push(OptionEntry {
                    key: key.into(),
                    value: serde_json::to_value(value).ok()?,
                });
            }
        }
    }
    if p == Protocol::Hysteria {
        if let Some(protocol) = v
            .get("obfs-protocol")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .or_else(|| v.get("protocol").and_then(Value::as_str))
        {
            entries.retain(|entry| entry.key != "protocol");
            entries.push(OptionEntry {
                key: "protocol".into(),
                value: serde_json::Value::String(protocol.to_owned()),
            });
        }
        for (source, target) in [
            ("up", "up_mbps"),
            ("down", "down_mbps"),
            ("recv-window-conn", "recv_window_conn"),
            ("recv-window", "recv_window"),
            ("disable-mtu-discovery", "disable_mtu_discovery"),
            ("auth-str", "auth_str"),
            ("obfs", "obfs"),
            ("obfs-protocol", "obfs_protocol"),
            ("fast-open", "fast_open"),
            ("hop-interval", "hop_interval"),
        ] {
            if let Some(value) = v.get(source).filter(|value| !value.is_null()) {
                entries.retain(|entry| entry.key != target);
                entries.push(OptionEntry {
                    key: target.into(),
                    value: serde_json::Value::String(
                        value.as_str().map(str::to_owned).unwrap_or_else(|| {
                            serde_json::to_value(value)
                                .map(|v| v.to_string())
                                .unwrap_or_default()
                        }),
                    ),
                });
            }
        }
    }
    if p == Protocol::AnyTls {
        for (source, target) in [
            ("idle-session-check-interval", "idle_session_check_interval"),
            ("idle-session-timeout", "idle_session_timeout"),
            ("min-idle-session", "min_idle_session"),
        ] {
            if let Some(value) = v.get(source).filter(|value| !value.is_null()) {
                entries.retain(|entry| entry.key != target);
                entries.push(OptionEntry {
                    key: target.into(),
                    value: serde_json::Value::String(
                        value.as_str().map(str::to_owned).unwrap_or_else(|| {
                            serde_json::to_value(value)
                                .map(|v| v.to_string())
                                .unwrap_or_default()
                        }),
                    ),
                });
            }
        }
    }
    let opts = entries
        .iter()
        .filter_map(|e| e.value.as_str().map(|s| (e.key.clone(), s.to_owned())))
        .collect::<BTreeMap<_, _>>();
    Some(
        ProxyNode::new(
            p,
            server,
            port,
            name,
            identity.map(SecretString::new),
            secret.map(SecretString::new),
            opts,
            SecretString::new("[Mihomo YAML profile]"),
        )
        .with_option_entries(entries),
    )
}
