//! Shared normalization primitives for structured sing-box and Xray imports.
use std::collections::BTreeMap;

use proxy_import_model::{OptionEntry, Protocol, ProxyNode, SecretString};
#[cfg(any(feature = "sing-box-core", feature = "xray"))]
use serde_json::Value;

#[cfg(any(feature = "sing-box-core", feature = "xray"))]
pub(super) fn proto(s: &str) -> Option<Protocol> {
    match s.to_ascii_lowercase().as_str() {
        "vless" => Some(Protocol::Vless),
        "vmess" => Some(Protocol::Vmess),
        "trojan" => Some(Protocol::Trojan),
        "shadowsocks" => Some(Protocol::Shadowsocks),
        "hysteria2" | "hy2" => Some(Protocol::Hysteria2),
        "hysteria" => Some(Protocol::Hysteria),
        "tuic" => Some(Protocol::Tuic),
        "anytls" => Some(Protocol::AnyTls),
        "naive" => Some(Protocol::Naive),
        "wireguard" => Some(Protocol::WireGuard),
        "juicity" => Some(Protocol::Juicity),
        "snell" => Some(Protocol::Snell),
        "ssh" => Some(Protocol::Ssh),
        "socks" | "socks5" => Some(Protocol::Socks),
        "http" => Some(Protocol::Http),
        "masque" => Some(Protocol::Masque),
        _ => None,
    }
}
#[cfg(feature = "sing-box-core")]
pub(super) fn entries(v: &Value, exclude: &[&str]) -> Vec<OptionEntry> {
    v.as_object()
        .map(|o| {
            o.iter()
                .filter(|(k, _)| !exclude.contains(&k.as_str()))
                .map(|(k, x)| OptionEntry {
                    key: k.clone(),
                    value: x.clone(),
                })
                .collect()
        })
        .unwrap_or_default()
}
pub(super) fn map(e: &[OptionEntry]) -> BTreeMap<String, String> {
    e.iter()
        .filter_map(|x| x.value.as_str().map(|s| (x.key.clone(), s.to_owned())))
        .collect()
}
#[cfg(any(feature = "sing-box-core", feature = "xray"))]
pub(super) fn credentials_valid(
    protocol: Protocol,
    identity: Option<&str>,
    secret: Option<&str>,
) -> bool {
    match protocol {
        Protocol::Vless | Protocol::Vmess => identity.is_some_and(|value| !value.trim().is_empty()),
        Protocol::Shadowsocks | Protocol::ShadowsocksR => {
            identity.is_some_and(|value| !value.trim().is_empty())
                && secret.is_some_and(|value| !value.trim().is_empty())
        }
        Protocol::Trojan | Protocol::Hysteria2 => {
            secret.is_some_and(|value| !value.trim().is_empty())
        }
        Protocol::Tuic | Protocol::Juicity => {
            identity.is_some_and(|value| !value.trim().is_empty())
                && secret.is_some_and(|value| !value.trim().is_empty())
        }
        Protocol::AnyTls => secret.is_some_and(|value| !value.trim().is_empty()),
        Protocol::Hysteria => true,
        Protocol::Naive | Protocol::WireGuard => {
            identity.is_some_and(|value| !value.trim().is_empty())
                && secret.is_some_and(|value| !value.trim().is_empty())
        }
        Protocol::Socks | Protocol::Http | Protocol::Masque => true,
        Protocol::Snell => secret.is_some_and(|value| !value.trim().is_empty()),
        Protocol::ShadowTls
        | Protocol::Ssh
        | Protocol::Mieru
        | Protocol::TrustTunnel
        | Protocol::ShadowQuic
        | Protocol::Sudoku
        | Protocol::OpenVpn
        | Protocol::OpenConnect
        | Protocol::Dnstt
        | Protocol::VayDns
        | Protocol::MasterDns
        | Protocol::PingTunnel
        | Protocol::Chain => false,
    }
}

pub(super) fn node(
    p: Protocol,
    server: String,
    port: u16,
    name: Option<String>,
    identity: Option<&str>,
    secret: Option<&str>,
    e: Vec<OptionEntry>,
) -> ProxyNode {
    ProxyNode::new(
        p,
        server,
        port,
        name,
        identity.map(SecretString::new),
        secret.map(SecretString::new),
        map(&e),
        SecretString::new("[structured profile]"),
    )
    .with_option_entries(e)
}
#[cfg(any(feature = "sing-box-core", feature = "xray"))]
pub(super) fn has_only_keys(value: &Value, allowed: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|object| object.keys().all(|key| allowed.contains(&key.as_str())))
}

#[cfg(any(feature = "sing-box-core", feature = "xray"))]
pub(super) fn optional_string(value: Option<&Value>) -> bool {
    value.is_none_or(Value::is_string)
}

#[cfg(any(feature = "sing-box-core", feature = "xray"))]
pub(super) fn optional_bool(value: Option<&Value>) -> bool {
    value.is_none_or(Value::is_boolean)
}

#[cfg(any(feature = "sing-box-core", feature = "xray"))]
pub(super) fn optional_number(value: Option<&Value>) -> bool {
    value.is_none_or(Value::is_number)
}

#[cfg(any(feature = "sing-box-core", feature = "xray"))]
pub(super) fn optional_string_or_array(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        value.is_string()
            || value
                .as_array()
                .is_some_and(|items| items.iter().all(Value::is_string))
    })
}

#[cfg(any(feature = "sing-box-core", feature = "xray"))]
pub(super) fn push_option(entries: &mut Vec<OptionEntry>, key: &str, value: &Value) {
    entries.push(OptionEntry {
        key: key.into(),
        value: value.clone(),
    });
}

#[cfg(any(feature = "sing-box-core", feature = "xray"))]
pub(super) fn push_string_option(entries: &mut Vec<OptionEntry>, key: &str, value: Option<&Value>) {
    if let Some(value) = value {
        let value = match value {
            Value::String(_) => value.clone(),
            Value::Bool(value) => Value::String(value.to_string()),
            Value::Number(value) => Value::String(value.to_string()),
            _ => value.clone(),
        };
        push_option(entries, key, &value);
    }
}
