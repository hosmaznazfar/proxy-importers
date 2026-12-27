//! Structured JSON profile traversal and safe skipped-entry reporting.
mod common;
#[cfg(feature = "sing-box-core")]
mod sing_box;
#[cfg(feature = "xray")]
mod xray;
#[allow(unused_imports)]
use proxy_import_model::{OptionEntry, Protocol, ProxyNode};
use serde_json::Value;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum SingBoxVersion {
    /// Stable sing-box 1.14 schema track (currently pinned to 1.14.11). The V1_14_10 variant name is retained for API compatibility.
    V1_14_10,
    /// Prerelease sing-box 1.15 schema track (currently pinned to 1.15.0-beta.5). The V1_15_0Beta4 variant name is retained for API compatibility.
    V1_15_0Beta4,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum ProfileError {
    InvalidJson,
    MissingOutbounds,
    InvalidProfileSection,
    ResourceLimitExceeded,
    UnsupportedSingBoxVersion,
}

const MAX_JSON_INPUT_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_OUTBOUND_ENTRIES: usize = 10_000;

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct SkippedOutbound {
    /// One-based position within the JSON `outbounds` array.
    pub index: usize,
    /// Fixed, credential-free explanation.
    pub reason: &'static str,
}

#[derive(Debug, Clone)]
pub struct ParsedProfile {
    pub nodes: Vec<ProxyNode>,
    pub skipped: Vec<SkippedOutbound>,
}

pub fn parse_profile(input: &str) -> Result<Vec<ProxyNode>, ProfileError> {
    parse_profile_detailed(input).map(|profile| profile.nodes)
}

/// Parse proxy nodes using an explicitly selected sing-box schema track.
pub fn parse_profile_with_singbox_version(
    input: &str,
    version: SingBoxVersion,
) -> Result<Vec<ProxyNode>, ProfileError> {
    parse_profile_detailed_with_singbox_version(input, version).map(|profile| profile.nodes)
}

/// Parse recognized outbounds and retain safe diagnostics for every skipped entry.
#[cfg(feature = "sip008")]
fn valid_sip008_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

#[cfg(feature = "sip008")]
fn validate_sip008_root(root: &Value) -> Result<(), ProfileError> {
    let Some(object) = root.as_object() else {
        return Ok(());
    };
    let Some(servers) = object.get("servers") else {
        return Ok(());
    };
    let servers = servers
        .as_array()
        .ok_or(ProfileError::InvalidProfileSection)?;
    if servers.len() > MAX_OUTBOUND_ENTRIES {
        return Err(ProfileError::ResourceLimitExceeded);
    }
    if object
        .get("version")
        .is_some_and(|version| version.as_u64() != Some(1))
        || ["bytes_used", "bytes_remaining"].iter().any(|key| {
            object
                .get(*key)
                .is_some_and(|value| value.as_u64().is_none())
        })
        || (object.contains_key("bytes_remaining") && !object.contains_key("bytes_used"))
    {
        return Err(ProfileError::InvalidProfileSection);
    }

    let mut ids = std::collections::BTreeSet::new();
    for server in servers {
        let Some(server) = server.as_object() else {
            return Err(ProfileError::InvalidProfileSection);
        };
        if let Some(id) = server.get("id").and_then(Value::as_str)
            && valid_sip008_uuid(id)
            && !ids.insert(id.to_ascii_lowercase())
        {
            return Err(ProfileError::InvalidProfileSection);
        }
    }
    Ok(())
}

pub fn parse_profile_detailed(input: &str) -> Result<ParsedProfile, ProfileError> {
    parse_profile_detailed_inner(input, default_singbox_version())
}

/// Parse a structured profile using an explicitly selected sing-box source schema.
/// The selected schema must be enabled through the matching Cargo feature.
pub fn parse_profile_detailed_with_singbox_version(
    input: &str,
    sing_box_version: SingBoxVersion,
) -> Result<ParsedProfile, ProfileError> {
    let enabled = match sing_box_version {
        SingBoxVersion::V1_14_10 => cfg!(feature = "sing-box-1-14"),
        SingBoxVersion::V1_15_0Beta4 => cfg!(feature = "sing-box-1-15"),
    };
    if !enabled {
        return Err(ProfileError::UnsupportedSingBoxVersion);
    }
    parse_profile_detailed_inner(input, sing_box_version)
}

fn default_singbox_version() -> SingBoxVersion {
    #[cfg(all(feature = "sing-box-1-15", not(feature = "sing-box-1-14")))]
    {
        SingBoxVersion::V1_15_0Beta4
    }
    #[cfg(not(all(feature = "sing-box-1-15", not(feature = "sing-box-1-14"))))]
    {
        SingBoxVersion::V1_14_10
    }
}

fn parse_profile_detailed_inner(
    input: &str,
    sing_box_version: SingBoxVersion,
) -> Result<ParsedProfile, ProfileError> {
    let _ = sing_box_version;
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    if input.len() > MAX_JSON_INPUT_BYTES {
        return Err(ProfileError::ResourceLimitExceeded);
    }
    let root: Value = serde_json::from_str(input).map_err(|_| ProfileError::InvalidJson)?;
    #[cfg(feature = "xray")]
    if !xray::validate_xray_profile_dialer_proxy_graph(&root) {
        return Err(ProfileError::InvalidProfileSection);
    }
    #[cfg(feature = "sing-box-core")]
    if looks_like_singbox_profile(input) {
        let version_enabled = match sing_box_version {
            SingBoxVersion::V1_14_10 => cfg!(feature = "sing-box-1-14"),
            SingBoxVersion::V1_15_0Beta4 => cfg!(feature = "sing-box-1-15"),
        };
        if !version_enabled {
            return Err(ProfileError::UnsupportedSingBoxVersion);
        }
        if !sing_box::valid_singbox_versioned_bind_addresses(&root, sing_box_version) {
            return Err(ProfileError::InvalidProfileSection);
        }
    }
    #[cfg(feature = "sip008")]
    validate_sip008_root(&root)?;
    #[cfg(feature = "sing-box-core")]
    if let Some(outbounds) = root.get("outbounds") {
        let outbounds = outbounds
            .as_array()
            .ok_or(ProfileError::InvalidProfileSection)?;
        if outbounds.len() > MAX_OUTBOUND_ENTRIES {
            return Err(ProfileError::ResourceLimitExceeded);
        }
        if outbounds.iter().any(|outbound| {
            let Some(outbound) = outbound.as_object() else {
                return true;
            };
            if outbound.get("type").and_then(Value::as_str).is_none()
                && outbound.get("protocol").and_then(Value::as_str).is_some()
            {
                // Xray entries keep envelope/tag failures outbound-local so
                // one malformed entry does not invalidate unrelated nodes.
                return false;
            }
            outbound
                .get("type")
                .or_else(|| outbound.get("protocol"))
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
                || outbound.get("tag").is_some_and(|value| !value.is_string())
        }) {
            return Err(ProfileError::InvalidProfileSection);
        }
    }
    #[cfg(feature = "sing-box-core")]
    if let Some(endpoints) = root.get("endpoints") {
        let endpoints = endpoints
            .as_array()
            .ok_or(ProfileError::InvalidProfileSection)?;
        if endpoints.len() > MAX_OUTBOUND_ENTRIES
            || endpoints.iter().any(|endpoint| {
                let Some(endpoint) = endpoint.as_object() else {
                    return true;
                };
                endpoint
                    .get("type")
                    .and_then(Value::as_str)
                    .is_none_or(|kind| {
                        kind.is_empty()
                            || !sing_box::valid_singbox_endpoint_type(kind, sing_box_version)
                    })
                    || endpoint.get("tag").is_some_and(|value| !value.is_string())
                    || (endpoint.get("type").and_then(Value::as_str) == Some("openvpn-client")
                        && !sing_box::valid_singbox_openvpn_client_endpoint(
                            &Value::Object(endpoint.clone()),
                            sing_box_version,
                        ))
                    || (endpoint.get("type").and_then(Value::as_str) == Some("wireguard")
                        && !sing_box::valid_singbox_wireguard_endpoint(
                            &Value::Object(endpoint.clone()),
                            sing_box_version,
                        ))
                    || (endpoint.get("type").and_then(Value::as_str) == Some("tailscale")
                        && !sing_box::valid_singbox_tailscale_endpoint(
                            &Value::Object(endpoint.clone()),
                            sing_box_version,
                        ))
                    || (endpoint.get("type").and_then(Value::as_str) == Some("openconnect")
                        && !sing_box::valid_singbox_openconnect_endpoint(
                            &Value::Object(endpoint.clone()),
                            sing_box_version,
                        ))
                    || (endpoint.get("type").and_then(Value::as_str) == Some("openvpn-server")
                        && !sing_box::valid_singbox_openvpn_server_endpoint(
                            &Value::Object(endpoint.clone()),
                            sing_box_version,
                        ))
                    || (endpoint.get("type").and_then(Value::as_str) == Some("ikev2-client")
                        && !sing_box::valid_singbox_ikev2_client_endpoint(
                            &Value::Object(endpoint.clone()),
                            sing_box_version,
                        ))
                    || (endpoint.get("type").and_then(Value::as_str) == Some("ikev2-server")
                        && !sing_box::valid_singbox_ikev2_server_endpoint(
                            &Value::Object(endpoint.clone()),
                            sing_box_version,
                        ))
                    || (endpoint.get("type").and_then(Value::as_str) == Some("sstp-client")
                        && !sing_box::valid_singbox_sstp_client_endpoint(
                            &Value::Object(endpoint.clone()),
                            sing_box_version,
                        ))
                    || (endpoint.get("type").and_then(Value::as_str) == Some("sstp-server")
                        && !sing_box::valid_singbox_sstp_server_endpoint(
                            &Value::Object(endpoint.clone()),
                            sing_box_version,
                        ))
                    || (endpoint.get("type").and_then(Value::as_str) == Some("masque-client")
                        && !sing_box::valid_singbox_masque_client_endpoint(
                            &Value::Object(endpoint.clone()),
                            sing_box_version,
                        ))
                    || (endpoint.get("type").and_then(Value::as_str) == Some("masque-server")
                        && !sing_box::valid_singbox_masque_server_endpoint(
                            &Value::Object(endpoint.clone()),
                            sing_box_version,
                        ))
            })
        {
            return Err(ProfileError::InvalidProfileSection);
        }
    }
    #[cfg(feature = "sing-box-core")]
    if root
        .get("experimental")
        .is_some_and(|experimental| !experimental.is_object())
    {
        return Err(ProfileError::InvalidProfileSection);
    }
    #[cfg(feature = "sing-box-core")]
    if ["log", "ntp", "certificate"]
        .into_iter()
        .any(|key| root.get(key).is_some_and(|value| !value.is_object()))
        || [
            "certificate_providers",
            "http_clients",
            "network_namespaces",
            "services",
        ]
        .into_iter()
        .any(|key| {
            root.get(key).is_some_and(|value| {
                value
                    .as_array()
                    .is_none_or(|items| items.len() > MAX_OUTBOUND_ENTRIES)
            })
        })
    {
        return Err(ProfileError::InvalidProfileSection);
    }
    #[cfg(feature = "sing-box-core")]
    if let Some(http_clients) = root.get("http_clients") {
        let http_clients = http_clients
            .as_array()
            .ok_or(ProfileError::InvalidProfileSection)?;
        let mut http_client_tags = std::collections::BTreeSet::new();
        if http_clients.iter().any(|http_client| {
            !sing_box::valid_singbox_http_client_definition(http_client, sing_box_version)
                || !http_client_tags.insert(
                    http_client
                        .get("tag")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned(),
                )
        }) {
            return Err(ProfileError::InvalidProfileSection);
        }
    }
    #[cfg(feature = "sing-box-core")]
    if let Some(providers) = root.get("certificate_providers") {
        let providers = providers
            .as_array()
            .ok_or(ProfileError::InvalidProfileSection)?;
        let mut provider_tags = std::collections::BTreeSet::new();
        if providers.iter().enumerate().any(|(index, provider)| {
            let Some(provider) = provider.as_object() else {
                return true;
            };
            let Some(provider_type) = provider.get("type").and_then(Value::as_str) else {
                return true;
            };
            if provider.get("tag").is_some_and(|tag| !tag.is_string()) {
                return true;
            }
            let tag = provider
                .get("tag")
                .and_then(Value::as_str)
                .filter(|tag| !tag.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| index.to_string());
            if !provider_tags.insert(tag) {
                return true;
            }
            match provider_type {
                "cloudflare-origin-ca" => !sing_box::valid_singbox_cloudflare_origin_ca_provider(
                    &Value::Object(provider.clone()),
                    sing_box_version,
                ),
                "acme" => !sing_box::valid_singbox_acme_certificate_provider(
                    &Value::Object(provider.clone()),
                    sing_box_version,
                ),
                "tailscale" => !sing_box::valid_singbox_tailscale_certificate_provider(
                    &Value::Object(provider.clone()),
                ),
                _ => true,
            }
        }) {
            return Err(ProfileError::InvalidProfileSection);
        }
    }
    #[cfg(feature = "sing-box-core")]
    if root.get("certificate").is_some_and(|value| {
        value.as_object().is_none_or(|value| {
            !sing_box::valid_singbox_certificate_options(&Value::Object(value.clone()))
        })
    }) {
        return Err(ProfileError::InvalidProfileSection);
    }
    #[cfg(feature = "sing-box-core")]
    if root.get("log").is_some_and(|value| {
        value
            .as_object()
            .is_none_or(|value| !sing_box::valid_singbox_log_options(&Value::Object(value.clone())))
    }) {
        return Err(ProfileError::InvalidProfileSection);
    }
    #[cfg(feature = "sing-box-core")]
    if root.get("ntp").is_some_and(|value| {
        value
            .as_object()
            .is_none_or(|value| !sing_box::valid_singbox_ntp_options(&Value::Object(value.clone())))
    }) {
        return Err(ProfileError::InvalidProfileSection);
    }
    #[cfg(feature = "sing-box-core")]
    if root.get("experimental").is_some_and(|value| {
        value.as_object().is_none_or(|value| {
            !sing_box::valid_singbox_experimental_options(
                &Value::Object(value.clone()),
                sing_box_version,
            )
        })
    }) {
        return Err(ProfileError::InvalidProfileSection);
    }
    #[cfg(feature = "sing-box-core")]
    if let Some(namespaces) = root.get("network_namespaces") {
        let namespaces = namespaces
            .as_array()
            .ok_or(ProfileError::InvalidProfileSection)?;
        let mut tags = std::collections::BTreeSet::new();
        if namespaces.iter().any(|namespace| {
            let Some(tag) = namespace.get("tag").and_then(Value::as_str) else {
                return true;
            };
            !tags.insert(tag.to_owned()) || !sing_box::valid_singbox_network_namespace(namespace)
        }) {
            return Err(ProfileError::InvalidProfileSection);
        }
    }
    #[cfg(feature = "sing-box-core")]
    if let Some(services) = root.get("services") {
        let services = services
            .as_array()
            .ok_or(ProfileError::InvalidProfileSection)?;
        let mut service_tags = std::collections::BTreeSet::new();
        if services.len() > MAX_OUTBOUND_ENTRIES
            || services.iter().any(|service| {
                let Some(service) = service.as_object() else {
                    return true;
                };
                if service
                    .get("tag")
                    .and_then(Value::as_str)
                    .is_some_and(|tag| !service_tags.insert(tag.to_owned()))
                {
                    return true;
                }
                !sing_box::valid_singbox_service(&Value::Object(service.clone()), sing_box_version)
            })
        {
            return Err(ProfileError::InvalidProfileSection);
        }
    }
    #[cfg(feature = "sing-box-core")]
    if root.get("dns").is_some_and(|dns| {
        dns.as_object().is_none_or(|dns| {
            !sing_box::valid_singbox_dns_options(&Value::Object(dns.clone()), sing_box_version)
        })
    }) {
        return Err(ProfileError::InvalidProfileSection);
    }
    #[cfg(feature = "sing-box-core")]
    if root.get("route").is_some_and(|route| {
        route.as_object().is_none_or(|route| {
            !sing_box::valid_singbox_route_options(&Value::Object(route.clone()), sing_box_version)
        })
    }) {
        return Err(ProfileError::InvalidProfileSection);
    }
    #[cfg(feature = "sing-box-core")]
    if let Some(inbounds) = root.get("inbounds") {
        let inbounds = inbounds
            .as_array()
            .ok_or(ProfileError::InvalidProfileSection)?;
        if inbounds.len() > MAX_OUTBOUND_ENTRIES
            || inbounds
                .iter()
                .any(|inbound| !sing_box::valid_singbox_inbound(inbound, sing_box_version))
        {
            return Err(ProfileError::InvalidProfileSection);
        }
    }
    #[cfg(feature = "sing-box-core")]
    if !sing_box::valid_singbox_profile_references_for_import(&root, sing_box_version) {
        return Err(ProfileError::InvalidProfileSection);
    }
    let mut outbounds = Vec::new();

    match &root {
        Value::Array(items) => {
            for item in items {
                if let Some(nested) = item.get("outbounds").and_then(Value::as_array) {
                    outbounds.extend(nested.iter());
                } else {
                    outbounds.push(item);
                }
            }
        }
        Value::Object(object) => {
            if let Some(items) = object.get("outbounds").and_then(Value::as_array) {
                outbounds.extend(items.iter());
            } else if let Some(items) = object.get("servers").and_then(Value::as_array) {
                outbounds.extend(items.iter());
            } else if [
                "endpoints",
                "inbounds",
                "route",
                "dns",
                "experimental",
                "log",
                "ntp",
                "certificate",
                "certificate_providers",
                "http_clients",
                "network_namespaces",
                "services",
            ]
            .into_iter()
            .any(|key| object.contains_key(key))
            {
                // These root sections have profile-level semantics and are archived
                // rather than flattened into standalone ProxyNode records.
            } else if object.contains_key("type") || object.contains_key("protocol") {
                outbounds.push(&root);
            } else {
                return Err(ProfileError::MissingOutbounds);
            }
        }
        _ => return Err(ProfileError::MissingOutbounds),
    }
    if outbounds.len() > MAX_OUTBOUND_ENTRIES {
        return Err(ProfileError::ResourceLimitExceeded);
    }

    let mut nodes = Vec::with_capacity(outbounds.len());
    let mut skipped = Vec::new();
    for (index, value) in outbounds.into_iter().enumerate() {
        match parse_outbound(value, sing_box_version) {
            Some(node) => nodes.push(node),
            None => skipped.push(SkippedOutbound {
                index: index + 1,
                reason: skip_reason(value),
            }),
        }
    }
    Ok(ParsedProfile { nodes, skipped })
}

fn skip_reason(value: &Value) -> &'static str {
    let Some(object) = value.as_object() else {
        return "outbound entry is not a JSON object";
    };
    if object.contains_key("server")
        && object.contains_key("method")
        && object.contains_key("password")
    {
        return if object.contains_key("plugin") {
            "SIP008 plugin field is malformed or exceeds the supported input limit"
        } else {
            "SIP008 server entry is missing valid endpoint or credential fields"
        };
    }
    let kind = object
        .get("type")
        .and_then(Value::as_str)
        .or_else(|| object.get("protocol").and_then(Value::as_str));
    let Some(kind) = kind else {
        return "outbound entry has no recognized protocol field";
    };
    #[cfg(feature = "xray")]
    if object.contains_key("protocol")
        && let Some(reason) = xray::xray_outbound_envelope_skip_reason(value)
    {
        return reason;
    }
    match kind {
        "wireguard" if object.contains_key("protocol") => {
            return "Xray WireGuard outbound is registered upstream but is not supported by the standalone ProxyNode importer";
        }
        "wireguard" => {
            return "sing-box WireGuard outbound is a removed error stub; retain the endpoint form as profile data";
        }
        "shadowsocksr" => {
            return "ShadowsocksR outbound is a removed error stub and cannot be activated";
        }
        "dns" if object.contains_key("protocol") => {
            return "Xray DNS outbound is a profile-level resolver action and has no standalone ProxyNode mapping";
        }
        "dns" => {
            return "sing-box DNS outbound was removed; use route actions instead";
        }
        "masque" if object.contains_key("protocol") => {
            return "Xray MASQUE outbound is missing valid endpoint or transport fields";
        }
        "masque" => {
            return "MASQUE is registered as an endpoint, not a sing-box proxy outbound";
        }
        "tailcat" => {
            return "Tailcat is an overlay outbound without a standalone ProxyNode mapping";
        }
        "hysteria2" if object.get("realm").is_some_and(|realm| !realm.is_null()) => {
            return "Hysteria2 Realm outbound has no concrete server endpoint and must remain profile-level data";
        }
        "hysteria" | "hysteria2"
            if object.get("server_ports").is_some_and(|ports| match ports {
                Value::String(ports) => !ports.is_empty(),
                Value::Array(ports) => !ports.is_empty(),
                _ => false,
            }) =>
        {
            return "Hysteria/Hysteria2 port-hopping outbound has no single server port and must remain profile-level data";
        }
        "tor" => {
            return "Tor outbound launches a local Tor service and has no standalone ProxyNode mapping";
        }
        "direct" if object.contains_key("protocol") => {
            return "Xray direct/freedom outbound configures local dialer behavior and is not a standalone proxy node";
        }
        "direct" => {
            return "direct outbound configures local dialer behavior and is not a standalone proxy node";
        }
        "freedom" => {
            return "Xray freedom outbound configures local dialer behavior and is not a standalone proxy node";
        }
        "loopback" if object.contains_key("protocol") => {
            return "Xray loopback outbound is a local service loop and is not a standalone proxy node";
        }
        "blackhole" | "block" if object.contains_key("protocol") => {
            return "Xray blackhole/block outbound is a local policy sink and is not a standalone proxy node";
        }
        "blackhole" | "block" => {
            return "block outbound is a local policy sink and is not a standalone proxy node";
        }
        "bridge" => {
            return "bridge outbound creates a virtual network bridge and requires profile-level routing state";
        }
        "selector" => {
            return "selector outbound is a group and requires its referenced outbound graph";
        }
        "urltest" => {
            return "urltest outbound is a group and requires its referenced outbound graph";
        }
        "juicity" | "hy2" | "socks5" => {
            return "outbound name is not a native sing-box type; importer-only aliases are not accepted";
        }
        _ => {}
    }
    if !matches!(
        kind,
        "vless"
            | "vmess"
            | "trojan"
            | "shadowsocks"
            | "hysteria2"
            | "shadowtls"
            | "hysteria"
            | "tuic"
            | "anytls"
            | "naive"
            | "snell"
            | "socks"
            | "http"
            | "ssh"
    ) {
        return "outbound protocol is not supported";
    }
    "outbound entry is missing valid endpoint or credential fields"
}
fn parse_outbound(v: &Value, sing_box_version: SingBoxVersion) -> Option<ProxyNode> {
    let _ = sing_box_version;
    if v.get("type").and_then(Value::as_str).is_some() {
        #[cfg(feature = "sing-box-core")]
        {
            sing_box::parse_singbox_with_version(v, sing_box_version)
        }
        #[cfg(not(feature = "sing-box-core"))]
        {
            None
        }
    } else if v.get("protocol").and_then(Value::as_str).is_some() {
        #[cfg(feature = "xray")]
        {
            xray::parse_xray(v)
        }
        #[cfg(not(feature = "xray"))]
        {
            None
        }
    } else {
        #[cfg(feature = "sip008")]
        {
            parse_sip008_server(v)
        }
        #[cfg(not(feature = "sip008"))]
        {
            None
        }
    }
}

#[cfg(feature = "sip008")]
fn parse_sip008_server(value: &Value) -> Option<ProxyNode> {
    let object = value.as_object()?;
    if object.contains_key("type") || object.contains_key("protocol") {
        return None;
    }
    let server = value.get("server")?.as_str()?.to_owned();
    let port: u16 = value.get("server_port")?.as_u64()?.try_into().ok()?;
    let method = value.get("method")?.as_str()?;
    let password = value.get("password")?.as_str()?;
    if server.trim().is_empty()
        || server.len() > 1024
        || server
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
        || port == 0
        || method.trim().is_empty()
        || method.len() > 128
        || method.chars().any(char::is_control)
        || password.trim().is_empty()
        || password.len() > 4096
        || password.chars().any(char::is_control)
    {
        return None;
    }
    let remarks = match value.get("remarks") {
        Some(remarks) => Some(remarks.as_str()?.to_owned()),
        None => None,
    };
    let mut options = Vec::new();
    let plugin = match value.get("plugin") {
        Some(value) => Some(value.as_str()?),
        None => None,
    };
    let plugin_opts = match value.get("plugin_opts") {
        Some(value) => Some(value.as_str()?),
        None => None,
    };
    match (plugin, plugin_opts) {
        (Some(plugin), plugin_opts) if !plugin.is_empty() => {
            let plugin_opts = plugin_opts.unwrap_or_default();
            if plugin.len() + plugin_opts.len() > 1024
                || plugin.chars().any(char::is_control)
                || plugin_opts.chars().any(char::is_control)
            {
                return None;
            }
            let value = if plugin_opts.is_empty() {
                plugin.to_owned()
            } else {
                format!("{plugin};{plugin_opts}")
            };
            options.push(OptionEntry {
                key: "plugin".into(),
                value: Value::String(value),
            });
        }
        (None | Some(""), None | Some("")) => {}
        _ => return None,
    }
    if let Some(id) = value.get("id") {
        let id = id.as_str()?;
        if !valid_sip008_uuid(id) {
            return None;
        }
    }
    if remarks
        .as_ref()
        .is_some_and(|remarks| remarks.len() > 1024 || remarks.chars().any(char::is_control))
    {
        return None;
    }
    Some(common::node(
        Protocol::Shadowsocks,
        server,
        port,
        remarks,
        Some(method),
        Some(password),
        options,
    ))
}
use proxy_import_api::{
    DetectionResult, ImportDocument, ImportError, ImportInput, ImportOptions, Importer,
    ImporterMetadata,
};
use proxy_import_report::{ImportLocation, SkippedEntry, analyze_node_security};

fn report_nodes(nodes: &[ProxyNode], report: &mut proxy_import_report::ImportReport, id: &str) {
    for (index, node) in nodes.iter().enumerate() {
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

#[cfg(feature = "sing-box-core")]
fn singbox_profile_metadata(input: &str) -> Option<proxy_import_model::ImportedProfile> {
    use std::collections::BTreeMap;

    let root: Value = serde_json::from_str(input).ok()?;
    let object = root.as_object()?;
    let mut fields = BTreeMap::new();
    if let Some(outbounds) = object.get("outbounds").and_then(Value::as_array) {
        fields.insert("outbounds".into(), Value::Array(outbounds.clone()));
    }
    if let Some(endpoints) = object.get("endpoints").and_then(Value::as_array) {
        fields.insert("endpoints".into(), Value::Array(endpoints.clone()));
    }
    if let Some(inbounds) = object.get("inbounds").and_then(Value::as_array) {
        fields.insert("inbounds".into(), Value::Array(inbounds.clone()));
    }
    if let Some(route) = object.get("route") {
        fields.insert("route".into(), route.clone());
    }
    if let Some(dns) = object.get("dns") {
        fields.insert("dns".into(), dns.clone());
    }
    for key in [
        "log",
        "ntp",
        "certificate",
        "certificate_providers",
        "http_clients",
        "network_namespaces",
        "services",
        "experimental",
    ] {
        if let Some(value) = object.get(key) {
            fields.insert(key.into(), value.clone());
        }
    }
    if fields.is_empty() {
        return None;
    }

    Some(proxy_import_model::ImportedProfile {
        name: None,
        format: "sing-box".into(),
        format_version: None,
        sections: BTreeMap::from([(
            "sing-box".into(),
            proxy_import_model::ProfileSection { fields },
        )]),
    })
}

#[cfg(feature = "sip008")]
fn sip008_profile_metadata(input: &str) -> Option<proxy_import_model::ImportedProfile> {
    use std::collections::BTreeMap;

    let root: Value = serde_json::from_str(input).ok()?;
    let object = root.as_object()?;
    let servers = object.get("servers")?.as_array()?;
    let mut fields = object
        .iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect::<BTreeMap<_, _>>();

    let server_ids = servers
        .iter()
        .enumerate()
        .filter_map(|(index, server)| {
            let id = server.get("id")?.as_str()?;
            Some(serde_json::json!({
                "index": index + 1,
                "id": id,
            }))
        })
        .collect::<Vec<_>>();
    if !server_ids.is_empty() {
        fields.insert("server_ids".into(), Value::Array(server_ids));
    }

    let format_version = object
        .get("version")
        .and_then(Value::as_u64)
        .map(|version| version.to_string());

    Some(proxy_import_model::ImportedProfile {
        name: None,
        format: "sip008".into(),
        format_version,
        sections: BTreeMap::from([(
            "sip008".into(),
            proxy_import_model::ProfileSection { fields },
        )]),
    })
}

#[cfg(feature = "sing-box-core")]
pub struct SingBoxJsonImporter {
    version: SingBoxVersion,
}

#[cfg(feature = "sing-box-core")]
impl SingBoxJsonImporter {
    pub const fn new(version: SingBoxVersion) -> Self {
        Self { version }
    }

    /// Stable, version-specific registry identity so multiple core targets can
    /// coexist in one importer registry without ID collisions.
    const fn importer_id(&self) -> &'static str {
        match self.version {
            SingBoxVersion::V1_14_10 => "sing-box-json-v1-14",
            SingBoxVersion::V1_15_0Beta4 => "sing-box-json-v1-15",
        }
    }
}

#[cfg(feature = "sing-box-core")]
impl Importer for SingBoxJsonImporter {
    fn metadata(&self) -> ImporterMetadata {
        ImporterMetadata {
            id: self.importer_id().into(),
            display_name: "sing-box JSON".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            extensions: vec!["json".into()],
            mime_types: vec!["application/json".into()],
            formats: vec!["sing-box".into()],
        }
    }

    fn detect(&self, input: &ImportInput<'_>) -> DetectionResult {
        let Ok(text) = input.text() else {
            return DetectionResult::none();
        };
        let text = text.trim_start_matches('\u{feff}').trim_start();
        if (text.starts_with('{') || text.starts_with('['))
            && (text.contains("outbounds")
                || text.contains("endpoints")
                || text.contains("inbounds")
                || text.contains("route")
                || text.contains("\"dns\"")
                || text.contains("experimental")
                || text.contains("\"type\""))
        {
            DetectionResult::probable(self.importer_id())
        } else {
            DetectionResult::none()
        }
    }

    fn import(
        &self,
        input: &ImportInput<'_>,
        options: &ImportOptions,
    ) -> Result<ImportDocument, ImportError> {
        let text = input.text()?;
        if options
            .max_input_bytes
            .is_some_and(|maximum| input.bytes.len() > maximum)
        {
            return Err(ImportError::ResourceLimitExceeded(
                "input exceeds the configured size limit".into(),
            ));
        }
        let parsed =
            parse_profile_detailed_with_singbox_version(text, self.version).map_err(|error| {
                match error {
                    ProfileError::ResourceLimitExceeded => ImportError::ResourceLimitExceeded(
                        "sing-box profile exceeds importer resource limits".into(),
                    ),
                    ProfileError::InvalidJson => ImportError::InvalidInput(
                        "sing-box JSON profile could not be parsed".into(),
                    ),
                    ProfileError::MissingOutbounds => ImportError::InvalidInput(
                        "sing-box profile contains no outbound entries".into(),
                    ),
                    ProfileError::InvalidProfileSection => ImportError::InvalidInput(
                        "sing-box profile section is malformed or exceeds importer limits".into(),
                    ),
                    ProfileError::UnsupportedSingBoxVersion => ImportError::InvalidInput(
                        "the requested sing-box schema version is not enabled in this build".into(),
                    ),
                }
            })?;
        let mut document = ImportDocument {
            source: Some(proxy_import_model::ImportSource {
                importer_id: self.importer_id().into(),
                format: "sing-box".into(),
                format_version: None,
                display_name: input.name.map(str::to_owned),
            }),
            ..ImportDocument::default()
        };
        document.nodes = parsed.nodes;
        if let Some(profile) = singbox_profile_metadata(text) {
            for section in profile.sections["sing-box"].fields.keys() {
                // Outbounds are retained as source profile data, but successful
                // node imports are not skipped entries. Only genuinely
                // unimported outbound objects are counted below.
                if section == "outbounds" {
                    continue;
                }
                let reason = match section.as_str() {
                    "endpoints" => {
                        "sing-box endpoint objects were archived as profile data; they are not standalone proxy nodes"
                    }
                    "inbounds" => {
                        "sing-box inbound objects were archived as profile data; they are not standalone proxy nodes"
                    }
                    "route" => {
                        "sing-box route settings were archived as profile data; routing rules are not activated"
                    }
                    "dns" => {
                        "sing-box DNS settings were archived as profile data; DNS configuration is not activated"
                    }
                    "experimental" => {
                        "sing-box experimental settings were archived as profile data; experimental features are not activated"
                    }
                    _ => "sing-box profile section was archived without runtime activation",
                };
                document.report.skipped.push(SkippedEntry {
                    location: Some(ImportLocation {
                        entry: None,
                        path: Some(section.clone()),
                        label: None,
                    }),
                    reason: reason.into(),
                });
            }
            document.profile = Some(profile);
        }
        for skipped in parsed.skipped {
            document.report.skipped.push(SkippedEntry {
                location: Some(ImportLocation {
                    entry: Some(skipped.index),
                    path: Some(format!("outbounds[{}]", skipped.index - 1)),
                    label: None,
                }),
                reason: skipped.reason.into(),
            });
        }
        document.report.imported_entries = document.nodes.len();
        document.report.rejected_entries = document.report.skipped.len();
        report_nodes(&document.nodes, &mut document.report, self.importer_id());
        Ok(document)
    }
}

#[cfg(feature = "sing-box-core")]
fn looks_like_singbox_profile(input: &str) -> bool {
    let Ok(root) = serde_json::from_str::<Value>(input) else {
        return false;
    };
    let has_typed_outbound = |value: &Value| {
        value
            .get("outbounds")
            .and_then(Value::as_array)
            .is_some_and(|items| items.iter().any(|item| item.get("type").is_some()))
    };
    match &root {
        Value::Object(object) => {
            object.contains_key("type")
                || has_typed_outbound(&root)
                || ["endpoints", "inbounds", "route", "dns", "experimental"]
                    .iter()
                    .any(|key| object.contains_key(*key))
        }
        Value::Array(items) => items
            .iter()
            .any(|item| item.get("type").is_some() || has_typed_outbound(item)),
        _ => false,
    }
}

pub struct StructuredJsonImporter;
impl Importer for StructuredJsonImporter {
    fn metadata(&self) -> ImporterMetadata {
        ImporterMetadata {
            id: "structured-json".into(),
            display_name: "sing-box, Xray and SIP008 JSON".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            extensions: vec!["json".into()],
            mime_types: vec!["application/json".into()],
            formats: [
                #[cfg(feature = "sing-box-core")]
                "sing-box",
                #[cfg(feature = "xray")]
                "xray",
                #[cfg(feature = "sip008")]
                "sip008",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        }
    }
    fn detect(&self, input: &ImportInput<'_>) -> DetectionResult {
        let Ok(t) = input.text() else {
            return DetectionResult::none();
        };
        let t = t.trim_start_matches('\u{feff}').trim_start();
        #[cfg(feature = "sing-box-core")]
        if !cfg!(feature = "sing-box") && looks_like_singbox_profile(t) {
            return DetectionResult::none();
        }
        if (t.starts_with('{') || t.starts_with('['))
            && (t.contains("outbounds")
                || t.contains("endpoints")
                || t.contains("inbounds")
                || t.contains("route")
                || t.contains("\"dns\"")
                || t.contains("experimental")
                || t.contains("servers")
                || t.contains("\"type\"")
                || t.contains("\"protocol\""))
        {
            DetectionResult::probable("structured-json")
        } else {
            DetectionResult::none()
        }
    }
    fn import(
        &self,
        input: &ImportInput<'_>,
        options: &ImportOptions,
    ) -> Result<ImportDocument, ImportError> {
        let t = input.text()?;
        if options
            .max_input_bytes
            .is_some_and(|m| input.bytes.len() > m)
        {
            return Err(ImportError::ResourceLimitExceeded(
                "input exceeds the configured size limit".into(),
            ));
        }
        let parsed = parse_profile_detailed(t).map_err(|e| match e {
            ProfileError::ResourceLimitExceeded => ImportError::ResourceLimitExceeded(
                "structured profile exceeds importer resource limits".into(),
            ),
            ProfileError::InvalidJson => {
                ImportError::InvalidInput("structured profile could not be parsed".into())
            }
            ProfileError::MissingOutbounds => {
                ImportError::InvalidInput("structured profile contains no outbound entries".into())
            }
            ProfileError::InvalidProfileSection => ImportError::InvalidInput(
                "structured profile section is malformed or exceeds importer limits".into(),
            ),
            ProfileError::UnsupportedSingBoxVersion => ImportError::InvalidInput(
                "the requested sing-box schema version is not enabled in this build".into(),
            ),
        })?;
        let mut doc = ImportDocument {
            source: Some(proxy_import_model::ImportSource {
                importer_id: "structured-json".into(),
                format: "structured-json".into(),
                format_version: None,
                display_name: input.name.map(str::to_owned),
            }),
            ..ImportDocument::default()
        };
        doc.nodes = parsed.nodes;
        #[cfg(feature = "sing-box-core")]
        if let Some(profile) = singbox_profile_metadata(t) {
            if let Some(source) = doc.source.as_mut() {
                source.format = "sing-box".into();
            }
            for section in profile.sections["sing-box"].fields.keys() {
                // Outbounds are retained as source profile data; only skipped
                // outbound entries are counted by the parser report below.
                if section == "outbounds" {
                    continue;
                }
                let reason = match section.as_str() {
                    "endpoints" => {
                        "sing-box endpoint objects were archived as profile data; they are not standalone proxy nodes"
                    }
                    "inbounds" => {
                        "sing-box inbound objects were archived as profile data; they are not standalone proxy nodes"
                    }
                    "route" => {
                        "sing-box route settings were archived as profile data; routing rules are not activated"
                    }
                    "dns" => {
                        "sing-box DNS settings were archived as profile data; DNS configuration is not activated"
                    }
                    "experimental" => {
                        "sing-box experimental settings were archived as profile data; experimental features are not activated"
                    }
                    _ => "sing-box profile section was archived without runtime activation",
                };
                doc.report.skipped.push(SkippedEntry {
                    location: Some(ImportLocation {
                        entry: None,
                        path: Some(section.clone()),
                        label: None,
                    }),
                    reason: reason.into(),
                });
            }
            doc.profile = Some(profile);
        }
        #[cfg(feature = "sip008")]
        if let Some(profile) = sip008_profile_metadata(t) {
            if let Some(source) = doc.source.as_mut() {
                source.format = "sip008".into();
                source.format_version = profile.format_version.clone();
            }
            if let Some(fields) = profile
                .sections
                .get("sip008")
                .map(|section| &section.fields)
            {
                for (key, value) in fields {
                    if key.ends_with("_servers")
                        && key != "servers"
                        && value.as_array().is_some_and(|servers| !servers.is_empty())
                    {
                        doc.report.skipped.push(SkippedEntry {
                            location: Some(ImportLocation { entry: None, path: Some(key.clone()), label: None }),
                            reason: "SIP008 extension server family is preserved as profile data but is not converted into standalone nodes".into(),
                        });
                    }
                }
            }
            doc.profile = Some(profile);
        }
        for skipped in parsed.skipped {
            doc.report.skipped.push(SkippedEntry {
                location: Some(ImportLocation {
                    entry: Some(skipped.index),
                    path: Some(format!("outbounds[{}]", skipped.index - 1)),
                    label: None,
                }),
                reason: skipped.reason.into(),
            });
        }
        doc.report.imported_entries = doc.nodes.len();
        doc.report.rejected_entries = doc.report.skipped.len();
        report_nodes(&doc.nodes, &mut doc.report, "structured-json");
        Ok(doc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_openconnect_endpoint_schema_is_validated_and_archived() {
        let input = r#"{
            "endpoints": [{
                "type": "openconnect",
                "tag": "openconnect-fixture",
                "server": "vpn.fixture.invalid",
                "flavor": "anyconnect",
                "username": "synthetic-user",
                "password": "synthetic-password",
                "auth_group": "employees",
                "cookie": "webvpn=synthetic-cookie",
                "token": {"mode": "totp", "secret": "JBSWY3DPEHPK3PXP", "counter": 0},
                "reported_os": "Linux",
                "user_agent": "synthetic-agent",
                "version": "v9.21",
                "local_hostname": "proxyctl-fixture",
                "mobile": {
                    "platform_version": "synthetic-os",
                    "device_type": "synthetic-device",
                    "device_unique_id": "synthetic-device-id"
                },
                "csd": {"wrapper_path": "/usr/libexec/csd-wrapper"},
                "hip": {"wrapper_path": "/usr/libexec/hip-wrapper"},
                "tncc": {
                    "wrapper_path": "/usr/libexec/tncc-wrapper",
                    "device_id": "synthetic-tncc-device",
                    "user_agent": "synthetic-tncc-agent",
                    "machine_identification_enabled": true,
                    "certificates": [{"certificate": ["synthetic-machine-certificate"]}]
                },
                "fortinet_host_check": {
                    "hostcheck": "synthetic-host-check",
                    "check_virtual_desktop": "synthetic-desktop-check"
                },
                "no_udp": false,
                "dtls_local_port": 443,
                "compression_disabled": true,
                "compression_mode": "stateless",
                "ipv6_disabled": false,
                "http_keepalive_disabled": false,
                "xml_post_disabled": false,
                "external_auth_disabled": false,
                "password_authentication_disabled": false,
                "tcp_keep_alive_enabled": true,
                "pfs": true,
                "mtu": 1400,
                "base_mtu": 1406,
                "dpd_interval": "30s",
                "reconnect_timeout": "5m",
                "trojan_interval": "1h",
                "queue_length": 32,
                "allow_insecure_crypto": false,
                "tls": {
                    "server_name": "vpn.fixture.invalid",
                    "peer_fingerprint": ["synthetic-fingerprint"],
                    "certificate_authority": ["synthetic-ca"],
                    "client_certificate": ["synthetic-client-certificate"],
                    "client_key": ["synthetic-client-key"],
                    "client_key_password": "synthetic-key-password",
                    "mca_certificate": ["synthetic-mca-certificate"],
                    "mca_key": ["synthetic-mca-key"],
                    "mca_key_password": "synthetic-mca-password"
                },
                "form_entries": [
                    {"submission_key": "username", "value": "synthetic-user"},
                    {"form_id": "login", "name": "otp", "promote": true}
                ],
                "udp_mapping": "endpoint_independent",
                "udp_filtering": "address_dependent",
                "udp_nat_max": 4096
            }, {
                "type": "openconnect",
                "tag": "openconnect-minimal",
                "server": "minimal.fixture.invalid"
            }]
        }"#;
        let importer = StructuredJsonImporter;
        let input = ImportInput {
            name: Some("sing-box-openconnect-endpoints.json"),
            bytes: input.as_bytes(),
        };
        let document = importer
            .import(&input, &ImportOptions::default())
            .expect("OpenConnect endpoint profile should be retained");
        assert!(document.nodes.is_empty());
        let profile = document.profile.expect("profile should be archived");
        let endpoints = profile.sections["sing-box"].fields["endpoints"]
            .as_array()
            .unwrap();
        assert_eq!(endpoints.len(), 2);
        assert_eq!(endpoints[0]["type"], "openconnect");
        assert_eq!(endpoints[0]["token"]["mode"], "totp");
        assert_eq!(
            endpoints[0]["mobile"]["device_unique_id"],
            "synthetic-device-id"
        );
        assert_eq!(endpoints[0]["form_entries"][1]["promote"], true);
        assert_eq!(endpoints[1]["server"], "minimal.fixture.invalid");

        for malformed in [
            r#"{"endpoints":[{"type":"openconnect"}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":""}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"http://vpn.fixture.invalid"}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"https://user@vpn.fixture.invalid"}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"https://vpn.fixture.invalid?x=1"}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"https://vpn.fixture.invalid/#fragment"}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"vpn.fixture.invalid","flavor":"unknown"}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"vpn.fixture.invalid","token":{"mode":"invalid","secret":"x"}}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"vpn.fixture.invalid","token":{"mode":"totp"}}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"vpn.fixture.invalid","token":{"mode":"hotp","secret":"x","secret_path":"/tmp/token"}}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"vpn.fixture.invalid","mobile":{"platform_version":"x"}}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"vpn.fixture.invalid","csd":{"unknown":true}}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"vpn.fixture.invalid","tncc":{"certificates":[{"certificate":false}]}}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"vpn.fixture.invalid","fortinet_host_check":{"unknown":true}}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"vpn.fixture.invalid","form_entries":[{"value":"x"}]}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"vpn.fixture.invalid","form_entries":[{"submission_key":"x","value":"x","promote":true}]}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"vpn.fixture.invalid","dtls_local_port":65536}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"vpn.fixture.invalid","mtu":4294967296}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"vpn.fixture.invalid","mtu":65536}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"vpn.fixture.invalid","base_mtu":65536}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"vpn.fixture.invalid","compression_disabled":true,"compression_mode":"all"}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"vpn.fixture.invalid","tls":{"certificate_authority":["ca"],"certificate_authority_path":"/ca.pem"}}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"vpn.fixture.invalid","form_entries":[{"submission_key":"x","value":"","promote":true}]}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"vpn.fixture.invalid","tcp_keep_alive_interval":"1m","disable_tcp_keep_alive":true}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"vpn.fixture.invalid","dpd_interval":"-1s"}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"vpn.fixture.invalid","reconnect_timeout":"bad"}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"vpn.fixture.invalid","tls":{"client_certificate":["cert"]}}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"vpn.fixture.invalid","tls":{"unknown":true}}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"vpn.fixture.invalid","on_demand":"invalid"}]}"#,
            r#"{"endpoints":[{"type":"openconnect","server":"vpn.fixture.invalid","tcp_keep_alive_enabled":true,"disable_tcp_keep_alive":true}]}"#,
        ] {
            let input = ImportInput {
                name: Some("malformed-sing-box-openconnect-endpoint.json"),
                bytes: malformed.as_bytes(),
            };
            assert!(
                importer.import(&input, &ImportOptions::default()).is_err(),
                "malformed OpenConnect endpoint should be rejected: {malformed}"
            );
        }
    }

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_tailscale_endpoint_schema_is_validated_and_archived() {
        let input = r#"{
            "endpoints": [{
                "type": "tailscale",
                "tag": "tailnet",
                "state_directory": "tailscale-state",
                "auth_key": "tskey-auth-synthetic",
                "control_url": "https://control.fixture.invalid",
                "ephemeral": true,
                "hostname": "proxyctl-fixture",
                "accept_routes": true,
                "exit_node": "100.64.0.10",
                "exit_node_allow_lan_access": true,
                "advertise_routes": ["192.0.2.0/24", "2001:db8:1::/48"],
                "advertise_tags": ["tag:proxy", "tag:fixture"],
                "listen_port": 41641,
                "relay_server_port": 3478,
                "relay_server_static_endpoints": ["192.0.2.10:3478", "[2001:db8::10]:3478"],
                "system_interface": false,
                "system_interface_name": "tailscale0",
                "system_interface_mtu": 1280,
                "udp_timeout": "30s",
                "ssh_server": {
                    "enabled": true,
                    "disable_pty": true,
                    "disable_sftp": false,
                    "disable_forwarding": true
                },
                "taildrop_directory": "Taildrop-fixture"
            }, {
                "type": "tailscale",
                "tag": "tailnet-minimal",
                "ssh_server": false
            }]
        }"#;
        let importer = StructuredJsonImporter;
        let input = ImportInput {
            name: Some("sing-box-tailscale-endpoints.json"),
            bytes: input.as_bytes(),
        };
        let document = importer
            .import(&input, &ImportOptions::default())
            .expect("Tailscale endpoint profile should be retained");
        assert!(document.nodes.is_empty());
        let profile = document.profile.expect("profile should be archived");
        let endpoints = profile.sections["sing-box"].fields["endpoints"]
            .as_array()
            .unwrap();
        assert_eq!(endpoints.len(), 2);
        assert_eq!(endpoints[0]["type"], "tailscale");
        assert_eq!(endpoints[0]["advertise_routes"][1], "2001:db8:1::/48");
        assert_eq!(endpoints[0]["ssh_server"]["disable_forwarding"], true);
        assert_eq!(endpoints[1]["ssh_server"], false);

        for malformed in [
            r#"{"endpoints":[{"type":"tailscale","unknown":true}]}"#,
            r#"{"endpoints":[{"type":"tailscale","ephemeral":"yes"}]}"#,
            r#"{"endpoints":[{"type":"tailscale","listen_port":65536}]}"#,
            r#"{"endpoints":[{"type":"tailscale","relay_server_port":65536}]}"#,
            r#"{"endpoints":[{"type":"tailscale","system_interface_mtu":4294967296}]}"#,
            r#"{"endpoints":[{"type":"tailscale","udp_timeout":"not-a-duration"}]}"#,
            r#"{"endpoints":[{"type":"tailscale","udp_timeout":4294967296}]}"#,
            r#"{"endpoints":[{"type":"tailscale","advertise_routes":["192.0.2.0/33"]}]}"#,
            r#"{"endpoints":[{"type":"tailscale","advertise_routes":"192.0.2.0/24"}]}"#,
            r#"{"endpoints":[{"type":"tailscale","advertise_routes":["0.0.0.0/0"]}]}"#,
            r#"{"endpoints":[{"type":"tailscale","advertise_routes":["::/0"]}]}"#,
            r#"{"endpoints":[{"type":"tailscale","advertise_exit_node":true,"exit_node":"100.64.0.10"}]}"#,
            r#"{"endpoints":[{"type":"tailscale","advertise_tags":[1]}]}"#,
            r#"{"endpoints":[{"type":"tailscale","relay_server_static_endpoints":["not-an-address"]}]}"#,
            r#"{"endpoints":[{"type":"tailscale","ssh_server":"enabled"}]}"#,
            r#"{"endpoints":[{"type":"tailscale","ssh_server":{"enabled":true,"unknown":true}}]}"#,
            r#"{"endpoints":[{"type":"tailscale","ssh_server":{"disable_pty":1}}]}"#,
            r#"{"endpoints":[{"type":"tailscale","on_demand":"invalid"}]}"#,
        ] {
            let input = ImportInput {
                name: Some("malformed-sing-box-tailscale-endpoint.json"),
                bytes: malformed.as_bytes(),
            };
            assert!(
                importer.import(&input, &ImportOptions::default()).is_err(),
                "malformed Tailscale endpoint should be rejected: {malformed}"
            );
        }
    }

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_wireguard_endpoint_schema_is_validated_and_archived() {
        let input = r#"{
            "endpoints": [{
                "type": "wireguard",
                "tag": "wg-client",
                "system": false,
                "name": "wg-fixture",
                "mtu": 1408,
                "address": ["10.0.0.2/32", "2001:db8::2/128"],
                "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "listen_port": 51820,
                "peers": [{
                    "address": "wg.fixture.invalid",
                    "port": 51820,
                    "public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                    "pre_shared_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                    "allowed_ips": ["0.0.0.0/0", "::/0"],
                    "persistent_keepalive_interval": 25,
                    "reserved": [0, 0, 0]
                }],
                "udp_timeout": "30s",
                "udp_mapping": "endpoint_independent",
                "udp_filtering": "address_dependent",
                "udp_nat_max": 4096,
                "workers": 2
            }, {
                "type": "wireguard",
                "tag": "wg-minimal",
                "address": "192.0.2.2/32",
                "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "peers": [{
                    "public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                    "allowed_ips": "192.0.2.0/24"
                }]
            }]
        }"#;
        let importer = StructuredJsonImporter;
        let input = ImportInput {
            name: Some("sing-box-wireguard-endpoints.json"),
            bytes: input.as_bytes(),
        };
        let document = importer
            .import(&input, &ImportOptions::default())
            .expect("WireGuard endpoint profile should be retained");
        assert!(document.nodes.is_empty());
        let profile = document.profile.expect("profile should be archived");
        let endpoints = profile.sections["sing-box"].fields["endpoints"]
            .as_array()
            .unwrap();
        assert_eq!(endpoints.len(), 2);
        assert_eq!(endpoints[0]["type"], "wireguard");
        assert_eq!(
            endpoints[0]["peers"][0]["reserved"],
            serde_json::json!([0, 0, 0])
        );
        assert_eq!(endpoints[1]["address"], "192.0.2.2/32");

        for malformed in [
            r#"{"endpoints":[{"type":"wireguard","address":["10.0.0.2/32"]}]}"#,
            r#"{"endpoints":[{"type":"wireguard","address":["10.0.0.2/33"],"private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}]}"#,
            r#"{"endpoints":[{"type":"wireguard","address":["10.0.0.2/32"],"private_key":"not-base64"}]}"#,
            r#"{"endpoints":[{"type":"wireguard","address":["10.0.0.2/32"],"private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","mtu":4294967296}]}"#,
            r#"{"endpoints":[{"type":"wireguard","address":["10.0.0.2/32"],"private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","listen_port":65536}]}"#,
            r#"{"endpoints":[{"type":"wireguard","address":["10.0.0.2/32"],"private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","workers":1.5}]}"#,
            r#"{"endpoints":[{"type":"wireguard","address":["10.0.0.2/32"],"private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","udp_mapping":"symmetric"}]}"#,
            r#"{"endpoints":[{"type":"wireguard","address":["10.0.0.2/32"],"private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","udp_timeout":"not-a-duration"}]}"#,
            r#"{"endpoints":[{"type":"wireguard","address":["10.0.0.2/32"],"private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","gso":true}]}"#,
            r#"{"endpoints":[{"type":"wireguard","address":["10.0.0.2/32"],"private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","on_demand":"invalid"}]}"#,
            r#"{"endpoints":[{"type":"wireguard","address":["10.0.0.2/32"],"private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","detour":"proxy","listen_port":51820}]}"#,
            r#"{"endpoints":[{"type":"wireguard","address":["10.0.0.2/32"],"private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","peers":[{"public_key":"bad","allowed_ips":["0.0.0.0/0"]}]}]}"#,
            r#"{"endpoints":[{"type":"wireguard","address":["10.0.0.2/32"],"private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","peers":[{"public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","port":65536}] }]}"#,
            r#"{"endpoints":[{"type":"wireguard","address":["10.0.0.2/32"],"private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","peers":[{"public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","allowed_ips":["0.0.0.0/0"],"reserved":[1,2]}]}]}"#,
            r#"{"endpoints":[{"type":"wireguard","address":["10.0.0.2/32"],"private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","peers":[{"public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","allowed_ips":["0.0.0.0/0"],"persistent_keepalive_interval":65536}]}]}"#,
        ] {
            let input = ImportInput {
                name: Some("malformed-sing-box-wireguard-endpoint.json"),
                bytes: malformed.as_bytes(),
            };
            assert!(
                importer.import(&input, &ImportOptions::default()).is_err(),
                "malformed WireGuard endpoint should be rejected: {malformed}"
            );
        }

        let on_demand = r#"{"endpoints":[{"type":"wireguard","address":["10.0.0.2/32"],"private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","on_demand":true}]}"#;
        #[cfg(feature = "sing-box-1-14")]
        assert!(
            parse_profile_detailed_with_singbox_version(on_demand, SingBoxVersion::V1_14_10)
                .is_err(),
            "stable 1.14 must reject the beta-only WireGuard on_demand option"
        );
        #[cfg(feature = "sing-box-1-15")]
        assert!(
            parse_profile_detailed_with_singbox_version(on_demand, SingBoxVersion::V1_15_0Beta4)
                .is_ok(),
            "1.15 must accept the WireGuard on_demand option"
        );
    }

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_endpoint_only_profiles_are_archived_without_flattening() {
        let input = r#"{
            "endpoints": [{
                "type": "openvpn-client",
                "tag": "vpn-client",
                "server": "vpn.fixture.invalid",
                "server_port": 1194,
                "username": "synthetic-user",
                "password": "synthetic-password",
                "tls": {},
                "pull_filters": [{"action": "accept", "text": "route"}]
            }, {
                "type": "openvpn-client",
                "tag": "vpn-static-key",
                "mode": "static_key",
                "servers": [
                    {"server": "first.fixture.invalid", "server_port": 1194, "network": "udp"},
                    {"server": "second.fixture.invalid", "server_port": 443, "network": "tcp"}
                ],
                "remote_random": true,
                "network": "udp",
                "address": ["10.0.0.2/24", "2001:db8::2/64"],
                "peer_address": "10.0.0.1",
                "peer_address_ipv6": "2001:db8::1",
                "topology": "p2p",
                "static_key": ["synthetic-static-key"],
                "key_direction": "client",
                "cipher": "AES-256-CBC",
                "mtu": 1400,
                "udp_timeout": 30,
                "tls_timeout": "0s"
            }, {
                "type": "openvpn-client",
                "tag": "vpn-tls-control-wrap",
                "server": "tls.fixture.invalid",
                "server_port": 1194,
                "tls": {
                    "server_name": "tls.fixture.invalid",
                    "server_name_type": "name",
                    "certificate": ["synthetic-ca"],
                    "client_certificate": ["synthetic-client-cert"],
                    "client_key": ["synthetic-client-key"],
                    "peer_fingerprint": ["synthetic-fingerprint"],
                    "remote_certificate_tls": "server",
                    "version_min": "1.2",
                    "version_max": "1.3",
                    "control_wrap": {
                        "type": "tls_auth",
                        "key": ["synthetic-control-key"],
                        "direction": "client"
                    }
                },
                "data_ciphers": ["AES-256-GCM", "CHACHA20-POLY1305"],
                "mss_fix": 1450,
                "udp_timeout": "30s"
            }]
        }"#;

        let importer = StructuredJsonImporter;
        let input = ImportInput {
            name: Some("sing-box-endpoints.json"),
            bytes: input.as_bytes(),
        };
        let document = importer
            .import(&input, &ImportOptions::default())
            .expect("endpoint profile should be retained");
        assert!(document.nodes.is_empty());
        let profile = document
            .profile
            .expect("profile section should be archived");
        assert_eq!(profile.format, "sing-box");
        assert_eq!(
            profile.sections["sing-box"].fields["endpoints"]
                .as_array()
                .unwrap()
                .len(),
            3
        );
        assert_eq!(
            profile.sections["sing-box"].fields["endpoints"][0]["type"],
            "openvpn-client"
        );
        assert_eq!(
            profile.sections["sing-box"].fields["endpoints"][1]["mode"],
            "static_key"
        );
        assert_eq!(
            profile.sections["sing-box"].fields["endpoints"][2]["tls"]["control_wrap"]["type"],
            "tls_auth"
        );
        assert_eq!(
            document.report.skipped[0].reason,
            "sing-box endpoint objects were archived as profile data; they are not standalone proxy nodes"
        );

        for malformed in [
            r#"{"endpoints":{}}"#,
            r#"{"endpoints":[null]}"#,
            r#"{"endpoints":[{"tag":"missing-type"}]}"#,
            r#"{"endpoints":[{"type":"openvpn-client","tag":42}]}"#,
            r#"{"endpoints":[{"type":"openvpn-client","tag":"missing-server"}]}"#,
            r#"{"endpoints":[{"type":"openvpn-client","tag":"no-tls","server":"vpn.fixture.invalid","server_port":1194}]}"#,
            r#"{"endpoints":[{"type":"openvpn-client","tag":"tls-without-server","tls":{}}]}"#,
            r#"{"endpoints":[{"type":"openvpn-client","tag":"bad-mode","server":"vpn.fixture.invalid","server_port":1194,"tls":{},"mode":"static_key"}]}"#,
            r#"{"endpoints":[{"type":"openvpn-client","tag":"bad-network","server":"vpn.fixture.invalid","server_port":1194,"tls":{},"network":"icmp"}]}"#,
            r#"{"endpoints":[{"type":"openvpn-client","tag":"future-field","server":"vpn.fixture.invalid","server_port":1194,"tls":{},"on_demand":"invalid"}]}"#,
            r#"{"endpoints":[{"type":"openvpn-client","tag":"server-conflict","server":"vpn.fixture.invalid","server_port":1194,"servers":[{"server":"other.fixture.invalid","server_port":443}],"tls":{}}]}"#,
            r#"{"endpoints":[{"type":"openvpn-client","tag":"missing-port","server":"vpn.fixture.invalid","tls":{}}]}"#,
            r#"{"endpoints":[{"type":"openvpn-client","tag":"bad-remote","servers":[{"server":"vpn.fixture.invalid","server_port":1194,"network":"icmp"}],"tls":{}}]}"#,
            r#"{"endpoints":[{"type":"openvpn-client","tag":"bad-prefix","mode":"static_key","server":"vpn.fixture.invalid","server_port":1194,"address":["10.0.0.2/33"],"peer_address":"10.0.0.1","static_key":["key"]}]}"#,
            r#"{"endpoints":[{"type":"openvpn-client","tag":"missing-peer","mode":"static_key","server":"vpn.fixture.invalid","server_port":1194,"address":["10.0.0.2/24"],"static_key":["key"]}]}"#,
            r#"{"endpoints":[{"type":"openvpn-client","tag":"bad-peer-family","mode":"static_key","server":"vpn.fixture.invalid","server_port":1194,"address":["10.0.0.2/24"],"peer_address":"2001:db8::1","static_key":["key"]}]}"#,
            r#"{"endpoints":[{"type":"openvpn-client","tag":"tls-mode-key","server":"vpn.fixture.invalid","server_port":1194,"tls":{},"static_key":["key"]}]}"#,
            r#"{"endpoints":[{"type":"openvpn-client","tag":"static-mode-tls","mode":"static_key","server":"vpn.fixture.invalid","server_port":1194,"tls":{},"address":["10.0.0.2/24"],"peer_address":"10.0.0.1","static_key":["key"]}]}"#,
            r#"{"endpoints":[{"type":"openvpn-client","tag":"static-mode-auth","mode":"static_key","server":"vpn.fixture.invalid","server_port":1194,"username":"user","address":["10.0.0.2/24"],"peer_address":"10.0.0.1","static_key":["key"]}]}"#,
            r#"{"endpoints":[{"type":"openvpn-client","tag":"static-mode-ciphers","mode":"static_key","server":"vpn.fixture.invalid","server_port":1194,"data_ciphers":["AES-256-GCM"],"address":["10.0.0.2/24"],"peer_address":"10.0.0.1","static_key":["key"]}]}"#,
            r#"{"endpoints":[{"type":"openvpn-client","tag":"static-mode-timing","mode":"static_key","server":"vpn.fixture.invalid","server_port":1194,"tls_timeout":"1s","address":["10.0.0.2/24"],"peer_address":"10.0.0.1","static_key":["key"]}]}"#,
            r#"{"endpoints":[{"type":"openvpn-client","tag":"udp-timeout-overflow","server":"vpn.fixture.invalid","server_port":1194,"tls":{},"udp_timeout":4294967296}]}"#,
            r#"{"endpoints":[{"type":"openvpn-client","tag":"bad-tls-enum","server":"vpn.fixture.invalid","server_port":1194,"tls":{"server_name_type":"wildcard"}}]}"#,
            r#"{"endpoints":[{"type":"openvpn-client","tag":"bad-tls-field","server":"vpn.fixture.invalid","server_port":1194,"tls":{"unknown":true}}]}"#,
            r#"{"endpoints":[{"type":"openvpn-client","tag":"eku-conflict","server":"vpn.fixture.invalid","server_port":1194,"tls":{"remote_certificate_eku":"serverAuth","remote_certificate_tls":"server"}}]}"#,
            r#"{"endpoints":[{"type":"openvpn-client","tag":"wrap-direction","server":"vpn.fixture.invalid","server_port":1194,"tls":{"control_wrap":{"type":"tls_crypt","key":["key"],"direction":"client"}}}]}"#,
            r#"{"endpoints":[{"type":"openvpn-client","tag":"bad-control-wrap","server":"vpn.fixture.invalid","server_port":1194,"tls":{"control_wrap":{"type":"tls_auth","direction":"server"}}}]}"#,
            r#"{"endpoints":[{"type":"openvpn-client","tag":"bad-udp-nat","server":"vpn.fixture.invalid","server_port":1194,"tls":{},"udp_mapping":"symmetric"}]}"#,
        ] {
            let input = ImportInput {
                name: Some("malformed-sing-box-endpoints.json"),
                bytes: malformed.as_bytes(),
            };
            assert!(importer.import(&input, &ImportOptions::default()).is_err());
        }
    }

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_inbound_only_profiles_are_archived_without_activation() {
        let input = r#"{
            "inbounds": [{
                "type": "mixed",
                "tag": "local-listener",
                "listen": "127.0.0.1",
                "listen_port": 2080
            }]
        }"#;
        let importer = StructuredJsonImporter;
        let input = ImportInput {
            name: Some("sing-box-inbounds.json"),
            bytes: input.as_bytes(),
        };
        let document = importer
            .import(&input, &ImportOptions::default())
            .expect("inbound profile should be retained");
        assert!(document.nodes.is_empty());
        let profile = document
            .profile
            .expect("profile section should be archived");
        assert_eq!(
            profile.sections["sing-box"].fields["inbounds"][0]["type"],
            "mixed"
        );
        assert_eq!(
            document.report.skipped[0]
                .location
                .as_ref()
                .unwrap()
                .path
                .as_deref(),
            Some("inbounds")
        );
        assert_eq!(
            document.report.skipped[0].reason,
            "sing-box inbound objects were archived as profile data; they are not standalone proxy nodes"
        );

        for malformed in [
            r#"{"inbounds":{}}"#,
            r#"{"inbounds":[null]}"#,
            r#"{"inbounds":[{"tag":"missing-type"}]}"#,
            r#"{"inbounds":[{"type":"mixed","tag":42}]}"#,
        ] {
            let input = ImportInput {
                name: Some("malformed-sing-box-inbounds.json"),
                bytes: malformed.as_bytes(),
            };
            assert!(importer.import(&input, &ImportOptions::default()).is_err());
        }
    }

    #[cfg(all(
        feature = "sing-box-core",
        any(feature = "sing-box-1-14", feature = "sing-box-1-15")
    ))]
    fn assert_singbox_basic_inbound_schema(version: SingBoxVersion) {
        let parse = |inbound: &str| {
            let input = format!(
                r#"{{"dns":{{"servers":[{{"type":"local","tag":"dns-fixture"}}]}},"inbounds":[{inbound}]}}"#
            );
            parse_profile_detailed_with_singbox_version(&input, version)
        };

        for valid in [
            r#"{"type":"direct","tag":"direct-fixture","listen":"127.0.0.1","listen_port":0,"network":["tcp","udp"],"override_address":"192.0.2.10","override_port":null}"#,
            r#"{"type":"direct","routing_mark":"0x45bc","override_port":443}"#,
            r#"{"type":"direct","routing_mark":"1_000"}"#,
            r#"{"type":"direct","routing_mark":"0_7"}"#,
            r#"{"type":"redirect","tag":"redirect-fixture","listen":"0.0.0.0","listen_port":1234,"proxy_protocol":false}"#,
            r#"{"type":"tproxy","tag":"tproxy-fixture","listen":"127.0.0.1","network":"udp","udp_mapping":null,"udp_filtering":null,"udp_nat_max":null}"#,
            r#"{"type":"tproxy","udp_mapping":"address_dependent","udp_filtering":"endpoint_independent","udp_nat_max":1024}"#,
            r#"{"type":"socks","tag":"socks-fixture","listen":"127.0.0.1","users":[{"username":"fixture-user","password":"fixture-password"}],"domain_resolver":null}"#,
            r#"{"type":"socks","domain_resolver":{"server":"dns-fixture","client_subnet":"192.0.2.0/24","rewrite_ttl":null}}"#,
            r#"{"type":"direct","listen":"192.0.2.1","listen_port":1080,"bind_interface":"eth0","routing_mark":"0x45bc","reuse_addr":true,"disable_tcp_keep_alive":true,"tcp_keep_alive":"5m","tcp_keep_alive_interval":"30s","tcp_fast_open":true,"tcp_multi_path":false,"udp_fragment":true,"udp_timeout":30}"#,
            r#"{"type":"redirect","listen":"fe80::1%eth0","listen_port":1080}"#,
            r#"{"type":"socks","listen":null,"listen_port":null,"sniff":false,"sniff_override_destination":false,"sniff_timeout":"0s","domain_strategy":"as_is","udp_disable_domain_unmapping":false}"#,
        ] {
            assert!(
                parse(valid).is_ok(),
                "valid basic inbound must be accepted for {version:?}: {valid}"
            );
        }

        for invalid in [
            r#"{"type":"direct","unknown_option":true}"#,
            r#"{"type":"redirect","network":"tcp"}"#,
            r#"{"type":"tproxy","unknown_option":true}"#,
            r#"{"type":"socks","unknown_option":true}"#,
            r#"{"type":"direct","network":"icmp"}"#,
            r#"{"type":"tproxy","network":["tcp","icmp"]}"#,
            r#"{"type":"direct","listen_port":65536}"#,
            r#"{"type":"direct","listen":"listener.fixture.invalid"}"#,
            r#"{"type":"direct","listen":"fe80::1%"}"#,
            r#"{"type":"direct","listen_port":"1080"}"#,
            r#"{"type":"direct","bind_interface":42}"#,
            r#"{"type":"direct","reuse_addr":"true"}"#,
            r#"{"type":"direct","routing_mark":null}"#,
            r#"{"type":"direct","routing_mark":4294967296}"#,
            r#"{"type":"direct","routing_mark":"not-a-mark"}"#,
            r#"{"type":"direct","routing_mark":"0x100000000"}"#,
            r#"{"type":"direct","listen":[]}"#,
            r#"{"type":"direct","override_address":42}"#,
            r#"{"type":"direct","udp_fragment":1}"#,
            r#"{"type":"direct","tcp_fast_open":"yes"}"#,
            r#"{"type":"direct","tcp_keep_alive":"not-a-duration"}"#,
            r#"{"type":"direct","udp_timeout":"not-a-duration"}"#,
            r#"{"type":"direct","proxy_protocol_accept_no_header":true}"#,
            r#"{"type":"direct","sniff_override_destination":true}"#,
            r#"{"type":"direct","sniff_timeout":"1s"}"#,
            r#"{"type":"direct","domain_strategy":"prefer_ipv4"}"#,
            r#"{"type":"direct","udp_disable_domain_unmapping":true}"#,
            r#"{"type":"direct","routing_mark":"1__000"}"#,
            r#"{"type":"direct","routing_mark":"0x__45"}"#,
            r#"{"type":"direct","override_port":65536}"#,
            r#"{"type":"tproxy","udp_mapping":"symmetric"}"#,
            r#"{"type":"tproxy","udp_filtering":"symmetric"}"#,
            r#"{"type":"tproxy","udp_nat_max":4294967296}"#,
            r#"{"type":"socks","users":[{"username":42,"password":"secret"}]}"#,
            r#"{"type":"socks","domain_resolver":{"server":42}}"#,
            r#"{"type":"socks","domain_resolver":{"server":"dns-fixture","client_subnet":"not-an-ip"}}"#,
            r#"{"type":"socks","domain_resolver":{"server":"dns-fixture","rewrite_ttl":4294967296}}"#,
            r#"{"type":"redirect","proxy_protocol":true}"#,
            r#"{"type":"socks","sniff":true}"#,
        ] {
            assert!(
                parse(invalid).is_err(),
                "invalid basic inbound must be rejected for {version:?}: {invalid}"
            );
        }
    }

    #[cfg(all(feature = "sing-box-core", feature = "sing-box-1-14"))]
    #[test]
    fn singbox_114_basic_inbound_schemas_match_tagged_options() {
        assert_singbox_basic_inbound_schema(SingBoxVersion::V1_14_10);
    }

    #[cfg(all(feature = "sing-box-core", feature = "sing-box-1-15"))]
    #[test]
    fn singbox_115_basic_inbound_schemas_match_tagged_options() {
        assert_singbox_basic_inbound_schema(SingBoxVersion::V1_15_0Beta4);
    }

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_route_only_profiles_are_archived_without_activation() {
        let input = r#"{
            "route": {
                "rules": [{
                    "domain": ["example.invalid"],
                    "action": "reject"
                }]
            }
        }"#;
        let importer = StructuredJsonImporter;
        let input = ImportInput {
            name: Some("sing-box-route.json"),
            bytes: input.as_bytes(),
        };
        let document = importer
            .import(&input, &ImportOptions::default())
            .expect("route profile should be retained");
        assert!(document.nodes.is_empty());
        let profile = document
            .profile
            .expect("profile section should be archived");
        assert_eq!(
            profile.sections["sing-box"].fields["route"]["rules"][0]["action"],
            "reject"
        );
        assert_eq!(
            document.report.skipped[0].reason,
            "sing-box route settings were archived as profile data; routing rules are not activated"
        );

        let malformed = r#"{"route":[]}"#;
        let input = ImportInput {
            name: Some("malformed-sing-box-route.json"),
            bytes: malformed.as_bytes(),
        };
        assert!(importer.import(&input, &ImportOptions::default()).is_err());
    }

    #[cfg(all(
        feature = "sing-box-core",
        any(feature = "sing-box-1-14", feature = "sing-box-1-15")
    ))]
    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_dns_only_profiles_are_archived_without_activation() {
        let input = r#"{
            "dns": {
                "servers": [{
                    "type": "https",
                    "tag": "dns-fixture",
                    "server": "dns.fixture.invalid",
                    "path": "/dns-query"
                }],
                "final": "dns-fixture"
            }
        }"#;
        let importer = SingBoxJsonImporter::new(default_singbox_version());
        let input = ImportInput {
            name: Some("sing-box-dns.json"),
            bytes: input.as_bytes(),
        };
        assert_eq!(
            importer.detect(&input).confidence,
            proxy_import_api::DetectionConfidence::Probable
        );
        let document = importer
            .import(&input, &ImportOptions::default())
            .expect("DNS profile should be retained");
        assert!(document.nodes.is_empty());
        let profile = document
            .profile
            .expect("profile section should be archived");
        assert_eq!(
            profile.sections["sing-box"].fields["dns"]["final"],
            "dns-fixture"
        );
        assert_eq!(
            document.report.skipped[0].reason,
            "sing-box DNS settings were archived as profile data; DNS configuration is not activated"
        );

        let malformed = r#"{"dns":[]}"#;
        let input = ImportInput {
            name: Some("malformed-sing-box-dns.json"),
            bytes: malformed.as_bytes(),
        };
        assert!(importer.import(&input, &ImportOptions::default()).is_err());
    }

    #[cfg(all(
        feature = "sing-box-core",
        any(feature = "sing-box-1-14", feature = "sing-box-1-15")
    ))]
    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_experimental_only_profiles_are_archived_without_activation() {
        let input = r#"{
            "experimental": {
                "cache_file": {
                    "enabled": true,
                    "path": "cache.db",
                    "store_fakeip": true
                },
                "clash_api": {
                    "external_controller": "127.0.0.1:9090"
                }
            }
        }"#;
        let importer = SingBoxJsonImporter::new(default_singbox_version());
        let input = ImportInput {
            name: Some("sing-box-experimental.json"),
            bytes: input.as_bytes(),
        };
        assert_eq!(
            importer.detect(&input).confidence,
            proxy_import_api::DetectionConfidence::Probable
        );
        let document = importer
            .import(&input, &ImportOptions::default())
            .expect("experimental profile should be retained");
        assert!(document.nodes.is_empty());
        let profile = document
            .profile
            .expect("profile section should be archived");
        assert_eq!(
            profile.sections["sing-box"].fields["experimental"]["cache_file"]["enabled"],
            true
        );
        assert_eq!(
            document.report.skipped[0].reason,
            "sing-box experimental settings were archived as profile data; experimental features are not activated"
        );

        let malformed = r#"{"experimental":[]}"#;
        let input = ImportInput {
            name: Some("malformed-sing-box-experimental.json"),
            bytes: malformed.as_bytes(),
        };
        assert!(importer.import(&input, &ImportOptions::default()).is_err());
    }

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_shadowtls_versions_and_tls_are_preserved() {
        let input = r#"{"outbounds":[{"type":"shadowtls","tag":"shadowtls-v3","server":"shadowtls.fixture.invalid","server_port":443,"version":3,"password":"synthetic-shadowtls-password","tls":{"enabled":true,"server_name":"cover.fixture.invalid","alpn":["h2"]}}]}"#;
        let parsed = parse_profile(input).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].protocol, Protocol::ShadowTls);
        assert_eq!(parsed[0].option("version").unwrap(), "3");
        assert_eq!(
            parsed[0].secret.as_ref().unwrap().expose(),
            "synthetic-shadowtls-password"
        );
        assert_eq!(parsed[0].option("security").unwrap(), "tls");
        assert_eq!(parsed[0].option("sni").unwrap(), "cover.fixture.invalid");
        assert_eq!(
            parsed[0]
                .option_entries
                .iter()
                .find(|entry| entry.key == "alpn")
                .unwrap()
                .value,
            serde_json::json!(["h2"])
        );

        let v1 = r#"{"outbounds":[{"type":"shadowtls","server":"shadowtls-v1.fixture.invalid","server_port":443,"tls":{"enabled":true}}]}"#;
        let parsed = parse_profile(v1).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].option("version").unwrap(), "1");
        assert!(parsed[0].secret.is_none());

        for invalid in [
            r#"{"outbounds":[{"type":"shadowtls","server":"bad.invalid","server_port":443,"version":4,"tls":{}}]}"#,
            r#"{"outbounds":[{"type":"shadowtls","server":"bad.invalid","server_port":443,"version":1,"password":"not-valid-for-v1","tls":{}}]}"#,
            r#"{"outbounds":[{"type":"shadowtls","server":"bad.invalid","server_port":443}]}"#,
            r#"{"outbounds":[{"type":"shadowtls","server":"bad.invalid","server_port":443,"tls":{},"unknown_option":true}]}"#,
        ] {
            assert!(parse_profile(invalid).unwrap().is_empty());
        }
    }

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_snell_v4_and_v6_fields_are_validated_and_preserved() {
        let v4 = r#"{"outbounds":[{"type":"snell","tag":"snell-v4","server":"snell.fixture.invalid","server_port":443,"version":4,"psk":"synthetic-snell-psk","userkey":"synthetic-user-key","reuse":true,"network":"udp","obfs_mode":"http","obfs_host":"cover.fixture.invalid"}]}"#;
        let parsed = parse_profile(v4).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].protocol, Protocol::Snell);
        assert_eq!(
            parsed[0].identity.as_ref().map(|value| value.expose()),
            Some("synthetic-user-key")
        );
        assert_eq!(
            parsed[0].secret.as_ref().unwrap().expose(),
            "synthetic-snell-psk"
        );
        for (key, expected) in [
            ("version", "4"),
            ("userkey", "synthetic-user-key"),
            ("reuse", "true"),
            ("network", "udp"),
            ("obfs_mode", "http"),
            ("obfs_host", "cover.fixture.invalid"),
        ] {
            assert_eq!(
                parsed[0].option(key).and_then(Value::as_str),
                Some(expected)
            );
        }

        let v6 = r#"{"outbounds":[{"type":"snell","server":"snell-v6.fixture.invalid","server_port":443,"version":6,"psk":"123456789012","mode":"unshaped","reuse":false,"network":"tcp"}]}"#;
        let parsed = parse_profile(v6).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed[0].option("version").and_then(Value::as_str),
            Some("6")
        );
        assert_eq!(
            parsed[0].option("snell_mode").and_then(Value::as_str),
            Some("unshaped")
        );
        assert_eq!(
            parsed[0].option("reuse").and_then(Value::as_str),
            Some("false")
        );

        for invalid in [
            r#"{"outbounds":[{"type":"snell","server":"bad.invalid","server_port":443,"version":5,"psk":"secret"}]}"#,
            r#"{"outbounds":[{"type":"snell","server":"bad.invalid","server_port":443,"version":6,"psk":"short","mode":"default"}]}"#,
            r#"{"outbounds":[{"type":"snell","server":"bad.invalid","server_port":443,"version":4,"psk":"secret","mode":"default"}]}"#,
            r#"{"outbounds":[{"type":"snell","server":"bad.invalid","server_port":443,"version":6,"psk":"123456789012","obfs_mode":"http"}]}"#,
            r#"{"outbounds":[{"type":"snell","server":"bad.invalid","server_port":443,"version":4,"psk":"secret","reuse":"yes"}]}"#,
            r#"{"outbounds":[{"type":"snell","server":"bad.invalid","server_port":443,"version":4,"psk":"secret","unknown_option":true}]}"#,
        ] {
            assert!(parse_profile(invalid).unwrap().is_empty());
        }
    }

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_ssh_password_and_private_key_fields_are_preserved() {
        let password = r#"{"outbounds":[{"type":"ssh","tag":"ssh-password","server":"ssh.fixture.invalid","password":"synthetic-ssh-password","user":"deploy","host_key":["ssh-ed25519 AAAATEST"],"host_key_algorithms":["ssh-ed25519"],"client_version":"SSH-2.0-fixture","cipher":["aes128-ctr"],"mac":["hmac-sha2-256"],"kex_algorithm":["curve25519-sha256"]}]}"#;
        let parsed = parse_profile(password).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].protocol, Protocol::Ssh);
        assert_eq!(parsed[0].port, 22);
        assert_eq!(
            parsed[0].identity.as_ref().map(|value| value.expose()),
            Some("deploy")
        );
        assert_eq!(
            parsed[0].secret.as_ref().unwrap().expose(),
            "synthetic-ssh-password"
        );
        assert_eq!(
            parsed[0]
                .option_entries
                .iter()
                .find(|entry| entry.key == "host_key")
                .unwrap()
                .value,
            serde_json::json!(["ssh-ed25519 AAAATEST"])
        );
        assert_eq!(
            parsed[0]
                .option_entries
                .iter()
                .find(|entry| entry.key == "cipher")
                .unwrap()
                .value,
            serde_json::json!(["aes128-ctr"])
        );
        assert_eq!(
            parsed[0].option("client_version").unwrap(),
            "SSH-2.0-fixture"
        );

        let key = r#"{"outbounds":[{"type":"ssh","server":"ssh-key.fixture.invalid","server_port":2222,"private_key":"synthetic-private-key","private_key_passphrase":"synthetic-key-passphrase","host_key_algorithms":[]}]}"#;
        let parsed = parse_profile(key).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed[0].identity.as_ref().map(|value| value.expose()),
            Some("root")
        );
        assert_eq!(parsed[0].port, 2222);
        assert!(parsed[0].secret.is_none());
        for key in ["private_key", "private_key_passphrase"] {
            assert!(
                parsed[0]
                    .option_entries
                    .iter()
                    .any(|entry| entry.key == key)
            );
        }

        let key_path = r#"{"outbounds":[{"type":"ssh","server":"ssh-path.fixture.invalid","server_port":2222,"private_key_path":"/home/example/.ssh/id_ed25519","private_key_passphrase":"synthetic-path-passphrase"}]}"#;
        let parsed = parse_profile(key_path).unwrap();
        assert_eq!(parsed.len(), 1);
        for key in ["private_key_path", "private_key_passphrase"] {
            assert!(
                parsed[0]
                    .option_entries
                    .iter()
                    .any(|entry| entry.key == key)
            );
        }

        for invalid in [
            r#"{"outbounds":[{"type":"ssh","server":"bad.invalid","password":7}]}"#,
            r#"{"outbounds":[{"type":"ssh","server":"bad.invalid","host_key":{}}]}"#,
            r#"{"outbounds":[{"type":"ssh","server":"bad.invalid","host_key":[7]}]}"#,
            r#"{"outbounds":[{"type":"ssh","server":"bad.invalid","private_key_passphrase":"orphaned"}]}"#,
            r#"{"outbounds":[{"type":"ssh","server":"bad.invalid","dialer_proxy":"other"}]}"#,
        ] {
            assert!(parse_profile(invalid).unwrap().is_empty());
        }
    }

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_non_outbound_root_sections_are_archived_without_flattening() {
        let input = r#"{
            "log": {"level": "warn"},
            "ntp": {"enabled": true, "server": "time.fixture.invalid"},
            "certificate": {"store": "mozilla"},
            "certificate_providers": [{
                "type": "acme",
                "tag": "provider",
                "domain": "example.invalid"
            }],
            "http_clients": [{"tag": "http-client", "engine": "go", "headers": {"X-Trace": "synthetic"}}],
            "network_namespaces": [{"tag": "isolated", "path": "/run/netns/isolated"}],
            "services": [{"type": "derp", "tag": "service", "config_path": "derp-fixture.json", "tls": {"enabled": true, "certificate": ["synthetic-derp-certificate"], "key": ["synthetic-derp-private-key"]}}]
        }"#;
        let parsed = parse_profile_detailed(input).unwrap();
        assert!(parsed.nodes.is_empty());
        assert!(parsed.skipped.is_empty());
        let bytes = input.as_bytes();
        let document = StructuredJsonImporter
            .import(
                &ImportInput {
                    name: Some("profile.json"),
                    bytes,
                },
                &ImportOptions::default(),
            )
            .unwrap();
        let fields = &document.profile.unwrap().sections["sing-box"].fields;
        for key in [
            "log",
            "ntp",
            "certificate",
            "certificate_providers",
            "http_clients",
            "network_namespaces",
            "services",
        ] {
            assert!(fields.contains_key(key), "missing {key}");
        }
    }

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_outbounds_require_valid_root_entry_shapes() {
        for input in [
            r#"{"outbounds":"not-an-array"}"#,
            r#"{"outbounds":[null]}"#,
            r#"{"outbounds":[{"server":"missing-type.fixture.invalid"}]}"#,
            r#"{"outbounds":[{"type":"vless","tag":42}]}"#,
        ] {
            assert_eq!(
                parse_profile_detailed(input).unwrap_err(),
                ProfileError::InvalidProfileSection,
                "{input}"
            );
        }
    }

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_non_outbound_root_sections_require_documented_container_types() {
        for (key, value) in [
            ("log", serde_json::json!([])),
            ("ntp", serde_json::json!("enabled")),
            ("certificate", serde_json::json!([])),
            ("certificate_providers", serde_json::json!({})),
            ("http_clients", serde_json::json!({})),
            ("network_namespaces", serde_json::json!({})),
            ("services", serde_json::json!({})),
        ] {
            let input = serde_json::json!({key: value});
            assert_eq!(
                parse_profile_detailed(&input.to_string()).unwrap_err(),
                ProfileError::InvalidProfileSection,
                "{key}"
            );
        }
    }

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_fixture() {
        let n=parse_profile(r#"{"outbounds":[{"type":"vless","server":"edge.invalid","server_port":443,"uuid":"fixture","tls":{"enabled":true,"server_name":"tls.invalid"}}]}"#).unwrap();
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].option("security").unwrap(), "tls");
        assert_eq!(n[0].option("sni").unwrap(), "tls.invalid");
        assert_eq!(n[0].identity.as_ref().unwrap().expose(), "fixture");
        assert!(n[0].secret.is_none());
    }
    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_tls_advanced_options_are_preserved_verbatim() {
        let input = r#"{"outbounds":[{"type":"vless","server":"tls.fixture.invalid","server_port":443,"uuid":"synthetic","tls":{"enabled":true,"server_name":"sni.fixture.invalid","min_version":"1.2","max_version":"1.3","cipher_suites":["TLS_AES_128_GCM_SHA256"],"fragment":true,"fragment_fallback_delay":"500ms","record_fragment":false,"kernel_tx":true,"handshake_timeout":"15s","ech":{"enabled":true,"config":["-----BEGIN ECH CONFIGS-----","AQ==","-----END ECH CONFIGS-----"]}}}]}"#;
        let parsed = parse_profile(input).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].option("tls_min_version").unwrap(), "1.2");
        assert_eq!(parsed[0].option("tls_max_version").unwrap(), "1.3");
        assert_eq!(
            parsed[0]
                .option_entries
                .iter()
                .find(|entry| entry.key == "tls_fragment")
                .unwrap()
                .value,
            serde_json::json!(true)
        );
        assert_eq!(parsed[0].option("tls_handshake_timeout").unwrap(), "15s");
        assert_eq!(
            parsed[0]
                .option_entries
                .iter()
                .find(|entry| entry.key == "tls_cipher_suites")
                .unwrap()
                .value,
            serde_json::json!(["TLS_AES_128_GCM_SHA256"])
        );
        assert_eq!(
            parsed[0]
                .option_entries
                .iter()
                .find(|entry| entry.key == "tls_ech")
                .unwrap()
                .value,
            serde_json::json!({"enabled":true,"config":["-----BEGIN ECH CONFIGS-----","AQ==","-----END ECH CONFIGS-----"]})
        );
    }

    #[cfg(feature = "xray")]
    #[test]
    fn v2rayn_flattened_xray_outbounds_cover_vless_vmess_shadowsocks_and_socks() {
        let input = r#"{
            "outbounds": [
                {
                    "protocol": "vless",
                    "tag": "v2rayn-vless",
                    "settings": {
                        "address": "vless.flat.fixture.invalid",
                        "port": 5856,
                        "id": "11111111-1111-4111-8111-111111111111",
                        "encryption": "mlkem768x25519plus.native.0rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                        "flow": "xtls-rprx-vision",
                        "email": "vless-user"
                    },
                    "streamSettings": {
                        "network": "raw",
                        "security": "reality",
                        "realitySettings": {
                            "serverName": "play.google.com",
                            "fingerprint": "chrome",
                            "publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                            "shortId": "f4d2522dc36529d1"
                        }
                    }
                },
                {
                    "protocol": "vmess",
                    "tag": "v2rayn-vmess",
                    "settings": {
                        "address": "vmess.flat.fixture.invalid",
                        "port": 18000,
                        "id": "22222222-2222-4222-8222-222222222222",
                        "alterId": 0,
                        "security": "auto",
                        "email": "vmess-user"
                    },
                    "streamSettings": {
                        "network": "ws",
                        "wsSettings": {
                            "path": "/ws",
                            "host": "front.fixture.invalid"
                        }
                    }
                },
                {
                    "protocol": "shadowsocks",
                    "tag": "v2rayn-shadowsocks",
                    "settings": {
                        "address": "ss.flat.fixture.invalid",
                        "port": 8388,
                        "method": "chacha20-ietf-poly1305",
                        "password": "synthetic-ss-password",
                        "level": 0,
                        "ota": false
                    },
                    "streamSettings": { "network": "raw" }
                },
                {
                    "protocol": "socks",
                    "tag": "v2rayn-socks",
                    "settings": {
                        "address": "socks.flat.fixture.invalid",
                        "port": 1080,
                        "user": "synthetic-user",
                        "pass": "synthetic-password",
                        "level": 0
                    },
                    "streamSettings": { "network": "raw" },
                    "mux": { "enabled": false, "concurrency": -1 }
                },
                {
                    "protocol": "vless",
                    "tag": "v2rayn-xhttp",
                    "settings": {
                        "address": "xhttp.flat.fixture.invalid",
                        "port": 443,
                        "id": "33333333-3333-4333-8333-333333333333",
                        "encryption": "none"
                    },
                    "streamSettings": {
                        "network": "xhttp",
                        "finalmask": { "quicParams": { "congestion": "bbr" } },
                        "xhttpSettings": {
                            "mode": "auto",
                            "path": "/xhttp",
                            "extra": { "mode": "packet-up", "xPaddingBytes": "100-1000" }
                        }
                    }
                },
                {
                    "protocol": "vless",
                    "tag": "v2rayn-grpc",
                    "settings": {
                        "address": "grpc.flat.fixture.invalid",
                        "port": 443,
                        "id": "44444444-4444-4444-8444-444444444444",
                        "encryption": "none"
                    },
                    "streamSettings": {
                        "network": "grpc",
                        "grpcSettings": {
                            "serviceName": "proxy.Service",
                            "idle_timeout": 30,
                            "health_check_timeout": 20,
                            "initial_windows_size": 65536,
                            "permit_without_stream": true,
                            "multiMode": true
                        }
                    }
                }
            ]
        }"#;

        let parsed = parse_profile(input).unwrap();
        assert_eq!(parsed.len(), 6);

        assert_eq!(parsed[0].protocol, Protocol::Vless);
        assert_eq!(parsed[0].server, "vless.flat.fixture.invalid");
        assert_eq!(
            parsed[0].option("encryption").unwrap(),
            "mlkem768x25519plus.native.0rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        );
        assert_eq!(parsed[0].option("flow").unwrap(), "xtls-rprx-vision");
        assert_eq!(parsed[0].option("sni").unwrap(), "play.google.com");
        assert_eq!(
            parsed[0].option("pbk").unwrap(),
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        );
        assert_eq!(parsed[0].option("sid").unwrap(), "f4d2522dc36529d1");

        assert_eq!(parsed[1].protocol, Protocol::Vmess);
        assert_eq!(
            parsed[1]
                .option_entries
                .iter()
                .find(|entry| entry.key == "xrayLegacyAlterId")
                .unwrap()
                .value,
            serde_json::json!(0)
        );
        assert_eq!(parsed[1].option("scy").unwrap(), "auto");
        assert_eq!(parsed[1].option("path").unwrap(), "/ws");
        assert_eq!(parsed[1].option("host").unwrap(), "front.fixture.invalid");

        assert_eq!(parsed[2].protocol, Protocol::Shadowsocks);
        assert_eq!(
            parsed[2].identity.as_ref().unwrap().expose(),
            "chacha20-ietf-poly1305"
        );
        assert_eq!(
            parsed[2].secret.as_ref().unwrap().expose(),
            "synthetic-ss-password"
        );

        assert_eq!(parsed[3].protocol, Protocol::Socks);
        assert_eq!(
            parsed[3].identity.as_ref().unwrap().expose(),
            "synthetic-user"
        );
        assert_eq!(
            parsed[3].secret.as_ref().unwrap().expose(),
            "synthetic-password"
        );
        assert_eq!(
            parsed[3]
                .option_entries
                .iter()
                .find(|entry| entry.key == "xrayLegacyMux")
                .unwrap()
                .value,
            serde_json::json!({ "enabled": false, "concurrency": -1 })
        );

        assert_eq!(parsed[4].protocol, Protocol::Vless);
        assert_eq!(parsed[4].option("mode").unwrap(), "auto");
        assert_eq!(parsed[4].option("path").unwrap(), "/xhttp");
        let finalmask = parsed[4]
            .option_entries
            .iter()
            .find(|entry| entry.key == "finalmask")
            .unwrap();
        assert_eq!(finalmask.value["quicParams"]["congestion"], "bbr");
        let extra = parsed[4]
            .option_entries
            .iter()
            .find(|entry| entry.key == "extra")
            .unwrap();
        assert_eq!(extra.value["xPaddingBytes"], "100-1000");

        assert_eq!(parsed[5].protocol, Protocol::Vless);
        assert_eq!(parsed[5].option("serviceName").unwrap(), "proxy.Service");
        assert_eq!(
            parsed[5]
                .option_entries
                .iter()
                .find(|entry| entry.key == "grpcInitialWindowsSize")
                .unwrap()
                .value,
            serde_json::json!(65536)
        );
        assert_eq!(
            parsed[5]
                .option_entries
                .iter()
                .find(|entry| entry.key == "grpcPermitWithoutStream")
                .unwrap()
                .value,
            serde_json::json!(true)
        );
    }

    #[cfg(feature = "xray")]
    #[test]
    fn xray_vnext_fixture() {
        let n=parse_profile(r#"{"outbounds":[{"protocol":"vless","tag":"fixture","settings":{"vnext":[{"address":"vnext.invalid","port":443,"users":[{"id":"synthetic","encryption":"none","flow":"xtls-rprx-vision"}]}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":"reality.invalid","password":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","fingerprint":"chrome"}}}]}"#).unwrap();
        assert_eq!(n[0].server, "vnext.invalid");
        assert_eq!(n[0].option("flow").unwrap(), "xtls-rprx-vision");
        assert_eq!(n[0].option("security").unwrap(), "reality");
        assert_eq!(n[0].option("type"), None);
        assert_eq!(n[0].option("sni").unwrap(), "reality.invalid");
    }
    #[cfg(feature = "xray")]
    #[test]
    fn xray_tcp_http_header_settings_are_preserved_without_dropping_unknown_headers() {
        let input = r#"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"tcp-http.fixture.invalid","port":443,"users":[{"id":"synthetic","encryption":"none"}]}]},"streamSettings":{"network":"tcp","tcpSettings":{"header":{"type":"http","request":{"path":["/","/index"],"headers":{"Host":["front.fixture.invalid"]}}}}}}]}"#;
        let parsed = parse_profile(input).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].option("headerType").unwrap(), "http");
        assert_eq!(parsed[0].option("path").unwrap(), "/,/index");
        assert_eq!(parsed[0].option("host").unwrap(), "front.fixture.invalid");

        let extended = input.replace(
            "\"Host\":[\"front.fixture.invalid\"]",
            "\"Host\":[\"front.fixture.invalid\"],\"User-Agent\":[\"custom\"],\"Accept-Encoding\":[\"gzip\"],\"Pragma\":\"no-cache\"",
        );
        let parsed = parse_profile(&extended).unwrap();
        let headers = parsed[0].option("tcpHeaders").unwrap();
        assert_eq!(headers["User-Agent"][0], "custom");
        assert_eq!(headers["Accept-Encoding"][0], "gzip");
        assert_eq!(headers["Pragma"], "no-cache");
    }

    #[cfg(feature = "xray")]
    #[test]
    fn xray_grpc_timeout_tuning_is_preserved_as_optional_node_options() {
        let input = r#"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"grpc.fixture.invalid","port":443,"users":[{"id":"synthetic","encryption":"none"}]}]},"streamSettings":{"network":"grpc","grpcSettings":{"serviceName":"edge","authority":"front.fixture.invalid","multiMode":false,"idle_timeout":60,"health_check_timeout":20}}}]}"#;
        let parsed = parse_profile(input).unwrap();
        assert_eq!(parsed[0].option("serviceName").unwrap(), "edge");
        assert_eq!(
            parsed[0].option("authority").unwrap(),
            "front.fixture.invalid"
        );
        assert_eq!(parsed[0].option("grpcIdleTimeout").unwrap(), 60);
        assert_eq!(parsed[0].option("grpcHealthCheckTimeout").unwrap(), 20);
    }

    #[cfg(feature = "xray")]
    #[test]
    fn xray_rejects_non_string_network_and_security_fields() {
        for field in ["network", "security"] {
            let input = format!(
                r#"{{"outbounds":[{{"protocol":"vless","settings":{{"vnext":[{{"address":"edge.invalid","port":443,"users":[{{"id":"synthetic","encryption":"none"}}]}}]}},"streamSettings":{{"{field}":42}}}}]}}"#
            );
            let parsed = parse_profile_detailed(&input).unwrap();
            assert!(parsed.nodes.is_empty(), "{field}");
            assert_eq!(parsed.skipped.len(), 1, "{field}");
        }
    }

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_hysteria2_gecko_obfs_packet_sizes_are_preserved() {
        let input = r#"{"outbounds":[{"type":"hysteria2","server":"hy2.fixture.invalid","server_port":443,"password":"synthetic-password","obfs":{"type":"gecko","password":"synthetic-obfs","min_packet_size":512,"max_packet_size":1200},"tls":{"enabled":true}}]}"#;
        let parsed = parse_profile(input).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].option("obfs").unwrap(), "gecko");
        assert_eq!(parsed[0].option("obfs-password").unwrap(), "synthetic-obfs");
        assert_eq!(
            parsed[0].option("obfs-min-packet-size").unwrap(),
            &serde_json::json!("512")
        );
        assert_eq!(
            parsed[0].option("obfs-max-packet-size").unwrap(),
            &serde_json::json!("1200")
        );

        for obfs in [
            r#"{"type":"salamander","password":"synthetic","min_packet_size":512}"#,
            r#"{"type":"gecko","password":"synthetic","min_packet_size":"512"}"#,
            r#"{"type":"gecko","password":"synthetic","min_packet_size":1200,"max_packet_size":512}"#,
            r#"{"type":"gecko","password":"synthetic","max_packet_size":70000}"#,
        ] {
            let input = format!(
                r#"{{"outbounds":[{{"type":"hysteria2","server":"hy2.fixture.invalid","server_port":443,"password":"synthetic-password","obfs":{obfs}}}]}}"#
            );
            let parsed = parse_profile_detailed(&input).unwrap();
            assert!(parsed.nodes.is_empty(), "{obfs}");
            assert_eq!(parsed.skipped.len(), 1, "{obfs}");
        }
    }

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_rejects_wrong_types_in_tls_and_transport_options() {
        for tls in [
            r#"{"enabled":"false","server_name":"sni.invalid"}"#,
            r#"{"enabled":true,"server_name":443}"#,
            r#"{"enabled":true,"insecure":"true"}"#,
            r#"{"enabled":true,"utls":{"enabled":"true","fingerprint":"chrome"}}"#,
            r#"{"enabled":true,"reality":{"enabled":true,"public_key":123}}"#,
        ] {
            let input = format!(
                r#"{{"outbounds":[{{"type":"vless","server":"edge.invalid","server_port":443,"uuid":"synthetic","tls":{tls}}}]}}"#
            );
            let parsed = parse_profile_detailed(&input).unwrap();
            assert!(parsed.nodes.is_empty(), "{tls}");
            assert_eq!(parsed.skipped.len(), 1, "{tls}");
        }
        let input = r#"{"outbounds":[{"type":"vless","server":"edge.invalid","server_port":443,"uuid":"synthetic","transport":{"type":"ws","path":true}}]}"#;
        assert!(parse_profile(input).unwrap().is_empty());
    }

    #[cfg(feature = "xray")]
    #[test]
    fn xray_rejects_wrong_types_in_tls_and_transport_options() {
        for stream in [
            r#"{"network":"ws","wsSettings":{"path":true}}"#,
            r#"{"network":"grpc","grpcSettings":{"serviceName":42,"multiMode":"true"}}"#,
            r#"{"network":"tcp","security":"tls","tlsSettings":{"allowInsecure":"true"}}"#,
            r#"{"network":"tcp","security":"reality","realitySettings":{"shortId":123}}"#,
        ] {
            let input = format!(
                r#"{{"outbounds":[{{"protocol":"vless","settings":{{"vnext":[{{"address":"edge.invalid","port":443,"users":[{{"id":"synthetic","encryption":"none"}}]}}]}},"streamSettings":{stream}}}]}}"#
            );
            let parsed = parse_profile_detailed(&input).unwrap();
            assert!(parsed.nodes.is_empty(), "{stream}");
            assert_eq!(parsed.skipped.len(), 1, "{stream}");
        }
    }

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_shadowsocks_keeps_method_and_password_separate() {
        let n=parse_profile(r#"{"outbounds":[{"type":"shadowsocks","server":"ss.invalid","server_port":8388,"method":"chacha20-ietf-poly1305","password":"synthetic-secret"}]}"#).unwrap();
        assert_eq!(
            n[0].identity.as_ref().unwrap().expose(),
            "chacha20-ietf-poly1305"
        );
        assert_eq!(n[0].secret.as_ref().unwrap().expose(), "synthetic-secret");
    }
    #[cfg(feature = "xray")]
    #[test]
    fn xray_shadowsocks_servers_fixture() {
        let n=parse_profile(r#"{"outbounds":[{"protocol":"shadowsocks","settings":{"servers":[{"address":"ss.invalid","port":8388,"method":"aes-128-gcm","password":"synthetic-secret"}]}}]}"#).unwrap();
        assert_eq!(n[0].server, "ss.invalid");
        assert_eq!(n[0].identity.as_ref().unwrap().expose(), "aes-128-gcm");
        assert_eq!(n[0].secret.as_ref().unwrap().expose(), "synthetic-secret");
    }
    #[cfg(feature = "xray")]
    #[test]
    fn xray_shadowsocks_accepts_napsternetv_noop_flags_and_tcp_header() {
        let n = parse_profile(
            r#"{"outbounds":[{"protocol":"shadowsocks","settings":{"servers":[{"address":"ss.invalid","port":8388,"method":"aes-128-gcm","password":"synthetic-secret","isKeyFile":false,"ota":false,"level":0}]},"streamSettings":{"network":"tcp","tcpSettings":{"header":{"type":"none"}}},"mux":{"enabled":false,"concurrency":-1}}]}"#,
        ).unwrap();
        assert_eq!(n[0].server, "ss.invalid");
        assert_eq!(n[0].identity.as_ref().unwrap().expose(), "aes-128-gcm");
        assert_eq!(n[0].secret.as_ref().unwrap().expose(), "synthetic-secret");
    }

    #[cfg(feature = "xray")]
    #[test]
    fn xray_shadowsocks_rejects_key_file_and_ota_modes_without_mapping() {
        for field in ["isKeyFile", "ota"] {
            let input = format!(
                r#"{{"outbounds":[{{"protocol":"shadowsocks","settings":{{"servers":[{{"address":"ss.invalid","port":8388,"method":"aes-128-gcm","password":"synthetic-secret","{field}":true}}]}}}}]}}"#
            );
            let parsed = parse_profile_detailed(&input).unwrap();
            assert!(parsed.nodes.is_empty(), "{field}");
            assert_eq!(parsed.skipped.len(), 1, "{field}");
        }
    }

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_does_not_import_non_mappable_or_non_native_outbound_aliases() {
        let input = r#"{"outbounds":[
            {"type":"wireguard"},
            {"type":"masque"},
            {"type":"juicity"},
            {"type":"socks5"},
            {"type":"hy2"},
            {"type":"tor"},
            {"type":"tailcat","server_public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","server_disco_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","derp_region":1},
            {"type":"direct","tag":"direct"},
            {"type":"selector","tag":"selector","outbounds":["direct"],"default":"direct"},
            {"type":"urltest","tag":"urltest","outbounds":["direct"],"url":"https://www.gstatic.com/generate_204","interval":"3m","idle_timeout":"30m"},
            {"type":"block"},
            {"type":"bridge"}
        ]}"#;
        let parsed = parse_profile_detailed(input).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 12);
        let expected = [
            "sing-box WireGuard outbound is a removed error stub; retain the endpoint form as profile data",
            "MASQUE is registered as an endpoint, not a sing-box proxy outbound",
            "outbound name is not a native sing-box type; importer-only aliases are not accepted",
            "outbound name is not a native sing-box type; importer-only aliases are not accepted",
            "outbound name is not a native sing-box type; importer-only aliases are not accepted",
            "Tor outbound launches a local Tor service and has no standalone ProxyNode mapping",
            "Tailcat is an overlay outbound without a standalone ProxyNode mapping",
            "direct outbound configures local dialer behavior and is not a standalone proxy node",
            "selector outbound is a group and requires its referenced outbound graph",
            "urltest outbound is a group and requires its referenced outbound graph",
            "block outbound is a local policy sink and is not a standalone proxy node",
            "bridge outbound creates a virtual network bridge and requires profile-level routing state",
        ];
        for (skipped, reason) in parsed.skipped.iter().zip(expected) {
            assert_eq!(skipped.reason, reason);
        }
    }

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn skips_direct() {
        assert_eq!(parse_profile(r#"{"outbounds":[{"type":"direct"},{"type":"vless","server":"x.invalid","server_port":1,"uuid":"x"}]}"#).unwrap().len(),1);
    }
    #[test]
    fn reports_unsupported_and_malformed_outbounds_without_source_values() {
        let profile = parse_profile_detailed(
            r#"{"outbounds":[{"type":"direct"},{"type":"vless","server":"edge.invalid","server_port":70000,"uuid":"private-value"},{"protocol":"trojan","settings":{}}]}"#,
        )
        .unwrap();
        assert!(profile.nodes.is_empty());
        assert_eq!(profile.skipped.len(), 3);
        assert_eq!(profile.skipped[0].index, 1);
        assert_eq!(
            profile.skipped[0].reason,
            "direct outbound configures local dialer behavior and is not a standalone proxy node"
        );
        assert_eq!(profile.skipped[1].index, 2);
        assert_eq!(profile.skipped[2].index, 3);
        let diagnostics = format!("{:?}", profile.skipped);
        assert!(!diagnostics.contains("private-value"));
    }

    #[cfg(feature = "xray")]
    #[test]
    fn xray_skipped_outbounds_report_removed_fields_and_core_specific_types() {
        let profile = parse_profile_detailed(
            r#"{"outbounds":[
                {"protocol":"vless","settings":{},"proxySettings":{}},
                {"protocol":"freedom","settings":{}},
                {"protocol":"wireguard","settings":{}},
                {"protocol":"masque","settings":{}},
                {"protocol":"dns","settings":{}},
                {"protocol":"vless","settings":{},"targetStrategy":"useipv4v6v6"},
                {"protocol":"vless","settings":{},"tag":7},
                {"protocol":"vless","settings":{},"streamSettings":7},
                {"protocol":"vless","settings":{},"mux":{"concurrency":32768}},
                {"protocol":"vless","settings":{},"sendThrough":"localhost"}
            ]}"#,
        )
        .unwrap();
        assert!(profile.nodes.is_empty());
        assert_eq!(profile.skipped.len(), 10);
        assert!(
            profile.skipped[0]
                .reason
                .contains("proxySettings is removed")
        );
        assert!(profile.skipped[1].reason.contains("freedom outbound"));
        assert!(profile.skipped[2].reason.contains("Xray WireGuard"));
        assert!(profile.skipped[3].reason.contains("Xray MASQUE"));
        assert!(profile.skipped[4].reason.contains("Xray DNS"));
        assert!(profile.skipped[5].reason.contains("targetStrategy"));
        assert!(profile.skipped[6].reason.contains("tag must be a string"));
        assert!(
            profile.skipped[7]
                .reason
                .contains("streamSettings must be an object")
        );
        assert!(profile.skipped[8].reason.contains("MuxConfig schema"));
        assert!(profile.skipped[9].reason.contains("sendThrough"));
    }

    #[test]
    fn structured_profiles_reject_empty_server_and_zero_port() {
        let input = r#"{"outbounds":[{"type":"vless","server":"","server_port":443,"uuid":"synthetic"},{"type":"vless","server":"edge.invalid","server_port":0,"uuid":"synthetic"},{"protocol":"vless","settings":{"vnext":[{"address":"","port":443,"users":[{"id":"synthetic","encryption":"none"}]}]}}]}"#;
        let profile = parse_profile_detailed(input).unwrap();
        assert!(profile.nodes.is_empty());
        assert_eq!(profile.skipped.len(), 3);
        assert!(
            profile
                .skipped
                .iter()
                .all(|item| item.reason.contains("missing valid"))
        );
    }

    #[cfg(feature = "sip008")]
    #[test]
    fn imports_sip008_shadowsocks_json_profiles() {
        let object = r#"{"version":1,"servers":[{"server":"sip008.fixture.invalid","server_port":8388,"method":"chacha20-ietf-poly1305","password":"synthetic-password","remarks":"SIP008 fixture"}]}"#;
        let array = r#"[{"server":"sip008-array.fixture.invalid","server_port":8388,"method":"aes-128-gcm","password":"synthetic-password","remarks":"array fixture"}]"#;
        let parsed = parse_profile(object).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].protocol, Protocol::Shadowsocks);
        assert_eq!(parsed[0].server, "sip008.fixture.invalid");
        assert_eq!(parsed[0].name.as_deref(), Some("SIP008 fixture"));
        assert_eq!(
            parsed[0].identity.as_ref().unwrap().expose(),
            "chacha20-ietf-poly1305"
        );
        assert_eq!(
            parse_profile(array).unwrap()[0].server,
            "sip008-array.fixture.invalid"
        );
    }

    #[cfg(feature = "sip008")]
    #[test]
    fn sip008_plugin_is_preserved_for_core_specific_validation() {
        let input = r#"{"servers":[{"server":"plugin.fixture.invalid","server_port":8388,"method":"chacha20-ietf-poly1305","password":"synthetic-password","plugin":"obfs-local;obfs=http;obfs-host=cdn.fixture.invalid"}]}"#;
        let profile = parse_profile_detailed(input).unwrap();
        assert_eq!(profile.nodes.len(), 1);
        assert_eq!(
            profile.nodes[0].option("plugin").and_then(Value::as_str),
            Some("obfs-local;obfs=http;obfs-host=cdn.fixture.invalid")
        );
        let invalid = r#"{"servers":[{"server":"plugin.fixture.invalid","server_port":8388,"method":"chacha20-ietf-poly1305","password":"synthetic-password","plugin":42}]}"#;
        let profile = parse_profile_detailed(invalid).unwrap();
        assert!(profile.nodes.is_empty());
        assert_eq!(profile.skipped.len(), 1);
        assert!(
            profile.skipped[0]
                .reason
                .contains("plugin field is malformed")
        );
    }

    #[cfg(feature = "sip008")]
    #[test]
    fn sip008_plugin_opts_and_server_id_are_preserved() {
        let input = r#"{"version":1,"servers":[{"id":"00000000-0000-4000-8000-000000000008","server":"sip008-plugin.fixture.invalid","server_port":8388,"method":"chacha20-ietf-poly1305","password":"synthetic-password","plugin":"obfs-local","plugin_opts":"obfs=http;obfs-host=cdn.fixture.invalid"}]}"#;
        let doc = StructuredJsonImporter
            .import(
                &ImportInput {
                    name: Some("servers.json"),
                    bytes: input.as_bytes(),
                },
                &ImportOptions::default(),
            )
            .unwrap();
        assert_eq!(doc.nodes.len(), 1);
        assert_eq!(
            doc.nodes[0].option("plugin").and_then(Value::as_str),
            Some("obfs-local;obfs=http;obfs-host=cdn.fixture.invalid")
        );
        assert!(doc.nodes[0].option("sip008_id").is_none());
        assert_eq!(doc.source.as_ref().unwrap().format, "sip008");
        let profile = doc.profile.unwrap();
        let sip008 = &profile.sections["sip008"].fields;
        assert_eq!(sip008["version"], serde_json::json!(1));
        assert_eq!(sip008["server_ids"][0]["index"], serde_json::json!(1));
        assert_eq!(
            sip008["server_ids"][0]["id"],
            "00000000-0000-4000-8000-000000000008"
        );

        for server in [
            r#"{"server":"sip008-invalid.fixture.invalid","server_port":8388,"method":"aes-128-gcm","password":"secret","plugin_opts":"orphaned"}"#,
            r#"{"server":"sip008-invalid.fixture.invalid","server_port":8388,"method":"aes-128-gcm","password":"secret","plugin":"obfs-local","plugin_opts":42}"#,
            r#"{"server":"sip008-invalid.fixture.invalid","server_port":8388,"method":"aes-128-gcm","password":"secret","id":42}"#,
        ] {
            let input = format!(r#"{{"servers":[{server}]}}"#);
            let parsed = parse_profile_detailed(&input).unwrap();
            assert!(parsed.nodes.is_empty(), "{server}");
            assert_eq!(parsed.skipped.len(), 1, "{server}");
        }
    }

    #[cfg(feature = "sip008")]
    #[test]
    fn sip008_root_version_and_usage_counters_are_typed() {
        for input in [
            r#"{"version":2,"servers":[]}"#,
            r#"{"version":"1","servers":[]}"#,
            r#"{"version":1,"bytes_used":-1,"servers":[]}"#,
            r#"{"version":1,"bytes_remaining":"100","servers":[]}"#,
        ] {
            assert!(
                parse_profile_detailed(input).is_err(),
                "invalid SIP008 root metadata was accepted: {input}"
            );
        }

        let valid = r#"{"version":1,"bytes_used":100,"bytes_remaining":200,"servers":[]}"#;
        assert!(parse_profile_detailed(valid).is_ok());
    }

    #[cfg(feature = "sip008")]
    #[test]
    fn sip008_plugin_metadata_is_bounded_and_requires_a_plugin_name() {
        for (plugin, plugin_opts) in [
            (r#""obfs-local""#, r#""bad\noption""#),
            (&format!(r#""{}""#, "p".repeat(1025)), r#""""#),
            (r#""""#, r#""orphaned""#),
        ] {
            let input = format!(
                r#"{{"servers":[{{"server":"plugin-validation.fixture.invalid","server_port":8388,"method":"aes-128-gcm","password":"secret","plugin":{plugin},"plugin_opts":{plugin_opts}}}]}}"#
            );
            let parsed = parse_profile_detailed(&input).expect("invalid plugin entry is skipped");
            assert!(parsed.nodes.is_empty());
            assert_eq!(parsed.skipped.len(), 1);
        }

        let valid = r#"{"servers":[{"server":"plugin-valid.fixture.invalid","server_port":8388,"method":"aes-128-gcm","password":"secret","plugin":"obfs-local","plugin_opts":"obfs=http;obfs-host=cdn.fixture.invalid"}]}"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert_eq!(
            parsed.nodes[0].option("plugin").and_then(Value::as_str),
            Some("obfs-local;obfs=http;obfs-host=cdn.fixture.invalid")
        );
    }

    #[cfg(feature = "sip008")]
    #[test]
    fn sip008_custom_fields_and_extension_server_arrays_are_preserved() {
        let input = r#"{
            "version": 1,
            "protocols": ["ss", "vmess"],
            "bytes_used": 100,
            "bytes_remaining": 200,
            "custom_provider_field": {"region": "fixture-region"},
            "servers": [{
                "id": "00000000-0000-4000-8000-000000000008",
                "remarks": "sip008-custom",
                "server": "sip008-custom.fixture.invalid",
                "server_port": 8388,
                "method": "chacha20-ietf-poly1305",
                "password": "synthetic-password",
                "provider_extension": {"priority": 7}
            }],
            "vmess_servers": [{
                "remarks": "extension-node",
                "address": "vmess.fixture.invalid",
                "port": 443
            }]
        }"#;
        let importer = StructuredJsonImporter;
        let input = ImportInput {
            name: Some("sip008-extension.json"),
            bytes: input.as_bytes(),
        };
        let document = importer.import(&input, &ImportOptions::default()).unwrap();

        assert_eq!(document.nodes.len(), 1);
        assert_eq!(document.nodes[0].name.as_deref(), Some("sip008-custom"));
        assert_eq!(document.source.as_ref().unwrap().format, "sip008");
        let profile = document
            .profile
            .expect("SIP008 source document should be archived");
        let fields = &profile.sections["sip008"].fields;
        assert_eq!(fields["protocols"][1], "vmess");
        assert_eq!(fields["custom_provider_field"]["region"], "fixture-region");
        assert_eq!(fields["servers"][0]["provider_extension"]["priority"], 7);
        assert_eq!(
            fields["vmess_servers"][0]["address"],
            "vmess.fixture.invalid"
        );
        assert!(document.report.skipped.iter().any(|entry| {
            entry
                .location
                .as_ref()
                .and_then(|location| location.path.as_deref())
                == Some("vmess_servers")
        }));
    }

    #[cfg(feature = "sip008")]
    #[test]
    fn sip008_bytes_remaining_requires_bytes_used_and_ids_are_case_insensitive() {
        assert!(
            parse_profile_detailed(r#"{"version":1,"bytes_remaining":100,"servers":[]}"#).is_err()
        );
        let duplicate = r#"{
            "version": 1,
            "servers": [
                {"id":"abcdef00-0000-4000-8000-000000000008","server":"a.fixture.invalid","server_port":8388,"method":"aes-128-gcm","password":"secret"},
                {"id":"ABCDEF00-0000-4000-8000-000000000008","server":"b.fixture.invalid","server_port":8388,"method":"aes-128-gcm","password":"secret"}
            ]
        }"#;
        assert!(parse_profile_detailed(duplicate).is_err());
        let legacy = r#"{"servers":[{"server":"legacy.fixture.invalid","server_port":8388,"method":"aes-128-gcm","password":"secret"}]}"#;
        assert!(parse_profile_detailed(legacy).is_ok());
    }

    #[cfg(feature = "sip008")]
    #[test]
    fn sip008_server_ids_must_be_unique_canonical_uuid_values() {
        let duplicate = r#"{
            "version": 1,
            "servers": [
                {"id":"00000000-0000-4000-8000-000000000008","server":"a.fixture.invalid","server_port":8388,"method":"aes-128-gcm","password":"secret"},
                {"id":"00000000-0000-4000-8000-000000000008","server":"b.fixture.invalid","server_port":8388,"method":"aes-128-gcm","password":"secret"}
            ]
        }"#;
        assert!(parse_profile_detailed(duplicate).is_err());

        let malformed = r#"{"version":1,"servers":[{"id":"not-a-uuid","server":"a.fixture.invalid","server_port":8388,"method":"aes-128-gcm","password":"secret"}]}"#;
        let parsed = parse_profile_detailed(malformed).expect("bad server should be skipped");
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);
    }

    #[cfg(feature = "sip008")]
    #[test]
    fn sip008_endpoint_and_credential_fields_are_bounded_and_safe() {
        let base = |server: &str, port: &str, method: &str, password: &str| {
            format!(
                r#"{{"server":{server},"server_port":{port},"method":{method},"password":{password}}}"#
            )
        };

        let invalid_servers = [
            base(r#""""#, "8388", r#""aes-128-gcm""#, r#""secret""#),
            base(
                r#""bad host.fixture.invalid""#,
                "8388",
                r#""aes-128-gcm""#,
                r#""secret""#,
            ),
            base(
                r#""bad\nhost.fixture.invalid""#,
                "8388",
                r#""aes-128-gcm""#,
                r#""secret""#,
            ),
            base(
                &format!(r#""{}""#, "a".repeat(1025)),
                "8388",
                r#""aes-128-gcm""#,
                r#""secret""#,
            ),
        ];
        for server in invalid_servers {
            let input = format!(r#"{{"servers":[{server}]}}"#);
            let parsed = parse_profile_detailed(&input).expect("invalid server is skipped");
            assert!(parsed.nodes.is_empty());
            assert_eq!(parsed.skipped.len(), 1);
        }

        let invalid_credentials = [
            base(
                r#""credentials.fixture.invalid""#,
                "0",
                r#""aes-128-gcm""#,
                r#""secret""#,
            ),
            base(
                r#""credentials.fixture.invalid""#,
                "65536",
                r#""aes-128-gcm""#,
                r#""secret""#,
            ),
            base(
                r#""credentials.fixture.invalid""#,
                "8388",
                r#""""#,
                r#""secret""#,
            ),
            base(
                r#""credentials.fixture.invalid""#,
                "8388",
                r#""bad\nmethod""#,
                r#""secret""#,
            ),
            base(
                r#""credentials.fixture.invalid""#,
                "8388",
                r#""aes-128-gcm""#,
                r#""""#,
            ),
            base(
                r#""credentials.fixture.invalid""#,
                "8388",
                r#""aes-128-gcm""#,
                r#""bad\nsecret""#,
            ),
            base(
                r#""credentials.fixture.invalid""#,
                "8388",
                r#""aes-128-gcm""#,
                &format!(r#""{}""#, "p".repeat(4097)),
            ),
        ];
        for server in invalid_credentials {
            let input = format!(r#"{{"servers":[{server}]}}"#);
            let parsed = parse_profile_detailed(&input).expect("invalid credentials are skipped");
            assert!(parsed.nodes.is_empty());
            assert_eq!(parsed.skipped.len(), 1);
        }
    }

    #[cfg(feature = "sip008")]
    #[test]
    fn sip008_remarks_reject_non_string_control_and_oversized_values() {
        for remarks in [
            r#"42"#,
            r#""bad\nremark""#,
            &format!(r#""{}""#, "x".repeat(1025)),
        ] {
            let input = format!(
                r#"{{"servers":[{{"server":"remarks.fixture.invalid","server_port":8388,"method":"aes-128-gcm","password":"secret","remarks":{remarks}}}]}}"#
            );
            let parsed = parse_profile_detailed(&input).expect("invalid server is skipped");
            assert!(parsed.nodes.is_empty());
            assert_eq!(parsed.skipped.len(), 1);
        }
    }

    #[cfg(feature = "xray")]
    #[test]
    fn xray_tls_verification_and_reality_mldsa_options_are_preserved() {
        let input = r#"{
            "outbounds": [
                {
                    "protocol": "vless",
                    "tag": "xray-tls-verification",
                    "settings": {
                        "vnext": [{
                            "address": "tls.fixture.invalid",
                            "port": 443,
                            "users": [{"id": "synthetic-tls-user", "encryption": "none"}]
                        }]
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "tls",
                        "tlsSettings": {
                            "serverName": "tls.fixture.invalid",
                            "verifyPeerCertByName": "verify.fixture.invalid"
                        }
                    }
                },
                {
                    "protocol": "vless",
                    "tag": "xray-reality-mldsa",
                    "settings": {
                        "vnext": [{
                            "address": "reality.fixture.invalid",
                            "port": 443,
                            "users": [{"id": "synthetic-reality-user", "encryption": "none"}]
                        }]
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": {
                            "serverName": "reality.fixture.invalid",
                            "publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                            "shortId": "0123456789abcdef",
                            "fingerprint": "chrome",
                            "mldsa65Verify": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                        }
                    }
                }
            ]
        }"#;

        let parsed = parse_profile(input).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(
            parsed[0].option("vcn").and_then(Value::as_str),
            Some("verify.fixture.invalid")
        );
        assert_eq!(
            parsed[1].option("mldsa65Verify").and_then(Value::as_str),
            Some(
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            )
        );
        assert_eq!(
            parsed[1].option("pbk").and_then(Value::as_str),
            Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        );
    }

    #[cfg(feature = "xray")]
    #[test]
    fn xray_tls_pin_uses_current_comma_separated_string_and_rejects_removed_options() {
        let valid = r#"{
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "tls-pin.fixture.invalid",
                        "port": 443,
                        "users": [{"id": "synthetic", "encryption": "none"}]
                    }]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "pinnedPeerCertSha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef,abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
                    }
                }
            }]
        }"#;
        let parsed = parse_profile(valid).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed[0].option("pcs").and_then(Value::as_str),
            Some(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef,abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
            )
        );

        let legacy_show = valid.replace(
            r#""pinnedPeerCertSha256":"#,
            r#""show":true,"pinnedPeerCertSha256":"#,
        );
        let parsed = parse_profile(&legacy_show).unwrap();
        assert_eq!(
            parsed[0]
                .option("xrayTlsSettings")
                .and_then(Value::as_object)
                .and_then(|settings| settings.get("show"))
                .and_then(Value::as_bool),
            Some(true)
        );

        for tls in [
            r#"{"pinnedPeerCertSha256":["0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"]}"#,
            r#"{"allowInsecure":true}"#,
        ] {
            let input = format!(
                r#"{{"outbounds":[{{"protocol":"vless","settings":{{"vnext":[{{"address":"tls-invalid.fixture.invalid","port":443,"users":[{{"id":"synthetic","encryption":"none"}}]}}]}},"streamSettings":{{"network":"tcp","security":"tls","tlsSettings":{tls}}}}}]}}"#
            );
            let parsed = parse_profile_detailed(&input).unwrap();
            assert!(parsed.nodes.is_empty(), "{tls}");
            assert_eq!(parsed.skipped.len(), 1, "{tls}");
        }
    }

    #[cfg(feature = "xray")]
    #[test]
    fn xray_advanced_tls_settings_are_preserved_and_type_checked() {
        let input = r#"{
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "tls-advanced.fixture.invalid",
                        "port": 443,
                        "users": [{"id": "synthetic-tls-user", "encryption": "none"}]
                    }]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "tls-advanced.fixture.invalid",
                        "alpn": ["h2", "http/1.1"],
                        "rejectUnknownSni": true,
                        "minVersion": "1.2",
                        "maxVersion": "1.3",
                        "cipherSuites": "TLS_AES_128_GCM_SHA256",
                        "certificates": [{
                            "certificate": ["synthetic-certificate"],
                            "key": ["synthetic-private-key"],
                            "usage": "encipherment",
                            "ocspStapling": 0,
                            "certificateFile": "/synthetic/cert.pem",
                            "keyFile": "/synthetic/key.pem",
                            "oneTimeLoading": true,
                            "buildChain": false
                        }],
                        "useSystemCA": true,
                        "disableSystemRoot": false,
                        "enableSessionResumption": true,
                        "curvePreferences": ["X25519", "CurveP256"],
                        "masterKeyLog": "/synthetic/master-key.log",
                        "echServerKeys": "AAEBAAEC",
                        "echConfigList": "AQ==",
                        "echSockopt": {"mark": 1}
                    }
                }
            }]
        }"#;

        let parsed = parse_profile(input).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed[0].option("sni").and_then(Value::as_str),
            Some("tls-advanced.fixture.invalid")
        );
        assert_eq!(
            parsed[0].option("alpn"),
            Some(&serde_json::json!(["h2", "http/1.1"]))
        );
        assert_eq!(
            parsed[0].option("xrayTlsSettings"),
            Some(&serde_json::json!({
                "rejectUnknownSni": true,
                "minVersion": "1.2",
                "maxVersion": "1.3",
                "cipherSuites": "TLS_AES_128_GCM_SHA256",
                "certificates": [{
                    "certificate": ["synthetic-certificate"],
                    "key": ["synthetic-private-key"],
                    "usage": "encipherment",
                    "ocspStapling": 0,
                    "certificateFile": "/synthetic/cert.pem",
                    "keyFile": "/synthetic/key.pem",
                    "oneTimeLoading": true,
                    "buildChain": false
                }],
                "useSystemCA": true,
                "disableSystemRoot": false,
                "enableSessionResumption": true,
                "curvePreferences": ["X25519", "CurveP256"],
                "masterKeyLog": "/synthetic/master-key.log",
                "echServerKeys": "AAEBAAEC",
                "echConfigList": "AQ==",
                "echSockopt": {"mark": 1}
            }))
        );
    }

    #[cfg(feature = "xray")]
    #[test]
    fn xray_advanced_tls_settings_reject_invalid_types_and_unknown_fields() {
        for tls in [
            r#"{"rejectUnknownSni":"true"}"#,
            r#"{"certificates":[{"key":false}]}"#,
            r#"{"certificates":[{"unknownCertificateField":true}]}"#,
            r#"{"echSockopt":[]}"#,
            r#"{"curvePreferences":[1]}"#,
            r#"{"unexpectedTlsField":true}"#,
        ] {
            let input = format!(
                r#"{{"outbounds":[{{"protocol":"vless","settings":{{"vnext":[{{"address":"tls-invalid.fixture.invalid","port":443,"users":[{{"id":"synthetic","encryption":"none"}}]}}]}},"streamSettings":{{"network":"tcp","security":"tls","tlsSettings":{tls}}}}}]}}"#
            );
            let parsed = parse_profile_detailed(&input).unwrap();
            assert!(parsed.nodes.is_empty(), "{tls}");
            assert_eq!(parsed.skipped.len(), 1, "{tls}");
        }
    }

    #[cfg(feature = "xray")]
    #[test]
    fn xray_reality_accepts_password_alias_and_rejects_invalid_client_fields() {
        let valid = r#"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"reality.fixture.invalid","port":443,"users":[{"id":"synthetic","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"password":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","shortId":"a1b2","fingerprint":"chrome"}}}]}"#;
        let parsed = parse_profile(valid).unwrap();
        assert_eq!(
            parsed[0].option("pbk").and_then(Value::as_str),
            Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        );

        // Omitted or empty fingerprint defaults to HelloChrome_Auto in GetFingerprint.
        for reality in [
            serde_json::json!({"password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}),
            serde_json::json!({"password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "fingerprint": ""}),
            serde_json::json!({"password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "fingerprint": "random"}),
        ] {
            let input = serde_json::json!({
                "outbounds": [{
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": "reality.fixture.invalid",
                            "port": 443,
                            "users": [{"id": "synthetic", "encryption": "none"}]
                        }]
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": reality
                    }
                }]
            })
            .to_string();
            assert_eq!(parse_profile(&input).unwrap().len(), 1, "{input}");
        }

        let mut with_show = serde_json::json!({
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "reality.fixture.invalid",
                        "port": 443,
                        "users": [{"id": "synthetic", "encryption": "none"}]
                    }]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {"password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "show": true, "masterKeyLog": "/synthetic/reality-key.log"}
                }
            }]
        });
        let parsed_show = parse_profile(&with_show.to_string()).unwrap();
        assert_eq!(
            parsed_show[0].option("xrayRealitySettings"),
            Some(&serde_json::json!({"show": true, "masterKeyLog": "/synthetic/reality-key.log"}))
        );

        for reality in [
            serde_json::json!({"password": "short", "publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}),
            serde_json::json!({"password": "", "shortId": "a1", "fingerprint": "chrome"}),
            serde_json::json!({"password": "key", "shortId": "a1"}),
            serde_json::json!({"fingerprint": "chrome", "shortId": "a1"}),
            serde_json::json!({"password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "fingerprint": "unknown"}),
            serde_json::json!({"password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "fingerprint": "hellogolang"}),
            serde_json::json!({"password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "fingerprint": "unsafe"}),
            serde_json::json!({"password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "shortId": "abc"}),
            serde_json::json!({"password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "shortId": "gg"}),
            serde_json::json!({"password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "shortId": "0123456789abcdef00"}),
            serde_json::json!({"password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "shortId": "a1", "show": "true"}),
            serde_json::json!({"password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "shortId": "a1", "masterKeyLog": 7}),
            serde_json::json!({"password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "shortId": "a1", "allowInsecure": true}),
            serde_json::json!({"password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "shortId": "a1", "dest": "target.invalid:443"}),
        ] {
            with_show["outbounds"][0]["streamSettings"]["realitySettings"] = reality.clone();
            let parsed = parse_profile_detailed(&with_show.to_string()).unwrap();
            assert!(parsed.nodes.is_empty(), "{reality}");
            assert_eq!(parsed.skipped.len(), 1, "{reality}");
        }
    }

    #[cfg(feature = "xray")]
    #[test]
    fn xray_current_mkcp_method_preserves_typed_settings_and_legacy_aliases() {
        let current = r#"{
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "mkcp.fixture.invalid",
                        "port": 443,
                        "users": [{"id": "synthetic-mkcp-user", "encryption": "none"}]
                    }]
                },
                "streamSettings": {
                    "method": "mkcp",
                    "kcpSettings": {
                        "mtu": 1350,
                        "tti": 20,
                        "uplinkCapacity": 5,
                        "downlinkCapacity": 20,
                        "cwndMultiplier": 1,
                        "maxSendingWindow": 2097152
                    }
                }
            }]
        }"#;
        let parsed = parse_profile(current).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed[0].option("type").and_then(Value::as_str),
            Some("mkcp")
        );
        assert_eq!(
            parsed[0].option("kcpSettings"),
            Some(&serde_json::json!({
                "mtu": 1350,
                "tti": 20,
                "uplinkCapacity": 5,
                "downlinkCapacity": 20,
                "cwndMultiplier": 1,
                "maxSendingWindow": 2097152
            }))
        );

        let legacy = current.replace(r#""method": "mkcp""#, r#""network": "kcp""#);
        let parsed = parse_profile(&legacy).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed[0].option("type").and_then(Value::as_str),
            Some("mkcp")
        );

        let raw = r#"{
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "raw.fixture.invalid",
                        "port": 443,
                        "users": [{"id": "synthetic-raw-user", "encryption": "none"}]
                    }]
                },
                "streamSettings": {
                    "method": "raw",
                    "rawSettings": {
                        "acceptProxyProtocol": false,
                        "header": {"type": "none"}
                    }
                }
            }]
        }"#;
        let parsed = parse_profile(raw).unwrap();
        assert_eq!(parsed.len(), 1);
        assert!(parsed[0].option("type").is_none());
        assert_eq!(
            parsed[0].option("headerType").and_then(Value::as_str),
            Some("none")
        );
    }

    #[cfg(feature = "xray")]
    #[test]
    fn xray_mkcp_rejects_invalid_ranges_removed_fields_and_conflicting_aliases() {
        for stream in [
            r#"{"method":"mkcp","kcpSettings":{"mtu":20}}"#,
            r#"{"method":"mkcp","kcpSettings":{"tti":9}}"#,
            r#"{"method":"mkcp","kcpSettings":{"tti":1001}}"#,
            r#"{"method":"mkcp","kcpSettings":{"maxSendingWindow":1000}}"#,
            r#"{"method":"mkcp","kcpSettings":{"seed":false}}"#,
            r#"{"method":"mkcp","kcpSettings":{"unknown":true}}"#,
            r#"{"method":"raw","rawSettings":{"acceptProxyProtocol":true}}"#,
            r#"{"network":"ws","method":"mkcp","wsSettings":{}}"#,
        ] {
            let input = format!(
                r#"{{"outbounds":[{{"protocol":"vless","settings":{{"vnext":[{{"address":"edge.invalid","port":443,"users":[{{"id":"synthetic","encryption":"none"}}]}}]}},"streamSettings":{stream}}}]}}"#
            );
            let parsed = parse_profile_detailed(&input).unwrap();
            assert!(parsed.nodes.is_empty(), "{stream}");
            assert_eq!(parsed.skipped.len(), 1, "{stream}");
        }

        // Legacy network disagreement is overridden by method; only settings
        // belonging to the selected transport are admitted.
        let overridden_network = r#"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"edge.invalid","port":443,"users":[{"id":"synthetic","encryption":"none"}]}]},"streamSettings":{"network":"ws","method":"mkcp","kcpSettings":{}}}]}"#;
        let parsed = parse_profile_detailed(overridden_network).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert_eq!(
            parsed.nodes[0].option("type").and_then(Value::as_str),
            Some("mkcp")
        );
        assert!(parsed.skipped.is_empty());
    }

    #[cfg(feature = "xray")]
    #[test]
    fn xray_hysteria_v2_preserves_outbound_transport_auth_and_masquerade() {
        let input = r#"{
            "outbounds": [{
                "protocol": "hysteria",
                "tag": "xray-hysteria-v2",
                "settings": {
                    "version": 2,
                    "address": "hysteria.fixture.invalid",
                    "port": 443
                },
                "streamSettings": {
                    "network": "hysteria",
                    "security": "tls",
                    "hysteriaSettings": {
                        "version": 2,
                        "auth": "synthetic-hysteria-auth",
                        "udpIdleTimeout": 60,
                        "masquerade": {
                            "type": "string",
                            "content": "synthetic-cover-page",
                            "headers": {"Content-Type": "text/plain"},
                            "statusCode": 404,
                            "xForwarded": true
                        }
                    }
                }
            }]
        }"#;
        let parsed = parse_profile(input).unwrap();
        assert_eq!(parsed.len(), 1);
        let node = &parsed[0];
        assert_eq!(node.protocol, Protocol::Hysteria);
        assert_eq!(node.server, "hysteria.fixture.invalid");
        assert_eq!(node.port, 443);
        assert_eq!(
            node.secret.as_ref().unwrap().expose(),
            "synthetic-hysteria-auth"
        );
        assert_eq!(
            node.option("type").and_then(Value::as_str),
            Some("hysteria")
        );
        assert_eq!(node.option("hysteriaVersion"), Some(&Value::from(2)));
        assert_eq!(
            node.option("hysteriaUdpIdleTimeout"),
            Some(&Value::from(60))
        );
        assert_eq!(
            node.option("hysteriaMasquerade"),
            Some(&serde_json::json!({
                "type": "string",
                "content": "synthetic-cover-page",
                "headers": {"Content-Type": "text/plain"},
                "statusCode": 404,
                "xForwarded": true
            }))
        );
    }

    #[cfg(feature = "xray")]
    #[test]
    fn xray_hysteria_rejects_invalid_outbound_and_transport_fields() {
        let valid_transport =
            r#""streamSettings":{"network":"hysteria","hysteriaSettings":{"version":2}}"#;
        let base = |settings: &str, stream: &str| {
            format!(r#"{{"outbounds":[{{"protocol":"hysteria","settings":{settings},{stream}}}]}}"#)
        };
        let invalid = [
            base(
                r#"{"version":1,"address":"hysteria.fixture.invalid","port":443}"#,
                valid_transport,
            ),
            base(
                r#"{"version":2,"address":"hysteria.fixture.invalid","port":443}"#,
                r#""streamSettings":{"network":"hysteria"}"#,
            ),
            base(
                r#"{"version":2,"address":"hysteria.fixture.invalid","port":443}"#,
                r#""streamSettings":{"network":"tcp","hysteriaSettings":{"version":2}}"#,
            ),
            base(
                r#"{"version":2,"address":"hysteria.fixture.invalid","port":443}"#,
                r#""streamSettings":{"network":"hysteria","hysteriaSettings":{"version":1}}"#,
            ),
            base(
                r#"{"version":2,"address":"hysteria.fixture.invalid","port":443}"#,
                r#""streamSettings":{"network":"hysteria","hysteriaSettings":{"version":2,"udpIdleTimeout":601}}"#,
            ),
            base(
                r#"{"version":2,"address":"hysteria.fixture.invalid","port":443}"#,
                r#""streamSettings":{"network":"hysteria","hysteriaSettings":{"version":2,"masquerade":{"type":"unknown"}}}"#,
            ),
            base(
                r#"{"version":2,"address":"hysteria.fixture.invalid","port":443}"#,
                r#""streamSettings":{"network":"hysteria","hysteriaSettings":{"version":2,"masquerade":{"headers":{"X-Test":42}}}}"#,
            ),
            base(
                r#"{"version":2,"address":"hysteria.fixture.invalid","port":443}"#,
                r#""streamSettings":{"network":"hysteria","hysteriaSettings":{"version":2,"masquerade":{"statusCode":2147483648}}}"#,
            ),
        ];
        for input in invalid {
            let parsed = parse_profile_detailed(&input).unwrap();
            assert!(parsed.nodes.is_empty(), "{input}");
            assert_eq!(parsed.skipped.len(), 1, "{input}");
        }
    }

    #[test]
    fn rejects_json_documents_over_input_limit() {
        let input = " ".repeat(MAX_JSON_INPUT_BYTES + 1);
        assert_eq!(
            parse_profile_detailed(&input).unwrap_err(),
            ProfileError::ResourceLimitExceeded
        );
    }

    #[test]
    fn rejects_json_profiles_with_too_many_outbound_entries() {
        let input = format!(
            "{{\"outbounds\":[{}]}}",
            vec!["{}"; MAX_OUTBOUND_ENTRIES + 1].join(",")
        );
        assert_eq!(
            parse_profile_detailed(&input).unwrap_err(),
            ProfileError::ResourceLimitExceeded
        );
    }

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn accepts_single_outbound_and_outbound_arrays() {
        let single =
            r#"{"type":"vless","server":"single.invalid","server_port":443,"uuid":"synthetic"}"#;
        let array = r#"[{"type":"vless","server":"array.invalid","server_port":443,"uuid":"synthetic"},{"type":"trojan","server":"trojan.invalid","server_port":443,"password":"synthetic"}]"#;
        assert_eq!(parse_profile(single).unwrap()[0].server, "single.invalid");
        assert_eq!(parse_profile(array).unwrap().len(), 2);

        #[cfg(feature = "xray")]
        {
            let xray_config_array = r#"[{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"xray.invalid","port":443,"users":[{"id":"synthetic","encryption":"none"}]}]}}]}]"#;
            assert_eq!(
                parse_profile(xray_config_array).unwrap()[0].server,
                "xray.invalid"
            );
        }
    }

    #[test]
    fn invalid() {
        assert_eq!(parse_profile("no"), Err(ProfileError::InvalidJson));
        assert_eq!(parse_profile("{}"), Err(ProfileError::MissingOutbounds));
    }

    #[cfg(feature = "xray")]
    #[test]
    fn xray_accepts_config_arrays_with_required_vless_encryption() {
        let input = r#"[{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"array.xray.invalid","port":443,"users":[{"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}]}]}}]}]"#;
        let parsed = parse_profile(input).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].server, "array.xray.invalid");
    }

    #[cfg(feature = "xray")]
    #[test]
    fn xray_sockopt_is_validated_and_preserved_as_source_specific_data() {
        let input = r#"{"outbounds":[{"protocol":"vless","tag":"sockopt-fixture","settings":{"vnext":[{"address":"sockopt.fixture.invalid","port":443,"users":[{"id":"11111111-1111-4111-8111-111111111111","encryption":"none"}]}]},"streamSettings":{"method":"raw","sockopt":{"mark":1234,"tproxy":"off","domainStrategy":"UseIP","interface":"eth0","customSockopt":[{"system":"linux","network":"tcp","type":"str","level":"6","opt":"13","value":"bbr"}],"happyEyeballs":{"tryDelayMs":250,"prioritizeIPv6":true}}}}]}"#;
        let root: Value = serde_json::from_str(input).unwrap();
        assert!(
            xray::validate_xray_profile_dialer_proxy_graph(&root),
            "sockopt fixture must pass the profile dialer graph validator"
        );
        assert!(
            xray::parse_xray(&root["outbounds"][0]).is_some(),
            "sockopt fixture must pass the Xray outbound parser"
        );
        let parsed = parse_profile(input).unwrap();
        assert_eq!(parsed.len(), 1);
        let sockopt = parsed[0]
            .option_entries
            .iter()
            .find(|entry| entry.key == "xraySockopt")
            .expect("source sockopt must be retained");
        assert_eq!(
            sockopt.value,
            serde_json::json!({
                "mark": 1234,
                "tproxy": "off",
                "domainStrategy": "UseIP",
                "interface": "eth0",
                "customSockopt": [{
                    "system": "linux",
                    "network": "tcp",
                    "type": "str",
                    "level": "6",
                    "opt": "13",
                    "value": "bbr"
                }],
                "happyEyeballs": {
                    "tryDelayMs": 250,
                    "prioritizeIPv6": true
                }
            })
        );

        for invalid in [
            r#"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"bad.invalid","port":443,"users":[{"id":"fixture","encryption":"none"}]}]},"streamSettings":{"sockopt":null}}]}"#,
            r#"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"bad.invalid","port":443,"users":[{"id":"fixture","encryption":"none"}]}]},"streamSettings":{"sockopt":[]}}]}"#,
            r#"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"bad.invalid","port":443,"users":[{"id":"fixture","encryption":"none"}]}]},"streamSettings":{"sockopt":"mark"}}]}"#,
        ] {
            assert!(parse_profile(invalid).unwrap().is_empty());
        }
    }

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_route_root_schema_is_validated_and_archived() {
        let valid = r#"{
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "direct", "tag": "proxy"}
            ],
            "dns": {"servers": [{"type": "local", "tag": "dns-local"}]},
            "http_clients": [{"tag": "http-client", "engine": "go"}],
            "route": {
                "geoip": {"path": "geoip.db", "download_url": "https://example.invalid/geoip.db", "download_detour": "direct"},
                "geosite": {"path": "geosite.db"},
                "rules": [
                    {"domain_suffix": ["example.invalid"], "action": "route", "outbound": "proxy"},
                    {"type": "logical", "mode": "and", "rules": [{"network": ["tcp"]}], "action": "reject"}
                ],
                "rule_set": [{"type": "remote", "tag": "geoip", "format": "binary", "url": "https://example.invalid/geoip.srs"}],
                "final": "direct",
                "find_process": true,
                "find_neighbor": true,
                "dhcp_lease_files": ["/var/lib/dhcp/dhclient.leases"],
                "auto_detect_interface": false,
                "override_android_vpn": false,
                "default_mark": "0x45",
                "default_domain_resolver": {"server": "dns-local", "strategy": "prefer_ipv4"},
                "default_network_strategy": "fallback",
                "default_network_type": ["wifi", "ethernet"],
                "default_fallback_network_type": "cellular",
                "default_fallback_delay": "300ms",
                "default_http_client": "http-client"
            }
        }"#;
        let importer = StructuredJsonImporter;
        let input = ImportInput {
            name: Some("sing-box-route.json"),
            bytes: valid.as_bytes(),
        };
        let document = importer
            .import(&input, &ImportOptions::default())
            .expect("route root should be archived");
        let profile = document.profile.expect("profile should be archived");
        let route = &profile.sections["sing-box"].fields["route"];
        assert_eq!(route["final"], "direct");
        assert_eq!(route["rules"].as_array().unwrap().len(), 2);
        assert_eq!(route["default_network_strategy"], "fallback");

        for malformed in [
            r#"{"outbounds":[],"route":[]}"#,
            r#"{"outbounds":[],"route":{"find_process":"yes"}}"#,
            r#"{"outbounds":[],"route":{"default_mark":"not-a-mark"}}"#,
            r#"{"outbounds":[],"route":{"default_interface":"wlan0","default_network_strategy":"fallback"}}"#,
            r#"{"outbounds":[],"route":{"dhcp_lease_files":[1]}}"#,
            r#"{"outbounds":[],"route":{"default_network_strategy":"parallel"}}"#,
            r#"{"outbounds":[],"route":{"default_network_type":["wifi","satellite"]}}"#,
            r#"{"outbounds":[],"route":{"default_fallback_delay":"soon"}}"#,
            r#"{"outbounds":[],"route":{"default_domain_resolver":{"timeout":"1s"}}}"#,
            r#"{"outbounds":[],"route":{"geoip":{"path":1}}}"#,
            r#"{"outbounds":[],"route":{"rules":{}}}"#,
            r#"{"outbounds":[],"route":{"rule_set":[null]}}"#,
            r#"{"outbounds":[],"route":{"unexpected":true}}"#,
        ] {
            let input = ImportInput {
                name: Some("invalid-sing-box-route.json"),
                bytes: malformed.as_bytes(),
            };
            assert!(
                importer.import(&input, &ImportOptions::default()).is_err(),
                "unexpectedly accepted: {malformed}"
            );
        }
    }

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_dns_root_and_transport_registry_are_validated() {
        let valid = r#"{
            "outbounds": [],
            "endpoints": [
                {"type": "tailscale", "tag": "tailscale-endpoint"},
                {"type": "openconnect", "tag": "openconnect-endpoint", "server": "https://vpn.fixture.invalid"},
                {
                    "type": "openvpn-client",
                    "tag": "openvpn-endpoint",
                    "server": "vpn.fixture.invalid",
                    "server_port": 1194,
                    "username": "synthetic-user",
                    "password": "synthetic-password",
                    "tls": {},
                    "pull_filters": [{"action": "accept", "text": "route"}]
                }
            ],
            "services": [{"type": "resolved", "tag": "resolved-service"}],
            "dns": {
                "servers": [
                    {"type": "udp", "tag": "dns-udp", "server": "1.1.1.1"},
                    {"type": "https", "tag": "dns-https", "server": "cloudflare-dns.com", "path": "/dns-query"},
                    {"type": "hosts", "tag": "dns-hosts", "path": ["/etc/hosts"]},
                    {"type": "local", "tag": "dns-local"},
                    {"type": "fakeip", "tag": "dns-fakeip", "inet4_range": "198.18.0.0/15"},
                    {"type": "resolved", "tag": "dns-resolved", "service": "resolved-service"},
                    {"type": "quic", "tag": "dns-quic", "server": "quic.fixture.invalid"},
                    {"type": "dhcp", "tag": "dns-dhcp"},
                    {"type": "tailscale", "tag": "dns-tailscale", "endpoint": "tailscale-endpoint"},
                    {"type": "openconnect", "tag": "dns-openconnect", "endpoint": "openconnect-endpoint"},
                    {"type": "openvpn", "tag": "dns-openvpn", "endpoint": "openvpn-endpoint"}
                ],
                "rules": [{"domain_suffix": ["example.invalid"], "server": "dns-udp"}],
                "final": "dns-https",
                "reverse_mapping": true,
                "strategy": "prefer_ipv4",
                "timeout": "5s",
                "disable_cache": false,
                "disable_expire": false,
                "independent_cache": true,
                "cache_capacity": 4096,
                "optimistic": {"enabled": true, "timeout": "500ms"},
                "client_subnet": "192.0.2.0/24"
            }
        }"#;
        let importer = StructuredJsonImporter;
        let input = ImportInput {
            name: Some("sing-box-dns.json"),
            bytes: valid.as_bytes(),
        };
        let document = importer
            .import(&input, &ImportOptions::default())
            .expect("DNS registry envelope should be archived");
        let profile = document.profile.expect("profile should be archived");
        let dns = &profile.sections["sing-box"].fields["dns"];
        assert_eq!(dns["servers"].as_array().unwrap().len(), 11);
        assert_eq!(dns["strategy"], "prefer_ipv4");
        assert_eq!(dns["optimistic"]["timeout"], "500ms");

        for malformed in [
            r#"{"outbounds":[],"dns":[]}"#,
            r#"{"outbounds":[],"dns":{"servers":{}}}"#,
            r#"{"outbounds":[],"dns":{"servers":[{"type":"legacy"}]}}"#,
            r#"{"outbounds":[],"dns":{"servers":[{"type":"unknown"}]}}"#,
            r#"{"outbounds":[],"dns":{"servers":[null]}}"#,
            r#"{"outbounds":[],"dns":{"servers":[{"type":"udp","tag":1}]}}"#,
            r#"{"outbounds":[],"dns":{"strategy":"ipv4"}}"#,
            r#"{"outbounds":[],"dns":{"timeout":"forever"}}"#,
            r#"{"outbounds":[],"dns":{"cache_capacity":4294967296}}"#,
            r#"{"outbounds":[],"dns":{"optimistic":{"enabled":"yes"}}}"#,
            r#"{"outbounds":[],"dns":{"rules":{}}}"#,
            r#"{"outbounds":[],"dns":{"reverse_mapping":"yes"}}"#,
            r#"{"outbounds":[],"dns":{"unexpected":true}}"#,
        ] {
            let input = ImportInput {
                name: Some("invalid-sing-box-dns.json"),
                bytes: malformed.as_bytes(),
            };
            assert!(
                importer.import(&input, &ImportOptions::default()).is_err(),
                "unexpectedly accepted: {malformed}"
            );
        }
    }

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_experimental_options_are_validated_and_archived() {
        let valid = r#"{
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "experimental": {
                "cache_file": {
                    "enabled": true,
                    "path": "/tmp/sing-box-cache.db",
                    "cache_id": "fixture",
                    "store_fakeip": true,
                    "rdrc_timeout": "7d",
                    "store_dns": true
                },
                "clash_api": {
                    "external_controller": "127.0.0.1:9090",
                    "external_ui": "dashboard",
                    "external_ui_download_url": "https://example.invalid/ui.zip",
                    "external_ui_download_detour": "direct",
                    "secret": "synthetic-secret",
                    "default_mode": "Rule",
                    "access_control_allow_origin": ["http://127.0.0.1", "https://dashboard.example.invalid"],
                    "access_control_allow_private_network": true
                },
                "v2ray_api": {
                    "listen": "127.0.0.1:8080",
                    "stats": {
                        "enabled": true,
                        "inbounds": ["socks-in"],
                        "outbounds": ["proxy-out"],
                        "users": ["fixture-user"]
                    }
                },
                "debug": {
                    "listen": "127.0.0.1:6060",
                    "gc_percent": 100,
                    "max_stack": 10000000,
                    "max_threads": 1000,
                    "panic_on_fault": false,
                    "trace_back": "all",
                    "memory_limit": 1073741824
                }
            }
        }"#;
        let importer = StructuredJsonImporter;
        let input = ImportInput {
            name: Some("sing-box-experimental.json"),
            bytes: valid.as_bytes(),
        };
        let document = importer
            .import(&input, &ImportOptions::default())
            .expect("experimental sections should be archived");
        let profile = document.profile.expect("profile should be archived");
        let experimental = &profile.sections["sing-box"].fields["experimental"];
        assert_eq!(experimental["cache_file"]["store_dns"], true);
        assert_eq!(experimental["clash_api"]["default_mode"], "Rule");
        assert_eq!(
            experimental["v2ray_api"]["stats"]["outbounds"][0],
            "proxy-out"
        );
        assert_eq!(experimental["debug"]["max_threads"], 1000);

        for malformed in [
            r#"{"outbounds":[],"experimental":[]}"#,
            r#"{"outbounds":[],"experimental":{"cache_file":{"enabled":"yes"}}}"#,
            r#"{"outbounds":[],"experimental":{"cache_file":{"rdrc_timeout":"forever"}}}"#,
            r#"{"outbounds":[],"experimental":{"cache_file":{"unexpected":true}}}"#,
            r#"{"outbounds":[],"experimental":{"clash_api":{"access_control_allow_origin":[1]}}}"#,
            r#"{"outbounds":[],"experimental":{"clash_api":{"access_control_allow_private_network":"yes"}}}"#,
            r#"{"outbounds":[],"experimental":{"v2ray_api":{"stats":{"enabled":"yes"}}}}"#,
            r#"{"outbounds":[],"experimental":{"v2ray_api":{"stats":{"users":[1]}}}}"#,
            r#"{"outbounds":[],"experimental":{"debug":{"max_threads":"many"}}}"#,
            r#"{"outbounds":[],"experimental":{"debug":{"memory_limit":-1}}}"#,
            r#"{"outbounds":[],"experimental":{"debug":{"oom_killer":false}}}"#,
            r#"{"outbounds":[],"experimental":{"unknown":true}}"#,
        ] {
            let input = ImportInput {
                name: Some("invalid-sing-box-experimental.json"),
                bytes: malformed.as_bytes(),
            };
            assert!(
                importer.import(&input, &ImportOptions::default()).is_err(),
                "unexpectedly accepted: {malformed}"
            );
        }
    }

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_service_registry_is_versioned_and_archived() {
        let valid = r#"{
            "outbounds": [],
            "inbounds": [
                {"type": "shadowsocks", "tag": "ssm-inbound", "method": "aes-128-gcm", "managed": true}
            ],
            "services": [
                {"type": "api", "tag": "api-service", "listen": "127.0.0.1", "listen_port": 8080, "dashboard": {"enabled": true, "path": "/dashboard", "update_interval": "5s"}},
                {"type": "resolved", "tag": "resolved-service", "listen": "127.0.0.53"},
                {"type": "ssm-api", "tag": "ssm-service", "servers": {"/": "ssm-inbound"}},
                {"type": "hysteria-realm", "tag": "realm-service", "idle_timeout": "10s", "keep_alive_period": "5s", "stream_receive_window": "1MB", "connection_receive_window": "4MB", "max_concurrent_streams": 100, "users": [{"name": "fixture-user", "token": "synthetic-realm-token"}]},
                {"type": "derp", "tag": "derp-service", "config_path": "derp-fixture.json", "tls":{"enabled":true,"certificate":["synthetic-derp-certificate"],"key":["synthetic-derp-private-key"]}, "stun": 3478},
                {"type": "derp", "tag": "derp-object-service", "config_path": "derp-object-fixture.json", "tls":{"enabled":true,"certificate":["synthetic-derp-certificate"],"key":["synthetic-derp-private-key"]}, "stun": {"enabled": true, "listen_port": 3478}, "verify_client_url": {"url": "https://verify.example.invalid/check", "version": 2, "tls": {"enabled": true, "server_name": "verify.example.invalid"}}, "mesh_with": {"server": "mesh.example.invalid", "server_port": 443, "host": "mesh.example.invalid", "tls": {"enabled": true}}},
                {"type": "oom-killer", "tag": "oom-service", "memory_limit": "256M", "safety_margin": 16777216, "min_interval": "1s", "max_interval": "5s"},
                {"type": "usbip-server", "tag": "usbip-server", "provider": "default", "devices": [{"bus_id": "1-1", "vendor_id": 4660, "product_id": 22136}]},
                {"type": "usbip-client", "tag": "usbip-client", "server": "usbip.fixture.invalid", "server_port": 3240, "devices": [{"bus_id": "1-2"}]}
            ]
        }"#;
        let importer = StructuredJsonImporter;
        let input = ImportInput {
            name: Some("sing-box-services.json"),
            bytes: valid.as_bytes(),
        };
        let document = importer
            .import(&input, &ImportOptions::default())
            .expect("registered service envelopes should be archived");
        let profile = document.profile.expect("profile should be archived");
        let services = profile.sections["sing-box"].fields["services"]
            .as_array()
            .unwrap();
        assert_eq!(services.len(), 9);
        assert_eq!(services[0]["type"], "api");
        assert_eq!(services[2]["servers"]["/"], "ssm-inbound");

        // Both pinned tags register this same schema family. Optional build
        // tags may select runtime stubs without changing schema admission.
        #[cfg(all(feature = "sing-box-1-14", feature = "sing-box-1-15"))]
        for version in [SingBoxVersion::V1_14_10, SingBoxVersion::V1_15_0Beta4] {
            parse_profile_detailed_with_singbox_version(valid, version)
                .expect("registered service schemas should be accepted on both tracks");
        }

        #[cfg(all(feature = "sing-box-1-14", feature = "sing-box-1-15"))]
        {
            let beta_only_derp = r#"{"outbounds":[],"services":[{"type":"derp","config_path":"derp-fixture.json","tls":{"enabled":true,"certificate":["synthetic-derp-certificate"],"key":["synthetic-derp-private-key"]},"stun":3478,"verify_client_inbound":"http-in","verify_client_key":"synthetic-key"}]}"#;
            assert!(
                parse_profile_detailed_with_singbox_version(
                    beta_only_derp,
                    SingBoxVersion::V1_15_0Beta4
                )
                .is_ok()
            );
            assert!(
                parse_profile_detailed_with_singbox_version(
                    beta_only_derp,
                    SingBoxVersion::V1_14_10
                )
                .is_err()
            );
        }

        for malformed in [
            r#"{"outbounds":[],"services":{}}"#,
            r#"{"outbounds":[],"services":[null]}"#,
            r#"{"outbounds":[],"services":[{"type":"unknown"}]}"#,
            r#"{"outbounds":[],"services":[{"type":"ccm"}]}"#,
            r#"{"outbounds":[],"services":[{"type":"ocm"}]}"#,
            r#"{"outbounds":[],"services":[{"type":"api","tag":1}]}"#,
            r#"{"outbounds":[],"services":[{"type":"api","tag":"api","unexpected":true}]}"#,
            r#"{"outbounds":[],"services":[{"type":"api","tag":"api","listen":7}]}"#,
            r#"{"outbounds":[],"services":[{"type":"api","tag":"api","dashboard":{"enabled":true,"unexpected":true}}]}"#,
            r#"{"outbounds":[],"services":[{"type":"api","tag":"api","access_control_allow_private_network":"true"}]}"#,
            r#"{"outbounds":[],"services":[{"type":"resolved","tag":"resolved","listen_port":70000}]}"#,
            r#"{"outbounds":[],"services":[{"type":"ssm-api","tag":"ssm","servers":{"/":7}}]}"#,
            r#"{"outbounds":[],"services":[{"type":"ssm-api","tag":"ssm","servers":{}}]}"#,
            r#"{"outbounds":[],"services":[{"type":"hysteria-realm","tag":"realm","users":[]}]}"#,
            r#"{"outbounds":[],"services":[{"type":"hysteria-realm","tag":"realm","users":[{"name":"user","token":""}]}]}"#,
            r#"{"outbounds":[],"services":[{"type":"oom-killer","tag":"oom","min_interval":"2s","max_interval":"1s"}]}"#,
            r#"{"outbounds":[],"services":[{"type":"derp","config_path":"derp.json"}]}"#,
            r#"{"outbounds":[],"services":[{"type":"derp","config_path":"derp.json","tls":{"enabled":false}}]}"#,
            r#"{"outbounds":[],"services":[{"type":"derp","config_path":"derp.json","tls":{"enabled":true,"certificate":["synthetic-derp-certificate"],"key":["synthetic-derp-private-key"]},"stun":65536}]}"#,
            r#"{"outbounds":[],"services":[{"type":"usbip-server","tag":"usbip","provider":"unknown"}]}"#,
            r#"{"outbounds":[],"services":[{"type":"usbip-client","tag":"usbip","server":"host.fixture.invalid","server_port":70000}]}"#,
            r#"{"outbounds":[],"services":[{"type":"api","tag":"duplicate"},{"type":"resolved","tag":"duplicate"}]}"#,
        ] {
            let input = ImportInput {
                name: Some("invalid-sing-box-services.json"),
                bytes: malformed.as_bytes(),
            };
            assert!(
                importer.import(&input, &ImportOptions::default()).is_err(),
                "unexpectedly accepted: {malformed}"
            );
        }
    }

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_root_certificate_log_ntp_and_namespace_sections_are_validated() {
        let valid = r#"{
            "outbounds": [{"type":"direct","tag":"proxy-out"}],
            "certificate": {
                "store": "mozilla",
                "certificate": ["-----BEGIN CERTIFICATE-----\\nfixture\\n-----END CERTIFICATE-----"],
                "certificate_path": ["/etc/ssl/custom.pem"],
                "certificate_directory_path": "/etc/ssl/custom"
            },
            "log": {"disabled": false, "level": "warning", "output": "/tmp/sing-box.log", "timestamp": true},
            "ntp": {
                "enabled": true,
                "server": "time.example.invalid",
                "server_port": 123,
                "interval": "30m",
                "write_to_system": false,
                "connect_timeout": "5s",
                "detour": "proxy-out"
            },
            "network_namespaces": [
                {"tag": "existing-netns", "path": "/run/netns/example"},
                {"type": "unshare", "tag": "private-netns", "pid_file": "/tmp/netns.pid"}
            ]
        }"#;
        let importer = StructuredJsonImporter;
        let input = ImportInput {
            name: Some("sing-box-root-sections.json"),
            bytes: valid.as_bytes(),
        };
        let document = importer
            .import(&input, &ImportOptions::default())
            .expect("root sections should be archived");
        let profile = document.profile.expect("profile should be archived");
        let fields = &profile.sections["sing-box"].fields;
        assert_eq!(fields["certificate"]["store"], "mozilla");
        assert_eq!(fields["log"]["level"], "warning");
        assert_eq!(fields["ntp"]["server"], "time.example.invalid");
        assert_eq!(fields["network_namespaces"].as_array().unwrap().len(), 2);

        let disabled_ntp = r#"{"outbounds":[],"ntp":{"enabled":false}}"#;
        let disabled_ntp_input = ImportInput {
            name: Some("disabled-sing-box-ntp.json"),
            bytes: disabled_ntp.as_bytes(),
        };
        importer
            .import(&disabled_ntp_input, &ImportOptions::default())
            .expect("disabled NTP does not require a server");

        for malformed in [
            r#"{"outbounds":[],"certificate":{"store":"invalid"}}"#,
            r#"{"outbounds":[],"certificate":{"certificate":[1]}}"#,
            r#"{"outbounds":[],"certificate":{"unknown":true}}"#,
            r#"{"outbounds":[],"log":{"level":"verbose"}}"#,
            r#"{"outbounds":[],"log":{"timestamp":"yes"}}"#,
            r#"{"outbounds":[],"ntp":{"enabled":true,"server":"time.example.invalid","server_port":65536}}"#,
            r#"{"outbounds":[],"ntp":{"enabled":true}}"#,
            r#"{"outbounds":[],"ntp":{"enabled":true,"server":"bad host"}}"#,
            r#"{"outbounds":[],"ntp":{"server":"time.example.invalid","interval":"forever"}}"#,
            r#"{"outbounds":[],"network_namespaces":[{"tag":"ns"}]}"#,
            r#"{"outbounds":[],"network_namespaces":[{"tag":"ns","path":"/run/netns/a"},{"tag":"ns","path":"/run/netns/b"}]}"#,
            r#"{"outbounds":[],"network_namespaces":[{"type":"unknown","tag":"ns"}]}"#,
            r#"{"outbounds":[],"network_namespaces":[{"type":"unshare","tag":"ns","path":"/run/netns/a"}]}"#,
        ] {
            let input = ImportInput {
                name: Some("invalid-sing-box-root-sections.json"),
                bytes: malformed.as_bytes(),
            };
            assert!(
                importer.import(&input, &ImportOptions::default()).is_err(),
                "unexpectedly accepted: {malformed}"
            );
        }
    }

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_shared_http_client_registry_is_validated_and_archived() {
        let input = r#"{
            "outbounds": [],
            "http_clients": [
                {
                    "tag": "http2-client",
                    "engine": "go",
                    "version": 2,
                    "idle_timeout": "30s",
                    "keep_alive_period": "15s",
                    "stream_receive_window": 65536,
                    "connection_receive_window": 1048576,
                    "max_concurrent_streams": 64,
                    "headers": {"X-Client": ["one", "two"]},
                    "tls": {
                        "enabled": true,
                        "server_name": "client.example.invalid",
                        "min_version": "1.2",
                        "certificate_public_key_sha256": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
                    },
                    "connect_timeout": "10s",
                    "domain_strategy": "prefer_ipv4"
                },
                {
                    "tag": "http3-client",
                    "version": 3,
                    "initial_packet_size": 1200,
                    "disable_path_mtu_discovery": true
                },
                {
                    "tag": "http1-client",
                    "version": 1,
                    "headers": {"User-Agent": "proxyctl-fixture"}
                },
                {
                    "tag": "apple-client",
                    "engine": "apple",
                    "version": 2,
                    "headers": {"User-Agent": "proxyctl-fixture"},
                    "tls": {
                        "server_name": "client.example.invalid",
                        "insecure": false,
                        "min_version": "1.2"
                    }
                }
            ]
        }"#;
        let importer = StructuredJsonImporter;
        let input = ImportInput {
            name: Some("sing-box-http-clients.json"),
            bytes: input.as_bytes(),
        };
        let document = importer
            .import(&input, &ImportOptions::default())
            .expect("shared HTTP clients should be archived");
        let profile = document.profile.expect("profile should be archived");
        let clients = profile.sections["sing-box"].fields["http_clients"]
            .as_array()
            .unwrap();
        assert_eq!(clients.len(), 4);
        assert_eq!(clients[0]["max_concurrent_streams"], 64);
        assert_eq!(clients[1]["initial_packet_size"], 1200);
        assert_eq!(clients[1]["disable_path_mtu_discovery"], true);
        assert!(clients[1].get("max_concurrent_streams").is_none());

        for malformed in [
            r#"{"outbounds":[],"http_clients":[{"version":2}]}"#,
            r#"{"outbounds":[],"http_clients":[{"tag":"same"},{"tag":"same"}]}"#,
            r#"{"outbounds":[],"http_clients":[{"tag":"http2","version":2,"initial_packet_size":1200}]}"#,
            r#"{"outbounds":[],"http_clients":[{"tag":"http3","version":3,"max_concurrent_streams":"5"}]}"#,
            r#"{"outbounds":[],"http_clients":[{"tag":"http1","version":1,"idle_timeout":"1s"}]}"#,
            r#"{"outbounds":[],"http_clients":[{"tag":"apple","engine":"apple","idle_timeout":"1s"}]}"#,
            r#"{"outbounds":[],"http_clients":[{"tag":"bad","headers":{"X-Test":[1]}}]}"#,
            r#"{"outbounds":[],"http_clients":[{"tag":"bad","tls":{"engine":"invalid"}}]}"#,
            r#"{"outbounds":[],"http_clients":[{"tag":"bad","unexpected":true}]}"#,
            r#"{"outbounds":[],"certificate_providers":[{"type":"tailscale","tag":"same","endpoint":"ts"},{"type":"acme","tag":"same","domain":"example.invalid"}]}"#,
        ] {
            let input = ImportInput {
                name: Some("invalid-sing-box-http-clients.json"),
                bytes: malformed.as_bytes(),
            };
            assert!(
                importer.import(&input, &ImportOptions::default()).is_err(),
                "unexpectedly accepted: {malformed}"
            );
        }
    }

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_acme_and_tailscale_certificate_providers_are_validated_and_archived() {
        let valid = r#"{
            "outbounds": [],
            "certificate_providers": [
                {
                    "type": "acme",
                    "tag": "acme-prod",
                    "domain": ["example.invalid", "*.edge.example.invalid"],
                    "provider": "zerossl",
                    "email": "admin@example.invalid",
                    "key_type": "p256",
                    "alternative_http_port": 8080,
                    "external_account": {"key_id": "synthetic-kid", "mac_key": "synthetic-mac"},
                    "dns01_challenge": {
                        "provider": "cloudflare",
                        "ttl": "60s",
                        "propagation_delay": "5s",
                        "propagation_timeout": "-1",
                        "resolvers": ["1.1.1.1", "8.8.8.8"],
                        "override_domain": "_acme.example.invalid",
                        "api_token": "synthetic-token",
                        "zone_token": "synthetic-zone-token"
                    },
                    "http_client": {
                        "version": 3,
                        "initial_packet_size": 1200,
                        "disable_path_mtu_discovery": true,
                        "tls": {"enabled": true, "server_name": "acme.example.invalid"}
                    }
                },
                {
                    "type": "tailscale",
                    "tag": "tailscale-cert",
                    "endpoint": "tailscale-endpoint"
                },
                {
                    "type": "cloudflare-origin-ca",
                    "tag": "origin-ca",
                    "domain": ["example.invalid"],
                    "api_token": "synthetic-token"
                },
                {
                    "type": "acme",
                    "tag": "acme-alidns",
                    "domain": "alidns.example.invalid",
                    "dns01_challenge": {
                        "provider": "alidns",
                        "access_key_id": "synthetic-access-key",
                        "access_key_secret": "synthetic-access-secret",
                        "region_id": "cn-hangzhou"
                    }
                },
                {
                    "type": "acme",
                    "tag": "acme-acmedns",
                    "domain": "acmedns.example.invalid",
                    "dns01_challenge": {
                        "provider": "acmedns",
                        "username": "synthetic-user",
                        "password": "synthetic-password",
                        "subdomain": "synthetic-subdomain",
                        "server_url": "https://auth.example.invalid"
                    }
                }
            ]
        }"#;
        let importer = StructuredJsonImporter;
        let input = ImportInput {
            name: Some("sing-box-certificate-providers.json"),
            bytes: valid.as_bytes(),
        };
        let document = importer
            .import(&input, &ImportOptions::default())
            .expect("certificate providers should be archived");
        assert!(document.nodes.is_empty());
        let profile = document.profile.expect("profile should be archived");
        let providers = profile.sections["sing-box"].fields["certificate_providers"]
            .as_array()
            .unwrap();
        assert_eq!(providers.len(), 5);
        assert_eq!(providers[0]["dns01_challenge"]["provider"], "cloudflare");
        assert_eq!(providers[0]["http_client"]["initial_packet_size"], 1200);
        assert_eq!(providers[1]["endpoint"], "tailscale-endpoint");
        assert_eq!(providers[2]["type"], "cloudflare-origin-ca");
        assert_eq!(providers[3]["dns01_challenge"]["provider"], "alidns");
        assert_eq!(providers[4]["dns01_challenge"]["provider"], "acmedns");

        #[cfg(all(feature = "sing-box-1-14", feature = "sing-box-1-15"))]
        for version in [SingBoxVersion::V1_14_10, SingBoxVersion::V1_15_0Beta4] {
            parse_profile_detailed_with_singbox_version(valid, version)
                .expect("certificate provider registry should be accepted on both tracks");
        }

        for malformed in [
            r#"{"type":"acme","domain":[]}"#,
            r#"{"type":"acme","domain":"example.invalid","provider":"unknown-ca"}"#,
            r#"{"type":"acme","domain":"example.invalid","dns01_challenge":{"provider":"alidns","api_token":"wrong-provider-field"}}"#,
            r#"{"type":"acme","domain":"example.invalid","dns01_challenge":{"provider":"acmedns","api_token":"wrong-provider-field"}}"#,
            r#"{"type":"acme","domain":"example.invalid","provider":"zerossl"}"#,
            r#"{"type":"acme","domain":"example.invalid","provider":"http://ca.fixture.invalid"}"#,
            r#"{"type":"acme","domain":"example.invalid","dns01_challenge":{"provider":"cloudflare","api_token":"token","ttl":"-1s"}}"#,
            r#"{"type":"acme","domain":"example.invalid","dns01_challenge":{"provider":"cloudflare","api_token":"token","propagation_delay":"-1s"}}"#,
            r#"{"type":"acme","domain":"example.invalid","dns01_challenge":{"provider":"cloudflare","api_token":"token","propagation_timeout":"-2s"}}"#,
            r#"{"type":"acme","domain":"example.invalid","key_type":"rsa8192"}"#,
            r#"{"type":"acme","domain":"example.invalid","alternative_http_port":65536}"#,
            r#"{"type":"acme","domain":"example.invalid","external_account":{"key_id":1}}"#,
            r#"{"type":"acme","domain":"example.invalid","dns01_challenge":{"provider":"unknown"}}"#,
            r#"{"type":"acme","domain":"example.invalid","dns01_challenge":{"provider":"cloudflare","api_token":true}}"#,
            r#"{"type":"acme","domain":"example.invalid","dns01_challenge":{"provider":"alidns","api_token":"wrong-provider-field"}}"#,
            r#"{"type":"acme","domain":"example.invalid","dns01_challenge":{"provider":"cloudflare","api_token":"token","propagation_timeout":"-2"}}"#,
            r#"{"type":"acme","domain":"example.invalid","http_client":{"version":2,"initial_packet_size":1200}}"#,
            r#"{"type":"acme","domain":"example.invalid","http_client":{"version":1,"idle_timeout":"1s"}}"#,
            r#"{"type":"acme","domain":"example.invalid","http_client":{"engine":"apple","idle_timeout":"1s"}}"#,
            r#"{"type":"acme","domain":"example.invalid","http_client":{"tls":{"engine":"invalid"}}}"#,
            r#"{"type":"tailscale","tag":"ts-cert"}"#,
            r#"{"type":"tailscale","endpoint":""}"#,
            r#"{"type":"tailscale","endpoint":"ts-ep","unexpected":true}"#,
            r#"{"type":"unknown-provider"}"#,
        ] {
            let invalid = format!(r#"{{"outbounds":[],"certificate_providers":[{malformed}]}}"#);
            let input = ImportInput {
                name: Some("invalid-certificate-provider.json"),
                bytes: invalid.as_bytes(),
            };
            assert!(
                importer.import(&input, &ImportOptions::default()).is_err(),
                "unexpectedly accepted: {malformed}"
            );
        }
    }

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_cloudflare_origin_ca_provider_schema_is_validated_and_archived() {
        let input = r#"{
            "outbounds": [],
            "certificate_providers": [
                {
                    "type": "cloudflare-origin-ca",
                    "tag": "origin-ca-fixture",
                    "domain": ["example.invalid", "*.edge.example.invalid"],
                    "data_directory": "$HOME/.local/share/proxyctl/origin-ca",
                    "origin_ca_key": "synthetic-origin-ca-key",
                    "request_type": "origin-ecc",
                    "requested_validity": 730,
                    "http_client": {
                        "engine": "go",
                        "version": 2,
                        "headers": {"X-Fixture": ["one", "two"]},
                        "idle_timeout": "30s",
                        "keep_alive_period": "15s",
                        "max_concurrent_streams": 64,
                        "tls": {
                            "enabled": true,
                            "server_name": "api.cloudflare.com",
                            "min_version": "1.2"
                        },
                        "connect_timeout": "10s",
                        "tcp_fast_open": true
                    }
                },
                {
                    "type": "acme",
                    "tag": "acme-fixture",
                    "domain": "example.invalid"
                },
                {
                    "type": "tailscale",
                    "tag": "tailscale-fixture",
                    "endpoint": "tailscale-endpoint"
                }
            ]
        }"#;
        let importer = StructuredJsonImporter;
        let input = ImportInput {
            name: Some("sing-box-origin-ca.json"),
            bytes: input.as_bytes(),
        };
        let document = importer
            .import(&input, &ImportOptions::default())
            .expect("Cloudflare Origin CA provider should be archived");
        assert!(document.nodes.is_empty());
        let profile = document.profile.expect("profile should be archived");
        let providers = profile.sections["sing-box"].fields["certificate_providers"]
            .as_array()
            .unwrap();
        assert_eq!(providers.len(), 3);
        assert_eq!(providers[0]["type"], "cloudflare-origin-ca");
        assert_eq!(providers[0]["requested_validity"], 730);
        assert_eq!(
            providers[0]["http_client"]["headers"]["X-Fixture"][1],
            "two"
        );
        assert_eq!(providers[1]["type"], "acme");
        assert_eq!(providers[2]["type"], "tailscale");

        for malformed in [
            r#"{"type":"cloudflare-origin-ca","domain":["example.invalid"]}"#,
            r#"{"type":"cloudflare-origin-ca","domain":[],"api_token":"token"}"#,
            r#"{"type":"cloudflare-origin-ca","domain":["127.0.0.1"],"api_token":"token"}"#,
            r#"{"type":"cloudflare-origin-ca","domain":["*.invalid"],"api_token":"token"}"#,
            r#"{"type":"cloudflare-origin-ca","domain":["example.invalid"],"api_token":"token","origin_ca_key":"key"}"#,
            r#"{"type":"cloudflare-origin-ca","domain":["example.invalid"],"api_token":"   "}"#,
            r#"{"type":"cloudflare-origin-ca","domain":["example.invalid"],"origin_ca_key":"   "}"#,
            r#"{"type":"cloudflare-origin-ca","domain":["example.invalid"],"api_token":"token","request_type":"ed25519"}"#,
            r#"{"type":"cloudflare-origin-ca","domain":["example.invalid"],"api_token":"token","requested_validity":31}"#,
            r#"{"type":"cloudflare-origin-ca","domain":["example.invalid"],"api_token":"token","unexpected":true}"#,
            r#"{"type":"cloudflare-origin-ca","domain":["example.invalid"],"api_token":"token","http_client":{"version":4}}"#,
            r#"{"type":"cloudflare-origin-ca","domain":["example.invalid"],"api_token":"token","http_client":{"version":1,"idle_timeout":"1s"}}"#,
            r#"{"type":"cloudflare-origin-ca","domain":["example.invalid"],"api_token":"token","http_client":{"version":3,"max_concurrent_streams":"5"}}"#,
            r#"{"type":"unknown-provider"}"#,
        ] {
            let invalid = format!(r#"{{"outbounds":[],"certificate_providers":[{malformed}]}}"#);
            let input = ImportInput {
                name: Some("invalid-origin-ca.json"),
                bytes: invalid.as_bytes(),
            };
            assert!(
                importer.import(&input, &ImportOptions::default()).is_err(),
                "malformed provider unexpectedly accepted: {malformed}"
            );
        }
    }

    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_openvpn_server_endpoint_schema_is_validated_and_archived() {
        let input = r#"{
            "endpoints": [
                {
                    "type": "openvpn-server",
                    "tag": "openvpn-server-tls",
                    "listen": "127.0.0.1",
                    "listen_port": 1194,
                    "system": false,
                    "name": "ovpn-fixture",
                    "mtu": 1400,
                    "mode": "tls",
                    "network": "udp",
                    "max_clients": 128,
                    "address": ["10.8.0.1/24", "fd00:8::1/64"],
                    "topology": "subnet",
                    "users": [{"username": "synthetic-user", "password": "synthetic-password"}],
                    "tls": {
                        "certificate": ["synthetic-server-certificate"],
                        "key": ["synthetic-server-private-key"],
                        "verify_client_certificate": "none",
                        "client_name": "synthetic-client",
                        "client_name_type": "name",
                        "peer_fingerprint": ["synthetic-client-fingerprint"],
                        "certificate_profile": "preferred",
                        "version_min": "1.2",
                        "version_max": "1.3",
                        "control_wrap": {
                            "type": "tls_crypt_v2",
                            "key": ["synthetic-control-key"],
                            "force_cookie": true
                        }
                    },
                    "data_ciphers": ["AES-256-GCM", "CHACHA20-POLY1305"],
                    "data_ciphers_fallback": "AES-128-GCM",
                    "auth": "SHA256",
                    "mss_fix": 1300,
                    "mss_fix_mode": "mtu",
                    "replay_window": 64,
                    "replay_window_time": "15s",
                    "push": {
                        "routes": ["10.9.0.0/16", "fd00:9::/64"],
                        "dns": ["1.1.1.1", "2606:4700:4700::1111"],
                        "dns_servers": [{
                            "priority": 1,
                            "addresses": ["1.1.1.1", "2606:4700:4700::1111:53", "[2001:4860:4860::8888]:53"],
                            "resolve_domains": ["example.invalid"],
                            "dnssec": "yes",
                            "transport": "dot",
                            "sni": "dns.fixture.invalid"
                        }],
                        "search_domains": ["example.invalid"],
                        "dhcp_options": ["DOMAIN example.invalid"],
                        "redirect_gateway": true,
                        "redirect_gateway_flags": ["def1"],
                        "block_outside_dns": false,
                        "ping_interval": "10s",
                        "ping_restart": "60s"
                    },
                    "ping_interval": "10s",
                    "ping_restart": "60s",
                    "renegotiate_interval": "1h",
                    "renegotiate_bytes": 1073741824,
                    "renegotiate_packets": 1000000,
                    "handshake_window": "1m",
                    "udp_mapping": "endpoint_independent",
                    "udp_filtering": "address_dependent",
                    "udp_nat_max": 4096,
                    "udp_timeout": "5m"
                },
                {
                    "type": "openvpn-server",
                    "tag": "openvpn-server-static",
                    "mode": "static_key",
                    "network": "udp",
                    "udp_timeout": 60,
                    "address": ["10.10.0.1/24"],
                    "peer_address": "10.10.0.2",
                    "static_key": ["synthetic-static-key"],
                    "key_direction": "server",
                    "remote": "peer.fixture.invalid",
                    "remote_port": 1194,
                    "max_clients": 1,
                    "topology": "p2p",
                    "cipher": "AES-256-CBC",
                    "ping_interval": "20s"
                }
            ]
        }"#;
        let importer = StructuredJsonImporter;
        let input = ImportInput {
            name: Some("sing-box-openvpn-server-endpoints.json"),
            bytes: input.as_bytes(),
        };
        let document = importer
            .import(&input, &ImportOptions::default())
            .expect("OpenVPN server endpoint profile should be retained");
        assert!(document.nodes.is_empty());
        let profile = document.profile.expect("profile should be archived");
        let endpoints = profile.sections["sing-box"].fields["endpoints"]
            .as_array()
            .unwrap();
        assert_eq!(endpoints.len(), 2);
        assert_eq!(endpoints[0]["tls"]["control_wrap"]["type"], "tls_crypt_v2");
        assert_eq!(endpoints[0]["push"]["dns_servers"][0]["transport"], "dot");
        assert_eq!(endpoints[1]["mode"], "static_key");
        assert_eq!(endpoints[1]["remote_port"], 1194);

        for malformed in [
            r#"{"endpoints":[{"type":"openvpn-server","mode":"tls","tls":{"certificate":["cert"],"key":["key"]}}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","address":[]}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","address":["10.0.0.1/24","10.0.1.1/24"]}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","address":["10.0.0.1/33"]}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","address":["10.0.0.1/24"],"mode":"invalid"}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","address":["10.0.0.1/24"],"network":"tcp6"}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","address":["10.0.0.1/24"],"mtu":4294967296}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","address":["10.0.0.1/24"],"listen_port":65536}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","address":["10.0.0.1/24"],"udp_timeout":-1}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","address":["10.0.0.1/24"],"max_clients":16777216}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","address":["10.0.0.1/24"],"tls":{"certificate":["cert"],"key":["key"]}}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","address":["10.0.0.1/24"],"tls":{"certificate":["cert"]}}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","address":["10.0.0.1/24"],"tls":{"certificate":["cert"],"key":["key"],"verify_client_certificate":"require"}}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","address":["10.0.0.1/24"],"tls":{"certificate":["cert"],"key":["key"],"verify_client_certificate":"invalid"}}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","address":["10.0.0.1/24"],"tls":{"certificate":["cert"],"key":["key"],"remote_certificate_eku":"client","remote_certificate_tls":"client"}}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","address":["10.0.0.1/24"],"tls":{"certificate":["cert"],"key":["key"],"control_wrap":{"type":"tls_auth"}}}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","address":["10.0.0.1/24"],"tls":{"certificate":["cert"],"key":["key"],"control_wrap":{"type":"tls_auth","key":["key"],"force_cookie":true}}}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","mode":"static_key","address":["10.0.0.1/24"],"peer_address":"10.0.0.2","network":"udp","remote":"peer.invalid","remote_port":1194}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","mode":"static_key","address":["10.0.0.1/24"],"peer_address":"10.0.0.2","static_key":["key"],"network":"udp"}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","mode":"static_key","address":["10.0.0.1/24"],"static_key":["key"],"network":"udp","remote":"peer.invalid","remote_port":1194}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","mode":"static_key","address":["10.0.0.1/24"],"peer_address":"10.0.0.2","static_key":["key"],"network":"tcp","remote":"peer.invalid","remote_port":1194}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","mode":"static_key","address":["10.0.0.1/24"],"peer_address":"10.0.0.2","static_key":["key"],"max_clients":2}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","mode":"static_key","address":["10.0.0.1/24"],"peer_address":"10.0.0.2","static_key":["key"],"tls":{"certificate":["cert"],"key":["key"]}}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","mode":"static_key","address":["10.0.0.1/24"],"peer_address":"10.0.0.2","static_key":["key"],"users":[{"username":"u","password":"p"}]}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","mode":"static_key","address":["10.0.0.1/24"],"peer_address":"10.0.0.2","static_key":["key"],"push":{}}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","mode":"static_key","address":["10.0.0.1/24"],"peer_address":"10.0.0.2","static_key":["key"],"renegotiate_interval":"1h"}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","mode":"static_key","address":["10.0.0.1/24"],"peer_address":"10.0.0.2","static_key":["key"],"data_ciphers":["AES-256-GCM"]}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","mode":"static_key","address":["10.0.0.1/24"],"peer_address":"10.0.0.2","static_key":["key"],"peer_address_ipv6":"2001:db8::2"}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","mode":"tls","address":["10.0.0.1/24"],"tls":{"certificate":["cert"],"key":["key"]},"users":[{"username":"u"}]}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","mode":"tls","address":["10.0.0.1/24"],"tls":{"certificate":["cert"],"key":["key"]},"push":{"dns_servers":[{"addresses":["not-an-address"],"transport":"dot"}]}}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","mode":"tls","address":["10.0.0.1/24"],"tls":{"certificate":["cert"],"key":["key"]},"push":{"dns_servers":[{"addresses":["1.1.1.1:0"]}]}}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","mode":"tls","address":["10.0.0.1/24"],"tls":{"certificate":["cert"],"key":["key"]},"push":{"dns_servers":[{"addresses":["1.1.1.1"],"dnssec":"invalid"}]}}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","mode":"tls","address":["10.0.0.1/24"],"tls":{"certificate":["cert"],"key":["key"]},"push":{"unknown":true}}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","address":["10.0.0.1/24"],"mss_fix_mode":"mtu"}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","address":["10.0.0.1/24"],"udp_mapping":"invalid"}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","address":["10.0.0.1/24"],"proxy_protocol":"yes"}]}"#,
            r#"{"endpoints":[{"type":"openvpn-server","address":["10.0.0.1/24"],"unknown":true}]}"#,
        ] {
            let input = ImportInput {
                name: Some("malformed-sing-box-openvpn-server-endpoint.json"),
                bytes: malformed.as_bytes(),
            };
            assert!(
                importer.import(&input, &ImportOptions::default()).is_err(),
                "malformed OpenVPN server endpoint must be rejected: {malformed}"
            );
        }
    }
    #[cfg(all(feature = "sing-box-1-14", feature = "sing-box-1-15"))]
    #[test]
    fn singbox_endpoint_registry_matches_pinned_version_tracks() {
        let stable = [
            "wireguard",
            "openconnect",
            "openvpn-client",
            "openvpn-server",
            "tailscale",
        ];
        let beta_only = [
            "ikev2-client",
            "ikev2-server",
            "sstp-client",
            "sstp-server",
            "masque-client",
            "masque-server",
        ];

        for kind in stable {
            assert!(
                sing_box::valid_singbox_endpoint_type(kind, SingBoxVersion::V1_14_10),
                "stable endpoint must be registered in 1.14.11: {kind}"
            );
            assert!(
                sing_box::valid_singbox_endpoint_type(kind, SingBoxVersion::V1_15_0Beta4),
                "stable endpoint must remain registered in beta5: {kind}"
            );
        }
        for kind in beta_only {
            assert!(
                !sing_box::valid_singbox_endpoint_type(kind, SingBoxVersion::V1_14_10),
                "beta-only endpoint must not leak into stable 1.14.11: {kind}"
            );
            assert!(
                sing_box::valid_singbox_endpoint_type(kind, SingBoxVersion::V1_15_0Beta4),
                "beta endpoint must be registered in beta5: {kind}"
            );
        }
        assert!(!sing_box::valid_singbox_endpoint_type(
            "unknown-endpoint",
            SingBoxVersion::V1_14_10
        ));
        assert!(!sing_box::valid_singbox_endpoint_type(
            "unknown-endpoint",
            SingBoxVersion::V1_15_0Beta4
        ));
    }

    #[cfg(feature = "sing-box-1-15")]
    #[test]
    fn singbox_endpoint_tags_are_unique_across_endpoint_types() {
        let input = r#"{"endpoints":[
            {"type":"ikev2-client","tag":"shared-endpoint-tag"},
            {"type":"ikev2-server","tag":"shared-endpoint-tag"}
        ]}"#;
        assert!(
            parse_profile_detailed_with_singbox_version(input, SingBoxVersion::V1_15_0Beta4)
                .is_err(),
            "endpoint tags share one namespace across endpoint types"
        );

        for malformed in [
            r#"{"endpoints":[{"type":"ikev2-client","tag":42}]}"#,
            r#"{"endpoints":[{"type":"unknown-endpoint","tag":"unknown"}]}"#,
            r#"{"endpoints":[{"type":"","tag":"empty-type"}]}"#,
        ] {
            assert!(
                parse_profile_detailed_with_singbox_version(
                    malformed,
                    SingBoxVersion::V1_15_0Beta4
                )
                .is_err(),
                "invalid endpoint envelope must be rejected: {malformed}"
            );
        }
    }

    #[cfg(all(feature = "sing-box-1-14", feature = "sing-box-1-15"))]
    #[test]
    fn singbox_beta_existing_endpoint_deltas_match_upstream_schemas() {
        let wireguard = serde_json::json!({
            "type": "wireguard",
            "address": ["192.0.2.10/32"],
            "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "peers": [{
                "address": "wg.fixture.invalid",
                "port": 51820,
                "public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "allowed_ips": ["0.0.0.0/0"]
            }],
            "on_demand": true
        });
        assert!(sing_box::valid_singbox_wireguard_endpoint(
            &wireguard,
            SingBoxVersion::V1_15_0Beta4
        ));
        assert!(!sing_box::valid_singbox_wireguard_endpoint(
            &wireguard,
            SingBoxVersion::V1_14_10
        ));
        let mut explicit_null_routes = wireguard.clone();
        explicit_null_routes["peers"][0]["allowed_ips"] = Value::Null;
        assert!(
            !sing_box::valid_singbox_wireguard_endpoint(
                &explicit_null_routes,
                SingBoxVersion::V1_15_0Beta4
            ),
            "beta peer-tag mode requires allowed_ips to be omitted, not explicitly null"
        );

        let openconnect = serde_json::json!({
            "type": "openconnect",
            "server": "vpn.fixture.invalid",
            "flavor": "f5",
            "form_entries": [{"submission_key": "SAMLResponse", "promote": true}],
            "on_demand": true
        });
        assert!(sing_box::valid_singbox_openconnect_endpoint(
            &openconnect,
            SingBoxVersion::V1_15_0Beta4
        ));
        assert!(!sing_box::valid_singbox_openconnect_endpoint(
            &openconnect,
            SingBoxVersion::V1_14_10
        ));

        let openvpn = serde_json::json!({
            "type": "openvpn-client",
            "server": "vpn.fixture.invalid",
            "server_port": 1194,
            "tls": {},
            "on_demand": true
        });
        assert!(sing_box::valid_singbox_openvpn_client_endpoint(
            &openvpn,
            SingBoxVersion::V1_15_0Beta4
        ));
        assert!(!sing_box::valid_singbox_openvpn_client_endpoint(
            &openvpn,
            SingBoxVersion::V1_14_10
        ));

        let tailscale = serde_json::json!({
            "type": "tailscale",
            "on_demand": true,
            "derp_region": 42
        });
        assert!(sing_box::valid_singbox_tailscale_endpoint(
            &tailscale,
            SingBoxVersion::V1_15_0Beta4
        ));
        assert!(!sing_box::valid_singbox_tailscale_endpoint(
            &tailscale,
            SingBoxVersion::V1_14_10
        ));

        let custom_derp = serde_json::json!({
            "type": "tailscale",
            "derp_servers": [{
                "server": "derp.fixture.invalid",
                "server_port": 443,
                "stun_port": 3478,
                "tls": {"enabled": true, "server_name": "derp.fixture.invalid"}
            }],
            "derp_dialer": {"connect_timeout": "5s"},
            "wireguard_dialer": {"connect_timeout": "5s"}
        });
        assert!(sing_box::valid_singbox_tailscale_endpoint(
            &custom_derp,
            SingBoxVersion::V1_15_0Beta4
        ));
        let single_derp = serde_json::json!({
            "type": "tailscale",
            "derp_servers": {
                "server": "derp.fixture.invalid",
                "server_port": 443
            }
        });
        assert!(sing_box::valid_singbox_tailscale_endpoint(
            &single_derp,
            SingBoxVersion::V1_15_0Beta4
        ));

        let openvpn_server = serde_json::json!({
            "type": "openvpn-server",
            "address": ["10.0.0.1/24"],
            "tls": {
                "certificate": ["synthetic-cert"],
                "key": ["synthetic-key"],
                "verify_client_certificate": "none"
            }
        });
        assert!(sing_box::valid_singbox_openvpn_server_endpoint(
            &openvpn_server,
            SingBoxVersion::V1_15_0Beta4
        ));
        let mut openvpn_server_user_address = openvpn_server.clone();
        openvpn_server_user_address["users"] = serde_json::json!([{
            "username": "synthetic-user",
            "password": "synthetic-password",
            "address": "10.0.0.2/32"
        }]);
        assert!(sing_box::valid_singbox_openvpn_server_endpoint(
            &openvpn_server_user_address,
            SingBoxVersion::V1_15_0Beta4
        ));
        assert!(!sing_box::valid_singbox_openvpn_server_endpoint(
            &openvpn_server_user_address,
            SingBoxVersion::V1_14_10
        ));
        for invalid_users in [
            serde_json::json!([{"username":"alice","password":"p","address":"10.1.0.2/32"}]),
            serde_json::json!([{"username":"alice","password":"p","address":"10.0.0.2/24"}]),
            serde_json::json!([{"username":"","password":"p","address":"10.0.0.2/32"}]),
            serde_json::json!([
                {"username":"alice","password":"p","address":"10.0.0.0/25"},
                {"username":"bob","password":"p","address":"10.0.0.64/26"}
            ]),
            serde_json::json!([
                {"username":"alice","password":"p","address":"10.0.0.2/32"},
                {"username":"alice","password":"p","address":"10.0.0.3/32"}
            ]),
        ] {
            let mut invalid_server = openvpn_server.clone();
            invalid_server["users"] = invalid_users;
            assert!(
                !sing_box::valid_singbox_openvpn_server_endpoint(
                    &invalid_server,
                    SingBoxVersion::V1_15_0Beta4
                ),
                "invalid beta OpenVPN user address pool should be rejected: {invalid_server}"
            );
        }
        let mut openvpn_server_tag_option = openvpn_server.clone();
        openvpn_server_tag_option["detour"] = serde_json::json!({"tag": "inbound-tag"});
        assert!(
            !sing_box::valid_singbox_openvpn_server_endpoint(
                &openvpn_server_tag_option,
                SingBoxVersion::V1_15_0Beta4
            ),
            "ListenOptions.detour remains a string reference, not a beta Tag Option"
        );
        let mut openvpn_server_string_detour = openvpn_server.clone();
        openvpn_server_string_detour["detour"] = serde_json::json!("inbound-tag");
        assert!(sing_box::valid_singbox_openvpn_server_endpoint(
            &openvpn_server_string_detour,
            SingBoxVersion::V1_15_0Beta4
        ));

        for malformed in [
            serde_json::json!({"type":"tailscale","derp_servers":[{"server":"derp.fixture.invalid","unknown":true}]}),
            serde_json::json!({"type":"tailscale","derp_servers":[{"server":"derp.fixture.invalid","server_port":65536}]}),
            serde_json::json!({"type":"tailscale","derp_region":42,"derp_servers":["derp.fixture.invalid"]}),
            serde_json::json!({"type":"tailscale","derp_dialer":{"detour":"proxy"}}),
            serde_json::json!({"type":"tailscale","derp_dialer":{},"disable_control_derp_servers":true}),
            serde_json::json!({"type":"tailscale","derp_dialer":{"unknown":true}}),
            serde_json::json!({"type":"tailscale","derp_servers":[{"server":"derp.fixture.invalid","tls":{"unknown":true}}]}),
            serde_json::json!({"type":"tailscale","wireguard_dialer":{"connect_timeout":true}}),
            serde_json::json!({"type":"tailscale","wireguard_dialer":{"detour":"proxy"},"listen_port":41641}),
        ] {
            assert!(
                !sing_box::valid_singbox_tailscale_endpoint(
                    &malformed,
                    SingBoxVersion::V1_15_0Beta4
                ),
                "invalid beta Tailscale endpoint should be rejected: {malformed}"
            );
        }
    }

    #[cfg(feature = "sing-box-1-14")]
    #[test]
    fn singbox_114_rejects_endpoint_types_added_in_115() {
        let input = r#"{"endpoints":[{"type":"ikev2-client","tag":"ikev2-fixture"}]}"#;
        assert!(
            parse_profile_detailed_with_singbox_version(input, SingBoxVersion::V1_14_10).is_err()
        );
    }

    #[cfg(feature = "sing-box-1-15")]
    #[test]
    fn singbox_115_archives_new_endpoint_families_without_flattening() {
        let input = r#"{"endpoints":[
            {"type":"ikev2-client","tag":"ikev2-client-fixture","server":"vpn.fixture.invalid","pre_shared_key":"synthetic-ikev2-psk"},
            {"type":"ikev2-server","tag":"ikev2-server-fixture","address":["192.0.2.1/24"],"pre_shared_key":"synthetic-ikev2-psk"},
            {"type":"sstp-client","tag":"sstp-client-fixture","server":"vpn.fixture.invalid","tls":{"enabled":true},"username":"synthetic-user","password":"synthetic-password","auth_methods":["mschapv2"]},
            {"type":"sstp-server","tag":"sstp-server-fixture","tls":{"enabled":true,"certificate":["synthetic-server-cert"],"key":["synthetic-server-key"]},"address":["192.0.2.2/24"],"users":[{"username":"synthetic-user","password":"synthetic-password"}]},
            {"type":"masque-client","tag":"masque-client-fixture","server":"masque.fixture.invalid","server_port":443,"tls":{"enabled":true}},
            {"type":"masque-server","tag":"masque-server-fixture","tls":{"enabled":true,"certificate":["synthetic-masque-server-cert"],"key":["synthetic-masque-server-key"]},"address":["192.0.2.3/24"]}
        ]}"#;
        let parsed =
            parse_profile_detailed_with_singbox_version(input, SingBoxVersion::V1_15_0Beta4)
                .unwrap();
        assert!(parsed.nodes.is_empty());
        let importer = SingBoxJsonImporter::new(SingBoxVersion::V1_15_0Beta4);
        let document = importer
            .import(
                &ImportInput {
                    name: Some("sing-box-beta-endpoints.json"),
                    bytes: input.as_bytes(),
                },
                &ImportOptions::default(),
            )
            .unwrap();
        let profile = document
            .profile
            .expect("beta endpoint profile should be archived");
        let endpoints = &profile.sections["sing-box"].fields["endpoints"];
        assert_eq!(endpoints.as_array().unwrap().len(), 6);
        assert_eq!(endpoints[0]["type"], "ikev2-client");
        assert_eq!(endpoints[5]["type"], "masque-server");
        let original: Value = serde_json::from_str(input).unwrap();
        assert_eq!(endpoints, &original["endpoints"]);
        assert!(document.nodes.is_empty());
    }

    #[cfg(feature = "sing-box-1-15")]
    #[test]
    fn singbox_ikev2_client_schema_validates_auth_proposals_and_identity() {
        let version = SingBoxVersion::V1_15_0Beta4;
        let base = serde_json::json!({
            "type": "ikev2-client",
            "server": "vpn.fixture.invalid",
            "pre_shared_key": "synthetic-psk"
        });
        assert!(sing_box::valid_singbox_ikev2_client_endpoint(
            &base, version
        ));
        assert!(!sing_box::valid_singbox_ikev2_client_endpoint(
            &base,
            SingBoxVersion::V1_14_10
        ));

        for transport in ["udp", "udp_encapsulation", "tcp"] {
            let mut configured = base.clone();
            configured["transport"] = serde_json::json!(transport);
            assert!(
                sing_box::valid_singbox_ikev2_client_endpoint(&configured, version),
                "valid IKEv2 transport rejected: {transport}"
            );
        }
        let mut fallback = base.clone();
        fallback["transport"] = serde_json::json!("udp");
        fallback["tcp_fallback"] = serde_json::json!(true);
        fallback["tcp_fallback_port"] = serde_json::json!(443);
        assert!(sing_box::valid_singbox_ikev2_client_endpoint(
            &fallback, version
        ));

        let username_password = serde_json::json!({
            "type": "ikev2-client",
            "server": "vpn.fixture.invalid",
            "username": "synthetic-user",
            "password": "synthetic-password"
        });
        assert!(sing_box::valid_singbox_ikev2_client_endpoint(
            &username_password,
            version
        ));

        let certificate_auth = serde_json::json!({
            "type": "ikev2-client",
            "server": "vpn.fixture.invalid",
            "certificate": ["synthetic-ca"],
            "client_certificate": ["synthetic-client-cert"],
            "client_key": ["synthetic-client-key"]
        });
        assert!(sing_box::valid_singbox_ikev2_client_endpoint(
            &certificate_auth,
            version
        ));
        let certificate_paths = serde_json::json!({
            "type": "ikev2-client",
            "server": "vpn.fixture.invalid",
            "certificate_path": "/synthetic/ca.pem",
            "client_certificate_path": "/synthetic/client.pem",
            "client_key_path": "/synthetic/client-key.pem"
        });
        assert!(sing_box::valid_singbox_ikev2_client_endpoint(
            &certificate_paths,
            version
        ));

        let eap_tls = serde_json::json!({
            "type": "ikev2-client",
            "server": "vpn.fixture.invalid",
            "eap_tls": {
                "identity": "user@example.invalid",
                "server_name": "vpn.fixture.invalid",
                "certificate": ["synthetic-eap-ca"],
                "client_certificate": ["synthetic-eap-client-cert"],
                "client_key": ["synthetic-eap-client-key"]
            }
        });
        assert!(sing_box::valid_singbox_ikev2_client_endpoint(
            &eap_tls, version
        ));

        let mut identities = base.clone();
        identities["local_id"] = serde_json::json!("dn:CN=VPN\\, Edge,O=Example");
        identities["remote_id"] = serde_json::json!("@#A1B2");
        assert!(sing_box::valid_singbox_ikev2_client_endpoint(
            &identities,
            version
        ));
        identities["local_id"] = serde_json::json!("dn:2.5.4.3=VPN");
        identities["remote_id"] = serde_json::json!("@@user@example.invalid");
        assert!(sing_box::valid_singbox_ikev2_client_endpoint(
            &identities,
            version
        ));
        identities["local_id"] = serde_json::json!("@vpn.example.invalid");
        identities["remote_id"] = serde_json::json!("%null");
        assert!(sing_box::valid_singbox_ikev2_client_endpoint(
            &identities,
            version
        ));
        identities["remote_id"] = serde_json::json!("dn:CN=#040141");
        assert!(sing_box::valid_singbox_ikev2_client_endpoint(
            &identities,
            version
        ));

        let mut dialer = base.clone();
        dialer["detour"] = serde_json::json!({"tag": "synthetic-proxy"});
        dialer["connect_timeout"] = serde_json::json!("5s");
        assert!(sing_box::valid_singbox_ikev2_client_endpoint(
            &dialer, version
        ));
        dialer["unknown_dialer_field"] = serde_json::json!(true);
        assert!(!sing_box::valid_singbox_ikev2_client_endpoint(
            &dialer, version
        ));

        let valid_proposals = [
            "aes256-sha256-prfsha256-modp2048",
            "aes256-sha2_256-modp2048",
            "aes256gcm16-prfsha256-curve25519",
            "aes256gcm16-sha256-prfsha256-curve25519",
            "aes256-sha256-prfsha256-modp2048-ke1_mlkem768",
        ];
        for proposal in valid_proposals {
            let mut configured = base.clone();
            configured["ike_proposals"] = serde_json::json!([proposal]);
            assert!(
                sing_box::valid_singbox_ikev2_client_endpoint(&configured, version),
                "valid IKE proposal rejected: {proposal}"
            );
        }

        let mut esp_proposals = base.clone();
        esp_proposals["esp_proposals"] =
            serde_json::json!(["aes256-sha256", "aes256gcm16", "aes256gcm16-noesn"]);
        assert!(sing_box::valid_singbox_ikev2_client_endpoint(
            &esp_proposals,
            version
        ));

        let mut post_quantum = base.clone();
        post_quantum["post_quantum"] = serde_json::json!("preferred");
        assert!(sing_box::valid_singbox_ikev2_client_endpoint(
            &post_quantum,
            version
        ));
        let mut null_listables = base.clone();
        null_listables["ike_proposals"] = serde_json::Value::Null;
        null_listables["esp_proposals"] = serde_json::Value::Null;
        null_listables["certificate"] = serde_json::Value::Null;
        null_listables["post_quantum"] = serde_json::json!("required");
        assert!(sing_box::valid_singbox_ikev2_client_endpoint(
            &null_listables,
            version
        ));

        for invalid in [
            serde_json::json!({"type":"ikev2-client","server":"vpn.fixture.invalid"}),
            serde_json::json!({"type":"ikev2-client","server":"vpn.fixture.invalid","pre_shared_key":"psk","username":"user","password":"pass"}),
            serde_json::json!({"type":"ikev2-client","server":"vpn.fixture.invalid","username":"user"}),
            serde_json::json!({"type":"ikev2-client","server":"vpn.fixture.invalid","client_certificate":["cert"]}),
            serde_json::json!({"type":"ikev2-client","server":"vpn.fixture.invalid","eap_tls":{"client_certificate":["cert"]}}),
            serde_json::json!({"type":"ikev2-client","server":"vpn.fixture.invalid","pre_shared_key":"psk","eap_tls":{"client_certificate":["cert"],"client_key":["key"]}}),
            serde_json::json!({"type":"ikev2-client","server":"vpn.fixture.invalid","pre_shared_key":"psk","certificate":["ca"],"certificate_path":"/tmp/ca.pem"}),
            serde_json::json!({"type":"ikev2-client","server":"vpn.fixture.invalid","pre_shared_key":"psk","transport":"quic"}),
            serde_json::json!({"type":"ikev2-client","server":"vpn.fixture.invalid","pre_shared_key":"psk","transport":"tcp","nat_traversal_port":4500}),
            serde_json::json!({"type":"ikev2-client","server":"vpn.fixture.invalid","pre_shared_key":"psk","transport":"udp_encapsulation","nat_traversal_port":4500}),
            serde_json::json!({"type":"ikev2-client","server":"vpn.fixture.invalid","pre_shared_key":"psk","transport":"tcp","tcp_fallback":true}),
            serde_json::json!({"type":"ikev2-client","server":"vpn.fixture.invalid","pre_shared_key":"psk","tcp_fallback_port":4500}),
            serde_json::json!({"type":"ikev2-client","server":"vpn.fixture.invalid","pre_shared_key":"psk","server_port":65536}),
            serde_json::json!({"type":"ikev2-client","server":"vpn.fixture.invalid","pre_shared_key":"psk","udp_timeout":"-1s"}),
            serde_json::json!({"type":"ikev2-client","server":"vpn.fixture.invalid","pre_shared_key":"psk","local_id":"@#ABC"}),
            serde_json::json!({"type":"ikev2-client","server":"vpn.fixture.invalid","pre_shared_key":"psk","remote_id":"dn:UNKNOWN=value"}),
            serde_json::json!({"type":"ikev2-client","server":"vpn.fixture.invalid","pre_shared_key":"psk","remote_id":"dn:CN=#0102"}),
            serde_json::json!({"type":"ikev2-client","server":"vpn.fixture.invalid","pre_shared_key":"psk","remote_id":"dn:CN=#1F1E00"}),
            serde_json::json!({"type":"ikev2-client","server":"vpn.fixture.invalid","pre_shared_key":"psk","ike_proposals":["aes256gcm16-curve25519"]}),
            serde_json::json!({"type":"ikev2-client","server":"vpn.fixture.invalid","pre_shared_key":"psk","ike_proposals":["aes256-sha256-noesn-modp2048"]}),
            serde_json::json!({"type":"ikev2-client","server":"vpn.fixture.invalid","pre_shared_key":"psk","ike_proposals":["aes256-sha256-prfsha256-modp2048-mlkem768"]}),
            serde_json::json!({"type":"ikev2-client","server":"vpn.fixture.invalid","pre_shared_key":"psk","ike_proposals":["aes256-aes256gcm16-sha256-prfsha256-modp2048"]}),
            serde_json::json!({"type":"ikev2-client","server":"vpn.fixture.invalid","pre_shared_key":"psk","esp_proposals":["aes256"]}),
            serde_json::json!({"type":"ikev2-client","server":"vpn.fixture.invalid","pre_shared_key":"psk","post_quantum":"required","ike_proposals":["aes256-sha256-prfsha256-modp2048"]}),
            serde_json::json!({"type":"ikev2-client","server":"vpn.fixture.invalid","pre_shared_key":"psk","post_quantum":"unsupported"}),
            serde_json::json!({"type":"ikev2-client","server":"vpn.fixture.invalid","pre_shared_key":"psk","eap_tls":{"client_certificate":["cert"],"client_key":["key"],"unknown":true}}),
        ] {
            assert!(
                !sing_box::valid_singbox_ikev2_client_endpoint(&invalid, version),
                "invalid IKEv2 client endpoint should be rejected: {invalid}"
            );
        }
    }

    #[cfg(feature = "sing-box-1-15")]
    #[test]
    fn singbox_ikev2_server_schema_validates_auth_pools_routes_and_dns() {
        let version = SingBoxVersion::V1_15_0Beta4;
        let base = serde_json::json!({
            "type": "ikev2-server",
            "address": ["10.0.0.1/24"],
            "pre_shared_key": "synthetic-psk"
        });
        assert!(sing_box::valid_singbox_ikev2_server_endpoint(
            &base, version
        ));
        assert!(!sing_box::valid_singbox_ikev2_server_endpoint(
            &base,
            SingBoxVersion::V1_14_10
        ));

        let network_prefix_pool = serde_json::json!({
            "type": "ikev2-server",
            "address": ["10.0.0.0/24"],
            "pre_shared_key": "synthetic-psk"
        });
        assert!(sing_box::valid_singbox_ikev2_server_endpoint(
            &network_prefix_pool,
            version
        ));

        let certificate_auth = serde_json::json!({
            "type": "ikev2-server",
            "address": ["10.0.0.1/24"],
            "certificate": ["synthetic-server-cert"],
            "key": ["synthetic-server-key"],
            "client_certificate": ["synthetic-client-ca"]
        });
        assert!(sing_box::valid_singbox_ikev2_server_endpoint(
            &certificate_auth,
            version
        ));
        let certificate_paths = serde_json::json!({
            "type": "ikev2-server",
            "address": ["10.0.0.1/24"],
            "certificate_path": "/synthetic/server.pem",
            "key_path": "/synthetic/server-key.pem",
            "client_certificate_path": "/synthetic/client-ca.pem"
        });
        assert!(sing_box::valid_singbox_ikev2_server_endpoint(
            &certificate_paths,
            version
        ));

        let eap_tls = serde_json::json!({
            "type": "ikev2-server",
            "address": ["10.0.0.1/24"],
            "certificate": ["synthetic-server-cert"],
            "key": ["synthetic-server-key"],
            "eap_tls": {"client_certificate": ["synthetic-eap-client-ca"]}
        });
        assert!(sing_box::valid_singbox_ikev2_server_endpoint(
            &eap_tls, version
        ));

        let users = serde_json::json!({
            "type": "ikev2-server",
            "address": ["10.0.0.1/24"],
            "certificate": ["synthetic-server-cert"],
            "key": ["synthetic-server-key"],
            "users": [{
                "username": "synthetic-user",
                "password": "synthetic-password",
                "address": ["10.0.0.2/32"]
            }]
        });
        assert!(sing_box::valid_singbox_ikev2_server_endpoint(
            &users, version
        ));

        let server_address_assigned_to_user = serde_json::json!({
            "type": "ikev2-server",
            "address": ["10.0.0.1/24"],
            "certificate": ["synthetic-server-cert"],
            "key": ["synthetic-server-key"],
            "users": [{
                "username": "synthetic-user",
                "password": "synthetic-password",
                "address": ["10.0.0.1/32"]
            }]
        });
        assert!(sing_box::valid_singbox_ikev2_server_endpoint(
            &server_address_assigned_to_user,
            version
        ));
        let null_user_address = serde_json::json!({
            "type": "ikev2-server",
            "address": ["10.0.0.1/24"],
            "certificate": ["synthetic-server-cert"],
            "key": ["synthetic-server-key"],
            "users": [{
                "username": "synthetic-user",
                "password": "synthetic-password",
                "address": null
            }]
        });
        assert!(sing_box::valid_singbox_ikev2_server_endpoint(
            &null_user_address,
            version
        ));

        let provider = serde_json::json!({
            "type": "ikev2-server",
            "address": ["10.0.0.1/24"],
            "certificate_provider": "synthetic-certificate-provider",
            "users": [{"username":"synthetic-user","password":"synthetic-password"}]
        });
        assert!(sing_box::valid_singbox_ikev2_server_endpoint(
            &provider, version
        ));

        let dns_and_routes = serde_json::json!({
            "type": "ikev2-server",
            "address": ["10.0.0.1/24"],
            "pre_shared_key": "synthetic-psk",
            "advertise_routes": ["198.51.100.0/24"],
            "dns": ["192.0.2.53", "2001:db8::53"],
            "split_dns_domains": ["corp.example.", "_service._tcp.example"]
        });
        assert!(sing_box::valid_singbox_ikev2_server_endpoint(
            &dns_and_routes,
            version
        ));
        let long_split_dns_domain = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(63),
        ]
        .join(".");
        let mut overlong_split_dns = dns_and_routes.clone();
        overlong_split_dns["split_dns_domains"] = serde_json::json!([long_split_dns_domain]);
        assert!(!sing_box::valid_singbox_ikev2_server_endpoint(
            &overlong_split_dns,
            version
        ));

        let mut listen_detour = base.clone();
        listen_detour["detour"] = serde_json::json!("synthetic-inbound");
        assert!(sing_box::valid_singbox_ikev2_server_endpoint(
            &listen_detour,
            version
        ));
        listen_detour["detour"] = serde_json::json!({"tag":"synthetic-inbound"});
        assert!(!sing_box::valid_singbox_ikev2_server_endpoint(
            &listen_detour,
            version
        ));

        for invalid in [
            serde_json::json!({"type":"ikev2-server","address":["10.0.0.1/24"]}),
            serde_json::json!({"type":"ikev2-server","address":["10.0.0.1/24"],"users":[{"username":"alice","password":"pass"}]}),
            serde_json::json!({"type":"ikev2-server","address":["10.0.0.1/24"],"client_certificate":["ca"]}),
            serde_json::json!({"type":"ikev2-server","address":["10.0.0.1/24"],"certificate":["cert"],"users":[{"username":"alice","password":"pass"}]}),
            serde_json::json!({"type":"ikev2-server","address":["10.0.0.1/24"],"certificate_provider":"provider","certificate":["cert"],"key":["key"],"pre_shared_key":"psk"}),
            serde_json::json!({"type":"ikev2-server","address":["10.0.0.1/24"],"certificate":["cert"],"key":["key"],"eap_tls":{}}),
            serde_json::json!({"type":"ikev2-server","address":["10.0.0.1/24"],"certificate":["cert"],"key":["key"],"users":[{"username":"alice","password":"pass"},{"username":"alice","password":"other"}]}),
            serde_json::json!({"type":"ikev2-server","address":["10.0.0.1/24"],"certificate":["cert"],"key":["key"],"users":[{"username":"","password":"pass"}]}),
            serde_json::json!({"type":"ikev2-server","address":["10.0.0.1/24"],"certificate":["cert"],"key":["key"],"users":[{"username":"alice","password":"pass","address":["10.0.1.2/32"]}]}),
            serde_json::json!({"type":"ikev2-server","address":["10.0.0.1/24"],"certificate":["cert"],"key":["key"],"users":[{"username":"alice","password":"pass","address":["10.0.0.2/24"]}]}),
            serde_json::json!({"type":"ikev2-server","address":["10.0.0.1/24"],"certificate":["cert"],"key":["key"],"users":[{"username":"alice","password":"pass","address":["10.0.0.0/25"]},{"username":"bob","password":"pass","address":["10.0.0.64/26"]}]}),
            serde_json::json!({"type":"ikev2-server","address":["10.0.0.1/24"],"pre_shared_key":"psk","dns":["0.0.0.0"]}),
            serde_json::json!({"type":"ikev2-server","address":["10.0.0.1/24"],"pre_shared_key":"psk","split_dns_domains":["corp.example"]}),
            serde_json::json!({"type":"ikev2-server","address":["10.0.0.1/24"],"pre_shared_key":"psk","dns":["192.0.2.53"],"split_dns_domains":["bad domain"]}),
            serde_json::json!({"type":"ikev2-server","address":["10.0.0.1/24"],"pre_shared_key":"psk","udp_timeout":-1}),
            serde_json::json!({"type":"ikev2-server","address":["10.0.0.1/24"],"pre_shared_key":"psk","tcp_port":65536}),
            serde_json::json!({"type":"ikev2-server","address":["10.0.0.0/33"],"pre_shared_key":"psk"}),
            serde_json::json!({"type":"ikev2-server","address":["10.0.0.1/24"],"pre_shared_key":"psk","local_id":"@#ABC"}),
            serde_json::json!({"type":"ikev2-server","address":["10.0.0.1/24"],"pre_shared_key":"psk","ike_proposals":["aes256gcm16-curve25519"]}),
        ] {
            assert!(
                !sing_box::valid_singbox_ikev2_server_endpoint(&invalid, version),
                "invalid IKEv2 server endpoint should be rejected: {invalid}"
            );
        }

        let ipv4_point_to_point = serde_json::json!({
            "type": "ikev2-server",
            "address": ["192.0.2.1/31"],
            "pre_shared_key": "synthetic-psk"
        });
        assert!(sing_box::valid_singbox_ikev2_server_endpoint(
            &ipv4_point_to_point,
            version
        ));
        let ipv6_point_to_point = serde_json::json!({
            "type": "ikev2-server",
            "address": ["2001:db8::1/127"],
            "pre_shared_key": "synthetic-psk"
        });
        assert!(sing_box::valid_singbox_ikev2_server_endpoint(
            &ipv6_point_to_point,
            version
        ));
        let mapped_ipv4_pool = serde_json::json!({
            "type": "ikev2-server",
            "address": ["::ffff:192.0.2.1/120"],
            "pre_shared_key": "synthetic-psk"
        });
        assert!(sing_box::valid_singbox_ikev2_server_endpoint(
            &mapped_ipv4_pool,
            version
        ));
        let invalid_mapped_ipv4_pool = serde_json::json!({
            "type": "ikev2-server",
            "address": ["::ffff:192.0.2.1/95"],
            "pre_shared_key": "synthetic-psk"
        });
        assert!(!sing_box::valid_singbox_ikev2_server_endpoint(
            &invalid_mapped_ipv4_pool,
            version
        ));
    }

    #[cfg(feature = "sing-box-1-15")]
    #[test]
    fn singbox_endpoint_graph_resolves_listener_detours_and_nested_tailscale_dialers() {
        let beta = SingBoxVersion::V1_15_0Beta4;
        let stable = SingBoxVersion::V1_14_10;

        let sstp_server_listener_detour = serde_json::json!({
            "endpoints": [{"type": "sstp-server", "tag": "sstp-server", "detour": "listener-in"}],
            "inbounds": [{"type": "direct", "tag": "listener-in"}]
        });
        assert!(sing_box::valid_singbox_profile_references_for_import(
            &sstp_server_listener_detour,
            beta
        ));
        for kind in ["ikev2-server", "masque-server"] {
            let listener_detour = serde_json::json!({
                "endpoints": [{"type": kind, "tag": "vpn-server", "detour": "listener-in"}],
                "inbounds": [{"type": "direct", "tag": "listener-in"}]
            });
            assert!(sing_box::valid_singbox_profile_references_for_import(
                &listener_detour,
                beta
            ));
        }
        let missing_listener_detour = serde_json::json!({
            "endpoints": [{"type": "sstp-server", "tag": "sstp-server", "detour": "missing-in"}],
            "outbounds": [{"type": "direct", "tag": "missing-in"}]
        });
        assert!(!sing_box::valid_singbox_profile_references_for_import(
            &missing_listener_detour,
            beta
        ));
        let stable_openvpn_server_listener_detour = serde_json::json!({
            "endpoints": [{"type": "openvpn-server", "tag": "openvpn-server", "detour": "listener-in"}],
            "inbounds": [{"type": "direct", "tag": "listener-in"}]
        });
        assert!(sing_box::valid_singbox_profile_references_for_import(
            &stable_openvpn_server_listener_detour,
            stable
        ));

        let client_endpoint_detour = serde_json::json!({
            "endpoints": [{"type": "sstp-client", "tag": "sstp-client", "detour": "direct"}],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        });
        assert!(sing_box::valid_singbox_profile_references_for_import(
            &client_endpoint_detour,
            beta
        ));
        let endpoint_detour_cycle = serde_json::json!({
            "endpoints": [
                {"type": "sstp-client", "tag": "client-a", "detour": "client-b"},
                {"type": "ikev2-client", "tag": "client-b", "detour": "client-a"}
            ]
        });
        assert!(!sing_box::valid_singbox_profile_references_for_import(
            &endpoint_detour_cycle,
            beta
        ));

        let nested_tailscale_detour = serde_json::json!({
            "endpoints": [{
                "type": "tailscale",
                "tag": "tailscale",
                "derp_dialer": {"detour": "direct"},
                "wireguard_dialer": {"connect_timeout": "5s"}
            }],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        });
        assert!(sing_box::valid_singbox_profile_references_for_import(
            &nested_tailscale_detour,
            beta
        ));
        let nested_tailscale_resolver_and_namespace = serde_json::json!({
            "dns": {"servers": [{"type": "udp", "tag": "resolver", "server": "192.0.2.53"}]},
            "network_namespaces": [{"tag": "derp-netns"}],
            "endpoints": [{
                "type": "tailscale",
                "tag": "tailscale",
                "derp_dialer": {
                    "domain_resolver": "resolver",
                    "netns": "derp-netns"
                }
            }]
        });
        assert!(sing_box::valid_singbox_profile_references_for_import(
            &nested_tailscale_resolver_and_namespace,
            beta
        ));
        let nested_tailscale_missing_detour = serde_json::json!({
            "endpoints": [{
                "type": "tailscale",
                "tag": "tailscale",
                "derp_dialer": {"detour": "missing"}
            }]
        });
        assert!(!sing_box::valid_singbox_profile_references_for_import(
            &nested_tailscale_missing_detour,
            beta
        ));
        let nested_tailscale_cycle = serde_json::json!({
            "endpoints": [{
                "type": "tailscale",
                "tag": "tailscale",
                "derp_dialer": {"detour": "direct"}
            }],
            "outbounds": [{
                "type": "direct",
                "tag": "direct",
                "detour": "tailscale"
            }]
        });
        assert!(!sing_box::valid_singbox_profile_references_for_import(
            &nested_tailscale_cycle,
            beta
        ));

        let endpoint_resolver_and_namespace = serde_json::json!({
            "dns": {"servers": [{"type": "udp", "tag": "resolver", "server": "192.0.2.53"}]},
            "network_namespaces": [{"tag": "vpn-netns"}],
            "endpoints": [{
                "type": "sstp-client",
                "tag": "sstp-client",
                "domain_resolver": "resolver",
                "netns": "vpn-netns"
            }]
        });
        assert!(sing_box::valid_singbox_profile_references_for_import(
            &endpoint_resolver_and_namespace,
            beta
        ));
        let missing_endpoint_resolver = serde_json::json!({
            "endpoints": [{
                "type": "sstp-client",
                "tag": "sstp-client",
                "domain_resolver": "missing-resolver"
            }]
        });
        assert!(!sing_box::valid_singbox_profile_references_for_import(
            &missing_endpoint_resolver,
            beta
        ));
        let missing_endpoint_namespace = serde_json::json!({
            "endpoints": [{
                "type": "sstp-client",
                "tag": "sstp-client",
                "netns": "missing-netns"
            }]
        });
        assert!(!sing_box::valid_singbox_profile_references_for_import(
            &missing_endpoint_namespace,
            beta
        ));

        let endpoint_certificate_provider = serde_json::json!({
            "certificate_providers": [{"type": "acme", "tag": "acme-provider"}],
            "endpoints": [{
                "type": "ikev2-server",
                "tag": "ikev2-server",
                "certificate_provider": "acme-provider"
            }]
        });
        assert!(sing_box::valid_singbox_profile_references_for_import(
            &endpoint_certificate_provider,
            beta
        ));
        let missing_endpoint_certificate_provider = serde_json::json!({
            "endpoints": [{
                "type": "ikev2-server",
                "tag": "ikev2-server",
                "certificate_provider": "missing-provider"
            }]
        });
        assert!(!sing_box::valid_singbox_profile_references_for_import(
            &missing_endpoint_certificate_provider,
            beta
        ));
        let endpoint_tls_certificate_provider = serde_json::json!({
            "certificate_providers": [{"type": "acme", "tag": "acme-provider"}],
            "endpoints": [{
                "type": "sstp-server",
                "tag": "sstp-server",
                "tls": {"certificate_provider": "acme-provider"}
            }]
        });
        assert!(sing_box::valid_singbox_profile_references_for_import(
            &endpoint_tls_certificate_provider,
            beta
        ));
        let missing_endpoint_tls_certificate_provider = serde_json::json!({
            "endpoints": [{
                "type": "masque-server",
                "tag": "masque-server",
                "tls": {"certificate_provider": "missing-provider"}
            }]
        });
        assert!(!sing_box::valid_singbox_profile_references_for_import(
            &missing_endpoint_tls_certificate_provider,
            beta
        ));
        let inline_endpoint_tls_provider_http_client = serde_json::json!({
            "http_clients": [{"tag": "http-client"}],
            "endpoints": [{
                "type": "masque-server",
                "tag": "masque-server",
                "tls": {
                    "certificate_provider": {
                        "type": "acme",
                        "http_client": "http-client"
                    }
                }
            }]
        });
        assert!(sing_box::valid_singbox_profile_references_for_import(
            &inline_endpoint_tls_provider_http_client,
            beta
        ));
        let inline_endpoint_provider_http_client = serde_json::json!({
            "http_clients": [{"tag": "http-client"}],
            "endpoints": [{
                "type": "ikev2-server",
                "tag": "ikev2-server",
                "certificate_provider": {
                    "type": "acme",
                    "http_client": "http-client"
                }
            }]
        });
        assert!(sing_box::valid_singbox_profile_references_for_import(
            &inline_endpoint_provider_http_client,
            beta
        ));
        let missing_endpoint_provider_http_client = serde_json::json!({
            "endpoints": [{
                "type": "ikev2-server",
                "tag": "ikev2-server",
                "certificate_provider": {
                    "type": "acme",
                    "http_client": "missing-http-client"
                }
            }]
        });
        assert!(!sing_box::valid_singbox_profile_references_for_import(
            &missing_endpoint_provider_http_client,
            beta
        ));

        let preferred_beta_server_endpoint = serde_json::json!({
            "endpoints": [{"type": "masque-server", "tag": "masque-server"}],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {
                "rules": [{
                    "domain": "example.org",
                    "action": "route",
                    "preferred_by": "masque-server",
                    "outbound": "direct"
                }]
            }
        });
        assert!(sing_box::valid_singbox_profile_references_for_import(
            &preferred_beta_server_endpoint,
            beta
        ));
        assert!(!sing_box::valid_singbox_profile_references_for_import(
            &preferred_beta_server_endpoint,
            stable
        ));
    }

    #[cfg(feature = "sing-box-1-15")]
    #[test]
    fn singbox_sstp_client_schema_validates_tls_authentication_and_dial_fields() {
        let version = SingBoxVersion::V1_15_0Beta4;
        let base = serde_json::json!({
            "type": "sstp-client",
            "server": "vpn.fixture.invalid",
            "server_port": 443,
            "tls": {"enabled": true},
            "username": "synthetic-user",
            "password": "synthetic-password",
            "auth_methods": ["mschapv2"],
            "mppe": true,
            "on_demand": true
        });
        assert!(sing_box::valid_singbox_sstp_client_endpoint(&base, version));
        assert!(!sing_box::valid_singbox_sstp_client_endpoint(
            &base,
            SingBoxVersion::V1_14_10
        ));

        let eap_tls = serde_json::json!({
            "type": "sstp-client",
            "server": "vpn.fixture.invalid",
            "tls": {"enabled": true},
            "auth_methods": ["eap-tls"],
            "eap_tls": {
                "server_name": "eap.fixture.invalid",
                "certificate": ["synthetic-ca"],
                "client_certificate": ["synthetic-client-cert"],
                "client_key": ["synthetic-client-key"]
            }
        });
        assert!(sing_box::valid_singbox_sstp_client_endpoint(
            &eap_tls, version
        ));
        let mut path_material_sources = eap_tls.clone();
        path_material_sources["eap_tls"]
            .as_object_mut()
            .unwrap()
            .remove("client_certificate");
        path_material_sources["eap_tls"]
            .as_object_mut()
            .unwrap()
            .remove("client_key");
        path_material_sources["eap_tls"]["client_certificate_path"] =
            serde_json::json!("synthetic-client-cert.pem");
        path_material_sources["eap_tls"]["client_key_path"] =
            serde_json::json!("synthetic-client-key.pem");
        assert!(sing_box::valid_singbox_sstp_client_endpoint(
            &path_material_sources,
            version
        ));
        let mut mixed_material_sources = eap_tls.clone();
        mixed_material_sources["eap_tls"]
            .as_object_mut()
            .unwrap()
            .remove("client_certificate");
        mixed_material_sources["eap_tls"]["client_certificate_path"] =
            serde_json::json!("synthetic-client-cert.pem");
        assert!(sing_box::valid_singbox_sstp_client_endpoint(
            &mixed_material_sources,
            version
        ));
        let mut reverse_mixed_material_sources = eap_tls.clone();
        reverse_mixed_material_sources["eap_tls"]
            .as_object_mut()
            .unwrap()
            .remove("client_key");
        reverse_mixed_material_sources["eap_tls"]["client_key_path"] =
            serde_json::json!("synthetic-client-key.pem");
        assert!(sing_box::valid_singbox_sstp_client_endpoint(
            &reverse_mixed_material_sources,
            version
        ));
        let mut scalar_inline_certificate = eap_tls.clone();
        scalar_inline_certificate["eap_tls"]["certificate"] = serde_json::json!("synthetic-ca");
        scalar_inline_certificate["eap_tls"]["client_certificate"] =
            serde_json::json!("synthetic-client-cert");
        scalar_inline_certificate["eap_tls"]["client_key"] =
            serde_json::json!("synthetic-client-key");
        assert!(sing_box::valid_singbox_sstp_client_endpoint(
            &scalar_inline_certificate,
            version
        ));
        let mut array_certificate_path = eap_tls.clone();
        array_certificate_path["eap_tls"]["certificate_path"] =
            serde_json::json!(["synthetic-ca.pem"]);
        assert!(!sing_box::valid_singbox_sstp_client_endpoint(
            &array_certificate_path,
            version
        ));

        let mut one_sided_credentials = base.clone();
        one_sided_credentials
            .as_object_mut()
            .unwrap()
            .remove("password");
        assert!(sing_box::valid_singbox_sstp_client_endpoint(
            &one_sided_credentials,
            version
        ));
        let mut missing_auth_credentials = base.clone();
        missing_auth_credentials
            .as_object_mut()
            .unwrap()
            .remove("username");
        missing_auth_credentials
            .as_object_mut()
            .unwrap()
            .remove("password");
        assert!(!sing_box::valid_singbox_sstp_client_endpoint(
            &missing_auth_credentials,
            version
        ));
        let mut missing_eap_material = eap_tls.clone();
        missing_eap_material["eap_tls"]
            .as_object_mut()
            .unwrap()
            .remove("client_key");
        assert!(!sing_box::valid_singbox_sstp_client_endpoint(
            &missing_eap_material,
            version
        ));
        let mut peap_with_credentials = base.clone();
        peap_with_credentials["auth_methods"] = serde_json::json!(["peap"]);
        peap_with_credentials["eap_tls"] = serde_json::json!({});
        assert!(sing_box::valid_singbox_sstp_client_endpoint(
            &peap_with_credentials,
            version
        ));
        let mut peap_without_credentials = peap_with_credentials.clone();
        peap_without_credentials
            .as_object_mut()
            .unwrap()
            .remove("username");
        peap_without_credentials
            .as_object_mut()
            .unwrap()
            .remove("password");
        assert!(!sing_box::valid_singbox_sstp_client_endpoint(
            &peap_without_credentials,
            version
        ));
        let mut tls_disabled = base.clone();
        tls_disabled["tls"]["enabled"] = serde_json::json!(false);
        assert!(!sing_box::valid_singbox_sstp_client_endpoint(
            &tls_disabled,
            version
        ));
        let mut invalid_auth_method = base.clone();
        invalid_auth_method["auth_methods"] = serde_json::json!(["unknown-auth"]);
        assert!(!sing_box::valid_singbox_sstp_client_endpoint(
            &invalid_auth_method,
            version
        ));
        let mut invalid_nat = base.clone();
        invalid_nat["udp_mapping"] = serde_json::json!("symmetric");
        assert!(!sing_box::valid_singbox_sstp_client_endpoint(
            &invalid_nat,
            version
        ));
        let mut unknown = base.clone();
        unknown["invented_option"] = serde_json::json!(true);
        assert!(!sing_box::valid_singbox_sstp_client_endpoint(
            &unknown, version
        ));
    }

    #[cfg(feature = "sing-box-1-15")]
    #[test]
    fn singbox_sstp_server_schema_validates_tls_users_and_network_options() {
        let version = SingBoxVersion::V1_15_0Beta4;
        let base = serde_json::json!({
            "type": "sstp-server",
            "listen": "127.0.0.1",
            "listen_port": 8443,
            "tls": {
                "enabled": true,
                "certificate": ["synthetic-server-cert"],
                "key": ["synthetic-server-key"]
            },
            "address": ["10.8.0.1/24", "fd08::1/64"],
            "users": [{
                "username": "synthetic-user",
                "password": "synthetic-password",
                "address": ["10.8.0.2/32"]
            }],
            "auth_methods": ["mschapv2"],
            "mppe": true,
            "advertise_routes": ["198.51.100.0/24"],
            "dns": ["192.0.2.53", "2001:db8::53"],
            "search_domains": ["corp.example"],
            "wins": ["192.0.2.10"],
            "eap_tls": {"client_certificate_path": ["synthetic-client-ca.pem"]}
        });
        assert!(sing_box::valid_singbox_sstp_server_endpoint(&base, version));
        let mut scalar_client_ca = base.clone();
        scalar_client_ca["eap_tls"]["client_certificate"] =
            serde_json::json!("synthetic-client-ca");
        assert!(sing_box::valid_singbox_sstp_server_endpoint(
            &scalar_client_ca,
            version
        ));
        let mut scalar_client_ca_path = base.clone();
        scalar_client_ca_path["eap_tls"]["client_certificate_path"] =
            serde_json::json!("synthetic-client-ca.pem");
        assert!(sing_box::valid_singbox_sstp_server_endpoint(
            &scalar_client_ca_path,
            version
        ));
        let mut both_client_ca_sources = base.clone();
        both_client_ca_sources["eap_tls"]["client_certificate"] =
            serde_json::json!(["synthetic-client-ca"]);
        assert!(sing_box::valid_singbox_sstp_server_endpoint(
            &both_client_ca_sources,
            version
        ));
        assert!(!sing_box::valid_singbox_sstp_server_endpoint(
            &base,
            SingBoxVersion::V1_14_10
        ));

        let mut missing_tls = base.clone();
        missing_tls.as_object_mut().unwrap().remove("tls");
        assert!(!sing_box::valid_singbox_sstp_server_endpoint(
            &missing_tls,
            version
        ));
        let mut invalid_pool = base.clone();
        invalid_pool["users"][0]["address"] = serde_json::json!(["10.9.0.2/32"]);
        assert!(!sing_box::valid_singbox_sstp_server_endpoint(
            &invalid_pool,
            version
        ));
        let mut unusable_user_pool = base.clone();
        unusable_user_pool["users"][0]["address"] = serde_json::json!(["10.8.0.0/32"]);
        assert!(!sing_box::valid_singbox_sstp_server_endpoint(
            &unusable_user_pool,
            version
        ));
        let mut network_server_address = base.clone();
        network_server_address["address"] = serde_json::json!(["10.8.0.0/24"]);
        assert!(!sing_box::valid_singbox_sstp_server_endpoint(
            &network_server_address,
            version
        ));
        let mut broadcast_server_address = base.clone();
        broadcast_server_address["address"] = serde_json::json!(["10.8.0.255/24"]);
        assert!(!sing_box::valid_singbox_sstp_server_endpoint(
            &broadcast_server_address,
            version
        ));
        let mut host_prefix_server_address = base.clone();
        host_prefix_server_address["address"] = serde_json::json!(["10.8.0.1/32"]);
        assert!(!sing_box::valid_singbox_sstp_server_endpoint(
            &host_prefix_server_address,
            version
        ));
        let mut point_to_point_server_address = base.clone();
        point_to_point_server_address["address"] = serde_json::json!(["10.8.0.1/31"]);
        point_to_point_server_address["users"][0]["address"] = serde_json::json!(["10.8.0.0/32"]);
        assert!(sing_box::valid_singbox_sstp_server_endpoint(
            &point_to_point_server_address,
            version
        ));
        let mut multiple_ipv4_pools = base.clone();
        multiple_ipv4_pools["address"] = serde_json::json!(["10.8.0.1/24", "10.9.0.1/24"]);
        assert!(sing_box::valid_singbox_sstp_server_endpoint(
            &multiple_ipv4_pools,
            version
        ));
        let mut no_users_for_password_auth = base.clone();
        no_users_for_password_auth["users"] = serde_json::json!([]);
        assert!(!sing_box::valid_singbox_sstp_server_endpoint(
            &no_users_for_password_auth,
            version
        ));
        let mut peap_without_users = base.clone();
        peap_without_users["users"] = serde_json::json!([]);
        peap_without_users["auth_methods"] = serde_json::json!(["peap"]);
        assert!(sing_box::valid_singbox_sstp_server_endpoint(
            &peap_without_users,
            version
        ));
        let mut peap_without_credentials_or_ca = peap_without_users.clone();
        peap_without_credentials_or_ca
            .as_object_mut()
            .unwrap()
            .remove("eap_tls");
        assert!(!sing_box::valid_singbox_sstp_server_endpoint(
            &peap_without_credentials_or_ca,
            version
        ));
        let mut empty_credentials_without_pool = base.clone();
        empty_credentials_without_pool["users"] = serde_json::json!([{
            "username": "",
            "password": "",
            "address": []
        }]);
        assert!(sing_box::valid_singbox_sstp_server_endpoint(
            &empty_credentials_without_pool,
            version
        ));
        let mut eap_tls_without_ca = base.clone();
        eap_tls_without_ca["auth_methods"] = serde_json::json!(["eap-tls"]);
        eap_tls_without_ca
            .as_object_mut()
            .unwrap()
            .remove("eap_tls");
        assert!(!sing_box::valid_singbox_sstp_server_endpoint(
            &eap_tls_without_ca,
            version
        ));
        let mut duplicate_users = base.clone();
        let duplicate_user = duplicate_users["users"][0].clone();
        duplicate_users["users"]
            .as_array_mut()
            .unwrap()
            .push(duplicate_user);
        assert!(sing_box::valid_singbox_sstp_server_endpoint(
            &duplicate_users,
            version
        ));
        let mut conflicting_duplicate_users = base.clone();
        let mut conflicting_user = conflicting_duplicate_users["users"][0].clone();
        conflicting_user["address"] = serde_json::json!(["10.8.0.4/32"]);
        conflicting_duplicate_users["users"]
            .as_array_mut()
            .unwrap()
            .push(conflicting_user);
        assert!(!sing_box::valid_singbox_sstp_server_endpoint(
            &conflicting_duplicate_users,
            version
        ));
        let mut invalid_dns = base.clone();
        invalid_dns["dns"] = serde_json::json!(["0.0.0.0"]);
        assert!(!sing_box::valid_singbox_sstp_server_endpoint(
            &invalid_dns,
            version
        ));
        let mut invalid_wins = base.clone();
        invalid_wins["wins"] = serde_json::json!(["2001:db8::10"]);
        assert!(!sing_box::valid_singbox_sstp_server_endpoint(
            &invalid_wins,
            version
        ));
        let mut invalid_eap_tls = base.clone();
        invalid_eap_tls["eap_tls"] = serde_json::json!({});
        assert!(!sing_box::valid_singbox_sstp_server_endpoint(
            &invalid_eap_tls,
            version
        ));
        let mut legacy_listen_field = base.clone();
        legacy_listen_field["sniff"] = serde_json::json!(true);
        assert!(!sing_box::valid_singbox_sstp_server_endpoint(
            &legacy_listen_field,
            version
        ));
        let mut unknown = base.clone();
        unknown["device_mode"] = serde_json::json!("invented");
        assert!(!sing_box::valid_singbox_sstp_server_endpoint(
            &unknown, version
        ));
    }

    #[cfg(feature = "sing-box-1-15")]
    #[test]
    fn singbox_masque_client_schema_validates_http_versions_tls_and_connect_ip() {
        let version = SingBoxVersion::V1_15_0Beta4;
        let base = serde_json::json!({
            "type": "masque-client",
            "server": "masque.fixture.invalid",
            "server_port": 443,
            "version": 3,
            "protocol": "connect-ip",
            "path": "/.well-known/masque/ip/{target}/{ipproto}/",
            "headers": {"User-Agent": "proxy-importers-test"},
            "http2_connect_mode": "extended",
            "tls": {"enabled": true},
            "address": ["10.8.0.2/32", "fd08::2/128"],
            "advertise_routes": ["198.51.100.0/24"],
            "idle_timeout": "30s",
            "keep_alive_period": "15s",
            "stream_receive_window": "1mb",
            "connection_receive_window": "4mb",
            "max_concurrent_streams": 128,
            "initial_packet_size": 1350,
            "disable_path_mtu_discovery": true,
            "connection_rotation_interval": "30m",
            "udp_mapping": "endpoint_independent",
            "udp_filtering": "address_dependent",
            "udp_nat_max": 64,
            "mtu": 1280
        });
        assert!(sing_box::valid_singbox_masque_client_endpoint(
            &base, version
        ));
        let mut query_template = base.clone();
        query_template["path"] = serde_json::json!("/.well-known/masque/ip/{?target,ipproto}");
        assert!(sing_box::valid_singbox_masque_client_endpoint(
            &query_template,
            version
        ));
        assert!(!sing_box::valid_singbox_masque_client_endpoint(
            &base,
            SingBoxVersion::V1_14_10
        ));

        let http1 = serde_json::json!({
            "type": "masque-client",
            "server": "masque.fixture.invalid",
            "server_port": 443,
            "version": 1,
            "protocol": "connect-ip"
        });
        assert!(sing_box::valid_singbox_masque_client_endpoint(
            &http1, version
        ));
        let mut http1_rotation = http1.clone();
        http1_rotation["connection_rotation_interval"] = serde_json::json!("1s");
        assert!(!sing_box::valid_singbox_masque_client_endpoint(
            &http1_rotation,
            version
        ));
        let mut http1_http2_fields = http1.clone();
        http1_http2_fields["idle_timeout"] = serde_json::json!("30s");
        assert!(!sing_box::valid_singbox_masque_client_endpoint(
            &http1_http2_fields,
            version
        ));

        let http2 = serde_json::json!({
            "type": "masque-client",
            "server": "masque.fixture.invalid",
            "server_port": 443,
            "version": 2,
            "http2_connect_mode": "plain",
            "connection_rotation_interval": "30m",
            "idle_timeout": "30s",
            "keep_alive_period": "15s",
            "stream_receive_window": 1048576,
            "max_concurrent_streams": 64
        });
        assert!(sing_box::valid_singbox_masque_client_endpoint(
            &http2, version
        ));

        let mut no_tls = base.clone();
        no_tls.as_object_mut().unwrap().remove("tls");
        assert!(!sing_box::valid_singbox_masque_client_endpoint(
            &no_tls, version
        ));
        let mut host_header_http2 = http2.clone();
        host_header_http2["headers"] = serde_json::json!({"Host": "masque.fixture.invalid"});
        assert!(!sing_box::valid_singbox_masque_client_endpoint(
            &host_header_http2,
            version
        ));
        let mut no_tls_no_fallback = http2.clone();
        no_tls_no_fallback["disable_version_fallback"] = serde_json::json!(true);
        assert!(!sing_box::valid_singbox_masque_client_endpoint(
            &no_tls_no_fallback,
            version
        ));
        let mut host_header_http1 = http1.clone();
        host_header_http1["headers"] = serde_json::json!({"Host": "masque.fixture.invalid"});
        assert!(sing_box::valid_singbox_masque_client_endpoint(
            &host_header_http1,
            version
        ));
        let mut invalid_protocol = base.clone();
        invalid_protocol["protocol"] = serde_json::json!("connect ip");
        assert!(!sing_box::valid_singbox_masque_client_endpoint(
            &invalid_protocol,
            version
        ));
        let mut invalid_path = base.clone();
        invalid_path["path"] = serde_json::json!("masque/{target}");
        assert!(!sing_box::valid_singbox_masque_client_endpoint(
            &invalid_path,
            version
        ));
        let mut invalid_template = base.clone();
        invalid_template["path"] = serde_json::json!("/{+target}");
        assert!(!sing_box::valid_singbox_masque_client_endpoint(
            &invalid_template,
            version
        ));
        let mut invalid_header = base.clone();
        invalid_header["headers"] = serde_json::json!({"Bad Header": "value"});
        assert!(!sing_box::valid_singbox_masque_client_endpoint(
            &invalid_header,
            version
        ));
        let mut injected_header = base.clone();
        injected_header["headers"] = serde_json::json!({"X-Test": "safe\r\nInjected: true"});
        assert!(!sing_box::valid_singbox_masque_client_endpoint(
            &injected_header,
            version
        ));
        let mut invalid_version = base.clone();
        invalid_version["version"] = serde_json::json!(4);
        assert!(!sing_box::valid_singbox_masque_client_endpoint(
            &invalid_version,
            version
        ));
        let mut wrong_version_fields = http2.clone();
        wrong_version_fields["initial_packet_size"] = serde_json::json!(1350);
        assert!(!sing_box::valid_singbox_masque_client_endpoint(
            &wrong_version_fields,
            version
        ));
        let mut invalid_address = base.clone();
        invalid_address["address"] = serde_json::json!(["not-a-prefix"]);
        assert!(!sing_box::valid_singbox_masque_client_endpoint(
            &invalid_address,
            version
        ));
        let mut invalid_mode = base.clone();
        invalid_mode["http2_connect_mode"] = serde_json::json!("invalid");
        assert!(!sing_box::valid_singbox_masque_client_endpoint(
            &invalid_mode,
            version
        ));
        let mut legacy_capsule_option = base.clone();
        legacy_capsule_option["capsule_include_context_id"] = serde_json::json!(true);
        assert!(!sing_box::valid_singbox_masque_client_endpoint(
            &legacy_capsule_option,
            version
        ));
        let mut unknown = base.clone();
        unknown["cloudflare_private_key"] = serde_json::json!("not-supported-by-standard-masque");
        assert!(!sing_box::valid_singbox_masque_client_endpoint(
            &unknown, version
        ));
    }

    #[cfg(feature = "sing-box-1-15")]
    #[test]
    fn singbox_masque_server_schema_validates_tls_pools_and_user_route_authorization() {
        let version = SingBoxVersion::V1_15_0Beta4;
        let base = serde_json::json!({
            "type": "masque-server",
            "listen": "127.0.0.1",
            "listen_port": 8443,
            "version": [1, 2, 3],
            "tls": {
                "enabled": true,
                "certificate": ["synthetic-server-cert"],
                "key": ["synthetic-server-key"]
            },
            "path": "/.well-known/masque/ip/{target}/{ipproto}/",
            "address": ["10.8.0.1/24", "fd08::1/64"],
            "users": [
                {
                    "username": "alice",
                    "password": "synthetic-alice-password",
                    "address": ["10.8.0.2/32"],
                    "allowed_routes": ["198.51.100.0/24"]
                },
                {
                    "username": "bob",
                    "password": "synthetic-bob-password",
                    "address": ["10.8.0.3/32"],
                    "allowed_routes": ["203.0.113.0/24"]
                }
            ],
            "advertise_routes": ["0.0.0.0/0", "::/0"],
            "idle_timeout": "30s",
            "keep_alive_period": "15s",
            "stream_receive_window": "1mb",
            "connection_receive_window": "4mb",
            "max_concurrent_streams": 128,
            "initial_packet_size": 1350,
            "disable_path_mtu_discovery": true,
            "udp_mapping": "endpoint_independent",
            "udp_filtering": "address_dependent",
            "udp_nat_max": 64,
            "mtu": 1280
        });
        assert!(sing_box::valid_singbox_masque_server_endpoint(
            &base, version
        ));
        assert!(!sing_box::valid_singbox_masque_server_endpoint(
            &base,
            SingBoxVersion::V1_14_10
        ));

        let http2 = serde_json::json!({
            "type": "masque-server",
            "version": [1, 2],
            "address": ["10.8.0.1/24"],
            "idle_timeout": "30s",
            "keep_alive_period": "15s",
            "stream_receive_window": 1048576,
            "max_concurrent_streams": 64
        });
        assert!(sing_box::valid_singbox_masque_server_endpoint(
            &http2, version
        ));

        let mut missing_tls = base.clone();
        missing_tls.as_object_mut().unwrap().remove("tls");
        assert!(!sing_box::valid_singbox_masque_server_endpoint(
            &missing_tls,
            version
        ));
        let mut invalid_version = base.clone();
        invalid_version["version"] = serde_json::json!([1, 4]);
        assert!(!sing_box::valid_singbox_masque_server_endpoint(
            &invalid_version,
            version
        ));
        let mut http1_with_http2_fields = http2.clone();
        http1_with_http2_fields["version"] = serde_json::json!([1]);
        assert!(!sing_box::valid_singbox_masque_server_endpoint(
            &http1_with_http2_fields,
            version
        ));
        let mut http2_with_quic_fields = http2.clone();
        http2_with_quic_fields["initial_packet_size"] = serde_json::json!(1350);
        assert!(!sing_box::valid_singbox_masque_server_endpoint(
            &http2_with_quic_fields,
            version
        ));
        let mut missing_address = base.clone();
        missing_address.as_object_mut().unwrap().remove("address");
        assert!(!sing_box::valid_singbox_masque_server_endpoint(
            &missing_address,
            version
        ));
        let mut duplicate_family = base.clone();
        duplicate_family["address"] = serde_json::json!(["10.8.0.1/24", "10.9.0.1/24"]);
        assert!(!sing_box::valid_singbox_masque_server_endpoint(
            &duplicate_family,
            version
        ));
        let mut no_usable_pool = base.clone();
        no_usable_pool["address"] = serde_json::json!(["10.8.0.1/32"]);
        assert!(!sing_box::valid_singbox_masque_server_endpoint(
            &no_usable_pool,
            version
        ));
        let mut tls_without_identity = base.clone();
        tls_without_identity["tls"] = serde_json::json!({"enabled": true});
        assert!(!sing_box::valid_singbox_masque_server_endpoint(
            &tls_without_identity,
            version
        ));
        let mut noncanonical_user_pool = base.clone();
        noncanonical_user_pool["users"][0]["address"] = serde_json::json!(["10.8.0.2/24"]);
        assert!(!sing_box::valid_singbox_masque_server_endpoint(
            &noncanonical_user_pool,
            version
        ));
        let mut out_of_pool = base.clone();
        out_of_pool["users"][0]["address"] = serde_json::json!(["10.9.0.2/32"]);
        assert!(!sing_box::valid_singbox_masque_server_endpoint(
            &out_of_pool,
            version
        ));
        let mut overlapping_user_pools = base.clone();
        overlapping_user_pools["users"][1]["address"] = serde_json::json!(["10.8.0.2/32"]);
        assert!(!sing_box::valid_singbox_masque_server_endpoint(
            &overlapping_user_pools,
            version
        ));
        let mut unusable_user_pool = base.clone();
        unusable_user_pool["users"][0]["address"] = serde_json::json!(["10.8.0.0/32"]);
        assert!(!sing_box::valid_singbox_masque_server_endpoint(
            &unusable_user_pool,
            version
        ));
        let mut conflicting_duplicate_user = base.clone();
        let mut conflicting_alice = conflicting_duplicate_user["users"][0].clone();
        conflicting_alice["address"] = serde_json::json!(["10.8.0.4/32"]);
        conflicting_duplicate_user["users"]
            .as_array_mut()
            .unwrap()
            .push(conflicting_alice);
        assert!(!sing_box::valid_singbox_masque_server_endpoint(
            &conflicting_duplicate_user,
            version
        ));
        let mut conflicting_duplicate_routes = base.clone();
        let mut conflicting_alice = conflicting_duplicate_routes["users"][0].clone();
        conflicting_alice["allowed_routes"] = serde_json::json!(["198.51.100.0/25"]);
        conflicting_duplicate_routes["users"]
            .as_array_mut()
            .unwrap()
            .push(conflicting_alice);
        assert!(!sing_box::valid_singbox_masque_server_endpoint(
            &conflicting_duplicate_routes,
            version
        ));
        let mut route_inside_pool = base.clone();
        route_inside_pool["users"][0]["allowed_routes"] = serde_json::json!(["10.8.0.0/24"]);
        assert!(!sing_box::valid_singbox_masque_server_endpoint(
            &route_inside_pool,
            version
        ));
        let mut route_supernet_starts_in_pool = base.clone();
        route_supernet_starts_in_pool["users"][0]["allowed_routes"] =
            serde_json::json!(["10.8.0.0/23"]);
        assert!(!sing_box::valid_singbox_masque_server_endpoint(
            &route_supernet_starts_in_pool,
            version
        ));
        let mut duplicate_routes_for_one_user = base.clone();
        duplicate_routes_for_one_user["users"][0]["allowed_routes"] =
            serde_json::json!(["198.51.100.0/24", "198.51.100.0/24"]);
        assert!(sing_box::valid_singbox_masque_server_endpoint(
            &duplicate_routes_for_one_user,
            version
        ));
        let mut overlapping_routes = base.clone();
        overlapping_routes["users"][1]["allowed_routes"] = serde_json::json!(["198.51.100.128/25"]);
        assert!(!sing_box::valid_singbox_masque_server_endpoint(
            &overlapping_routes,
            version
        ));
        let mut invalid_route = base.clone();
        invalid_route["users"][0]["allowed_routes"] = serde_json::json!(["198.51.100.1/24"]);
        assert!(!sing_box::valid_singbox_masque_server_endpoint(
            &invalid_route,
            version
        ));
        let mut invalid_path = base.clone();
        invalid_path["path"] = serde_json::json!("/{+target}");
        assert!(!sing_box::valid_singbox_masque_server_endpoint(
            &invalid_path,
            version
        ));
        let mut legacy_listen_field = base.clone();
        legacy_listen_field["proxy_protocol"] = serde_json::json!(true);
        assert!(!sing_box::valid_singbox_masque_server_endpoint(
            &legacy_listen_field,
            version
        ));
        let mut unknown = base.clone();
        unknown["profile"] = serde_json::json!("cloudflare");
        assert!(!sing_box::valid_singbox_masque_server_endpoint(
            &unknown, version
        ));

        let mut duplicate_user = base.clone();
        let same_user = duplicate_user["users"][0].clone();
        duplicate_user["users"]
            .as_array_mut()
            .unwrap()
            .push(same_user);
        assert!(sing_box::valid_singbox_masque_server_endpoint(
            &duplicate_user,
            version
        ));
    }

    #[cfg(all(feature = "sing-box-1-14", feature = "sing-box-1-15"))]
    #[test]
    fn singbox_bind_address_schema_is_versioned() {
        let address = |value: &str| {
            format!(
                r#"{{"outbounds":[{{"type":"vless","server":"bind-address.fixture.invalid","server_port":443,"uuid":"synthetic-bind-address","inet4_bind_address":"{value}"}}]}}"#
            )
        };

        assert!(
            parse_profile_detailed_with_singbox_version(
                &address("192.0.2.10"),
                SingBoxVersion::V1_14_10
            )
            .unwrap()
            .nodes
            .len()
                == 1
        );
        assert!(
            parse_profile_detailed_with_singbox_version(
                &address("192.0.2.0/24"),
                SingBoxVersion::V1_14_10
            )
            .is_err(),
            "1.14.10 Addr must reject CIDR prefixes"
        );
        assert!(
            parse_profile_detailed_with_singbox_version(
                &address("192.0.2.0/24"),
                SingBoxVersion::V1_15_0Beta4
            )
            .unwrap()
            .nodes
            .len()
                == 1
        );
        assert!(
            parse_profile_detailed_with_singbox_version(
                &address("192.0.2.999/99"),
                SingBoxVersion::V1_15_0Beta4
            )
            .is_err()
        );
    }

    #[cfg(feature = "sing-box-1-14")]
    #[test]
    fn singbox_114_rejects_naive_connection_rotation_interval() {
        let input = r#"{"outbounds":[{"type":"naive","server":"naive-v114.fixture.invalid","server_port":443,"username":"synthetic-user","password":"synthetic-password","connection_rotation_interval":"30s"}]}"#;
        let parsed =
            parse_profile_detailed_with_singbox_version(input, SingBoxVersion::V1_14_10).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);
    }

    #[cfg(feature = "sing-box-1-15")]
    #[test]
    fn singbox_115_accepts_naive_connection_rotation_interval() {
        let input = r#"{"outbounds":[{"type":"naive","server":"naive-v115.fixture.invalid","server_port":443,"username":"synthetic-user","password":"synthetic-password","tls":{"enabled":true},"connection_rotation_interval":"30s"}]}"#;
        let parsed =
            parse_profile_detailed_with_singbox_version(input, SingBoxVersion::V1_15_0Beta4)
                .unwrap();
        assert_eq!(parsed.nodes.len(), 1);
    }

    #[cfg(feature = "sing-box-1-14")]
    #[test]
    fn singbox_114_rejects_http_client_connection_rotation_interval() {
        let input = r#"{"outbounds":[{"type":"vless","server":"http-client-v114.fixture.invalid","server_port":443,"uuid":"synthetic"}],"http_clients":[{"tag":"http-client","version":2,"connection_rotation_interval":"30s"}]}"#;
        assert!(
            parse_profile_detailed_with_singbox_version(input, SingBoxVersion::V1_14_10).is_err()
        );
    }

    #[cfg(feature = "sing-box-1-15")]
    #[test]
    fn singbox_115_accepts_http_client_connection_rotation_interval() {
        let input = r#"{"outbounds":[{"type":"vless","server":"http-client-v115.fixture.invalid","server_port":443,"uuid":"synthetic"}],"http_clients":[{"tag":"http-client","version":2,"connection_rotation_interval":"30s"}]}"#;
        let parsed =
            parse_profile_detailed_with_singbox_version(input, SingBoxVersion::V1_15_0Beta4)
                .unwrap();
        assert_eq!(parsed.nodes.len(), 1);
    }

    #[cfg(feature = "sing-box-1-14")]
    #[test]
    fn singbox_114_bind_address_rejects_prefixes() {
        let input = r#"{"outbounds":[{"type":"vless","server":"bind-v114.fixture.invalid","server_port":443,"uuid":"synthetic","inet4_bind_address":"192.0.2.0/24"}]}"#;
        assert!(
            parse_profile_detailed_with_singbox_version(input, SingBoxVersion::V1_14_10).is_err()
        );
    }

    #[cfg(feature = "sing-box-1-15")]
    #[test]
    fn singbox_115_bind_address_accepts_prefixes() {
        let input = r#"{"outbounds":[{"type":"vless","server":"bind-v115.fixture.invalid","server_port":443,"uuid":"synthetic","inet4_bind_address":"192.0.2.0/24"}]}"#;
        let parsed =
            parse_profile_detailed_with_singbox_version(input, SingBoxVersion::V1_15_0Beta4)
                .unwrap();
        assert_eq!(parsed.nodes.len(), 1);
    }

    #[cfg(feature = "sing-box-1-14")]
    #[test]
    fn explicit_singbox_114_schema_rejects_115_certificate_pin() {
        let input = r#"{"outbounds":[{"type":"vless","server":"version.fixture.invalid","server_port":443,"uuid":"synthetic-version","tls":{"enabled":true,"certificate_sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}]}"#;
        let parsed =
            parse_profile_detailed_with_singbox_version(input, SingBoxVersion::V1_14_10).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);
    }

    #[cfg(feature = "sing-box-1-15")]
    #[test]
    fn explicit_singbox_115_schema_accepts_115_certificate_pin() {
        let input = r#"{"outbounds":[{"type":"vless","server":"version.fixture.invalid","server_port":443,"uuid":"synthetic-version","tls":{"enabled":true,"certificate_sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}]}"#;
        let parsed =
            parse_profile_detailed_with_singbox_version(input, SingBoxVersion::V1_15_0Beta4)
                .unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
    }

    #[cfg(not(feature = "sing-box-1-15"))]
    #[test]
    fn explicit_singbox_115_schema_requires_its_feature() {
        assert!(matches!(
            parse_profile_detailed_with_singbox_version("{}", SingBoxVersion::V1_15_0Beta4),
            Err(ProfileError::UnsupportedSingBoxVersion)
        ));
    }

    #[cfg(all(feature = "sing-box-1-14", feature = "sing-box-1-15"))]
    #[test]
    fn versioned_singbox_importers_have_distinct_registry_ids() {
        let stable = SingBoxJsonImporter::new(SingBoxVersion::V1_14_10);
        let beta = SingBoxJsonImporter::new(SingBoxVersion::V1_15_0Beta4);
        assert_eq!(stable.metadata().id, "sing-box-json-v1-14");
        assert_eq!(beta.metadata().id, "sing-box-json-v1-15");

        let input = ImportInput {
            name: Some("sing-box.json"),
            bytes: br#"{"outbounds":[{"type":"vless","server":"registry.fixture.invalid","server_port":443,"uuid":"synthetic"}]}"#,
        };
        assert_eq!(
            stable.detect(&input).format.as_deref(),
            Some("sing-box-json-v1-14")
        );
        assert_eq!(
            beta.detect(&input).format.as_deref(),
            Some("sing-box-json-v1-15")
        );
    }

    #[cfg(feature = "sing-box-1-15")]
    #[test]
    fn versioned_singbox_importer_builds_document_with_beta_schema() {
        let input_text = r#"{"outbounds":[{"type":"vless","server":"version-import.fixture.invalid","server_port":443,"uuid":"synthetic-version-import","tls":{"enabled":true,"certificate_sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}]}"#;
        let importer = SingBoxJsonImporter::new(SingBoxVersion::V1_15_0Beta4);
        let input = ImportInput {
            name: Some("sing-box-beta.json"),
            bytes: input_text.as_bytes(),
        };
        let document = importer.import(&input, &ImportOptions::default()).unwrap();
        assert_eq!(document.nodes.len(), 1);
        assert_eq!(document.report.rejected_entries, 0);
        assert_eq!(document.source.as_ref().unwrap().format, "sing-box");
    }

    #[cfg(all(
        feature = "sing-box",
        feature = "sing-box-1-14",
        feature = "sing-box-1-15"
    ))]
    #[test]
    fn legacy_structured_importer_stays_on_stable_singbox_schema() {
        let input_text = r#"{"outbounds":[{"type":"vless","server":"legacy-version.fixture.invalid","server_port":443,"uuid":"synthetic-legacy-version","tls":{"enabled":true,"certificate_sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}]}"#;
        let input = ImportInput {
            name: Some("sing-box-legacy.json"),
            bytes: input_text.as_bytes(),
        };
        let document = StructuredJsonImporter
            .import(&input, &ImportOptions::default())
            .unwrap();
        assert!(document.nodes.is_empty());
        assert_eq!(document.report.rejected_entries, 1);
    }
    #[cfg(all(
        feature = "sing-box-core",
        not(feature = "sing-box-1-14"),
        not(feature = "sing-box-1-15")
    ))]
    #[cfg(feature = "sing-box-core")]
    #[test]
    fn singbox_core_without_a_schema_track_rejects_singbox_profiles() {
        let input = r#"{"outbounds":[{"type":"vless","server":"no-schema.fixture.invalid","server_port":443,"uuid":"synthetic"}]}"#;
        assert!(matches!(
            parse_profile_detailed(input),
            Err(ProfileError::UnsupportedSingBoxVersion)
        ));
    }

    #[cfg(all(feature = "sing-box-core", not(feature = "sing-box")))]
    #[test]
    fn legacy_structured_importer_is_not_auto_detected_for_version_only_singbox_builds() {
        let input = ImportInput {
            name: Some("versioned-sing-box.json"),
            bytes: br#"{"outbounds":[{"type":"vless","server":"explicit-version.fixture.invalid","server_port":443,"uuid":"synthetic"}]}"#,
        };
        let importer = StructuredJsonImporter;
        assert_eq!(
            importer.detect(&input).confidence,
            proxy_import_api::DetectionConfidence::None
        );
    }
    #[cfg(feature = "sing-box-1-14")]
    #[test]
    fn singbox_hysteria2_realm_is_validated_but_not_flattened() {
        let input = r#"{
            "http_clients": [{"tag": "realm-http"}],
            "outbounds": [{
                "type": "hysteria2",
                "realm": {
                    "server_url": "https://realm.fixture.invalid/api",
                    "realm_id": "fixture-realm",
                    "stun_servers": ["stun.fixture.invalid:3478"],
                    "http_client": "realm-http"
                },
                "tls": {"enabled": true}
            }]
        }"#;
        let parsed = parse_profile_detailed_with_singbox_version(input, SingBoxVersion::V1_14_10)
            .expect("valid Hysteria2 Realm profile should pass schema validation");
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);
        assert_eq!(
            parsed.skipped[0].reason,
            "Hysteria2 Realm outbound has no concrete server endpoint and must remain profile-level data"
        );

        let importer = StructuredJsonImporter;
        let document = importer
            .import(
                &ImportInput {
                    name: Some("sing-box-hysteria2-realm.json"),
                    bytes: input.as_bytes(),
                },
                &ImportOptions::default(),
            )
            .expect("valid Hysteria2 Realm profile should be archived");
        assert!(document.nodes.is_empty());
        let profile = document
            .profile
            .expect("profile-level Realm data should be retained");
        let outbounds = profile.sections["sing-box"].fields["outbounds"]
            .as_array()
            .expect("outbounds should be archived");
        assert_eq!(outbounds.len(), 1);
        assert_eq!(outbounds[0]["realm"]["realm_id"], "fixture-realm");
    }

    #[cfg(feature = "sing-box-1-14")]
    #[test]
    fn singbox_hysteria_port_hopping_is_validated_but_not_flattened() {
        let input = r#"{
            "outbounds": [
                {
                    "type": "hysteria",
                    "server": "hysteria.fixture.invalid",
                    "server_ports": ["2000:3000"],
                    "hop_interval": "5s",
                    "up_mbps": 1,
                    "down_mbps": 1,
                    "tls": {"enabled": true}
                },
                {
                    "type": "hysteria2",
                    "server": "hysteria2.fixture.invalid",
                    "server_ports": "4000:5000",
                    "hop_interval": "5s",
                    "tls": {"enabled": true}
                }
            ]
        }"#;
        let parsed = parse_profile_detailed_with_singbox_version(input, SingBoxVersion::V1_14_10)
            .expect("valid port-hopping profile should pass schema validation");
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 2);
        assert!(parsed.skipped.iter().all(|entry| {
            entry.reason
                == "Hysteria/Hysteria2 port-hopping outbound has no single server port and must remain profile-level data"
        }));
    }
}

#[cfg(all(test, feature = "xray"))]
mod xray_profile_dialer_proxy_integration_tests {
    use super::*;

    #[test]
    fn xray_profile_rejects_unresolved_dialer_proxy_before_node_flattening() {
        let valid = r#"{
            "outbounds": [
                {
                    "protocol": "freedom",
                    "tag": "first",
                    "streamSettings": {
                        "method": "raw",
                        "sockopt": {"dialerProxy": "second"}
                    }
                },
                {"protocol": "freedom", "tag": "second", "settings": {}}
            ]
        }"#;
        let parsed = parse_profile_detailed(valid).expect("forward reference resolves");
        assert_eq!(parsed.skipped.len(), 2);

        let missing = r#"{
            "outbounds": [
                {
                    "protocol": "freedom",
                    "tag": "first",
                    "streamSettings": {
                        "method": "raw",
                        "sockopt": {"dialerProxy": "absent"}
                    }
                }
            ]
        }"#;
        assert_eq!(
            parse_profile_detailed(missing).unwrap_err(),
            ProfileError::InvalidProfileSection
        );
    }

    #[test]
    fn xray_single_outbound_cannot_claim_an_unresolved_dialer_dependency() {
        let standalone = r#"{
            "protocol": "freedom",
            "streamSettings": {
                "sockopt": {"dialerProxy": "missing"}
            }
        }"#;
        assert_eq!(
            parse_profile_detailed(standalone).unwrap_err(),
            ProfileError::InvalidProfileSection
        );
    }

    #[test]
    fn xray_profile_rejects_duplicate_tags_and_cyclic_dialer_chains() {
        let duplicate = r#"{
            "outbounds": [
                {"protocol": "freedom", "tag": "same"},
                {"protocol": "freedom", "tag": "same"}
            ]
        }"#;
        assert_eq!(
            parse_profile_detailed(duplicate).unwrap_err(),
            ProfileError::InvalidProfileSection
        );

        let cycle = r#"{
            "outbounds": [
                {
                    "protocol": "freedom",
                    "tag": "first",
                    "streamSettings": {"sockopt": {"dialerProxy": "second"}}
                },
                {
                    "protocol": "freedom",
                    "tag": "second",
                    "streamSettings": {"sockopt": {"dialerProxy": "first"}}
                }
            ]
        }"#;
        assert_eq!(
            parse_profile_detailed(cycle).unwrap_err(),
            ProfileError::InvalidProfileSection
        );
    }
}

#[cfg(all(test, feature = "xray"))]
mod xray_profile_call_site_integration_tests {
    use super::*;

    #[test]
    fn xray_profile_call_sites_preserve_sockopt_mux_and_nested_stream_sources() {
        let input = r#"{
            "outbounds": [
                {
                    "protocol": "vless",
                    "tag": "envelope-node",
                    "sendThrough": "srcip",
                    "targetStrategy": "UseIPv4",
                    "mux": {
                        "enabled": true,
                        "concurrency": 4,
                        "xudpConcurrency": 8,
                        "xudpProxyUDP443": "allow"
                    },
                    "streamSettings": {
                        "method": "xhttp",
                        "security": "tls",
                        "tlsSettings": {},
                        "sockopt": {
                            "mark": 7,
                            "dialerProxy": "local-target"
                        },
                        "xhttpSettings": {
                            "downloadSettings": {
                                "method": "ws",
                                "wsSettings": {"path": "/nested"},
                                "sockopt": {"mark": 9}
                            }
                        }
                    },
                    "settings": {
                        "vnext": [{
                            "address": "envelope.fixture.invalid",
                            "port": 443,
                            "users": [{
                                "id": "00000000-0000-4000-8000-000000000001",
                                "encryption": "none"
                            }]
                        }]
                    }
                },
                {"protocol": "freedom", "tag": "local-target"}
            ]
        }"#;
        let source: Value = serde_json::from_str(input).unwrap();
        let parsed = parse_profile_detailed(input).expect("valid profile call sites");
        assert_eq!(parsed.nodes.len(), 1);
        assert_eq!(parsed.skipped.len(), 1);

        let node = &parsed.nodes[0];
        let outbound = &source["outbounds"][0];
        assert_eq!(
            node.option("xraySockopt"),
            Some(&outbound["streamSettings"]["sockopt"])
        );
        assert_eq!(node.option("xrayLegacyMux"), Some(&outbound["mux"]));
        assert_eq!(
            node.option("xraySendThrough"),
            Some(&outbound["sendThrough"])
        );
        assert_eq!(
            node.option("xrayTargetStrategy"),
            Some(&outbound["targetStrategy"])
        );
        assert_eq!(
            node.option("xrayXhttpSettings"),
            Some(&outbound["streamSettings"]["xhttpSettings"])
        );
        assert!(node.options.contains_key("xraySendThrough"));
        assert!(!node.options.contains_key("mark"));
        assert!(!node.options.contains_key("dialerProxy"));
        assert!(!node.options.contains_key("enabled"));
    }

    #[test]
    fn xray_profile_nested_sockopt_failure_remains_a_skip_diagnostic() {
        let input = r#"{
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "nested-failure.fixture.invalid",
                        "port": 443,
                        "users": [{
                            "id": "00000000-0000-4000-8000-000000000001",
                            "encryption": "none"
                        }]
                    }]
                },
                "streamSettings": {
                    "method": "xhttp",
                    "xhttpSettings": {
                        "downloadSettings": {
                            "method": "raw",
                            "sockopt": {"mark": 2147483648}
                        }
                    }
                }
            }]
        }"#;
        let parsed = parse_profile_detailed(input).expect("malformed transport skips the entry");
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);
        assert_eq!(
            parsed.skipped[0].reason,
            "outbound entry is missing valid endpoint or credential fields"
        );
    }

    #[test]
    fn xray_non_string_type_does_not_hide_xray_outbound_envelope_diagnostics() {
        for (input, expected) in [
            (
                r#"{"outbounds":[{"type":42,"protocol":"freedom","proxySettings":{}}]}"#,
                "proxySettings is removed",
            ),
            (
                r#"{"outbounds":[{"type":null,"protocol":"freedom","targetStrategy":"future"}]}"#,
                "targetStrategy is not a supported domain strategy",
            ),
        ] {
            let parsed = parse_profile_detailed(input).expect("malformed outbound skips locally");
            assert!(parsed.nodes.is_empty());
            assert_eq!(parsed.skipped.len(), 1);
            assert!(
                parsed.skipped[0].reason.contains(expected),
                "{input}: {}",
                parsed.skipped[0].reason
            );
        }
    }
}
