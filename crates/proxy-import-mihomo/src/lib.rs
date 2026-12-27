//! Mihomo profile traversal and safe skipped-entry diagnostics.
mod common;
mod limits;
mod proxy;
mod yaml;
use proxy_import_model::ProxyNode;
#[cfg(test)]
use proxy_import_model::SecretString;
use serde_yaml::Value;

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum ProfileError {
    InvalidYaml,
    MissingProxies,
    ResourceLimitExceeded,
}

use limits::*;
use proxy::parse_proxy;
use yaml::expand_yaml_merges;

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct SkippedProxy {
    /// One-based position within the YAML `proxies` sequence.
    pub index: usize,
    /// A fixed, credential-free explanation; never contains source fragments.
    pub reason: &'static str,
}

#[derive(Debug, Clone)]
pub struct ParsedProfile {
    pub nodes: Vec<ProxyNode>,
    pub skipped: Vec<SkippedProxy>,
}

pub fn parse_profile(input: &str) -> Result<Vec<ProxyNode>, ProfileError> {
    parse_profile_detailed(input).map(|profile| profile.nodes)
}

/// Parse every proxy entry and retain safe diagnostics for entries that cannot
/// become standalone ProxyNode records.
pub fn parse_profile_detailed(input: &str) -> Result<ParsedProfile, ProfileError> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    if input.len() > MAX_YAML_INPUT_BYTES {
        return Err(ProfileError::ResourceLimitExceeded);
    }
    let parsed: Value = serde_yaml::from_str(input).map_err(|_| ProfileError::InvalidYaml)?;
    let mut remaining_nodes = MAX_EXPANDED_YAML_NODES;
    let root = expand_yaml_merges(&parsed, 0, &mut remaining_nodes)
        .ok_or(ProfileError::ResourceLimitExceeded)?;
    let proxies = root.get("proxies").ok_or(ProfileError::MissingProxies)?;
    // Some node-import workflows accept name-to-proxy maps as well as the
    // native Mihomo sequence. Normalize that convenience shape without
    // changing the profile's source data or silently overwriting a proxy name.
    let entries: Vec<Value> = match proxies {
        Value::Sequence(items) => items.clone(),
        Value::Mapping(items) => {
            if items.len() > MAX_PROXY_ENTRIES {
                return Err(ProfileError::ResourceLimitExceeded);
            }
            items
                .iter()
                .map(|(name, value)| {
                    let mut proxy = value.as_mapping()?.clone();
                    let name_key = Value::String("name".into());
                    if !proxy.contains_key(&name_key) {
                        let name = name.as_str()?;
                        proxy.insert(name_key, Value::String(name.to_owned()));
                    }
                    Some(Value::Mapping(proxy))
                })
                .collect::<Option<Vec<_>>>()
                .ok_or(ProfileError::InvalidYaml)?
        }
        _ => return Err(ProfileError::MissingProxies),
    };
    if entries.len() > MAX_PROXY_ENTRIES {
        return Err(ProfileError::ResourceLimitExceeded);
    }

    let mut nodes = Vec::with_capacity(entries.len());
    let mut skipped = Vec::new();
    for (index, value) in entries.iter().enumerate() {
        // Mihomo Meta v1.19.29 validates `tls` as a boolean. A mapping here
        // is not a native Mihomo profile shape and must not be normalized as
        // though the source profile were runtime-compatible.
        let non_native_tls_shape = value.get("tls").is_some_and(Value::is_mapping);
        match (!non_native_tls_shape)
            .then(|| parse_proxy(value))
            .flatten()
        {
            Some(node) => nodes.push(node),
            None => skipped.push(SkippedProxy {
                index: index + 1,
                reason: skip_reason(value),
            }),
        }
    }
    Ok(ParsedProfile { nodes, skipped })
}

fn skip_reason(value: &Value) -> &'static str {
    let Some(mapping) = value.as_mapping() else {
        return "proxy entry is not a YAML mapping";
    };
    if mapping
        .get(Value::String("tls".into()))
        .is_some_and(Value::is_mapping)
    {
        return "Mihomo expects `tls` to be a boolean; nested TLS mappings are not accepted by the checked Mihomo Meta v1.19.29 core";
    }
    let Some(kind) = mapping
        .get(Value::String("type".into()))
        .and_then(Value::as_str)
    else {
        return "proxy entry is missing a valid type";
    };
    let network = mapping
        .get(Value::String("network".into()))
        .and_then(Value::as_str);
    if network.is_some_and(|network| network.eq_ignore_ascii_case("xdrive")) {
        return "XDRIVE requires VLESS Encryption, Mux and remote-storage configuration; it is not representable as a standalone server/port proxy node";
    }
    let kind_lower = kind.to_ascii_lowercase();
    if kind != kind_lower.as_str() {
        return "Mihomo outbound type identifiers are case-sensitive; use the exact registered type name";
    }
    let no_fixed_port = mapping.get(Value::String("port".into())).is_none()
        || mapping
            .get(Value::String("port".into()))
            .is_some_and(|port| port.as_i64() == Some(0) || port.as_u64() == Some(0));
    let has_port_hopping = mapping
        .get(Value::String("ports".into()))
        .and_then(Value::as_str)
        .is_some_and(|ports| !ports.trim().is_empty());
    if matches!(kind_lower.as_str(), "hysteria" | "hysteria2" | "hy2")
        && no_fixed_port
        && has_port_hopping
    {
        return "Mihomo Hysteria port hopping has no single fixed endpoint port; the source entry cannot be represented as a standalone ProxyNode without inventing one";
    }
    if matches!(
        kind_lower.as_str(),
        "naive"
            | "juicity"
            | "openconnect"
            | "shadowtls"
            | "shadow-tls"
            | "amneziawg"
            | "dnstt"
            | "vaydns"
            | "masterdns"
            | "pingtunnel"
            | "ping"
            | "chain"
    ) {
        return "The checked Mihomo Meta v1.19.29 and v1.19.34 cores do not support this proxy type; retain/import it through a client or core that implements the protocol";
    }
    if matches!(
        kind_lower.as_str(),
        "gost-relay" | "direct" | "dns" | "reject" | "rematch"
    ) {
        return "Mihomo registers this outbound type, but it is not represented as an independently importable server/port proxy node by this importer";
    }
    if matches!(kind_lower.as_str(), "tailscale" | "zerotier" | "easytier") {
        return "Mihomo supports this overlay outbound, but its identity, peer and route state cannot be represented as a standalone server/port proxy node";
    }
    if kind_lower == "mieru"
        && !mapping
            .get(Value::String("transport".into()))
            .and_then(Value::as_str)
            .is_some_and(|transport| !transport.trim().is_empty())
    {
        return "Mihomo Mieru entries require a non-empty `transport` field";
    }
    if matches!(kind_lower.as_str(), "wireguard" | "masque")
        && !["ip", "ipv6"].into_iter().any(|key| {
            mapping
                .get(Value::String(key.into()))
                .and_then(Value::as_str)
                .is_some_and(|address| !address.trim().is_empty())
        })
    {
        return "Mihomo WireGuard and MASQUE entries require at least one local `ip` or `ipv6` address";
    }
    if kind_lower == "openvpn"
        && !mapping
            .get(Value::String("ca".into()))
            .and_then(Value::as_str)
            .is_some_and(|certificate| !certificate.trim().is_empty())
    {
        return "Mihomo OpenVPN entries require a non-empty CA certificate";
    }
    if !matches!(
        kind.to_ascii_lowercase().as_str(),
        "vless"
            | "vmess"
            | "trojan"
            | "ss"
            | "ssr"
            | "hysteria"
            | "hysteria2"
            | "tuic"
            | "anytls"
            | "wireguard"
            | "snell"
            | "ssh"
            | "mieru"
            | "trusttunnel"
            | "masque"
            | "shadowquic"
            | "sudoku"
            | "openvpn"
    ) {
        return "proxy protocol is not supported";
    }
    "proxy entry is missing a valid server, port, or required credential field"
}

/// Expand YAML merge keys with explicit fields taking precedence over defaults.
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

pub struct MihomoImporter;
impl Importer for MihomoImporter {
    fn metadata(&self) -> ImporterMetadata {
        ImporterMetadata {
            id: "mihomo-yaml".into(),
            display_name: "Mihomo / Clash YAML".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            extensions: vec!["yaml".into(), "yml".into()],
            mime_types: vec!["application/yaml".into(), "text/yaml".into()],
            formats: vec!["mihomo".into(), "clash".into()],
        }
    }
    fn detect(&self, input: &ImportInput<'_>) -> DetectionResult {
        let Ok(t) = input.text() else {
            return DetectionResult::none();
        };
        let t = t.trim_start_matches('\u{feff}');
        if t.lines().any(|l| l.trim_start().starts_with("proxies:")) {
            DetectionResult::certain("mihomo-yaml")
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
                "Mihomo YAML profile exceeds importer resource limits".into(),
            ),
            ProfileError::InvalidYaml => {
                ImportError::InvalidInput("Mihomo YAML profile could not be parsed".into())
            }
            ProfileError::MissingProxies => {
                ImportError::InvalidInput("YAML profile contains no proxy entries".into())
            }
        })?;
        let mut doc = ImportDocument {
            source: Some(proxy_import_model::ImportSource {
                importer_id: "mihomo-yaml".into(),
                format: "mihomo-yaml".into(),
                format_version: None,
                display_name: input.name.map(str::to_owned),
            }),
            ..ImportDocument::default()
        };
        doc.nodes = parsed.nodes;
        for skipped in parsed.skipped {
            doc.report.skipped.push(SkippedEntry {
                location: Some(ImportLocation {
                    entry: Some(skipped.index),
                    path: Some(format!("proxies[{}]", skipped.index - 1)),
                    label: None,
                }),
                reason: skipped.reason.into(),
            });
        }
        doc.report.imported_entries = doc.nodes.len();
        doc.report.rejected_entries = doc.report.skipped.len();
        report_nodes(&doc.nodes, &mut doc.report, "mihomo-yaml");
        Ok(doc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxy_import_model::Protocol;

    #[test]
    fn skips_unsupported_and_non_standalone_mihomo_types() {
        for kind in [
            "naive",
            "shadowsocks",
            "hy2",
            "socks",
            "VLESS",
            "SS",
            "SOCKS5",
            "juicity",
            "openconnect",
            "shadowtls",
            "shadow-tls",
            "amneziawg",
            "dnstt",
            "vaydns",
            "masterdns",
            "pingtunnel",
            "ping",
            "chain",
            "gost-relay",
            "direct",
            "dns",
            "reject",
            "rematch",
        ] {
            let yaml = format!(
                "proxies:\n  - name: unsupported\n    type: {kind}\n    server: fixture.invalid\n    port: 443\n    username: synthetic-user\n    password: synthetic-password\n",
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{kind}");
            assert_eq!(parsed.skipped.len(), 1, "{kind}");
            assert!(
                parsed.skipped[0].reason.contains("do not support")
                    || parsed.skipped[0].reason.contains("does not support")
                    || parsed.skipped[0].reason.contains("requires chained")
                    || parsed.skipped[0].reason.contains("not representable")
                    || parsed.skipped[0].reason.contains("standalone")
                    || parsed.skipped[0].reason.contains("not supported")
                    || parsed.skipped[0].reason.contains("not represented")
                    || parsed.skipped[0].reason.contains("case-sensitive"),
                "{}: {}",
                kind,
                parsed.skipped[0].reason
            );
        }
    }

    #[test]
    fn parses_additional_proxy_types_confirmed_by_pinned_mihomo_core() {
        let yaml = r#"proxies:
  - name: ssh
    type: ssh
    server: ssh.fixture.invalid
    port: 2222
    username: synthetic-user
    password: synthetic-password
  - name: shadowquic
    type: shadowquic
    server: shadowquic.fixture.invalid
    port: 443
    username: synthetic-user
    password: synthetic-password
  - name: sudoku
    type: sudoku
    server: sudoku.fixture.invalid
    port: 443
    key: synthetic-key
  - name: trusttunnel
    type: trusttunnel
    server: trust.fixture.invalid
    port: 443
    username: synthetic-user
    password: synthetic-password
  - name: masque
    type: masque
    server: masque.fixture.invalid
    port: 443
    private-key: MHcCAQEEIG/JB/+idEkpS1+Qz1/IvBjBd+paLxE9Mhgnu4EReTzloAoGCCqGSM49AwEHoUQDQgAEdcdAfBmUFj2hvAF2U48UHOSF56F3LFnD7TDXqxM/hvKdoq6G/mxuSgY5fdr5ye8DJRmMqqs1gI+ibxvO6JXpoA==
    public-key: MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEdcdAfBmUFj2hvAF2U48UHOSF56F3LFnD7TDXqxM/hvKdoq6G/mxuSgY5fdr5ye8DJRmMqqs1gI+ibxvO6JXpoA==
    ip: 10.0.0.2/32
    ipv6: fd00::2/128
  - name: openvpn
    type: openvpn
    server: openvpn.fixture.invalid
    port: 1194
    username: synthetic-user
    password: synthetic-password
    ca: synthetic-test-ca
"#;
        let parsed = parse_profile_detailed(yaml).unwrap();
        assert_eq!(parsed.nodes.len(), 6);
        assert!(parsed.skipped.is_empty(), "{:?}", parsed.skipped);
        assert_eq!(parsed.nodes[0].protocol, Protocol::Ssh);
        assert_eq!(parsed.nodes[1].protocol, Protocol::ShadowQuic);
        assert_eq!(parsed.nodes[2].protocol, Protocol::Sudoku);
        assert_eq!(parsed.nodes[3].protocol, Protocol::TrustTunnel);
        assert_eq!(parsed.nodes[4].protocol, Protocol::Masque);
        assert_eq!(parsed.nodes[4].option("ip").unwrap(), "10.0.0.2/32");
        assert_eq!(parsed.nodes[4].option("ipv6").unwrap(), "fd00::2/128");
        assert_eq!(parsed.nodes[5].protocol, Protocol::OpenVpn);
    }

    #[test]
    fn skips_overlay_types_with_explanation_even_though_mihomo_accepts_them() {
        for (kind, fields) in [
            ("tailscale", ""),
            ("zerotier", "    network: 8056c2e21c000001\n"),
            (
                "easytier",
                "    network-name: fixture-network\n    peers: [tcp://peer.fixture.invalid:11010]\n",
            ),
        ] {
            let yaml = format!("proxies:\n  - name: overlay\n    type: {kind}\n{fields}");
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{kind}");
            assert!(
                parsed.skipped[0].reason.contains("overlay outbound"),
                "{kind}"
            );
        }
    }

    #[test]
    fn explains_hysteria_port_hopping_without_a_fixed_node_port() {
        for (kind, fields) in [
            (
                "hysteria",
                "ports: 20000-20010\n    up: 10 Mbps\n    down: 20 Mbps\n    auth-str: synthetic-auth\n",
            ),
            (
                "hysteria2",
                "ports: 20000-20010\n    password: synthetic-password\n",
            ),
        ] {
            let yaml = format!(
                "proxies:\n  - name: port-hop-only\n    type: {kind}\n    server: fixture.invalid\n    {fields}"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{kind}");
            assert_eq!(parsed.skipped.len(), 1, "{kind}");
            assert!(
                parsed.skipped[0].reason.contains("port hopping")
                    && parsed.skipped[0].reason.contains("standalone ProxyNode"),
                "{}: {}",
                kind,
                parsed.skipped[0].reason
            );
        }
    }

    #[test]
    fn skips_native_protocol_entries_missing_required_fields() {
        for (kind, fields, expected) in [
            (
                "mieru",
                "username: user\n    password: pass\n",
                "require a non-empty `transport`",
            ),
            (
                "wireguard",
                "private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n    public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
                "require at least one local `ip` or `ipv6`",
            ),
            (
                "openvpn",
                "username: user\n    password: pass\n",
                "require a non-empty CA certificate",
            ),
        ] {
            let yaml = format!(
                "proxies:\n  - name: incomplete\n    type: {kind}\n    server: fixture.invalid\n    port: 443\n    {fields}"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{kind}");
            assert_eq!(parsed.skipped.len(), 1, "{kind}");
            assert!(
                parsed.skipped[0].reason.contains(expected),
                "{}: {}",
                kind,
                parsed.skipped[0].reason
            );
        }
    }

    #[test]
    fn skips_naive_type_rejected_by_installed_mihomo_version() {
        let parsed = parse_profile_detailed(
            "proxies:\n  - name: naive\n    type: naive\n    server: naive.fixture.invalid\n    port: 443\n    username: synthetic-user\n    password: synthetic-password\n",
        )
        .unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);
        assert!(parsed.skipped[0].reason.contains(
            "checked Mihomo Meta v1.19.29 and v1.19.34 cores do not support this proxy type"
        ));
    }

    #[test]
    fn retains_native_mieru_transport_and_extended_fields() {
        let yaml = "proxies:\n  - name: mieru\n    type: mieru\n    server: mieru.fixture.invalid\n    port: 443\n    username: synthetic-user\n    password: synthetic-password\n    transport: TCP\n    multiplexing: MULTIPLEXING_HIGH\n    handshake-mode: HANDSHAKE_NO_WAIT\n    traffic-pattern: ''\n";
        let parsed = parse_profile(yaml).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].option("transport").unwrap(), "TCP");
        assert_eq!(
            parsed[0].option("multiplexing").unwrap(),
            "MULTIPLEXING_HIGH"
        );
        assert_eq!(
            parsed[0].option("handshake_mode").unwrap(),
            "HANDSHAKE_NO_WAIT"
        );
        assert_eq!(parsed[0].option("traffic_pattern").unwrap(), "");
    }

    #[test]
    fn detection_finds_proxies_after_more_than_eighty_yaml_lines() {
        let mut yaml = (0..100)
            .map(|index| format!("metadata_{index}: value"))
            .collect::<Vec<_>>()
            .join("\n");
        yaml.push_str("\nproxies:\n  - type: vless\n    server: late.fixture.invalid\n    port: 443\n    uuid: synthetic\n");
        let input = ImportInput {
            name: Some("late.yaml"),
            bytes: yaml.as_bytes(),
        };
        assert_eq!(
            MihomoImporter.detect(&input).confidence,
            proxy_import_api::DetectionConfidence::Certain
        );
    }

    #[test]
    fn skips_proxy_types_rejected_by_the_installed_mihomo_core() {
        let yaml = "proxies:\n - type: dnstt\n   server: tunnel.invalid\n   port: 443\n   opaque-setting: retained\n";
        let input = ImportInput {
            name: Some("fixture.yaml"),
            bytes: yaml.as_bytes(),
        };
        let document = MihomoImporter
            .import(&input, &ImportOptions::default())
            .unwrap();
        assert!(document.nodes.is_empty());
        assert_eq!(document.report.rejected_entries, 1);
        assert!(
            document.report.skipped[0]
                .reason
                .contains("checked Mihomo Meta v1.19.29 and v1.19.34 cores do not support")
        );
        assert!(!document.report.skipped[0].reason.contains("opaque-setting"));
    }

    #[test]
    fn fixture_nested_options() {
        let n = parse_profile("proxies:\n - name: fixture\n   type: vless\n   server: edge.invalid\n   port: 443\n   uuid: synthetic\n   tls: true\n   network: ws\n   servername: tls.invalid\n   sni: ignored.fixture.invalid\n   ws-opts:\n     path: /fixture\n").unwrap();
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].identity.as_ref().unwrap().expose(), "synthetic");
        assert_eq!(n[0].option("security").unwrap(), "tls");
        assert_eq!(n[0].option("sni").unwrap(), "tls.invalid");
        assert_eq!(n[0].option("type").unwrap(), "ws");
        assert_eq!(n[0].option("path").unwrap(), "/fixture");
    }

    #[test]
    fn ss_credentials() {
        let n = parse_profile("proxies:\n - type: ss\n   server: ss.invalid\n   port: 8388\n   cipher: aes-128-gcm\n   password: synthetic\n").unwrap();
        assert_eq!(n[0].identity.as_ref().unwrap().expose(), "aes-128-gcm");
        assert_eq!(n[0].secret.as_ref().unwrap().expose(), "synthetic");
    }

    #[test]
    fn reports_each_unsupported_and_malformed_entry_without_source_values() {
        let profile = parse_profile_detailed(
            "proxies:\n - type: direct\n   password: must-not-appear\n - type: vless\n   server: edge.invalid\n   port: 70000\n   uuid: private-value\n - type: trojan\n   server: edge.invalid\n   port: 443\n",
        )
        .unwrap();
        assert!(profile.nodes.is_empty());
        assert_eq!(profile.skipped.len(), 3);
        assert_eq!(profile.skipped[0].index, 1);
        assert_eq!(
            profile.skipped[0].reason,
            "Mihomo registers this outbound type, but it is not represented as an independently importable server/port proxy node by this importer"
        );
        assert_eq!(profile.skipped[1].index, 2);
        assert_eq!(profile.skipped[2].index, 3);
        let diagnostics = format!("{:?}", profile.skipped);
        assert!(!diagnostics.contains("must-not-appear"));
        assert!(!diagnostics.contains("private-value"));
    }

    #[test]
    fn tuic_v4_v5_authentication_and_options_are_validated() {
        let v4 = r#"proxies:
  - name: tuic-v4
    type: tuic
    server: tuic.fixture.invalid
    port: 443
    token: synthetic-v4-token
    udp-relay-mode: native
    congestion-controller: bbr
    heartbeat-interval: 10000
    request-timeout: 8000
    disable-sni: false
    reduce-rtt: true
    fast-open: false
    max-udp-relay-packet-size: 1500
    max-open-streams: 20
    bbr-profile: conservative
    ip: 192.0.2.10
    alpn: [h3]
    cwnd: 48
    recv-window-conn: 1048576
    recv-window: 2097152
    max-datagram-frame-size: 1300
    udp-over-stream: true
    udp-over-stream-version: 1
"#;
        let parsed = parse_profile_detailed(v4).unwrap();
        assert_eq!(
            parsed.nodes.len(),
            1,
            "TUIC v4 fixture was skipped: {:?}",
            parsed.skipped
        );
        assert!(
            parsed.skipped.is_empty(),
            "unexpected TUIC v4 skips: {:?}",
            parsed.skipped
        );
        assert_eq!(
            parsed.nodes[0].identity.as_ref().unwrap().expose(),
            "synthetic-v4-token"
        );
        assert_eq!(parsed.nodes[0].option("udp_relay_mode").unwrap(), "native");
        assert_eq!(parsed.nodes[0].option("congestion_control").unwrap(), "bbr");
        assert_eq!(parsed.nodes[0].option("heartbeat").unwrap(), "10000");
        assert_eq!(parsed.nodes[0].option("reduce_rtt").unwrap(), "true");
        assert_eq!(parsed.nodes[0].option("cwnd").unwrap(), 48);
        assert_eq!(
            parsed.nodes[0].option("udp-over-stream-version").unwrap(),
            1
        );
        assert_eq!(
            parsed.nodes[0].option("alpn").unwrap(),
            &serde_json::json!(["h3"])
        );

        let v5 = r#"proxies:
  - name: tuic-v5
    type: tuic
    server: tuic.fixture.invalid
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    password: synthetic-v5-password
    heartbeat-interval: 0
    request-timeout: 0
    max-udp-relay-packet-size: 0
    max-open-streams: 0
    cwnd: 0
    recv-window-conn: 0
    recv-window: 0
    max-datagram-frame-size: 0
    udp-over-stream-version: 0
"#;
        let parsed = parse_profile_detailed(v5).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert_eq!(
            parsed.nodes[0].identity.as_ref().unwrap().expose(),
            "00000000-0000-4000-8000-000000000001"
        );
        assert_eq!(
            parsed.nodes[0].secret.as_ref().unwrap().expose(),
            "synthetic-v5-password"
        );
        assert_eq!(parsed.nodes[0].option("heartbeat").unwrap(), "0");
        assert_eq!(parsed.nodes[0].option("request-timeout").unwrap(), 0);

        for fields in [
            "token: ''",
            "token: legacy\n    uuid: 00000000-0000-4000-8000-000000000001\n    password: secret",
            "uuid: 00000000-0000-4000-8000-000000000001",
            "password: secret",
            "uuid: ''\n    password: secret",
            "udp-relay-mode: invalid",
            "congestion-controller: reno",
            "bbr-profile: turbo",
            "heartbeat-interval: invalid",
            "request-timeout: 1.5",
            "max-udp-relay-packet-size: '1200'",
            "max-open-streams: []",
            "cwnd: 1.5",
            "recv-window: '4096'",
            "max-datagram-frame-size: 1.5",
            "udp-over-stream-version: 3",
            "ip: [invalid]",
            "alpn: h3",
            "skip-cert-verify: 'false'",
            "certificate: synthetic-cert",
            "disable-sni: 'false'",
            "reduce-rtt: 1",
            "fast-open: yes",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-tuic\n    type: tuic\n    server: tuic.fixture.invalid\n    port: 443\n    {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn snell_generation_and_obfuscation_fields_are_validated() {
        let valid = r#"proxies:
  - name: snell-v4
    type: snell
    server: snell.fixture.invalid
    port: 443
    psk: synthetic-psk
    version: 4
    udp: true
    reuse: true
    client-fingerprint: not-active-for-this-obfs
    obfs-opts:
      mode: tls
      host: snell.fixture.invalid
  - name: snell-v6
    type: snell
    server: snell6.fixture.invalid
    port: 443
    psk: synthetic-psk
    version: 6
    mode: unsafe-raw
    client-fingerprint: chrome
    obfs-opts:
      mode: shadow-tls
      host: snell6.fixture.invalid
      password: synthetic-obfs-password
      version: 2
      alpn: [h2, http/1.1]
  - name: snell-restls
    type: snell
    server: restls.fixture.invalid
    port: 443
    psk: synthetic-psk
    client-fingerprint: chrome
    obfs-opts:
      mode: restls
      host: restls.fixture.invalid
      password: synthetic-restls-password
      version-hint: tls13
      restls-script: synthetic-script
  - name: snell-jls
    type: snell
    server: jls.fixture.invalid
    port: 443
    psk: synthetic-psk
    client-fingerprint: chrome
    obfs-opts:
      mode: jls
      host: jls.fixture.invalid
      username: synthetic-user
      password: synthetic-jls-password
  - name: snell-default-version
    type: snell
    server: default.fixture.invalid
    port: 443
    psk: synthetic-psk
    udp: false
    reuse: false
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 5);
        assert!(parsed.skipped.is_empty());
        assert_eq!(parsed.nodes[0].option("version").unwrap(), "4");
        assert_eq!(parsed.nodes[0].option("obfs_mode").unwrap(), "tls");
        assert!(parsed.nodes[0].option("fp").is_none());
        assert_eq!(
            parsed.nodes[0]
                .option("client-fingerprint")
                .and_then(serde_json::Value::as_str),
            Some("not-active-for-this-obfs")
        );
        assert_eq!(parsed.nodes[1].option("fp").unwrap(), "chrome");
        assert_eq!(parsed.nodes[2].option("fp").unwrap(), "chrome");
        assert_eq!(parsed.nodes[3].option("fp").unwrap(), "chrome");
        assert_eq!(parsed.nodes[1].option("snell_mode").unwrap(), "unsafe-raw");
        assert_eq!(parsed.nodes[1].option("obfs_version").unwrap(), "2");
        assert_eq!(
            parsed.nodes[1].option("obfs_alpn").unwrap(),
            &serde_json::json!(["h2", "http/1.1"])
        );
        assert_eq!(
            parsed.nodes[2].option("obfs_version_hint").unwrap(),
            "tls13"
        );
        assert_eq!(
            parsed.nodes[3].option("obfs_username").unwrap(),
            "synthetic-user"
        );
        assert!(parsed.nodes[4].option("version").is_none());

        for fields in [
            "version: 0",
            "version: 7",
            "version: '6'",
            "version: 2\n    udp: true",
            "version: 3\n    reuse: true",
            "version: 5\n    userkey: client-id",
            "version: 6\n    userkey: client-id",
            "version: 5\n    mode: default",
            "udp: true",
            "version: 1\n    udp: true",
            "password: password",
            "obfs-opts: { mode: shadow-tls }",
            "obfs-opts: { mode: shadow-tls, password: secret, version: 2, alpn: [h3] }",
            "obfs-opts: { mode: restls, password: secret, version-hint: tls14 }",
            "obfs-opts: { mode: jls, username: user }",
            "obfs-opts: { mode: http, password: secret }",
            "version: 6\n    mode: unknown",
            "version: 6\n    obfs-opts: { mode: http, host: example.invalid }",
            "obfs-opts: { mode: unknown }",
            "obfs-opts: { mode: tls, host: 123 }",
            "obfs-opts: { mode: tls, alpn: h2 }",
            "obfs-opts: { mode: tls, version: 4 }",
            "obfs-opts: { mode: tls, unknown: true }",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-snell\n    type: snell\n    server: snell.fixture.invalid\n    port: 443\n    psk: synthetic-psk\n    {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }

        let long_psk = "x".repeat(256);
        for psk in ["short", long_psk.as_str()] {
            let yaml = format!(
                "proxies:\n  - name: invalid-snell-v6-psk\n    type: snell\n    server: snell.fixture.invalid\n    port: 443\n    version: 6\n    psk: {psk}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "PSK length {}", psk.len());
            assert_eq!(parsed.skipped.len(), 1, "PSK length {}", psk.len());
        }

        for length in [12, 255] {
            let psk = "x".repeat(length);
            let yaml = format!(
                "proxies:\n  - name: valid-snell-v6-psk\n    type: snell\n    server: snell.fixture.invalid\n    port: 443\n    version: 6\n    psk: {psk}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(parsed.nodes.len(), 1, "PSK length {length}");
            assert!(parsed.skipped.is_empty(), "PSK length {length}");
        }
    }

    #[test]
    fn mieru_port_range_enums_and_traffic_pattern_are_validated() {
        let valid = r#"proxies:
  - name: mieru-range
    type: mieru
    server: mieru.fixture.invalid
    port-range: 2000-2099
    username: synthetic-user
    password: synthetic-password
    transport: UDP
    multiplexing: MULTIPLEXING_HIGH
    handshake-mode: HANDSHAKE_NO_WAIT
    traffic-pattern: AQIDBA==
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(parsed.nodes[0].option("port_range").unwrap(), "2000-2099");
        assert_eq!(parsed.nodes[0].option("transport").unwrap(), "UDP");
        assert_eq!(
            parsed.nodes[0].option("multiplexing").unwrap(),
            "MULTIPLEXING_HIGH"
        );
        assert_eq!(
            parsed.nodes[0].option("handshake_mode").unwrap(),
            "HANDSHAKE_NO_WAIT"
        );

        for fields in [
            "port-range: 0-10",
            "port-range: 2000-0",
            "port-range: 2100-2000",
            "port-range: 2000-65536",
            "port-range: 2000-",
            "port: 443\n    port-range: 2000-2099",
            "transport: tcp",
            "transport: QUIC",
            "multiplexing: HIGH",
            "handshake-mode: NO_WAIT",
            "traffic-pattern: not-base64!",
            "traffic-pattern: 123",
        ] {
            let port = if fields.starts_with("port:") {
                ""
            } else {
                "    port: 443\n"
            };
            let transport = if fields.starts_with("transport:") {
                ""
            } else {
                "    transport: TCP\n"
            };
            let yaml = format!(
                "proxies:\n  - name: invalid-mieru\n    type: mieru\n    server: mieru.fixture.invalid\n{port}    username: synthetic-user\n    password: synthetic-password\n{transport}    {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn ssh_authentication_and_host_key_metadata_are_validated() {
        let valid = r#"proxies:
  - name: ssh-password
    type: ssh
    server: ssh.fixture.invalid
    port: 22
    username: synthetic-user
    password: synthetic-password
    host-key: ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFIXTURE"]
    host-key-algorithms: [ssh-ed25519, rsa-sha2-256]
  - name: ssh-key
    type: ssh
    server: ssh-key.fixture.invalid
    port: 22
    username: synthetic-user
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    private-key-passphrase: synthetic-passphrase
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 2);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].option("host-key-algorithms").unwrap(),
            &serde_json::json!(["ssh-ed25519", "rsa-sha2-256"])
        );
        assert_eq!(
            parsed.nodes[1].option("private-key-passphrase").unwrap(),
            "synthetic-passphrase"
        );

        for fields in [
            "username: user",
            "username: ''\n    password: pass",
            "username: user\n    password: ''",
            "username: user\n    password: 123",
            "username: user\n    private-key: [not, a, string]",
            "username: user\n    private-key-passphrase: passphrase",
            "username: user\n    private-key: key\n    private-key-passphrase: [invalid]",
            "username: user\n    password: pass\n    host-key: invalid",
            "username: user\n    password: pass\n    host-key: [123]",
            "username: user\n    password: pass\n    host-key-algorithms: rsa",
            "username: user\n    password: pass\n    host-key: ['']",
            "username: user\n    password: pass\n    host-key-algorithms: ['']",
            "username: user\n    password: pass\n    host-key-algorithms: [rsa, 123]",
            "username: user\n    password: pass\n    host-key: ['']",
            "username: user\n    password: pass\n    host-key-algorithms: ['']",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-ssh\n    type: ssh\n    server: ssh.fixture.invalid\n    port: 22\n    {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn openvpn_authentication_and_tls_material_combinations_are_validated() {
        let valid = r#"proxies:
  - name: openvpn-password
    type: openvpn
    server: openvpn.fixture.invalid
    port: 1194
    proto: udp
    username: synthetic-user
    password: synthetic-password
    ca: synthetic-ca
    tls-auth: synthetic-tls-auth
    key-direction: "1"
    cipher: AES-128-GCM
    data-ciphers: [AES-256-GCM, AES-128-GCM]
    auth: SHA256
    handshake-timeout: 30
  - name: openvpn-cert
    type: openvpn
    server: openvpn-cert.fixture.invalid
    port: 1194
    cert: synthetic-cert
    key: synthetic-key
    ca: synthetic-ca
    tls-crypt: synthetic-tls-crypt
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 2);
        assert!(parsed.skipped.is_empty());
        assert_eq!(parsed.nodes[0].option("proto").unwrap(), "udp");
        assert_eq!(
            parsed.nodes[0].option("data-ciphers").unwrap(),
            &serde_json::json!(["AES-256-GCM", "AES-128-GCM"])
        );
        assert_eq!(
            parsed.nodes[1].option("tls-crypt").unwrap(),
            "synthetic-tls-crypt"
        );

        for fields in [
            "cert: certificate",
            "key: [invalid]",
            "username: user\n    password: pass\n    cert: certificate\n    key: private-key",
            "proto: tcp4",
            "proto: 17",
            "tls-auth: auth-key\n    tls-crypt: crypt-key",
            "tls-crypt: crypt-key\n    tls-crypt-v2: crypt-v2-key",
            "key-direction: '2'\n    tls-auth: auth-key",
            "key-direction: '1'",
            "handshake-timeout: 0",
            "ping: -1",
            "udp: 'true'",
            "cipher: [AES-128-GCM]",
            "data-ciphers: [AES-128-GCM, 123]",
        ] {
            let has_auth_fields = fields.contains("username:")
                || fields.contains("password:")
                || fields.contains("cert:")
                || fields.contains("key:");
            let authentication = if has_auth_fields {
                ""
            } else {
                "    username: user\n    password: pass\n"
            };
            let yaml = format!(
                "proxies:\n  - name: invalid-openvpn\n    type: openvpn\n    server: openvpn.fixture.invalid\n    port: 1194\n    ca: synthetic-ca\n{authentication}    {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }

        for fields in [
            "",
            "username: user",
            "password: pass",
            "cert: certificate",
            "key: private-key",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-openvpn-auth\n    type: openvpn\n    server: openvpn.fixture.invalid\n    port: 1194\n    ca: synthetic-ca\n    {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn hysteria2_validates_and_preserves_advanced_client_options() {
        let valid = r#"proxies:
  - name: hysteria2
    type: hysteria2
    server: hy2.fixture.invalid
    port: 443
    ports: 443-8443
    hop-interval: "15-30"
    password: synthetic-password
    up: "30 Mbps"
    down: "200 Mbps"
    obfs: gecko
    obfs-password: synthetic-obfs-password
    obfs-min-packet-size: 512
    obfs-max-packet-size: 1200
    sni: hy2.fixture.invalid
    skip-cert-verify: false
    name-cert-verify: verify.fixture.invalid
    fingerprint: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    alpn: [h3]
    ech-opts:
      enable: true
      config: AQIDBA==
      query-server-name: ech.fixture.invalid
    certificate: synthetic-cert
    private-key: synthetic-key
    realm-opts:
      enable: true
      server-url: https://realm.fixture.invalid
      token: synthetic-token
      realm-id: fixture-realm
      stun-servers: [stun.fixture.invalid:3478]
      sni: realm.fixture.invalid
      skip-cert-verify: false
      name-cert-verify: realm.fixture.invalid
      fingerprint: "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
      certificate: synthetic-realm-cert
      private-key: synthetic-realm-key
      alpn: [h2]
    bbr-profile: conservative
    cwnd: 32
    udp-mtu: 1197
    handshake-timeout: 4294967296
    initial-stream-receive-window: 8192
    max-stream-receive-window: 4096
    initial-connection-receive-window: 0
    max-connection-receive-window: 0
"#;
        let valid_parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(valid_parsed.nodes.len(), 1);
        assert!(valid_parsed.skipped.is_empty());
        let disabled_realm = r#"proxies:
  - name: hysteria2-disabled-realm-tls
    type: hysteria2
    server: hy2.fixture.invalid
    port: 443
    password: synthetic-password
    realm-opts:
      enable: false
      fingerprint: chrome
      certificate: only-certificate
"#;
        let disabled_realm_parsed = parse_profile_detailed(disabled_realm).unwrap();
        assert_eq!(disabled_realm_parsed.nodes.len(), 1);
        assert!(disabled_realm_parsed.skipped.is_empty());

        let node = &valid_parsed.nodes[0];
        assert_eq!(node.option("ports").unwrap(), "443-8443");

        let descending_ports = r#"proxies:
  - name: hysteria2-descending-ports
    type: hysteria2
    server: hy2.fixture.invalid
    port: 443
    password: synthetic-password
    ports: 8443-443
"#;
        let descending_parsed = parse_profile_detailed(descending_ports).unwrap();
        assert_eq!(descending_parsed.nodes.len(), 1);
        assert!(descending_parsed.skipped.is_empty());
        assert_eq!(
            descending_parsed.nodes[0].option("ports").unwrap(),
            "8443-443"
        );

        let source_range_syntax = r#"proxies:
  - name: hysteria2-source-range-syntax
    type: hysteria2
    server: hy2.fixture.invalid
    port: 443
    password: synthetic-password
    ports: 443,,8443/9443
"#;
        let source_range_parsed = parse_profile_detailed(source_range_syntax).unwrap();
        assert_eq!(source_range_parsed.nodes.len(), 1);
        assert!(source_range_parsed.skipped.is_empty());
        assert_eq!(node.option("hop-interval").unwrap(), "15-30");
        assert_eq!(node.option("up").unwrap(), "30 Mbps");
        assert_eq!(node.option("down").unwrap(), "200 Mbps");
        assert_eq!(node.option("obfs").unwrap(), "gecko");
        assert_eq!(node.option("obfs-min-packet-size").unwrap(), 512);
        assert_eq!(node.option("obfs-max-packet-size").unwrap(), 1200);
        assert_eq!(node.option("bbr-profile").unwrap(), "conservative");
        assert_eq!(node.option("cwnd").unwrap(), 32);
        assert_eq!(node.option("udp-mtu").unwrap(), 1197);
        assert_eq!(node.option("handshake-timeout").unwrap(), 4294967296_i64);
        assert_eq!(node.option("initial-stream-receive-window").unwrap(), 8192);
        assert_eq!(node.option("max-stream-receive-window").unwrap(), 4096);
        assert_eq!(node.option("initial-connection-receive-window").unwrap(), 0);
        assert_eq!(node.option("max-connection-receive-window").unwrap(), 0);

        let zero_windows = parse_profile_detailed(
            "proxies:\n  - name: zero-windows\n    type: hysteria2\n    server: hy2.fixture.invalid\n    port: 443\n    password: synthetic-password\n    initial-stream-receive-window: 0\n    max-stream-receive-window: 0\n    initial-connection-receive-window: 0\n    max-connection-receive-window: 0\n",
        )
        .unwrap();
        assert_eq!(zero_windows.nodes.len(), 1);
        for key in [
            "initial-stream-receive-window",
            "max-stream-receive-window",
            "initial-connection-receive-window",
            "max-connection-receive-window",
        ] {
            assert_eq!(zero_windows.nodes[0].option(key).unwrap(), 0);
        }

        let max_windows = parse_profile_detailed(
            "proxies:\n  - name: max-windows\n    type: hysteria2\n    server: hy2.fixture.invalid\n    port: 443\n    password: synthetic-password\n    max-stream-receive-window: 18446744073709551615\n    max-connection-receive-window: 18446744073709551615\n",
        )
        .unwrap();
        assert_eq!(max_windows.nodes.len(), 1);
        assert_eq!(
            max_windows.nodes[0]
                .option("max-stream-receive-window")
                .unwrap(),
            u64::MAX
        );
        assert_eq!(
            max_windows.nodes[0]
                .option("max-connection-receive-window")
                .unwrap(),
            u64::MAX
        );

        let realm = node
            .option_entries
            .iter()
            .find(|entry| entry.key == "realm-opts")
            .unwrap();
        assert_eq!(realm.value["server-url"], "https://realm.fixture.invalid");
        assert_eq!(realm.value["stun-servers"][0], "stun.fixture.invalid:3478");

        let too_many_ranges = (1000..1029)
            .map(|port| port.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let too_many_ranges_yaml = format!(
            "proxies:\n  - name: too-many-hy2-ranges\n    type: hysteria2\n    server: hy2.fixture.invalid\n    port: 443\n    password: synthetic-password\n    ports: {too_many_ranges}\n"
        );
        let too_many_ranges_parsed = parse_profile_detailed(&too_many_ranges_yaml).unwrap();
        assert!(too_many_ranges_parsed.nodes.is_empty());
        assert_eq!(too_many_ranges_parsed.skipped.len(), 1);

        // Mihomo only constructs the Realm TLS config when Realm is enabled;
        // inactive TLS certificate fields are therefore inert and need no pair.
        let disabled_realm_tls = r#"proxies:
  - name: disabled-realm-tls
    type: hysteria2
    server: hy2.fixture.invalid
    port: 443
    password: synthetic-password
    realm-opts:
      certificate: synthetic-cert
"#;
        let disabled_realm_parsed = parse_profile_detailed(disabled_realm_tls).unwrap();
        assert_eq!(disabled_realm_parsed.nodes.len(), 1);
        assert!(disabled_realm_parsed.skipped.is_empty());

        for fields in [
            "fingerprint: chrome",
            "fingerprint: 0123",
            "ca: synthetic-ca",
            "ca-str: synthetic-ca",
            "realm-opts: { enable: true, fingerprint: chrome }",
            "ports: 0",
            "ports: 443-0",
            "ports: 65536",
            "hop-interval: 15-30,45-60",
            "ports: 443-",
            "certificate: synthetic-cert",
            "private-key: [invalid]",
            "ech-opts: []",
            "ech-opts: { enable: \"true\" }",
            "ech-opts: { enable: true, config: 'not-base64!' }",
            "ech-opts: { unexpected: true }",
            "up: ''",
            "down: [invalid]",
            "cwnd: 1.5",
            "udp-mtu: \"1200\"",
            "handshake-timeout: 1.5",
            "handshake-timeout: 9223372036854775808",
            "private-key: synthetic-key",
            "realm-opts: []",
            "realm-opts: { enable: \"true\" }",
            "realm-opts: { stun-servers: [123] }",
            "realm-opts: { alpn: h2 }",
            "realm-opts: { enable: true, certificate: synthetic-cert }",
            "realm-opts: { unexpected: true }",
            "obfs: unknown",
            "obfs: gecko",
            "bbr-profile: turbo",
            "up: 30",
            "obfs: salamander\n    obfs-min-packet-size: 512",
            "obfs: gecko\n    obfs-min-packet-size: 1200\n    obfs-max-packet-size: 512",
            "initial-stream-receive-window: invalid",
            "max-connection-receive-window: -1",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-hy2\n    type: hysteria2\n    server: hy2.fixture.invalid\n    port: 443\n    password: synthetic-password\n    {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn hysteria2_hop_interval_matches_upstream_zero_and_range_normalization() {
        for interval in ["0", "0-30", "30-15", "15-30", ""] {
            let yaml = format!(
                "proxies:\n  - name: hy2-hop-interval\n    type: hysteria2\n    server: hy2.fixture.invalid\n    port: 443\n    password: synthetic-password\n    hop-interval: '{interval}'\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(parsed.nodes.len(), 1, "{interval}");
            assert!(
                parsed.skipped.is_empty(),
                "{interval}: {:?}",
                parsed.skipped
            );
        }
    }

    #[test]
    fn hysteria_v1_validates_and_preserves_protocol_and_quic_options() {
        let valid = r#"proxies:
  - name: hysteria-v1
    type: hysteria
    server: hy1.fixture.invalid
    port: 443
    ports: 1000,3000-2000,4000
    auth-str: synthetic-auth
    obfs: synthetic-obfs
    protocol: wechat-video
    up: "30 Mbps"
    down: "200 Mbps"
    up-speed: 30
    down-speed: 200
    sni: hy1.fixture.invalid
    skip-cert-verify: false
    name-cert-verify: verify.fixture.invalid
    fingerprint: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    alpn: [h3]
    ech-opts:
      enable: true
      config: AQIDBA==
      query-server-name: ech.fixture.invalid
    certificate: synthetic-cert
    private-key: synthetic-key
    recv-window-conn: 4294967296
    recv-window: 52428800
    disable-mtu-discovery: true
    fast-open: true
    hop-interval: 17
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        let node = &parsed.nodes[0];
        assert_eq!(node.option("ports").unwrap(), "1000,3000-2000,4000");
        assert_eq!(node.secret.as_ref().unwrap().expose(), "synthetic-auth");
        assert_eq!(node.option("protocol").unwrap(), "wechat-video");
        assert_eq!(node.option("up_mbps").unwrap(), "30 Mbps");
        assert_eq!(node.option("down_mbps").unwrap(), "200 Mbps");
        assert_eq!(node.option("up-speed").unwrap(), 30);
        assert_eq!(node.option("down-speed").unwrap(), 200);
        assert_eq!(node.option("fast_open").unwrap(), "true");
        assert_eq!(node.option("hop_interval").unwrap(), "17");
        assert_eq!(node.option("recv_window_conn").unwrap(), "4294967296");
        assert_eq!(node.option("recv_window").unwrap(), "52428800");
        assert_eq!(node.option("disable_mtu_discovery").unwrap(), "true");
        assert_eq!(
            node.option("name-cert-verify").unwrap(),
            "verify.fixture.invalid"
        );
        assert_eq!(
            node.option("fingerprint").unwrap(),
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );

        for fields in [
            "ports: 443,,8443",
            "ports: 0",
            "ports: 65536",
            "ports: 3000-2000-1000",
            "ports: 3000/4000",
            "ports: 1000, 2000",
            "ports: 443-",
            "protocol: tcp",
            "protocol: 1",
            "ports: [1000, 2000]",
            "fast-open: \"true\"",
            "fast-open: 1",
            "disable-mtu-discovery: \"true\"",
            "disable-mtu-discovery: 1",
            "hop-interval: -1",
            "recv-window-conn: -1",
            "recv-window: invalid",
            "ca: [invalid]",
            "certificate: synthetic-cert",
            "private-key: synthetic-key",
            "ca: /tmp/fixture-ca.pem",
            "ca-str: synthetic-ca",
            "ech-opts: []",
            "ech-opts: { enable: \"true\" }",
            "ech-opts: { enable: true, config: 'not-base64!' }",
            "ech-opts: { unexpected: true }",
            "private-key: synthetic-key",
            "hop-interval: -1",
            "hop-interval: 9223372037",
            "up: ''",
            "recv-window: -1",
            "recv-window: 9223372036854775808",
            "auth-str: 123",
            "up: invalid",
            "down: '0 Mbps'",
            "up: '30.5 Mbps'",
            "up: '30 mbps'",
            "up-speed: -1",
            "down-speed: '200'",
            "up-speed: 73786976294839",
        ] {
            let up = if fields.starts_with("up:") {
                ""
            } else {
                "    up: '10 Mbps'\n"
            };
            let down = if fields.starts_with("down:") {
                ""
            } else {
                "    down: '20 Mbps'\n"
            };
            let yaml = format!(
                "proxies:\n  - name: invalid-hy1\n    type: hysteria\n    server: hy1.fixture.invalid\n    port: 443\n{up}{down}    {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }

        let conflicting_auth = r#"proxies:
  - name: conflicting-auth
    type: hysteria
    server: hy1.fixture.invalid
    port: 443
    auth: YXV0aA==
    auth-str: plaintext
    up: "10 Mbps"
    down: "20 Mbps"
"#;
        let parsed = parse_profile_detailed(conflicting_auth).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].secret.as_ref().unwrap().expose(),
            "YXV0aA=="
        );
        assert_eq!(parsed.nodes[0].option("auth_str").unwrap(), "plaintext");
    }

    #[test]
    fn rejects_zero_port_and_missing_credentials() {
        let profile = parse_profile_detailed(
            "proxies:\n - type: vless\n   server: edge.invalid\n   port: 0\n   uuid: synthetic\n - type: hysteria2\n   server: edge.invalid\n   port: 443\n",
        )
        .unwrap();
        assert!(profile.nodes.is_empty());
        assert_eq!(profile.skipped.len(), 2);
    }

    #[test]
    fn supports_mihomo_yaml_merge_keys_for_proxy_defaults() {
        let yaml = "proxies:\n  - <<: &defaults\n      type: vless\n      server: merge.fixture.invalid\n      port: 443\n      uuid: synthetic-id\n    name: merged fixture\n";
        let parsed = parse_profile(yaml).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].server, "merge.fixture.invalid");
        assert_eq!(parsed[0].name.as_deref(), Some("merged fixture"));
    }

    #[test]
    fn honors_mihomo_merge_sequence_precedence_and_explicit_overrides() {
        let yaml = "first: &first\n  type: vless\n  server: first.fixture.invalid\n  port: 443\n  uuid: first-id\nsecond: &second\n  type: vmess\n  server: second.fixture.invalid\n  port: 8443\n  uuid: second-id\nproxies:\n  - <<: [*first, *second]\n    name: explicit override\n    server: explicit.fixture.invalid\n";
        let parsed = parse_profile(yaml).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].protocol, Protocol::Vless);
        assert_eq!(parsed[0].server, "explicit.fixture.invalid");
        assert_eq!(parsed[0].port, 443);
        assert_eq!(parsed[0].identity.as_ref().unwrap().expose(), "first-id");
    }

    #[test]
    fn rejects_yaml_documents_over_input_limit_before_parsing() {
        let input = "#".to_owned() + &"x".repeat(MAX_YAML_INPUT_BYTES);
        assert_eq!(
            parse_profile_detailed(&input).unwrap_err(),
            ProfileError::ResourceLimitExceeded
        );
    }

    #[test]
    fn rejects_yaml_profiles_with_too_many_proxy_entries() {
        let mut input = String::from("proxies:\n");
        for _ in 0..=MAX_PROXY_ENTRIES {
            input.push_str("  - type: unsupported\n");
        }
        assert_eq!(
            parse_profile_detailed(&input).unwrap_err(),
            ProfileError::ResourceLimitExceeded
        );
    }

    #[test]
    fn rejects_yaml_documents_over_expansion_budget() {
        let values = vec!["0"; MAX_EXPANDED_YAML_NODES + 1].join(",");
        let input = format!("metadata: [{values}]\nproxies: []\n");
        assert_eq!(
            parse_profile_detailed(&input).unwrap_err(),
            ProfileError::ResourceLimitExceeded
        );
    }

    #[test]
    fn rejects_yaml_documents_over_nesting_limit() {
        let mut input = String::from("proxies: []\nmetadata:\n");
        for depth in 0..=MAX_YAML_DEPTH {
            input.push_str(&" ".repeat((depth + 1) * 2));
            input.push_str("nested:\n");
        }
        input.push_str(&" ".repeat((MAX_YAML_DEPTH + 2) * 2));
        input.push_str("value: 1\n");
        assert_eq!(
            parse_profile_detailed(&input).unwrap_err(),
            ProfileError::ResourceLimitExceeded
        );
    }

    #[test]
    fn imports_name_to_proxy_mapping_and_preserves_explicit_names() {
        let yaml = "proxies:\n  mapped-name:\n    type: vless\n    server: map.fixture.invalid\n    port: 443\n    uuid: synthetic\n  explicit-name:\n    name: source-name\n    type: trojan\n    server: map2.fixture.invalid\n    port: 443\n    password: synthetic\n";
        let parsed = parse_profile(yaml).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].name.as_deref(), Some("mapped-name"));
        assert_eq!(parsed[1].name.as_deref(), Some("source-name"));
    }

    #[test]
    fn wireguard_full_peer_syntax_is_validated_and_preserved() {
        let valid = r#"proxies:
  - name: wg-multi
    type: wireguard
    ip: 10.0.0.2/32
    ipv6: fd00::2/128
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    pre-shared-key: 'invalid-base64!'
    reserved: [1, 2, 3]
    peers:
      - server: peer-one.fixture.invalid
        port: 51820
        public-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
        allowed-ips: [0.0.0.0/1, 128.0.0.0/1]
        pre-shared-key: AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=
        reserved: [1, 2, 3]
      - server: peer-two.fixture.invalid
        port: 51821
        public-key: AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
        allowed-ips: [2000::/3]
        reserved: AQID
    udp: 1
    remote-dns-resolve: 1
    dns: [1.1.1.1]
    mtu: 1408
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(parsed.nodes[0].server, "peer-one.fixture.invalid");
        assert_eq!(parsed.nodes[0].port, 51820);
        assert_eq!(
            parsed.nodes[0].identity.as_ref().unwrap().expose(),
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
        );
        let peers = parsed.nodes[0]
            .option_entries
            .iter()
            .find(|entry| entry.key == "peers")
            .map(|entry| &entry.value)
            .unwrap();
        assert_eq!(peers.as_array().unwrap().len(), 2);
        assert!(parsed.nodes[0].option("pre_shared_key").is_none());
        let expected_reserved = serde_json::json!([1, 2, 3]);
        assert_eq!(
            parsed.nodes[0].option("reserved"),
            Some(&expected_reserved)
        );

        let weak_reserved = valid.replace(
            "reserved: [1, 2, 3]",
            "reserved: [\"1\", 2.0, 3]",
        );
        let parsed = parse_profile_detailed(&weak_reserved).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        for empty_reserved in [
            valid.replace("reserved: [1, 2, 3]", "reserved: []"),
            valid.replace("reserved: [1, 2, 3]", "reserved: ''"),
        ] {
            let parsed = parse_profile_detailed(&empty_reserved).unwrap();
            assert_eq!(parsed.nodes.len(), 1);
            assert!(parsed.skipped.is_empty());
        }

        for peer_fields in [
            "port: 0",
            "port: 65536",
            "public-key: ''",
            "public-key: 'invalid-base64!'",
            "server: bad/host",
            "pre-shared-key: 'invalid-base64!'",
            "allowed-ips: []",
            "allowed-ips: '0.0.0.0/1,128.0.0.0/1'",
            "allowed-ips: '0.0.0.0/0,not-a-prefix'",
            "allowed-ips: '10.0.0.1'",
            "reserved: [1, 2]",
            "reserved: [1, 2, 256]",
            "reserved: '1,2'",
            "reserved: '1,2,3'",
            "reserved: '1,2,256'",
            "unexpected: true",
        ] {
            let port = if peer_fields.starts_with("port:") {
                ""
            } else {
                "        port: 51820\n"
            };
            let public_key = if peer_fields.starts_with("public-key:") {
                ""
            } else {
                "        public-key: AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=\n"
            };
            let allowed_ips = if peer_fields.starts_with("allowed-ips:") {
                ""
            } else {
                "        allowed-ips: [0.0.0.0/0]\n"
            };
            let server = if peer_fields.starts_with("server:") {
                ""
            } else {
                "        server: peer.fixture.invalid\n"
            };
            let yaml = format!(
                "proxies:\n  - name: invalid-wg\n    type: wireguard\n    ip: 10.0.0.2/32\n    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n    peers:\n      -\n{server}{port}{public_key}{allowed_ips}        {peer_fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{peer_fields}");
            assert_eq!(parsed.skipped.len(), 1, "{peer_fields}");
        }

        let invalid_top_level_reserved = valid.replacen(
            "    reserved: [1, 2, 3]",
            "    reserved: [1, 2]",
            1,
        );
        let parsed = parse_profile_detailed(&invalid_top_level_reserved).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);

        let duplicate = r#"proxies:
  - name: duplicate-wg-routes
    type: wireguard
    ip: 10.0.0.2/32
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    peers:
      - server: peer-one.fixture.invalid
        port: 51820
        public-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
        allowed-ips: [0.0.0.0/0]
      - server: peer-two.fixture.invalid
        port: 51821
        public-key: AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
        allowed-ips: [0.0.0.0/0]
"#;
        let parsed = parse_profile_detailed(duplicate).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);
    }

    #[test]
    fn imports_mieru_trusttunnel_and_masque_without_losing_native_fields() {
        let yaml = r#"proxies:
  - name: mieru-range
    type: mieru
    server: mieru.fixture.invalid
    port-range: 2090-2099
    transport: UDP
    username: synthetic-user
    password: synthetic-password
    multiplexing: MULTIPLEXING_HIGH
    handshake-mode: HANDSHAKE_NO_WAIT
    traffic-pattern: ""
  - name: trusttunnel
    type: trusttunnel
    server: trust.fixture.invalid
    port: 443
    username: synthetic-user
    password: synthetic-password
    sni: trust.fixture.invalid
    quic: true
    alpn: [h3]
  - name: masque
    type: masque
    server: masque.fixture.invalid
    port: 443
    private-key: c3ludGhldGljLXByaXZhdGU=
    public-key: c3ludGhldGljLXB1YmxpYw==
    ip: 10.0.0.2/32
    ipv6: fd00::2/128
    mtu: 1280
    udp: true
"#;
        let nodes = parse_profile(yaml).unwrap();
        assert_eq!(nodes.len(), 3);
        assert_eq!(nodes[0].protocol, Protocol::Mieru);
        assert_eq!(nodes[0].port, 2090);
        assert_eq!(
            nodes[0].options.get("port_range").map(String::as_str),
            Some("2090-2099")
        );
        assert_eq!(
            nodes[0].options.get("transport").map(String::as_str),
            Some("UDP")
        );
        assert_eq!(nodes[1].protocol, Protocol::TrustTunnel);
        assert_eq!(
            nodes[1].option("quic").and_then(serde_json::Value::as_bool),
            Some(true)
        );
        assert_eq!(nodes[2].protocol, Protocol::Masque);
        assert_eq!(
            nodes[2].options.get("ip").map(String::as_str),
            Some("10.0.0.2/32")
        );
    }

    #[test]
    fn rejects_invalid_or_conflicting_mieru_port_ranges() {
        for fields in [
            "port: 2090\n    port-range: 2090-2099",
            "port-range: 2099-2090",
            "port-range: 0-10",
            "port-range: 2090",
        ] {
            let yaml = format!(
                "proxies:\n  - type: mieru\n    server: mieru.fixture.invalid\n    username: user\n    password: pass\n    {fields}\n"
            );
            assert!(parse_profile(&yaml).unwrap().is_empty(), "{fields}");
        }
    }

    #[test]
    fn hysteria_v1_auth_matches_standard_base64_decoder() {
        for (auth_field, expected) in [
            ("auth: YXV0aA==\n", "YXV0aA=="),
            ("auth: |\n      YXV0aA==\n", "YXV0aA==\n"),
        ] {
            let yaml = format!(
                "proxies:\n  - name: hysteria-auth\n    type: hysteria\n    server: hy1.fixture.invalid\n    port: 443\n    {auth_field}    up: '10 Mbps'\n    down: '20 Mbps'\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(parsed.nodes.len(), 1, "{auth_field}");
            assert_eq!(parsed.nodes[0].secret.as_ref().unwrap().expose(), expected);
        }

        let empty_auth = r#"proxies:
  - name: hysteria-empty-auth
    type: hysteria
    server: hy1.fixture.invalid
    port: 443
    auth: ''
    auth-str: plaintext
    up: "10 Mbps"
    down: "20 Mbps"
"#;
        let parsed = parse_profile_detailed(empty_auth).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert_eq!(
            parsed.nodes[0].secret.as_ref().unwrap().expose(),
            "plaintext"
        );

        let invalid = "proxies:\n  - name: invalid-auth\n    type: hysteria\n    server: hy1.fixture.invalid\n    port: 443\n    auth: not-base64!\n    up: '10 Mbps'\n    down: '20 Mbps'\n";
        let parsed = parse_profile_detailed(invalid).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);
    }

    #[test]
    fn hysteria_v1_zero_hop_interval_uses_upstream_default() {
        let yaml = r#"proxies:
  - name: hysteria-default-hop
    type: hysteria
    server: hy1.fixture.invalid
    port: 443
    up: "10 Mbps"
    down: "20 Mbps"
    hop-interval: 0
"#;
        let parsed = parse_profile_detailed(yaml).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert_eq!(parsed.nodes[0].option("hop_interval").unwrap(), "0");
    }

    #[test]
    fn hysteria_v1_optional_null_fields_follow_zero_defaults() {
        let yaml = r#"proxies:
  - name: hysteria-null-defaults
    type: hysteria
    server: hy1.fixture.invalid
    port: 443
    ports: null
    protocol: null
    obfs-protocol: null
    auth: null
    auth-str: null
    obfs: null
    up: "10 Mbps"
    down: "20 Mbps"
    up-speed: null
    down-speed: null
    sni: null
    name-cert-verify: null
    fingerprint: null
    certificate: null
    private-key: null
    tls: true
    skip-cert-verify: 1
    alpn: null
    disable-mtu-discovery: null
    fast-open: null
    hop-interval: null
    recv-window-conn: null
    recv-window: null
"#;
        let parsed = parse_profile_detailed(yaml).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert!(parsed.nodes[0].option("ports").is_none());
        assert!(parsed.nodes[0].option("hop_interval").is_none());
        assert!(parsed.nodes[0].option("recv_window").is_none());
        assert!(parsed.nodes[0].option("security").is_none());
        assert_eq!(parsed.nodes[0].option("insecure"), Some("true"));
        assert_eq!(
            parsed.nodes[0]
                .option_entries
                .iter()
                .find(|entry| entry.key == "tls")
                .map(|entry| &entry.value),
            Some(&serde_json::Value::Bool(true))
        );

        let empty_ports = yaml.replace("ports: null", "ports: \"\"");
        let parsed = parse_profile_detailed(&empty_ports).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
    }

    #[test]
    fn hysteria_v1_requires_both_effective_speed_strings() {
        for fields in ["up: '10 Mbps'", "down: '20 Mbps'"] {
            let yaml = format!(
                "proxies:\n  - name: missing-hysteria-speed\n    type: hysteria\n    server: hy1.fixture.invalid\n    port: 443\n    {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn hysteria_v1_obfs_protocol_overrides_protocol_and_is_preserved() {
        let valid = r#"proxies:
  - name: hysteria-stash-alias
    type: hysteria
    server: hy1.fixture.invalid
    port: 443
    protocol: udp
    obfs-protocol: wechat-video
    up: "10 Mbps"
    down: "20 Mbps"
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert_eq!(parsed.nodes[0].option("protocol").unwrap(), "wechat-video");
        assert_eq!(
            parsed.nodes[0].option("obfs_protocol").unwrap(),
            "wechat-video"
        );

        let overridden_invalid = valid.replace("protocol: udp", "protocol: tcp");
        let parsed = parse_profile_detailed(&overridden_invalid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let invalid = valid.replace("obfs-protocol: wechat-video", "obfs-protocol: tcp");
        let parsed = parse_profile_detailed(&invalid).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);
    }

    #[test]
    fn mihomo_vless_encryption_matches_tagged_client_parser() {
        for encryption in [
            "none",
            "mlkem768x25519plus.native.1rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "mlkem768x25519plus.xorpub.0rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.100-35-35",
        ] {
            let yaml = format!(
                "proxies:\n  - name: vless-encryption\n    type: vless\n    server: vless.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    encryption: '{encryption}'\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(parsed.nodes.len(), 1, "{encryption}");
            assert!(parsed.skipped.is_empty(), "{encryption}");
        }

        for encryption in [
            "aes-128-gcm",
            "mlkem768x25519plus.bad.1rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "mlkem768x25519plus.native.bad.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "mlkem768x25519plus.native.1rtt.100-35-35",
            "mlkem768x25519plus.native.1rtt.AQID",
            "mlkem768x25519plus.native.1rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.100-34-35",
            "mlkem768x25519plus.native.1rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.50-35-35",
            "mlkem768x25519plus.native.1rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.100-65554-65554",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-vless-encryption\n    type: vless\n    server: vless.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    encryption: '{encryption}'\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{encryption}");
            assert_eq!(parsed.skipped.len(), 1, "{encryption}");
        }
    }

    #[test]
    fn mihomo_reality_mlkem_and_ech_options_are_typed_and_preserved() {
        let valid = r#"proxies:
  - name: reality-mlkem
    type: vless
    server: reality.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    reality-opts:
      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
      short-id: a1b2
      support-x25519mlkem768: true
    ech-opts:
      enable: true
      config: AQIDBA==
      query-server-name: ech.fixture.invalid
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].option("support-x25519mlkem768").unwrap(),
            true
        );
        let ech = parsed.nodes[0]
            .option_entries
            .iter()
            .find(|entry| entry.key == "ech-opts")
            .map(|entry| &entry.value);
        assert!(ech.is_some());

        let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let newline_key = format!("{}\\r\\n{}", &key[..20], &key[20..]);
        let newline_yaml = valid.replace(
            "public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            &format!("public-key: \"{newline_key}\""),
        );
        let parsed = parse_profile_detailed(&newline_yaml).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        for fields in [
            "public-key: 'invalid-base64!'",
            "public-key: AQID",
            "support-x25519mlkem768: yes",
            "servername: reality-name.fixture.invalid",
            "short-id: xyz",
            "short-id: 123",
            "short-id: 0123456789abcdef0",
            "unknown: true",
        ] {
            let public_key = if fields.starts_with("public-key:") {
                ""
            } else {
                "      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
            };
            let yaml = format!(
                "proxies:\n  - name: invalid-reality\n    type: vless\n    server: reality.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    reality-opts:\n{public_key}      {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }

        for support in ["0", "1", "-1"] {
            let yaml = format!(
                "proxies:\n  - name: reality-weak-bool\n    type: vless\n    server: reality.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    tls: true\n    reality-opts:\n      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n      support-x25519mlkem768: {support}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(parsed.nodes.len(), 1, "{support}");
            assert!(parsed.skipped.is_empty(), "{support}");
            assert_eq!(
                parsed.nodes[0].option("support-x25519mlkem768"),
                Some(&serde_json::json!(support.parse::<i64>().unwrap()))
            );
        }

        for fields in ["enable: yes", "query-server-name: 123", "unexpected: true"] {
            let yaml = format!(
                "proxies:\n  - name: invalid-ech\n    type: vless\n    server: ech.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    ech-opts:\n      {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn mihomo_common_tls_and_udp_booleans_follow_weak_decoder() {
        let enabled = r#"proxies:
  - name: weak-boolean-enabled
    type: vless
    server: vless.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: 1
    skip-cert-verify: 1
    udp: 1
"#;
        let parsed = parse_profile_detailed(enabled).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(parsed.nodes[0].option("security"), Some("tls"));
        assert_eq!(parsed.nodes[0].option("insecure"), Some("true"));
        let expected_udp = serde_json::Value::from(1);
        assert_eq!(
            parsed.nodes[0]
                .option_entries
                .iter()
                .find(|entry| entry.key == "udp")
                .map(|entry| &entry.value),
            Some(&expected_udp)
        );

        let disabled = enabled
            .replace("tls: 1", "tls: 0")
            .replace("skip-cert-verify: 1", "skip-cert-verify: 0")
            .replace("udp: 1", "udp: 0");
        let parsed = parse_profile_detailed(&disabled).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert!(parsed.nodes[0].option("security").is_none());
        assert_eq!(parsed.nodes[0].option("insecure"), Some("false"));
        let expected_udp = serde_json::Value::from(0);
        assert_eq!(
            parsed.nodes[0]
                .option_entries
                .iter()
                .find(|entry| entry.key == "udp")
                .map(|entry| &entry.value),
            Some(&expected_udp)
        );

        for field in ["tls: yes", "skip-cert-verify: yes", "udp: yes"] {
            let yaml = enabled.replace("tls: 1\n    skip-cert-verify: 1\n    udp: 1", field);
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{field}");
            assert_eq!(parsed.skipped.len(), 1, "{field}");
        }
    }

    #[test]
    fn mihomo_alpn_requires_a_string_sequence() {
        for alpn in ["h2", "123", "true", "{ name: h2 }"] {
            let yaml = format!(
                "proxies:\n  - name: scalar-alpn\n    type: vless\n    server: vless.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    alpn: {alpn}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{alpn}");
            assert_eq!(parsed.skipped.len(), 1, "{alpn}");
        }

        for alpn in ["[h2, http/1.1]", "[]", "null"] {
            let yaml = format!(
                "proxies:\n  - name: sequence-alpn\n    type: vless\n    server: vless.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    alpn: {alpn}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(parsed.nodes.len(), 1, "{alpn}");
            assert!(parsed.skipped.is_empty(), "{alpn}");
        }
    }

    #[test]
    fn hysteria_v1_preserves_explicit_empty_alpn_list() {
        let yaml = r#"proxies:
  - name: hysteria-empty-alpn
    type: hysteria
    server: hy1.fixture.invalid
    port: 443
    up: "10 Mbps"
    down: "20 Mbps"
    alpn: []
"#;
        let parsed = parse_profile_detailed(yaml).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        let alpn = parsed.nodes[0]
            .option_entries
            .iter()
            .find(|entry| entry.key == "alpn")
            .map(|entry| &entry.value);
        assert!(alpn.is_some_and(|value| value.as_array().is_some_and(|values| values.is_empty())));
    }

    #[test]
    fn mihomo_ech_only_parses_enabled_config_and_query_name() {
        let disabled = r#"proxies:
  - name: ech-disabled
    type: vless
    server: ech.fixture.invalid
    port: 443
    uuid: synthetic-id
    ech-opts:
      enable: false
      config: 'not-base64!'
"#;
        let parsed = parse_profile_detailed(disabled).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert!(
            parsed.nodes[0]
                .option_entries
                .iter()
                .any(|entry| entry.key == "ech-opts")
        );

        let no_tls = r#"proxies:
  - name: ech-without-tls
    type: vless
    server: ech.fixture.invalid
    port: 443
    uuid: synthetic-id
    ech-opts:
      enable: true
      config: Y29uZmln
"#;
        let parsed = parse_profile_detailed(no_tls).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        for ech_fields in [
            "enable: true\n      config: 'not-base64!'",
            "enable: true\n      query-server-name: 'bad host'",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-enabled-ech\n    type: vless\n    server: ech.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    ech-opts:\n      {ech_fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{ech_fields}");
            assert_eq!(parsed.skipped.len(), 1, "{ech_fields}");
        }
    }

    #[test]
    fn mihomo_empty_reality_options_are_preserved_without_enabling_reality() {
        for reality in [
            "{}",
            "{ short-id: a1b2 }",
            "{ short-id: zz }",
            "{ public-key: '' }",
        ] {
            let yaml = format!(
                "proxies:\n  - name: inert-reality\n    type: vless\n    server: reality.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    tls: true\n    reality-opts: {reality}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(parsed.nodes.len(), 1, "{reality}");
            let node = &parsed.nodes[0];
            assert_eq!(
                node.option("security").and_then(serde_json::Value::as_str),
                Some("tls"),
                "{reality}"
            );
            assert!(node.option("pbk").is_none(), "{reality}");
            assert!(
                node.option_entries
                    .iter()
                    .any(|entry| { entry.key == "reality_opts" && entry.value.is_object() }),
                "{reality}"
            );
        }
    }

    #[test]
    fn mihomo_reality_requires_supported_tls_security_mode() {
        for (kind, fields) in [
            (
                "vless",
                "uuid: synthetic-id\n    reality-opts: { public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA }\n",
            ),
            (
                "vless",
                "uuid: synthetic-id\n    tls: true\n    reality-opts: { public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA }\n    shadow-tls-opts: { version: 2, password: synthetic-password }\n",
            ),
            (
                "vmess",
                "uuid: synthetic-id\n    cipher: auto\n    tls: true\n    reality-opts: { public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA }\n    restls-opts: { password: synthetic-password }\n",
            ),
            (
                "trojan",
                "password: synthetic-password\n    reality-opts: { public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA }\n    jls-opts: { username: synthetic-user, password: synthetic-password }\n",
            ),
            (
                "ss",
                "cipher: aes-128-gcm\n    password: synthetic-password\n    reality-opts: { public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA }\n",
            ),
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-reality-mode\n    type: {kind}\n    server: reality.fixture.invalid\n    port: 443\n    {fields}"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{kind}: {fields}");
            assert_eq!(parsed.skipped.len(), 1, "{kind}: {fields}");
        }
    }

    #[test]
    fn vless_xhttp_options_are_versioned_typed_and_preserved() {
        let valid = r#"proxies:
  - name: vless-xhttp
    type: vless
    server: xhttp.fixture.invalid
    port: 443
    uuid: synthetic-id
    network: xhttp
    xhttp-opts:
      host: xhttp.fixture.invalid
      path: /proxy
      mode: stream-up
      max-receive-buffer-per-stream: 1048576
      headers:
        X-Forwarded-For: 192.0.2.10
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        let node = &parsed.nodes[0];
        assert_eq!(node.option("type").unwrap(), "xhttp");
        assert_eq!(node.option("mode").unwrap(), "stream-up");
        assert_eq!(
            node.option("max-receive-buffer-per-stream").unwrap(),
            1048576
        );
        assert_eq!(
            node.option("headers").unwrap()["X-Forwarded-For"],
            "192.0.2.10"
        );

        for fields in [
            "mode: unknown",
            "max-receive-buffer-per-stream: -1",
            "max-receive-buffer-per-stream: 2147483648",
            "headers: [invalid]",
            "headers: { X-Test: 123 }",
            "unexpected: true",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-xhttp\n    type: vless\n    server: xhttp.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    network: xhttp\n    xhttp-opts:\n      {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }

        let vmess = r#"proxies:
  - name: invalid-vmess-xhttp
    type: vmess
    server: xhttp.fixture.invalid
    port: 443
    uuid: synthetic-id
    network: xhttp
    xhttp-opts:
      mode: stream-one
"#;
        let parsed = parse_profile_detailed(vmess).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);

        let vmess_without_options = "proxies:\n  - name: invalid-vmess-xhttp-network\n    type: vmess\n    server: xhttp.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    network: xhttp\n";
        let parsed = parse_profile_detailed(vmess_without_options).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);
    }

    #[test]
    fn mihomo_shadowsocks_core_matches_pinned_method_registry() {
        let ciphers = [
            "none",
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
        ];
        for cipher in ciphers {
            let yaml = format!(
                "proxies:\n  - name: ss-{cipher}\n    type: ss\n    server: ss.fixture.invalid\n    port: 8388\n    cipher: {cipher}\n    password: 'synthetic secret'\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(parsed.nodes.len(), 1, "{cipher}");
            assert!(parsed.skipped.is_empty(), "{cipher}");
        }

        for password in [None, Some(""), Some("   ")] {
            let password_field = password.map_or(String::new(), |password| {
                format!("    password: '{password}'\n")
            });
            let yaml = format!(
                "proxies:\n  - name: ss-none\n    type: ss\n    server: ss.fixture.invalid\n    port: 8388\n    cipher: none\n{password_field}"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(parsed.nodes.len(), 1, "{password:?}");
            assert!(parsed.skipped.is_empty(), "{password:?}");
        }

        for version in ["0", "1", "2", "2.0", "'0x2'"] {
            let yaml = format!(
                "proxies:\n  - name: ss-uot-version\n    type: ss\n    server: ss.fixture.invalid\n    port: 8388\n    cipher: aes-128-gcm\n    password: synthetic\n    udp-over-tcp-version: {version}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(parsed.nodes.len(), 1, "{version}");
            assert!(parsed.skipped.is_empty(), "{version}");
        }

        for version in ["-1", "3", "invalid", "[]"] {
            let yaml = format!(
                "proxies:\n  - name: ss-invalid-uot-version\n    type: ss\n    server: ss.fixture.invalid\n    port: 8388\n    cipher: aes-128-gcm\n    password: synthetic\n    udp-over-tcp-version: {version}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{version}");
            assert_eq!(parsed.skipped.len(), 1, "{version}");
        }

        for cipher in [
            "AES-128-GCM",
            "aes-128-gcm ",
            "unknown-cipher",
            "2022-blake3-aes-192-gcm",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-ss\n    type: ss\n    server: ss.fixture.invalid\n    port: 8388\n    cipher: '{cipher}'\n    password: synthetic\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{cipher}");
            assert_eq!(parsed.skipped.len(), 1, "{cipher}");
        }

        for field in [
            "udp: not-a-bool",
            "udp-over-tcp: not-a-bool",
            "udp-over-tcp-version: [1]",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-ss-option\n    type: ss\n    server: ss.fixture.invalid\n    port: 8388\n    cipher: aes-128-gcm\n    password: synthetic\n    {field}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{field}");
            assert_eq!(parsed.skipped.len(), 1, "{field}");
        }

        let whitespace_password = "proxies:\n  - name: ss-whitespace-password\n    type: ss\n    server: ss.fixture.invalid\n    port: 8388\n    cipher: aes-128-gcm\n    password: '   '\n";
        let parsed = parse_profile_detailed(whitespace_password).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
    }

    #[test]
    fn mihomo_socks_http_outbounds_follow_constructor_auth_tls_and_udp_semantics() {
        let socks = r#"proxies:
  - name: socks-auth
    type: socks5
    server: socks.fixture.invalid
    port: 1080
    username: synthetic-user
    password: ""
    tls: 1
    udp: -1
    skip-cert-verify: -1
    fingerprint: "0000000000000000000000000000000000000000000000000000000000000000"
    name-cert-verify: socks-cert.fixture.invalid
"#;
        let parsed = parse_profile_detailed(socks).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        let node = &parsed.nodes[0];
        assert_eq!(
            node.identity.as_ref().map(SecretString::expose),
            Some("synthetic-user")
        );
        assert_eq!(node.secret.as_ref().map(SecretString::expose), Some(""));
        assert_eq!(node.option("security"), Some(&serde_json::json!("tls")));
        assert_eq!(node.option("udp"), Some(&serde_json::json!(true)));
        assert_eq!(node.option("insecure"), Some(&serde_json::json!("true")));
        let debug = format!("{node:?}");
        assert!(!debug.contains("synthetic-user"));

        let http = r#"proxies:
  - name: http-auth
    type: http
    server: http.fixture.invalid
    port: 443
    username: synthetic-http-user
    password: synthetic-http-password
    tls: true
    sni: sni.fixture.invalid
    headers:
      X-Test: synthetic-header
      Host: override.fixture.invalid
"#;
        let parsed = parse_profile_detailed(http).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        let node = &parsed.nodes[0];
        assert_eq!(
            node.identity.as_ref().map(SecretString::expose),
            Some("synthetic-http-user")
        );
        assert_eq!(
            node.secret.as_ref().map(SecretString::expose),
            Some("synthetic-http-password")
        );
        assert_eq!(
            node.option("headers").unwrap()["X-Test"],
            "synthetic-header"
        );
        assert_eq!(
            node.option("headers").unwrap()["Host"],
            "override.fixture.invalid"
        );
        assert_eq!(
            node.option("sni"),
            Some(&serde_json::json!("sni.fixture.invalid"))
        );
        let debug = format!("{node:?}");
        assert!(!debug.contains("synthetic-http-user"));
        assert!(!debug.contains("synthetic-http-password"));
        assert!(!debug.contains("synthetic-header"));

        let auth_defaults = r#"proxies:
  - name: socks-password-only
    type: socks5
    server: socks.fixture.invalid
    port: 1080
    password: ignored-without-username
  - name: http-username-only
    type: http
    server: http.fixture.invalid
    port: 8080
    username: no-basic-auth-without-password
"#;
        let parsed = parse_profile_detailed(auth_defaults).unwrap();
        assert_eq!(parsed.nodes.len(), 2);
        assert!(parsed.skipped.is_empty());
        assert_eq!(parsed.nodes[0].identity, None);
        assert_eq!(
            parsed.nodes[0].secret.as_ref().map(SecretString::expose),
            Some("ignored-without-username")
        );
        assert_eq!(
            parsed.nodes[1].identity.as_ref().map(SecretString::expose),
            Some("no-basic-auth-without-password")
        );
        assert_eq!(parsed.nodes[1].secret, None);

        // HttpOption does not declare UDP. The pinned structure decoder
        // ignores unknown fields; this importer intentionally applies a
        // stricter protocol allowlist and rejects the unsupported field.
        let http_udp = r#"proxies:
  - name: http-unsupported-udp
    type: http
    server: http.fixture.invalid
    port: 8080
    udp: true
"#;
        let parsed = parse_profile_detailed(http_udp).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);
    }

    #[test]
    fn mihomo_socks_http_outbounds_reject_invalid_active_fields() {
        for (protocol, fields) in [
            ("socks5", "tls: 'true'"),
            ("socks5", "udp: 'not-bool'"),
            ("socks5", "fingerprint: chrome\n    tls: true"),
            ("socks5", "certificate: one-sided\n    tls: true"),
            ("http", "tls: 'true'"),
            ("http", "sni: [not, a, string]"),
            ("http", "headers: [invalid]"),
            ("http", "headers: { X-Test: null }"),
            ("http", "headers: { 'Bad Header': value }"),
            ("http", "headers: { X-Test: \"bad\\r\\nvalue\" }"),
            ("http", "fingerprint: chrome\n    tls: true"),
            ("http", "private-key: one-sided\n    tls: true"),
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-socks-http\n    type: {protocol}\n    server: proxy.fixture.invalid\n    port: 1080\n    {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{protocol}: {fields}");
            assert_eq!(parsed.skipped.len(), 1, "{protocol}: {fields}");
        }
    }

    #[test]
    fn mihomo_socks_http_inactive_tls_fields_remain_inert() {
        let yaml = r#"proxies:
  - name: socks-inactive-tls
    type: socks5
    server: socks.fixture.invalid
    port: 1080
    tls: false
    fingerprint: chrome
    certificate: opaque-certificate-path
  - name: http-inactive-tls
    type: http
    server: http.fixture.invalid
    port: 8080
    tls: false
    fingerprint: chrome
    private-key: opaque-private-key-path
"#;
        let parsed = parse_profile_detailed(yaml).unwrap();
        assert_eq!(parsed.nodes.len(), 2);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].option("fingerprint"),
            Some(&serde_json::json!("chrome"))
        );
        assert_eq!(
            parsed.nodes[1].option("fingerprint"),
            Some(&serde_json::json!("chrome"))
        );
        assert_eq!(
            parsed.nodes[0].option("certificate"),
            Some(&serde_json::json!("opaque-certificate-path"))
        );
        assert_eq!(
            parsed.nodes[1].option("private-key"),
            Some(&serde_json::json!("opaque-private-key-path"))
        );
        let debug = format!("{:?}", parsed.nodes);
        assert!(!debug.contains("opaque-private-key-path"));
    }

    #[test]
    fn mihomo_shadowsocksr_matches_pinned_constructor_registries() {
        let ciphers = [
            "none",
            "dummy",
            "DUMMY",
            "rc4-md5",
            "aes-128-ctr",
            "aes-192-ctr",
            "aes-256-ctr",
            "aes-128-cfb",
            "aes-192-cfb",
            "aes-256-cfb",
            "chacha20",
            "chacha20-ietf",
            "xchacha20",
            "AES-128-CTR",
        ];
        for cipher in ciphers {
            let yaml = format!(
                "proxies:\n  - name: ssr-{cipher}\n    type: ssr\n    server: ssr.fixture.invalid\n    port: 8388\n    cipher: '{cipher}'\n    password: synthetic\n    protocol: origin\n    obfs: plain\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(parsed.nodes.len(), 1, "{cipher}");
            assert!(parsed.skipped.is_empty(), "{cipher}");
        }

        for cipher in ["aes-128-gcm", "chacha20-ietf-poly1305", "unknown", "NONE"] {
            let yaml = format!(
                "proxies:\n  - name: invalid-ssr-cipher\n    type: ssr\n    server: ssr.fixture.invalid\n    port: 8388\n    cipher: '{cipher}'\n    password: synthetic\n    protocol: origin\n    obfs: plain\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{cipher}");
            assert_eq!(parsed.skipped.len(), 1, "{cipher}");
        }

        for protocol in [
            "origin",
            "auth_sha1_v4",
            "auth_aes128_md5",
            "auth_aes128_sha1",
            "auth_chain_a",
            "auth_chain_b",
        ] {
            let yaml = format!(
                "proxies:\n  - name: ssr-{protocol}\n    type: ssr\n    server: ssr.fixture.invalid\n    port: 8388\n    cipher: aes-128-ctr\n    password: synthetic\n    protocol: {protocol}\n    obfs: plain\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(parsed.nodes.len(), 1, "{protocol}");
        }
        for protocol in ["Origin", "auth_chain_c", "unknown"] {
            let yaml = format!(
                "proxies:\n  - name: invalid-ssr-protocol\n    type: ssr\n    server: ssr.fixture.invalid\n    port: 8388\n    cipher: aes-128-ctr\n    password: synthetic\n    protocol: '{protocol}'\n    obfs: plain\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{protocol}");
        }

        for obfs in [
            "plain",
            "http_simple",
            "http_post",
            "random_head",
            "tls1.2_ticket_auth",
            "tls1.2_ticket_fastauth",
        ] {
            let yaml = format!(
                "proxies:\n  - name: ssr-{obfs}\n    type: ssr\n    server: ssr.fixture.invalid\n    port: 8388\n    cipher: aes-128-ctr\n    password: synthetic\n    protocol: origin\n    obfs: {obfs}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(parsed.nodes.len(), 1, "{obfs}");
        }
        for obfs in ["Plain", "tls1.2_ticket_auth_fake", "unknown"] {
            let yaml = format!(
                "proxies:\n  - name: invalid-ssr-obfs\n    type: ssr\n    server: ssr.fixture.invalid\n    port: 8388\n    cipher: aes-128-ctr\n    password: synthetic\n    protocol: origin\n    obfs: '{obfs}'\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{obfs}");
        }
    }

    #[test]
    fn mihomo_shadowsocksr_preserves_constructor_defaults_and_parameter_shapes() {
        for yaml in [
            "proxies:\n  - name: ssr-empty-password\n    type: ssr\n    server: ssr.fixture.invalid\n    port: 8388\n    cipher: none\n    password: ''\n    protocol: origin\n    obfs: plain\n",
            "proxies:\n  - name: ssr-null-password\n    type: ssr\n    server: ssr.fixture.invalid\n    port: 8388\n    cipher: none\n    password: null\n    protocol: origin\n    obfs: plain\n",
            "proxies:\n  - name: ssr-omitted-password\n    type: ssr\n    server: ssr.fixture.invalid\n    port: 8388\n    cipher: none\n    protocol: origin\n    obfs: plain\n",
        ] {
            let parsed = parse_profile_detailed(yaml).unwrap();
            assert_eq!(parsed.nodes.len(), 1, "{yaml}");
        }

        let valid = r#"proxies:
  - name: ssr-params
    type: ssr
    server: ssr.fixture.invalid
    port: 8388
    cipher: aes-128-ctr
    password: synthetic
    protocol: auth_aes128_sha1
    protocol-param: "12345:synthetic-protocol-key"
    obfs: tls1.2_ticket_auth
    obfs-param: "host=ssr.fixture.invalid"
    udp: true
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0]
                .option("protocol-param")
                .and_then(serde_json::Value::as_str),
            Some("12345:synthetic-protocol-key")
        );
        assert_eq!(
            parsed.nodes[0]
                .option("udp")
                .and_then(serde_json::Value::as_bool),
            Some(true)
        );
        let debug = format!("{:?}", parsed.nodes[0]);
        assert!(!debug.contains("synthetic"));
        assert!(!debug.contains("protocol-key"));

        let null_params = r#"proxies:
  - name: ssr-null-params
    type: ssr
    server: ssr.fixture.invalid
    port: 8388
    cipher: none
    protocol: origin
    protocol-param: null
    obfs: plain
    obfs-param: null
"#;
        let parsed = parse_profile_detailed(null_params).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(
            parsed.nodes[0]
                .option("protocol-param")
                .is_some_and(serde_json::Value::is_null)
        );
        assert!(
            parsed.nodes[0]
                .option("obfs-param")
                .is_some_and(serde_json::Value::is_null)
        );
        assert!(parsed.nodes[0].option("udp").is_none());

        let null_udp = r#"proxies:
  - name: ssr-null-udp
    type: ssr
    server: ssr.fixture.invalid
    port: 8388
    cipher: none
    protocol: origin
    obfs: plain
    udp: null
"#;
        let parsed = parse_profile_detailed(null_udp).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].option("udp"),
            Some(&serde_json::Value::Null)
        );

        for (udp, expected) in [("false", false), ("true", true)] {
            let yaml = format!(
                "proxies:\n  - name: ssr-udp-{udp}\n    type: ssr\n    server: ssr.fixture.invalid\n    port: 8388\n    cipher: none\n    protocol: origin\n    obfs: plain\n    udp: {udp}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(parsed.nodes.len(), 1, "{udp}");
            assert_eq!(
                parsed.nodes[0]
                    .option("udp")
                    .and_then(serde_json::Value::as_bool),
                Some(expected),
                "{udp}"
            );
        }

        for password in ["   ", ""] {
            let yaml = format!(
                "proxies:\n  - name: ssr-password-bytes\n    type: ssr\n    server: ssr.fixture.invalid\n    port: 8388\n    cipher: aes-128-ctr\n    password: '{password}'\n    protocol: origin\n    obfs: plain\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(parsed.nodes.len(), 1, "{password:?}");
        }

        let malformed_auth_param = r#"proxies:
  - name: ssr-auth-param-fallback
    type: ssr
    server: ssr.fixture.invalid
    port: 8388
    cipher: aes-128-ctr
    password: synthetic
    protocol: auth_aes128_sha1
    protocol-param: "not-a-number:synthetic-key:extra"
    obfs: plain
"#;
        let parsed = parse_profile_detailed(malformed_auth_param).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert_eq!(
            parsed.nodes[0]
                .option("protocol-param")
                .and_then(serde_json::Value::as_str),
            Some("not-a-number:synthetic-key:extra")
        );

        for field in [
            "password: [not, a, string]",
            "protocol-param: {bad: shape}",
            "obfs-param: [bad, shape]",
            "udp: not-a-bool",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-ssr-option\n    type: ssr\n    server: ssr.fixture.invalid\n    port: 8388\n    cipher: aes-128-ctr\n    protocol: origin\n    obfs: plain\n    {field}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{field}");
            assert_eq!(parsed.skipped.len(), 1, "{field}");
        }

        for field in ["protocol: null", "obfs: null", "protocol: missing"] {
            let yaml = format!(
                "proxies:\n  - name: invalid-ssr-required-option\n    type: ssr\n    server: ssr.fixture.invalid\n    port: 8388\n    cipher: aes-128-ctr\n    password: synthetic\n    {field}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{field}");
        }
    }

    #[test]
    fn mihomo_shadowsocks_shadowtls_plugin_matches_full_option_schema() {
        let valid = r#"proxies:
  - name: ss-shadow-tls
    type: ss
    server: shadowtls.fixture.invalid
    port: 443
    cipher: aes-128-gcm
    password: synthetic-ss-password
    plugin: shadow-tls
    client-fingerprint: chrome
    plugin-opts:
      host: tls.fixture.invalid
      password: synthetic-plugin-password
      version: 3
      alpn: [h2, http/1.1]
      skip-cert-verify: true
      name-cert-verify: verify.fixture.invalid
      certificate: /tmp/client.crt
      private-key: /tmp/client.key
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(parsed.nodes[0].option("fp").unwrap(), "chrome");
        assert_eq!(
            parsed.nodes[0]
                .option("plugin")
                .and_then(serde_json::Value::as_str),
            Some(
                "shadow-tls;host=tls.fixture.invalid;version=3;password=synthetic-plugin-password"
            )
        );
        assert_eq!(
            parsed.nodes[0].option("plugin_opts").unwrap()["alpn"],
            serde_json::json!(["h2", "http/1.1"])
        );

        let weak_version_and_optional_host = r#"proxies:
  - name: shadowtls-defaults
    type: ss
    server: shadowtls.fixture.invalid
    port: 443
    cipher: aes-128-gcm
    password: synthetic
    plugin: shadow-tls
    plugin-opts:
      version: "3"
"#;
        let parsed = parse_profile_detailed(weak_version_and_optional_host).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert_eq!(
            parsed.nodes[0]
                .option("plugin")
                .and_then(serde_json::Value::as_str),
            Some("shadow-tls;version=3")
        );

        for field in [
            "version: 4",
            "version: [2]",
            "skip-cert-verify: maybe",
            "alpn: [h2, 7]",
            "name-cert-verify: 'bad host value'",
            "unexpected: true",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-shadowtls-plugin\n    type: ss\n    server: ss.fixture.invalid\n    port: 443\n    cipher: aes-128-gcm\n    password: synthetic\n    plugin: shadow-tls\n    plugin-opts:\n      host: tls.fixture.invalid\n      {field}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{field}");
            assert_eq!(parsed.skipped.len(), 1, "{field}");
        }
    }

    #[test]
    fn mihomo_shadowsocks_kcptun_plugin_validates_and_forces_uot() {
        let valid = r#"proxies:
  - name: ss-kcptun
    type: ss
    server: kcptun.fixture.invalid
    port: 443
    cipher: aes-128-gcm
    password: synthetic-ss-password
    udp-over-tcp: false
    plugin: kcptun
    plugin-opts:
      key: synthetic-kcp-key
      crypt: aes
      mode: fast2
      conn: 2
      nocomp: true
      acknodelay: false
      smuxver: 2
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0]
                .option("plugin")
                .and_then(serde_json::Value::as_str),
            Some("kcptun")
        );
        assert_eq!(
            parsed.nodes[0].option("udp-over-tcp"),
            Some(&serde_json::Value::Bool(true))
        );
        assert_eq!(
            parsed.nodes[0].option("plugin_opts").unwrap()["key"],
            "synthetic-kcp-key"
        );

        for field in ["conn: [2]", "nocomp: yes-maybe", "unexpected: true"] {
            let yaml = format!(
                "proxies:\n  - name: invalid-kcptun\n    type: ss\n    server: ss.fixture.invalid\n    port: 443\n    cipher: aes-128-gcm\n    password: synthetic\n    plugin: kcptun\n    plugin-opts:\n      {field}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{field}");
            assert_eq!(parsed.skipped.len(), 1, "{field}");
        }
    }

    #[test]
    fn mihomo_shadowsocks_plugin_activation_requires_constructor_options() {
        for plugin in [
            "obfs",
            "v2ray-plugin",
            "gost-plugin",
            "shadow-tls",
            "restls",
            "jls",
        ] {
            let yaml = format!(
                "proxies:\n  - name: missing-plugin-options\n    type: ss\n    server: ss.fixture.invalid\n    port: 443\n    cipher: aes-128-gcm\n    password: synthetic\n    plugin: {plugin}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{plugin}");
            assert_eq!(parsed.skipped.len(), 1, "{plugin}");
        }

        for plugin in ["obfs-local", "simple-obfs"] {
            let yaml = format!(
                "proxies:\n  - name: unsupported-plugin-alias\n    type: ss\n    server: ss.fixture.invalid\n    port: 443\n    cipher: aes-128-gcm\n    password: synthetic\n    plugin: {plugin}\n    plugin-opts:\n      mode: http\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{plugin}");
            assert_eq!(parsed.skipped.len(), 1, "{plugin}");
        }

        let kcptun_without_options = "proxies:\n  - name: kcptun-defaults\n    type: ss\n    server: ss.fixture.invalid\n    port: 443\n    cipher: aes-128-gcm\n    password: synthetic\n    plugin: kcptun\n";
        let parsed = parse_profile_detailed(kcptun_without_options).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert_eq!(
            parsed.nodes[0].option("udp-over-tcp"),
            Some(&serde_json::Value::Bool(true))
        );
    }

    #[test]
    fn shadowsocks_restls_and_jls_plugins_validate_and_preserve_options() {
        let valid = r#"proxies:
  - name: ss-restls
    type: ss
    server: ss.fixture.invalid
    port: 443
    cipher: aes-128-gcm
    password: synthetic-password
    plugin: restls
    client-fingerprint: chrome
    plugin-opts:
      host: tls.fixture.invalid
      password: synthetic-plugin-password
      version-hint: tls13
      restls-script: "300?100<1,400~100"
  - name: ss-jls
    type: ss
    server: jls.fixture.invalid
    port: 443
    cipher: aes-128-gcm
    password: synthetic-password
    plugin: jls
    client-fingerprint: chrome
    plugin-opts:
      host: jls.fixture.invalid
      username: synthetic-user
      password: synthetic-plugin-password
      alpn: [h2, http/1.1]
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 2);
        assert!(parsed.skipped.is_empty());
        assert_eq!(parsed.nodes[0].option("fp").unwrap(), "chrome");
        assert_eq!(parsed.nodes[1].option("fp").unwrap(), "chrome");
        assert!(
            parsed.nodes[0]
                .option("plugin")
                .and_then(serde_json::Value::as_str)
                .unwrap()
                .contains("restls;")
        );
        assert!(
            parsed.nodes[0]
                .option("plugin")
                .and_then(serde_json::Value::as_str)
                .unwrap()
                .contains("version-hint=tls13")
        );
        assert!(
            parsed.nodes[1]
                .option("plugin")
                .and_then(serde_json::Value::as_str)
                .unwrap()
                .contains("jls;")
        );
        assert!(
            parsed.nodes[1]
                .option("plugin")
                .and_then(serde_json::Value::as_str)
                .unwrap()
                .contains("alpn=h2,http/1.1")
        );

        for fields in [
            "host: tls.fixture.invalid\n      password: synthetic\n      unexpected: true",
            "host: tls.fixture.invalid\n      password: synthetic\n      version-hint: [tls13]",
            "host: tls.fixture.invalid\n      password: synthetic\n      restls-script: \"bad;value\"",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-restls\n    type: ss\n    server: ss.fixture.invalid\n    port: 443\n    cipher: aes-128-gcm\n    password: synthetic-password\n    plugin: restls\n    plugin-opts:\n      {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
        let invalid_jls = r#"proxies:
  - name: invalid-jls
    type: ss
    server: jls.fixture.invalid
    port: 443
    cipher: aes-128-gcm
    password: synthetic-password
    plugin: jls
    plugin-opts:
      host: jls.fixture.invalid
      username: synthetic-user
      password: synthetic-plugin-password
      alpn: [h2, 123]
"#;
        let parsed = parse_profile_detailed(invalid_jls).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);
    }

    #[test]
    fn shadowsocks_v2ray_and_gost_plugins_follow_tagged_option_schema() {
        let fingerprint = "0123456789abcdef".repeat(4);
        let valid = format!(
            r#"proxies:
  - name: ss-v2ray-plugin
    type: ss
    server: v2ray.fixture.invalid
    port: 443
    cipher: aes-128-gcm
    password: synthetic-password
    plugin: v2ray-plugin
    plugin-opts:
      mode: websocket
      tls: true
      host: v2ray.fixture.invalid
      path: /v2ray
      mux: false
      headers:
        X-Test: accepted
        Host: header.fixture.invalid
      fingerprint: "{fingerprint}"
      skip-cert-verify: true
      name-cert-verify: verify.fixture.invalid
      certificate: /tmp/client.crt
      private-key: /tmp/client.key
      ech-opts:
        enable: true
        config: AQID
      v2ray-http-upgrade: true
      v2ray-http-upgrade-fast-open: true
  - name: ss-gost-plugin
    type: ss
    server: gost.fixture.invalid
    port: 443
    cipher: aes-128-gcm
    password: synthetic-password
    plugin: gost-plugin
    plugin-opts:
      mode: websocket
      tls: true
      fingerprint: "{fingerprint}"
      headers:
        X-Gost: accepted
"#,
        );
        let parsed = parse_profile_detailed(&valid).unwrap();
        assert_eq!(parsed.nodes.len(), 2);
        assert!(parsed.skipped.is_empty());

        let v2ray = &parsed.nodes[0];
        assert_eq!(
            v2ray.option("plugin").and_then(serde_json::Value::as_str),
            Some(
                "v2ray-plugin;mode=websocket;tls;host=v2ray.fixture.invalid;path=/v2ray;mux=false"
            )
        );
        let v2ray_opts = v2ray.option("plugin_opts").unwrap();
        assert_eq!(v2ray_opts["fingerprint"], fingerprint);
        assert_eq!(v2ray_opts["headers"]["X-Test"], "accepted");
        assert_eq!(v2ray_opts["ech-opts"]["config"], "AQID");
        assert_eq!(v2ray_opts["v2ray-http-upgrade"], true);
        assert_eq!(v2ray_opts["v2ray-http-upgrade-fast-open"], true);

        let gost = &parsed.nodes[1];
        assert_eq!(
            gost.option("plugin").and_then(serde_json::Value::as_str),
            Some("gost-plugin;mode=websocket;tls;host=bing.com;mux=true")
        );
        assert_eq!(
            gost.option("plugin_opts").unwrap()["headers"]["X-Gost"],
            "accepted"
        );

        let inactive_tls = r#"proxies:
  - name: ss-v2ray-inactive-tls
    type: ss
    server: v2ray.fixture.invalid
    port: 443
    cipher: aes-128-gcm
    password: synthetic-password
    plugin: v2ray-plugin
    client-fingerprint: not-used-by-v2ray-plugin
    plugin-opts:
      mode: websocket
      tls: false
      fingerprint: chrome
      certificate: only-certificate
      ech-opts:
        enable: true
        config: not-base64
"#;
        let parsed = parse_profile_detailed(inactive_tls).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0]
                .option("plugin")
                .and_then(serde_json::Value::as_str),
            Some("v2ray-plugin;mode=websocket;host=bing.com;mux=true")
        );
        assert_eq!(
            parsed.nodes[0].option("plugin_opts").unwrap()["fingerprint"],
            "chrome"
        );
        assert!(parsed.nodes[0].option("fp").is_none());
        assert_eq!(
            parsed.nodes[0]
                .option("client-fingerprint")
                .and_then(serde_json::Value::as_str),
            Some("not-used-by-v2ray-plugin")
        );

        let weakly_typed_bools = format!(
            r#"proxies:
  - name: ss-v2ray-weak-bools
    type: ss
    server: v2ray.fixture.invalid
    port: 443
    cipher: aes-128-gcm
    password: synthetic-password
    plugin: v2ray-plugin
    plugin-opts:
      mode: websocket
      tls: 1
      mux: 0
      skip-cert-verify: 1
      fingerprint: "{fingerprint}"
      ech-opts:
        enable: 1
        config: AQID
      v2ray-http-upgrade: -1
      v2ray-http-upgrade-fast-open: 0
"#,
        );
        let parsed = parse_profile_detailed(&weakly_typed_bools).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0]
                .option("plugin")
                .and_then(serde_json::Value::as_str),
            Some("v2ray-plugin;mode=websocket;tls;host=bing.com;mux=false")
        );

        for (plugin, fields) in [
            ("v2ray-plugin", "tls: true"),
            ("v2ray-plugin", "mode: quic"),
            (
                "v2ray-plugin",
                "mode: websocket\n      headers: { 'Bad Header': value }",
            ),
            (
                "v2ray-plugin",
                "mode: websocket\n      headers: { X-Test: \"bad\\r\\nvalue\" }",
            ),
            ("v2ray-plugin", "mode: websocket\n      host: 'bad;host'"),
            (
                "v2ray-plugin",
                "mode: websocket\n      path: '/path;host=inject'",
            ),
            (
                "v2ray-plugin",
                "mode: websocket\n      tls: true\n      fingerprint: chrome",
            ),
            (
                "v2ray-plugin",
                "mode: websocket\n      tls: 1\n      fingerprint: chrome",
            ),
            (
                "v2ray-plugin",
                "mode: websocket\n      tls: -1\n      certificate: only-certificate",
            ),
            (
                "v2ray-plugin",
                "mode: websocket\n      tls: true\n      certificate: only-certificate",
            ),
            (
                "v2ray-plugin",
                "mode: websocket\n      tls: true\n      ech-opts: { enable: true, config: not-base64 }",
            ),
            (
                "v2ray-plugin",
                "mode: websocket\n      v2ray-http-upgrade: 'true'",
            ),
            ("gost-plugin", "tls: true"),
            ("gost-plugin", "mode: quic"),
            ("gost-plugin", "mode: websocket\n      unsupported: true"),
            (
                "gost-plugin",
                "mode: websocket\n      v2ray-http-upgrade: true",
            ),
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-websocket-plugin\n    type: ss\n    server: plugin.fixture.invalid\n    port: 443\n    cipher: aes-128-gcm\n    password: synthetic-password\n    plugin: {plugin}\n    plugin-opts:\n      {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{plugin}: {fields}");
            assert_eq!(parsed.skipped.len(), 1, "{plugin}: {fields}");
        }

        let header_lines = (0..129)
            .map(|index| format!("        X-Header-{index}: value"))
            .collect::<Vec<_>>()
            .join("\n");
        let too_many_headers = format!(
            "proxies:\n  - name: too-many-plugin-headers\n    type: ss\n    server: plugin.fixture.invalid\n    port: 443\n    cipher: aes-128-gcm\n    password: synthetic-password\n    plugin: v2ray-plugin\n    plugin-opts:\n      mode: websocket\n      headers:\n{header_lines}\n"
        );
        let parsed = parse_profile_detailed(&too_many_headers).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);

        for plugin in ["v2ray-plugin", "gost-plugin"] {
            let yaml = format!(
                "proxies:\n  - name: missing-websocket-plugin-options\n    type: ss\n    server: plugin.fixture.invalid\n    port: 443\n    cipher: aes-128-gcm\n    password: synthetic-password\n    plugin: {plugin}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{plugin}");
            assert_eq!(parsed.skipped.len(), 1, "{plugin}");
        }
    }

    #[test]
    fn vless_xhttp_extended_options_are_typed_and_preserved() {
        let valid = r#"proxies:
  - name: vless-xhttp-extended
    type: vless
    server: xhttp.fixture.invalid
    port: 443
    uuid: synthetic-id
    network: xhttp
    xhttp-opts:
      path: /proxy
      mode: stream-one
      max-receive-buffer-per-stream: 8388608
      headers:
        X-Trace: synthetic
      no-grpc-header: true
      x-padding-bytes: "100-1000"
      x-padding-obfs-mode: true
      x-padding-key: x_padding
      x-padding-header: Referer
      x-padding-placement: queryInHeader
      x-padding-method: repeat-x
      uplink-http-method: PATCH
      session-placement: header
      session-key: X-Session
      session-table: Base62
      session-length: "16-32"
      seq-placement: cookie
      seq-key: x_seq
      uplink-data-placement: header
      uplink-data-key: X-Data
      uplink-chunk-size: "1024"
      sc-max-each-post-bytes: "1000000"
      sc-min-posts-interval-ms: "30"
      reuse-settings:
        max-concurrency: "16-32"
        max-connections: "0"
        c-max-reuse-times: "0"
        h-max-request-times: "600-900"
        h-max-reusable-secs: "1800-3000"
        h-keep-alive-period: -1
      download-settings:
        path: /download
        host: download.fixture.invalid
        headers:
          X-Download: synthetic
        reuse-settings:
          max-concurrency: "8-16"
        server: download-proxy.fixture.invalid
        port: 443
        tls: true
        alpn: [h2]
        skip-cert-verify: false
        name-cert-verify: download.fixture.invalid
        fingerprint: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        certificate: synthetic-certificate
        private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
        servername: download.fixture.invalid
        client-fingerprint: chrome
        reality-opts:
          public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
          short-id: a1b2
          servername: download.fixture.invalid
          support-x25519mlkem768: true
        ech-opts:
          enable: true
          config: AQIDBA==
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        let options = parsed.nodes[0]
            .option("xhttp_opts")
            .expect("complete source XHTTP options");
        assert_eq!(options["no-grpc-header"], true);
        assert_eq!(options["x-padding-placement"], "queryInHeader");
        assert_eq!(options["reuse-settings"]["h-keep-alive-period"], -1);
        assert_eq!(
            options["download-settings"]["host"],
            "download.fixture.invalid"
        );
        assert_eq!(
            options["download-settings"]["reality-opts"]["support-x25519mlkem768"],
            true
        );
        assert_eq!(
            parsed.nodes[0]
                .option("type")
                .and_then(serde_json::Value::as_str),
            Some("xhttp")
        );
    }

    #[test]
    fn mihomo_http_and_ws_header_null_values_use_zero_strings() {
        let http_headers = r#"proxies:
  - name: http-null-header-values
    type: vmess
    server: http.fixture.invalid
    port: 443
    uuid: synthetic-id
    network: http
    http-opts:
      headers:
        X-Null: null
        X-Null-List: [null]
"#;
        let parsed = parse_profile_detailed(http_headers).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let ws_headers = r#"proxies:
  - name: ws-null-header-values
    type: vmess
    server: ws.fixture.invalid
    port: 443
    uuid: synthetic-id
    network: ws
    ws-opts:
      headers:
        X-Null: null
"#;
        let parsed = parse_profile_detailed(ws_headers).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
    }

    #[test]
    fn vless_xhttp_null_fields_use_source_defaults() {
        let null_options = r#"proxies:
  - name: xhttp-null-options
    type: vless
    server: xhttp.fixture.invalid
    port: 443
    uuid: synthetic-id
    network: xhttp
    xhttp-opts:
      path: null
      host: null
      mode: null
      max-receive-buffer-per-stream: null
      headers:
        Host: xhttp.fixture.invalid
        X-Null: null
      no-grpc-header: null
      x-padding-bytes: null
      x-padding-obfs-mode: null
      x-padding-key: null
      x-padding-header: null
      x-padding-placement: null
      x-padding-method: null
      uplink-http-method: null
      session-placement: null
      session-key: null
      session-table: null
      session-length: null
      seq-placement: null
      seq-key: null
      uplink-data-placement: null
      uplink-data-key: null
      uplink-chunk-size: null
      sc-max-each-post-bytes: null
      sc-min-posts-interval-ms: null
      reuse-settings:
        max-concurrency: null
        max-connections: null
        c-max-reuse-times: null
        h-max-request-times: null
        h-max-reusable-secs: null
        h-keep-alive-period: null
      download-settings: null
"#;
        let parsed = parse_profile_detailed(null_options).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let null_object = r#"proxies:
  - name: xhttp-null-object
    type: vless
    server: xhttp.fixture.invalid
    port: 443
    uuid: synthetic-id
    network: xhttp
    xhttp-opts: null
"#;
        let parsed = parse_profile_detailed(null_object).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
    }

    #[test]
    fn vless_xhttp_extended_options_reject_invalid_types_and_modes() {
        for fields in [
            "no-grpc-header: yes",
            "x-padding-obfs-mode: yes",
            "x-padding-placement: header",
            r#"x-padding-obfs-mode: true
      x-padding-placement: query
      x-padding-header: Referer"#,
            "x-padding-method: unknown",
            "session-placement: invalid",
            "seq-placement: invalid",
            "uplink-data-placement: invalid",
            "reuse-settings: { unexpected: true }",
            r#"reuse-settings: { h-keep-alive-period: "fast" }"#,
            r#"download-settings: { port: "443" }"#,
            "download-settings: { max-receive-buffer-per-stream: 8388608 }",
            r#"download-settings: { tls: "true" }"#,
            "download-settings: { tls: true, fingerprint: chrome }",
            "download-settings: { tls: true, fingerprint: 0123 }",
            "download-settings: { tls: true, certificate: /tmp/client.crt }",
            "download-settings: { tls: true, client-fingerprint: iOS }",
            "download-settings: { tls: true, client-fingerprint: unknown }",
            "download-settings: { headers: { X-Test: [one, two] } }",
            "headers: { X-Test: \"bad\\r\\nvalue\" }",
            "headers: { \"bad\\nname\": value }",
            r#"headers: { Host: "bad host" }"#,
            "download-settings: { reuse-settings: { unknown: true } }",
            "download-settings: { ech-opts: { enable: true, config: 'not-base64!' } }",
            "download-settings: { tls: true, certificate: only-certificate }",
            "download-settings: { reality-opts: { public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA, short-id: xyz } }",
            "download-settings: { reality-opts: { public-key: 'invalid-base64!' } }",
            "download-settings: { reality-opts: { support-x25519mlkem768: yes } }",
            "download-settings: { reality-opts: { unexpected: true } }",
            "unknown-xhttp-option: true",
            "x-padding-bytes: \"100-50\"",
            "sc-max-each-post-bytes: \"0\"",
            "sc-min-posts-interval-ms: \"bad\"",
            "uplink-chunk-size: \"10-5\"",
            r#"session-table: Base62
      session-length: "0-32""#,
            "session-table: unknown",
            "reuse-settings: { max-concurrency: \"32-16\" }",
            "reuse-settings: { max-concurrency: \"16-32\", max-connections: \"2\" }",
            "download-settings: { reuse-settings: { max-concurrency: \"16-32\", max-connections: \"2\" } }",
            "download-settings: { reuse-settings: { h-max-request-times: \"bad\" } }",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-xhttp-extended\n    type: vless\n    server: xhttp.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    network: xhttp\n    xhttp-opts:\n      {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }

        let tls_disabled = r#"proxies:
  - name: xhttp-download-tls-disabled
    type: vless
    server: xhttp.fixture.invalid
    port: 443
    uuid: synthetic-id
    network: xhttp
    xhttp-opts:
      download-settings:
        tls: false
        fingerprint: chrome
        client-fingerprint: unknown
        certificate: /tmp/client.crt
"#;
        let parsed = parse_profile_detailed(tls_disabled).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let empty_pair = r#"proxies:
  - name: xhttp-download-empty-client-cert
    type: vless
    server: xhttp.fixture.invalid
    port: 443
    uuid: synthetic-id
    network: xhttp
    xhttp-opts:
      download-settings:
        tls: true
        certificate: null
        private-key: null
"#;
        let parsed = parse_profile_detailed(empty_pair).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
    }

    #[test]
    fn vless_xhttp_download_tls_inherits_parent_settings() {
        let inherited_invalid_fingerprint = r#"proxies:
  - name: xhttp-inherited-invalid-fingerprint
    type: vless
    server: xhttp.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    fingerprint: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    network: xhttp
    xhttp-opts:
      download-settings:
        fingerprint: chrome
"#;
        let parsed = parse_profile_detailed(inherited_invalid_fingerprint).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);

        let inherited_one_sided_certificate = r#"proxies:
  - name: xhttp-inherited-one-sided-certificate
    type: vless
    server: xhttp.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    network: xhttp
    xhttp-opts:
      download-settings:
        certificate: /tmp/download-only.crt
"#;
        let parsed = parse_profile_detailed(inherited_one_sided_certificate).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);

        let inherited_parent_private_key = r#"proxies:
  - name: xhttp-inherited-parent-private-key
    type: vless
    server: xhttp.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: false
    certificate: /tmp/parent.crt
    private-key: /tmp/parent.key
    network: xhttp
    xhttp-opts:
      download-settings:
        tls: true
        certificate: /tmp/download.crt
"#;
        let parsed = parse_profile_detailed(inherited_parent_private_key).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let inherited_invalid_client_fingerprint = r#"proxies:
  - name: xhttp-inherited-invalid-client-fingerprint
    type: vless
    server: xhttp.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: false
    client-fingerprint: unknown-profile
    network: xhttp
    xhttp-opts:
      download-settings:
        tls: true
"#;
        let parsed = parse_profile_detailed(inherited_invalid_client_fingerprint).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);

        let null_pointer_fields_inherit = r#"proxies:
  - name: xhttp-null-pointer-fields-inherit
    type: vless
    server: xhttp.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    fingerprint: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    client-fingerprint: chrome
    certificate: /tmp/parent.crt
    private-key: /tmp/parent.key
    network: xhttp
    xhttp-opts:
      download-settings:
        tls: null
        path: null
        host: null
        headers: null
        reuse-settings: null
        server: null
        port: null
        alpn: null
        ech-opts: null
        shadow-tls-opts: null
        restls-opts: null
        jls-opts: null
        reality-opts: null
        skip-cert-verify: null
        name-cert-verify: null
        fingerprint: null
        certificate: null
        private-key: null
        servername: null
        client-fingerprint: null
"#;
        let parsed = parse_profile_detailed(null_pointer_fields_inherit).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let inherited_reality_disabled_download_tls = r#"proxies:
  - name: xhttp-inherited-reality-disabled-download-tls
    type: vless
    server: xhttp.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    network: xhttp
    reality-opts:
      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
      short-id: a1b2
    xhttp-opts:
      download-settings:
        tls: false
"#;
        let parsed = parse_profile_detailed(inherited_reality_disabled_download_tls).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);

        let download_empty_reality_disables_inherited = r#"proxies:
  - name: xhttp-empty-reality-overrides-parent
    type: vless
    server: xhttp.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    network: xhttp
    reality-opts:
      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
      short-id: a1b2
    xhttp-opts:
      download-settings:
        tls: false
        reality-opts: {}
"#;
        let parsed = parse_profile_detailed(download_empty_reality_disables_inherited).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let multiple_download_security_modes = r#"proxies:
  - name: xhttp-multiple-download-security-modes
    type: vless
    server: xhttp.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    network: xhttp
    xhttp-opts:
      download-settings:
        tls: true
        reality-opts:
          public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
          short-id: a1b2
        shadow-tls-opts:
          password: synthetic-password
"#;
        let parsed = parse_profile_detailed(multiple_download_security_modes).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);
    }

    #[test]
    fn vless_xhttp_session_id_space_obeys_table_capacity() {
        for (table, length, expected) in [
            ("number", "9-12", false),
            ("number", "10-12", true),
            ("hex", "7-12", false),
            ("hex", "8-12", true),
            ("uuid", "0", false),
            ("uuid", "1", true),
            ("", "not-a-range", true),
        ] {
            let yaml = format!(
                "proxies:\n  - name: xhttp-session-space\n    type: vless\n    server: xhttp.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    network: xhttp\n    xhttp-opts:\n      session-table: \"{table}\"\n      session-length: \"{length}\"\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(parsed.nodes.len() == 1, expected, "{table} {length}");
            assert_eq!(
                parsed.skipped.len(),
                usize::from(!expected),
                "{table} {length}"
            );
        }
    }

    #[test]
    fn vless_vmess_protocol_fields_follow_mihomo_schema() {
        let valid = r#"proxies:
  - name: vless-vision
    type: vless
    server: vless.fixture.invalid
    port: 443
    uuid: synthetic-vless-id
    flow: xtls-rprx-vision
    packet-encoding: xudp
    encryption: ""
  - name: vmess-legacy
    type: vmess
    server: vmess.fixture.invalid
    port: 443
    uuid: synthetic-vmess-id
    alterId: 16
    cipher: chacha20-poly1305
    packet-encoding: packetaddr
    global-padding: true
    authenticated-length: false
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 2);
        assert!(parsed.skipped.is_empty());
        assert_eq!(parsed.nodes[0].option("flow").unwrap(), "xtls-rprx-vision");
        assert_eq!(parsed.nodes[0].option("encryption").unwrap(), "");
        assert_eq!(parsed.nodes[1].option("aid").unwrap(), "16");
        assert_eq!(parsed.nodes[1].option("global-padding").unwrap(), true);
        assert_eq!(
            parsed.nodes[1].option("authenticated-length").unwrap(),
            false
        );

        for fields in [
            "flow: xtls-rprx-vision",
            "encryption: []",
            "packet-encoding: invalid",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-vmess\n    type: vmess\n    server: vmess.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
        for fields in [
            "flow: xtls-rprx-direct",
            "packet-encoding: invalid",
            "cipher: unknown",
            "alterId: -1",
            "global-padding: yes",
            "authenticated-length: 1",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-vless\n    type: vless\n    server: vless.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn mihomo_smux_brutal_options_are_typed_and_bounded() {
        let valid = r#"proxies:
  - name: smux-brutal
    type: vless
    server: smux.fixture.invalid
    port: 443
    uuid: synthetic-id
    smux:
      brutal-opts:
        enabled: true
        up: 50
        down: "100 Mbps"
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].option("smux").unwrap()["brutal-opts"]["up"],
            50
        );
        assert_eq!(
            parsed.nodes[0].option("smux").unwrap()["brutal-opts"]["down"],
            "100 Mbps"
        );

        for fields in [
            "enabled: yes",
            "up: 0",
            "down: []",
            "up: 50\n        unknown: 10",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-smux-brutal\n    type: vless\n    server: smux.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    smux:\n      brutal-opts:\n        {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn mihomo_smux_numeric_limits_and_mutual_exclusion_are_validated() {
        let valid = r#"proxies:
  - name: smux-limits
    type: vless
    server: smux.fixture.invalid
    port: 443
    uuid: synthetic-id
    smux:
      max-connections: 4
      min-streams: 2
  - name: smux-max-streams
    type: vless
    server: smux.fixture.invalid
    port: 443
    uuid: synthetic-id
    smux:
      max-streams: 128
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 2);
        assert!(parsed.skipped.is_empty());

        for fields in [
            "max-connections: 0",
            "min-streams: -1",
            "max-streams: 4294967296",
            "max-streams: 128\n      max-connections: 4",
            "max-streams: 128\n      min-streams: 2",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-smux-limits\n    type: vless\n    server: smux.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    smux:\n      {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn mihomo_smux_envelope_and_boolean_fields_are_validated() {
        let valid = r#"proxies:
  - name: smux-valid
    type: vless
    server: smux.fixture.invalid
    port: 443
    uuid: synthetic-id
    smux:
      enabled: true
      protocol: yamux
      statistic: false
      only-tcp: true
      padding: true
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(parsed.nodes[0].option("smux").unwrap()["protocol"], "yamux");

        for fields in [
            "protocol: unknown",
            "enabled: yes",
            "statistic: 1",
            "only-tcp: 'true'",
            "padding: []",
            "unexpected: true",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-smux\n    type: vless\n    server: smux.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    smux:\n      {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn mihomo_remote_dns_options_are_scoped_and_typed() {
        let valid = r#"proxies:
  - name: wg-remote-dns
    type: wireguard
    server: wg.fixture.invalid
    port: 51820
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    ip: 10.0.0.2/32
    allowed-ips: [0.0.0.0/0, ::/0]
    remote-dns-resolve: 1
    dns: [1.1.1.1, tls://1.0.0.1]
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].option("remote-dns-resolve"),
            Some(&serde_json::Value::Bool(true))
        );
        assert_eq!(
            parsed.nodes[0].option("allowed-ips"),
            Some(&serde_json::json!(["0.0.0.0/0", "::/0"]))
        );
        assert_eq!(
            parsed.nodes[0].option("dns"),
            Some(&serde_json::json!(["1.1.1.1", "tls://1.0.0.1"]))
        );

        for fields in [
            "remote-dns-resolve: yes",
            "dns: 1.1.1.1",
            "dns: [1.1.1.1, 123]",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-wg-dns\n    type: wireguard\n    server: wg.fixture.invalid\n    port: 51820\n    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n    public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n    ip: 10.0.0.2/32\n    {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
        let empty_dns = valid.replace(
            "dns: [1.1.1.1, tls://1.0.0.1]",
            "dns: []",
        );
        let parsed = parse_profile_detailed(&empty_dns).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let wrong_protocol = r#"proxies:
  - name: invalid-vless-dns
    type: vless
    server: dns.fixture.invalid
    port: 443
    uuid: synthetic-id
    dns: [1.1.1.1]
"#;
        let parsed = parse_profile_detailed(wrong_protocol).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);
    }

    #[test]
    fn mihomo_wireguard_simplified_keys_require_32_byte_standard_base64() {
        for field in [
            "private-key: 'invalid-base64!'",
            "public-key: 'invalid-base64!'",
            "pre-shared-key: 'invalid-base64!'",
        ] {
            let private_key = if field.starts_with("private-key:") {
                ""
            } else {
                "    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
            };
            let public_key = if field.starts_with("public-key:") {
                ""
            } else {
                "    public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
            };
            let yaml = format!(
                "proxies:\n  - name: invalid-wg-key\n    type: wireguard\n    server: wg.fixture.invalid\n    port: 51820\n{private_key}{public_key}    ip: 10.0.0.2/32\n    {field}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{field}");
            assert_eq!(parsed.skipped.len(), 1, "{field}");
        }
    }

    #[test]
    fn mihomo_vmess_security_modes_only_count_active_options() {
        let inert_options = r#"proxies:
  - name: vmess-reality-inert-security-options
    type: vmess
    server: reality.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    reality-opts:
      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
      short-id: a1b2
    shadow-tls-opts: {}
    restls-opts: null
    jls-opts:
      username: null
      password: null
    tlsmirror-opts: {}
"#;
        let parsed = parse_profile_detailed(inert_options).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let tlsmirror_with_inert_shadowtls = r#"proxies:
  - name: vmess-tlsmirror-inert-shadowtls
    type: vmess
    server: tlsmirror.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    tlsmirror-opts:
      primary-key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=
    shadow-tls-opts: {}
"#;
        let parsed = parse_profile_detailed(tlsmirror_with_inert_shadowtls).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        for fields in [
            "shadow-tls-opts: { password: active }",
            "restls-opts: { password: active, version-hint: tls13 }",
            "jls-opts: { username: active, password: active }",
            "tlsmirror-opts: { primary-key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY= }",
        ] {
            let yaml = format!(
                "proxies:\n  - name: vmess-reality-conflict\n    type: vmess\n    server: reality.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    tls: true\n    reality-opts:\n      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n      short-id: a1b2\n    {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn mihomo_reality_null_fields_use_zero_defaults() {
        let inert_null_fields = r#"proxies:
  - name: reality-null-defaults
    type: vless
    server: reality.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    reality-opts:
      public-key: null
      short-id: null
      support-x25519mlkem768: null
"#;
        let parsed = parse_profile_detailed(inert_null_fields).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let active_null_fields = r#"proxies:
  - name: reality-active-null-defaults
    type: vless
    server: reality.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    reality-opts:
      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
      short-id: null
      servername: null
      support-x25519mlkem768: null
"#;
        let parsed = parse_profile_detailed(active_null_fields).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let unknown_null_field = inert_null_fields.replace(
            "      public-key: null",
            "      servername: null\n      public-key: null",
        );
        let parsed = parse_profile_detailed(&unknown_null_field).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);
    }

    #[test]
    fn mihomo_amnezia_wireguard_options_are_versioned_and_typed() {
        let disabled = r#"proxies:
  - name: wg-awg-disabled
    type: wireguard
    server: wg.fixture.invalid
    port: 51820
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    ip: 10.0.0.2/32
    amnezia-wg-option: null
"#;
        let parsed = parse_profile_detailed(disabled).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let legacy_default = r#"proxies:
  - name: wg-awg-legacy-default
    type: wireguard
    server: wg.fixture.invalid
    port: 51820
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    ip: 10.0.0.2/32
    amnezia-wg-option:
      s3: 10
"#;
        let parsed = parse_profile_detailed(legacy_default).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let version_one = r#"proxies:
  - name: wg-awg-v15
    type: wireguard
    server: wg.fixture.invalid
    port: 51820
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    ip: 10.0.0.2/32
    amnezia-wg-option:
      version: 1
      jc: 5
      jmin: 50
      jmax: 1000
      s1: 0
      s2: 0
      s3: 10
      s4: 20
      h1: 1
      h2: 2
      itime: 15
"#;
        let parsed = parse_profile_detailed(version_one).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert!(
            parsed.nodes[0]
                .option_entries
                .iter()
                .any(|entry| entry.key == "amnezia-wg-option")
        );

        let default_headers = r#"proxies:
  - name: wg-awg-default-headers
    type: wireguard
    server: wg.fixture.invalid
    port: 51820
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    ip: 10.0.0.2/32
    amnezia-wg-option:
      version: 2
      h1: "1-10"
"#;
        let parsed = parse_profile_detailed(default_headers).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let version_two = r#"proxies:
  - name: wg-awg-v2
    type: wireguard
    server: wg.fixture.invalid
    port: 51820
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    ip: 10.0.0.2/32
    amnezia-wg-option:
      version: 2
      h1: "100-200"
      h2: 300
      s3: 10
"#;
        let parsed = parse_profile_detailed(version_two).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        // The pinned Mihomo adapter selects v3 only for exactly 3;
        // every other integer value is dispatched to the legacy device.
        let version_four = r#"proxies:
  - name: wg-awg-version-four-legacy
    type: wireguard
    server: wg.fixture.invalid
    port: 51820
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    ip: 10.0.0.2/32
    amnezia-wg-option:
      version: 4
      h1: "100-200"
"#;
        let parsed = parse_profile_detailed(version_four).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let negative_version_legacy = r#"proxies:
  - name: wg-awg-negative-version-legacy
    type: wireguard
    server: wg.fixture.invalid
    port: 51820
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    ip: 10.0.0.2/32
    amnezia-wg-option:
      version: -1
"#;
        let parsed = parse_profile_detailed(negative_version_legacy).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        // Mihomo's weak structure decoder leaves zero-value defaults
        // unchanged for explicit YAML null fields, including gated fields.
        let null_legacy_fields = r#"proxies:
  - name: wg-awg-null-legacy-fields
    type: wireguard
    server: wg.fixture.invalid
    port: 51820
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    ip: 10.0.0.2/32
    amnezia-wg-option:
      version: null
      jc: null
      jmin: null
      jmax: null
      s1: null
      h1: null
      i1: null
      j1: null
      itime: null
      header-protection-key: null
      content-padding-addition: null
      rekey-after-time: null
      random-trailers: null
      disable-cookies: null
"#;
        let parsed = parse_profile_detailed(null_legacy_fields).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let null_v3_fields = r#"proxies:
  - name: wg-awg-null-v3-fields
    type: wireguard
    server: wg.fixture.invalid
    port: 51820
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    ip: 10.0.0.2/32
    amnezia-wg-option:
      version: 3
      jc: null
      jmin: null
      jmax: null
      s1: null
      s2: null
      h1: null
      i5: null
      header-protection-key: null
      content-padding-addition: null
      rekey-after-time: null
      random-trailers: null
      disable-cookies: null
"#;
        let parsed = parse_profile_detailed(null_v3_fields).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let version_three = r#"proxies:
  - name: wg-awg-v3
    type: wireguard
    server: wg.fixture.invalid
    port: 51820
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    ip: 10.0.0.2/32
    amnezia-wg-option:
      version: 3
      header-protection-key: AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=
      s1: 12
      s2: 12
      s3: 12
      s4: 12
      content-padding-addition: "1-4"
      rekey-after-time: "120-180"
      random-trailers: true
      disable-cookies: false
"#;
        let parsed = parse_profile_detailed(version_three).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let weak_boolean_fields = version_three
            .replace("random-trailers: true", "random-trailers: 1")
            .replace("disable-cookies: false", "disable-cookies: 0");
        let parsed = parse_profile_detailed(&weak_boolean_fields).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let weak_scalar_fields = r#"proxies:
  - name: wg-awg-weak-scalars
    type: wireguard
    server: wg.fixture.invalid
    port: 51820
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    ip: 10.0.0.2/32
    amnezia-wg-option:
      version: "3"
      jc: "0"
      jmin: "0"
      jmax: "0"
      s1: "12"
      s2: 12.0
      s3: 12
      s4: 12
      h1: 5
      header-protection-key: AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=
      content-padding-addition: 4
      rekey-after-time: 120
      rekey-timeout: 180
      reject-after-time: 240
      keepalive-timeout: 30
      max-handshake-attempts: 5
      random-trailers: 1
      disable-cookies: 0
"#;
        let parsed = parse_profile_detailed(weak_scalar_fields).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        for fields in [
            "version: 2\n      j1: synthetic-junk",
            "version: 3\n      itime: 15",
            "version: 1\n      h1: '100-200'",
            "version: 2\n      h1: '200-100'",
            "version: 2\n      h1: '100-200'\n      h2: '150-250'",
            "version: 3\n      header-protection-key: 'invalid-base64!'",
            "version: 3\n      content-padding-addition: '4-1'",
            "version: 3\n      random-trailers: 'yes'",
            "version: 1\n      unknown-option: true",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-awg-schema\n    type: wireguard\n    server: wg.fixture.invalid\n    port: 51820\n    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n    public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n    ip: 10.0.0.2/32\n    amnezia-wg-option:\n      {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn mihomo_amnezia_packet_generators_match_versioned_schemas() {
        let cases = [
            (1, "i1: '<b 0X1><r 1000><rc 0><rd 4><t><c>'", true),
            (2, "i1: '<b 0x1><r 8><rc 4><rd 3><t><c>'", true),
            (1, "i1: '<t>'\n      j1: '<b 0X0102><wt 5000>'", true),
            (3, "i1: '<b 0x0102><r 8><rc 4><rd 3><t><d><ds><dz 4>'", true),
            (3, "i1: ''", true),
            (3, "i1: '<t><t>'", true),
            (
                1,
                "i1: '<r 1>'\n      i2: '<rc 1>'\n      i3: '<rd 1>'\n      i4: '<t>'\n      i5: '<b 0x01>'",
                true,
            ),
            (
                3,
                "i1: '<r 1>'\n      i2: '<rc 1>'\n      i3: '<rd 1>'\n      i4: '<t>'\n      i5: '<b 0x01>'",
                true,
            ),
            (3, "i5: '<r 1>'", true),
            (
                1,
                "j1: '<r 1>'\n      j2: '<rc 1>'\n      j3: '<rd 1>'",
                true,
            ),
            (1, "i5: '<r 8>'", true),
            (1, "j3: '<r 8>'", true),
            (1, "j1: '<r 8>'\n      j3: '<r 8>'", true),
            (1, "i2: '<r 8>'", true),
            (1, "i1: '<r 8>'\n      i3: '<r 8>'", true),
            (1, "i1: '<c><c>'", false),
            (1, "i1: '<t><t>'", false),
            (1, "i1: '<wr>'", false),
            (1, "i1: '<r -1>'", false),
            (1, "i1: '<r 1001>'", false),
            (1, "i1: '<wt 5001>'", false),
            (1, "i1: '<unknown 4>'", false),
            (1, "i1: '<b not-hex>'", false),
            (1, "j2: '<r 8>'", true),
            (3, "i1: '<c>'", false),
            (3, "i1: '<wt 10>'", false),
            (3, "i1: '<b 0X0102>'", false),
            (3, "i1: '<b 0x1>'", false),
            (3, "i1: '<r -1>'", false),
            (3, "i1: '<r 4097>'", false),
            (3, "i1: '<r 4>trailing-text'", false),
            (3, "i1: '<r 1000><r 1000><r 1000><r 1000><r 1000>'", false),
            (3, "i2: '<r 8>'", true),
            (3, "i1: '<r 8>'\n      i3: '<r 8>'", true),
            (3, "i1: '<r 8><unknown>'", false),
        ];

        for (version, fields, accepted) in cases {
            let yaml = format!(
                "proxies:\n  - name: awg-generator\n    type: wireguard\n    server: wg.fixture.invalid\n    port: 51820\n    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n    public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n    ip: 10.0.0.2/32\n    amnezia-wg-option:\n      version: {version}\n      {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(
                parsed.nodes.len(),
                usize::from(accepted),
                "version={version}, fields={fields}"
            );
            assert_eq!(
                parsed.skipped.len(),
                usize::from(!accepted),
                "version={version}, fields={fields}"
            );
        }
    }

    #[test]
    fn mihomo_amnezia_junk_and_padding_bounds_match_source_contracts() {
        let mut cases = vec![
            (1, "jc: 4096".to_owned(), true),
            (1, "jc: 4097".to_owned(), false),
            (3, "jc: 4294967295".to_owned(), false),
            (1, "jmin: 1".to_owned(), false),
            (1, "jmin: 2\n      jmax: 1".to_owned(), false),
            (
                1,
                "jc: 1\n      jmin: 1\n      jmax: 1".to_owned(),
                true,
            ),
            (
                1,
                "jc: 1\n      jmin: 4096\n      jmax: 4096".to_owned(),
                false,
            ),
            (3, "jmin: 1\n      jmax: 1".to_owned(), true),
            // V3 does not consume the range when jc is zero.
            (3, "jc: 0\n      jmin: 2\n      jmax: 1".to_owned(), true),
            (3, "jc: 1\n      jmin: 2\n      jmax: 1".to_owned(), false),
            (1, "s1: 65536".to_owned(), false),
            (1, "s1: 0\n      s2: 56".to_owned(), false),
            (3, "s1: 65536".to_owned(), false),
            (
                3,
                "header-protection-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n      s1: 12\n      s2: 12\n      s3: 12\n      s4: 12".to_owned(),
                true,
            ),
            (
                3,
                "header-protection-key: AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n      s1: 12\n      s2: 12\n      s3: 11\n      s4: 12".to_owned(),
                false,
            ),
            (
                3,
                "header-protection-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n      s1: 0\n      s2: 0\n      s3: 0\n      s4: 0".to_owned(),
                true,
            ),
            (
                3,
                "s1: 0\n      s2: 0\n      s3: 0\n      s4: 0".to_owned(),
                true,
            ),
        ];

        let max_segment_size = if cfg!(target_os = "windows") {
            2016_i64
        } else if cfg!(target_os = "ios") {
            1700_i64
        } else {
            65_535_i64
        };
        let max_junk_size = std::cmp::min(4096_i64, max_segment_size - 1);
        let max_junk_count = 1_048_576_i64 / max_junk_size;
        for version in [1_i64, 3_i64] {
            cases.push((
                version,
                format!("jc: {max_junk_count}\n      jmin: 0\n      jmax: {max_junk_size}"),
                true,
            ));
            cases.push((
                version,
                format!(
                    "jc: {}\n      jmin: 0\n      jmax: {max_junk_size}",
                    max_junk_count + 1
                ),
                false,
            ));
        }

        for (key, message_size) in [
            ("s1", 148_i64),
            ("s2", 92_i64),
            ("s3", 64_i64),
            ("s4", 32_i64),
        ] {
            let maximum = max_segment_size - message_size - 1;
            cases.push((1, format!("{key}: {maximum}"), true));
            cases.push((1, format!("{key}: {}", maximum + 1), false));
            cases.push((3, format!("{key}: {maximum}"), true));
            cases.push((3, format!("{key}: {}", maximum + 1), false));
        }

        for (version, fields, accepted) in cases {
            let yaml = format!(
                "proxies:\n  - name: awg-bounds\n    type: wireguard\n    server: wg.fixture.invalid\n    port: 51820\n    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n    public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n    ip: 10.0.0.2/32\n    amnezia-wg-option:\n      version: {version}\n      {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(
                parsed.nodes.len(),
                usize::from(accepted),
                "version={version}, fields={fields}"
            );
            assert_eq!(
                parsed.skipped.len(),
                usize::from(!accepted),
                "version={version}, fields={fields}"
            );
        }
    }

    #[test]
    fn mihomo_wireguard_empty_peers_uses_simplified_endpoint() {
        for peers in ["[]", "null"] {
            let yaml = format!(
                "proxies:\n  - name: wg-empty-peers\n    type: wireguard\n    server: wg.fixture.invalid\n    port: 51820\n    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n    public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n    ip: 10.0.0.2/32\n    peers: {peers}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(parsed.nodes.len(), 1, "{peers}");
            assert_eq!(parsed.nodes[0].server, "wg.fixture.invalid");
            assert_eq!(parsed.nodes[0].port, 51820);
        }
    }

    #[test]
    fn mihomo_wireguard_runtime_options_are_typed_and_bounded() {
        let valid = r#"proxies:
  - name: wg-runtime-options
    type: wireguard
    server: wg.fixture.invalid
    port: 51820
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    ip: 10.0.0.2/32
    mtu: 0
    workers: 0
    persistent-keepalive: 25
    refresh-server-ip-interval: 60
    reserved: AQID
    tls: true
    skip-cert-verify: true
    ip-stack:
      mode: MIPS
      congestion-controller: BBR3
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(parsed.nodes[0].option("mtu").unwrap(), 0);
        assert_eq!(parsed.nodes[0].option("workers").unwrap(), 0);
        assert_eq!(
            parsed.nodes[0]
                .option("persistent_keepalive_interval")
                .unwrap(),
            25
        );
        assert_eq!(
            parsed.nodes[0]
                .option("refresh-server-ip-interval")
                .unwrap(),
            60
        );
        let newline_reserved = valid.replace("reserved: AQID", "reserved: \"AQ\\r\\nID\"");
        let parsed = parse_profile_detailed(&newline_reserved).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert!(parsed.nodes[0].option("security").is_none());
        assert!(parsed.nodes[0].option("insecure").is_none());
        let expected_true = serde_json::Value::Bool(true);
        for key in ["tls", "skip-cert-verify"] {
            assert_eq!(
                parsed.nodes[0]
                    .option_entries
                    .iter()
                    .find(|entry| entry.key == key)
                    .map(|entry| &entry.value),
                Some(&expected_true)
            );
        }

        let null_reserved_byte = valid.replace("reserved: AQID", "reserved: [null, 2, 3]");
        let parsed = parse_profile_detailed(&null_reserved_byte).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let weak_integer_fields = valid
            .replace("port: 51820", "port: 51820.0")
            .replace("mtu: 0", "mtu: '0'")
            .replace("workers: 0", "workers: '0'")
            .replace("persistent-keepalive: 25", "persistent-keepalive: '25'")
            .replace("refresh-server-ip-interval: 60", "refresh-server-ip-interval: 60.0");
        let parsed = parse_profile_detailed(&weak_integer_fields).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let null_ip_stack = valid.replace(
            "ip-stack:\n      mode: MIPS\n      congestion-controller: BBR3",
            "ip-stack: { mode: null, congestion-controller: null }",
        );
        let parsed = parse_profile_detailed(&null_ip_stack).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let null_ip_stack_object = valid.replace(
            "ip-stack:\n      mode: MIPS\n      congestion-controller: BBR3",
            "ip-stack: null",
        );
        let parsed = parse_profile_detailed(&null_ip_stack_object).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let null_optional_fields = valid
            .replace("mtu: 0", "mtu: null")
            .replace("workers: 0", "workers: null")
            .replace("persistent-keepalive: 25", "persistent-keepalive: null")
            .replace("refresh-server-ip-interval: 60", "refresh-server-ip-interval: null")
            .replace("reserved: AQID", "reserved: null");
        let parsed = parse_profile_detailed(&null_optional_fields).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        for field in [
            "workers: -1",
            "persistent-keepalive: -1",
            "persistent-keepalive: 65536",
            "refresh-server-ip-interval: -1",
            "refresh-server-ip-interval: 9223372037",
            "mtu: -1",
            "mtu: 65536",
            "ip-stack: []",
            "ip-stack: { mode: invalid }",
            "ip-stack: { congestion-controller: bbrx }",
            "workers: '2'",
            "server: bad/host",
            "server: bad..host",
            "server: -bad.host",
            "reserved: '1,2'",
            "reserved: '1,2,3'",
            "reserved: '1,2,256'",
            "dns: 1.1.1.1",
        ] {
            let server = if field.starts_with("server:") {
                ""
            } else {
                "    server: wg.fixture.invalid\n"
            };
            let yaml = format!(
                "proxies:\n  - name: invalid-wg-runtime\n    type: wireguard\n{server}    port: 51820\n    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n    public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n    ip: 10.0.0.2/32\n    {field}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{field}");
            assert_eq!(parsed.skipped.len(), 1, "{field}");
        }
    }

    #[test]
    fn mihomo_common_dialer_proxy_reference_is_validated_and_preserved() {
        let valid = r#"proxies:
  - name: chained
    type: vless
    server: chained.fixture.invalid
    port: 443
    uuid: synthetic-id
    dialer-proxy: relay-group
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0]
                .option("dialer-proxy")
                .and_then(serde_json::Value::as_str),
            Some("relay-group")
        );

        for value in ["''", "[]", "true", "123", "1.5"] {
            let yaml = format!(
                "proxies:\n  - name: invalid-dialer\n    type: vless\n    server: chained.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    dialer-proxy: {value}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{value}");
            assert_eq!(parsed.skipped.len(), 1, "{value}");
        }

        let null_dialer = valid.replace("dialer-proxy: relay-group", "dialer-proxy: null");
        let parsed = parse_profile_detailed(&null_dialer).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].option("dialer-proxy"),
            Some(&serde_json::Value::Null)
        );
    }

    #[test]
    fn mihomo_common_interface_routing_and_tcp_flags_are_typed() {
        let valid = r#"proxies:
  - name: common-options
    type: vless
    server: common.fixture.invalid
    port: 443
    uuid: synthetic-id
    interface-name: eth0
    routing-mark: 1234
    tfo: true
    mptcp: false
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0]
                .option("interface-name")
                .and_then(serde_json::Value::as_str),
            Some("eth0")
        );
        assert_eq!(
            parsed.nodes[0].option("routing-mark"),
            Some(&serde_json::json!(1234))
        );
        assert_eq!(
            parsed.nodes[0].option("tfo"),
            Some(&serde_json::Value::Bool(true))
        );
        assert_eq!(
            parsed.nodes[0].option("mptcp"),
            Some(&serde_json::Value::Bool(false))
        );

        for fields in [
            "interface-name: 123",
            "interface-name: 1.5",
            "interface-name: ''",
            "tfo: yes",
            "mptcp: \"true\"",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-common-options\n    type: vless\n    server: common.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn mihomo_common_routing_mark_uses_weak_integer_decoding() {
        for (value, expected) in [
            ("123", serde_json::json!(123)),
            ("-7", serde_json::json!(-7)),
            ("\"0x4d\"", serde_json::json!("0x4d")),
            ("\"0o115\"", serde_json::json!("0o115")),
            ("123.9", serde_json::json!(123.9)),
        ] {
            let yaml = format!(
                "proxies:\n  - name: weak-routing-mark\n    type: vless\n    server: weak-routing.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    routing-mark: {value}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(parsed.nodes.len(), 1, "{value}");
            assert!(parsed.skipped.is_empty(), "{value}");
            assert_eq!(
                parsed.nodes[0].option("routing-mark"),
                Some(&expected),
                "{value}"
            );
        }

        for value in ["true", "[]", "not-an-integer", "0x", "\"1_000\""] {
            let yaml = format!(
                "proxies:\n  - name: invalid-weak-routing-mark\n    type: vless\n    server: weak-routing.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    routing-mark: {value}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{value}");
            assert_eq!(parsed.skipped.len(), 1, "{value}");
        }
    }

    #[test]
    fn mihomo_common_proxy_name_and_server_require_strings() {
        for (name, server, description) in [
            (
                "name: 123",
                "server: endpoint.fixture.invalid",
                "numeric name",
            ),
            ("name: endpoint-invalid", "server: 123", "numeric server"),
        ] {
            let yaml = format!(
                "proxies:\n  - type: vless\n    {name}\n    {server}\n    port: 443\n    uuid: synthetic-id\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{description}");
            assert_eq!(parsed.skipped.len(), 1, "{description}");
        }
    }

    #[test]
    fn mihomo_common_udp_flag_requires_boolean_and_is_preserved() {
        let valid = r#"proxies:
  - name: udp-enabled
    type: vless
    server: udp.fixture.invalid
    port: 443
    uuid: synthetic-id
    udp: true
  - name: udp-disabled
    type: vless
    server: udp.fixture.invalid
    port: 443
    uuid: synthetic-id
    udp: false
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 2);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].option("udp"),
            Some(&serde_json::Value::Bool(true))
        );
        assert_eq!(
            parsed.nodes[1].option("udp"),
            Some(&serde_json::Value::Bool(false))
        );

        for value in ["'true'", "[]"] {
            let yaml = format!(
                "proxies:\n  - name: invalid-udp\n    type: vless\n    server: udp.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    udp: {value}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{value}");
            assert_eq!(parsed.skipped.len(), 1, "{value}");
        }

        let numeric = valid.replace("udp: true", "udp: 1");
        let parsed = parse_profile_detailed(&numeric).unwrap();
        assert_eq!(parsed.nodes.len(), 2);
        assert!(parsed.skipped.is_empty());
        assert_eq!(parsed.nodes[0].option("udp"), Some(&serde_json::json!(1)));
    }

    #[test]
    fn mihomo_websocket_headers_and_upgrade_flags_are_preserved() {
        let valid = r#"proxies:
  - name: ws-extended
    type: vmess
    server: ws.fixture.invalid
    port: 443
    uuid: synthetic-id
    network: ws
    ws-opts:
      path: /socket?token=abc&ed=4096&ed=1024#fragment
      headers:
        Host: "例子.测试:443"
        User-Agent: synthetic-agent
        X-Custom: value
      max-early-data: 2048
      early-data-header-name: X-Custom-Early
      v2ray-http-upgrade: true
      v2ray-http-upgrade-fast-open: false
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0]
                .option("host")
                .and_then(serde_json::Value::as_str),
            Some("例子.测试:443")
        );
        assert_eq!(
            parsed.nodes[0].option("ws_opts").unwrap()["path"],
            "/socket?token=abc&ed=4096&ed=1024#fragment"
        );
        assert_eq!(
            parsed.nodes[0].option("ws_opts").unwrap()["max-early-data"],
            2048
        );
        assert_eq!(
            parsed.nodes[0]
                .option("path")
                .and_then(serde_json::Value::as_str),
            Some("/socket?token=abc#fragment")
        );
        assert_eq!(
            parsed.nodes[0]
                .option("ed")
                .and_then(serde_json::Value::as_str),
            Some("4096")
        );
        assert_eq!(
            parsed.nodes[0]
                .option("eh")
                .and_then(serde_json::Value::as_str),
            Some("Sec-WebSocket-Protocol")
        );

        let invalid_ed = valid.replace("ed=4096&ed=1024", "ed=not-a-number");
        let parsed = parse_profile_detailed(&invalid_ed).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert_eq!(
            parsed.nodes[0]
                .option("path")
                .and_then(serde_json::Value::as_str),
            Some("/socket?token=abc&ed=not-a-number#fragment")
        );
        assert_eq!(
            parsed.nodes[0]
                .option("ed")
                .and_then(serde_json::Value::as_str),
            Some("2048")
        );
        assert_eq!(
            parsed.nodes[0]
                .option("eh")
                .and_then(serde_json::Value::as_str),
            Some("X-Custom-Early")
        );

        let encoded_ed = valid.replace("token=abc&ed=4096&ed=1024", "%65d=%34%30%39%36&z=2&a=1");
        let parsed = parse_profile_detailed(&encoded_ed).unwrap();
        assert_eq!(
            parsed.nodes[0]
                .option("path")
                .and_then(serde_json::Value::as_str),
            Some("/socket?a=1&z=2#fragment")
        );
        assert_eq!(
            parsed.nodes[0]
                .option("ed")
                .and_then(serde_json::Value::as_str),
            Some("4096")
        );

        let invalid_query_escape = valid.replace("token=abc&ed=4096&ed=1024", "bad=%zz&ed=4096");
        let parsed = parse_profile_detailed(&invalid_query_escape).unwrap();
        assert_eq!(
            parsed.nodes[0]
                .option("path")
                .and_then(serde_json::Value::as_str),
            Some("/socket#fragment")
        );
        assert_eq!(
            parsed.nodes[0]
                .option("ed")
                .and_then(serde_json::Value::as_str),
            Some("4096")
        );

        assert_eq!(
            parsed.nodes[0].option("ws_headers").unwrap()["User-Agent"],
            "synthetic-agent"
        );
        assert_eq!(
            parsed.nodes[0].option("v2ray-http-upgrade"),
            Some(&serde_json::Value::Bool(true))
        );
        assert_eq!(
            parsed.nodes[0].option("v2ray-http-upgrade-fast-open"),
            Some(&serde_json::Value::Bool(false))
        );

        let missing_network = r#"proxies:
  - name: ws-without-network
    type: vmess
    server: ws.fixture.invalid
    port: 443
    uuid: synthetic-id
    ws-opts:
      path: /socket
"#;
        let parsed = parse_profile_detailed(missing_network).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);

        for fields in [
            "headers: { Host: 123 }",
            "headers: { 'Bad Header': value }",
            "headers: { Host: 'bad host' }",
            "headers: { X-Test: \"bad\\r\\nvalue\" }",
            "max-early-data: -1",
            "max-early-data: 4294967296",
            "early-data-header-name: 'Bad Header'",
            "path: /bad%zz",
            "v2ray-http-upgrade: 'true'",
            "v2ray-http-upgrade-fast-open: 'true'",
            "unexpected: true",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-ws\n    type: vmess\n    server: ws.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    network: ws\n    ws-opts:\n      {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn mihomo_websocket_resource_limits_are_enforced() {
        let many_headers = (0..257)
            .map(|index| format!("        X-Test-{index}: value\n"))
            .collect::<String>();
        let long_path = format!("      path: /{}\n", "x".repeat(4096));
        let long_header_value = format!("      headers:\n        X-Test: {}\n", "x".repeat(8193));
        let cases = [
            ("many-ws-headers", format!("      headers:\n{many_headers}")),
            ("long-ws-path", long_path),
            ("long-ws-header", long_header_value),
        ];
        for (name, fields) in cases {
            let yaml = format!(
                "proxies:\n  - name: {name}\n    type: vmess\n    server: ws.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    network: ws\n    ws-opts:\n{fields}"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{name}");
            assert_eq!(parsed.skipped.len(), 1, "{name}");
        }
    }

    #[test]
    fn mihomo_grpc_extended_options_are_typed_and_preserved() {
        let valid = r#"proxies:
  - name: grpc-extended
    type: vmess
    server: grpc.fixture.invalid
    port: 443
    uuid: synthetic-id
    network: grpc
    grpc-opts:
      grpc-service-name: service
      grpc-user-agent: synthetic-agent
      ping-interval: 0
      max-connections: 4
      min-streams: 2
      max-streams: 8
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].option("grpc_opts").unwrap()["grpc-user-agent"],
            "synthetic-agent"
        );
        assert_eq!(
            parsed.nodes[0].option("grpc_opts").unwrap()["ping-interval"],
            0
        );
        assert_eq!(
            parsed.nodes[0].option("grpc_opts").unwrap()["max-streams"],
            8
        );

        for fields in [
            "ping-interval: -1",
            "ping-interval: 4294967296",
            "max-connections: 4294967296",
            "max-streams: 4294967296",
            "grpc-mode: gun",
            "grpc-user-agent: [bad]",
            "grpc-user-agent: \"bad\\r\\nvalue\"",
            "grpc-service-name: \"bad\\r\\nservice\"",
            "unexpected: true",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-grpc\n    type: vmess\n    server: grpc.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    network: grpc\n    grpc-opts:\n      {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
        let wrong_transport = r#"proxies:
  - name: invalid-grpc-network
    type: vmess
    server: grpc.fixture.invalid
    port: 443
    uuid: synthetic-id
    network: ws
    grpc-opts:
      grpc-service-name: service
"#;
        let parsed = parse_profile_detailed(wrong_transport).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);

        for (fields, name) in [
            (
                format!("grpc-service-name: {}", "s".repeat(4097)),
                "long-service-name",
            ),
            (
                format!("grpc-user-agent: {}", "u".repeat(8193)),
                "long-user-agent",
            ),
        ] {
            let yaml = format!(
                "proxies:\n  - name: {name}\n    type: vmess\n    server: grpc.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    network: grpc\n    grpc-opts:\n      {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{name}");
            assert_eq!(parsed.skipped.len(), 1, "{name}");
        }
    }

    #[test]
    fn mihomo_http_transport_options_are_typed_and_preserved() {
        let valid = r#"proxies:
  - name: http-transport
    type: vmess
    server: http.fixture.invalid
    port: 443
    uuid: synthetic-id
    network: http
    http-opts:
      method: GET
      path: ["/", "/video"]
      headers:
        Connection: [keep-alive, upgrade]
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].option("http_opts").unwrap()["method"],
            "GET"
        );
        assert_eq!(
            parsed.nodes[0].option("http_opts").unwrap()["path"],
            serde_json::json!(["/", "/video"])
        );

        for fields in [
            "method: []",
            "method: 'BAD METHOD'",
            "path: /",
            "path: [/, 123]",
            "path: [relative]",
            "headers: { Connection: [keep-alive, 123] }",
            "headers: { 'Bad Header': [value] }",
            "headers: { X-Test: [\"bad\\r\\nvalue\"] }",
            "headers: { Host: [''] }",
            "headers: { Host: ['bad host'] }",
            "unexpected: true",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-http-transport\n    type: vmess\n    server: http.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    network: http\n    http-opts:\n      {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
        let wrong_transport = r#"proxies:
  - name: wrong-http-transport
    type: vmess
    server: http.fixture.invalid
    port: 443
    uuid: synthetic-id
    network: ws
    http-opts:
      method: GET
"#;
        let parsed = parse_profile_detailed(wrong_transport).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);
    }

    #[test]
    fn mihomo_http_transport_resource_limits_are_enforced() {
        let many_paths = (0..257).map(|_| "        - /path\n").collect::<String>();
        let many_headers = (0..257)
            .map(|index| format!("        X-Test-{index}: value\n"))
            .collect::<String>();
        let many_values = (0..257).map(|_| "          - value\n").collect::<String>();
        let long_path = format!("      path: /{}\n", "x".repeat(4096));
        let long_header_value = format!("      headers:\n        X-Test: {}\n", "x".repeat(8193));
        let long_header_name = format!("      headers:\n        {}: x\n", "X".repeat(257));
        let cases = [
            ("many-paths", format!("      path:\n{many_paths}")),
            ("many-headers", format!("      headers:\n{many_headers}")),
            (
                "many-header-values",
                format!("      headers:\n        X-Test:\n{many_values}"),
            ),
            ("long-path", long_path),
            ("long-header-value", long_header_value),
            ("long-header-name", long_header_name),
        ];
        for (name, fields) in cases {
            let yaml = format!(
                "proxies:\n  - name: {name}\n    type: vmess\n    server: http.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    network: http\n    http-opts:\n{fields}"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{name}");
            assert_eq!(parsed.skipped.len(), 1, "{name}");
        }
    }

    #[test]
    fn mihomo_http_transport_empty_defaults_and_host_semantics_are_preserved() {
        let defaults = r#"proxies:
  - name: http-transport-defaults
    type: vmess
    server: http.fixture.invalid
    port: 443
    uuid: synthetic-id
    network: http
    http-opts:
      method: ""
      path: []
      headers:
        Connection: []
"#;
        let parsed = parse_profile_detailed(defaults).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].option("http_opts").unwrap()["path"],
            serde_json::json!([])
        );

        let idn_host = r#"proxies:
  - name: http-idn-host
    type: vmess
    server: http.fixture.invalid
    port: 443
    uuid: synthetic-id
    network: http
    http-opts:
      headers:
        Host: ["例子.测试:443"]
"#;
        let parsed = parse_profile_detailed(idn_host).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let options_asterisk = r#"proxies:
  - name: http-options-asterisk
    type: vmess
    server: http.fixture.invalid
    port: 443
    uuid: synthetic-id
    network: http
    http-opts:
      method: OPTIONS
      path: ["*"]
"#;
        let parsed = parse_profile_detailed(options_asterisk).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
    }

    #[test]
    fn mihomo_h2_host_list_and_default_are_preserved() {
        let valid = r#"proxies:
  - name: h2-host-list
    type: vmess
    server: h2.fixture.invalid
    port: 443
    uuid: synthetic-id
    network: h2
    h2-opts:
      host: [h2-a.fixture.invalid, h2-b.fixture.invalid:8443]
      path: /h2
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].option("h2_hosts").unwrap(),
            &serde_json::json!(["h2-a.fixture.invalid", "h2-b.fixture.invalid:8443"])
        );
        assert_eq!(
            parsed.nodes[0].option("h2_opts").unwrap()["host"],
            serde_json::json!(["h2-a.fixture.invalid", "h2-b.fixture.invalid:8443"])
        );

        let defaults = r#"proxies:
  - name: h2-default-host
    type: vmess
    server: h2.fixture.invalid
    port: 443
    uuid: synthetic-id
    network: h2
    h2-opts:
      host: []
"#;
        let parsed = parse_profile_detailed(defaults).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].option("h2_hosts").unwrap(),
            &serde_json::json!(["www.example.com"])
        );

        for fields in [
            "host: h2.fixture.invalid",
            "host: [123]",
            "host: ['bad host']",
            "path: relative",
            "unexpected: true",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-h2\n    type: vmess\n    server: h2.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    network: h2\n    h2-opts:\n      {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
        let missing_network = r#"proxies:
  - name: h2-without-network
    type: vmess
    server: h2.fixture.invalid
    port: 443
    uuid: synthetic-id
    h2-opts:
      host: [h2.fixture.invalid]
"#;
        let parsed = parse_profile_detailed(missing_network).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);

        let wrong_network = r#"proxies:
  - name: invalid-h2-network
    type: vmess
    server: h2.fixture.invalid
    port: 443
    uuid: synthetic-id
    network: ws
    h2-opts:
      host: [h2.fixture.invalid]
"#;
        let parsed = parse_profile_detailed(wrong_network).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);

        let many_hosts = (0..257)
            .map(|index| format!("        - h{index}.fixture.invalid\n"))
            .collect::<String>();
        let many_hosts_yaml = format!(
            "proxies:\n  - name: too-many-h2-hosts\n    type: vmess\n    server: h2.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    network: h2\n    h2-opts:\n      host:\n{many_hosts}"
        );
        let parsed = parse_profile_detailed(&many_hosts_yaml).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);
    }

    #[test]
    fn mihomo_common_transport_null_fields_use_source_defaults() {
        let http = r#"proxies:
  - name: http-null-defaults
    type: vmess
    server: http.fixture.invalid
    port: 443
    uuid: synthetic-id
    network: http
    http-opts:
      method: null
      path: null
      headers: null
"#;
        let parsed = parse_profile_detailed(http).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let ws = r#"proxies:
  - name: ws-null-defaults
    type: vmess
    server: ws.fixture.invalid
    port: 443
    uuid: synthetic-id
    network: ws
    ws-opts:
      path: null
      headers: null
      max-early-data: null
      early-data-header-name: null
      v2ray-http-upgrade: null
      v2ray-http-upgrade-fast-open: null
"#;
        let parsed = parse_profile_detailed(ws).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert!(parsed.nodes[0].option("ed").is_none());
        assert!(parsed.nodes[0].option("eh").is_none());

        let grpc = r#"proxies:
  - name: grpc-null-defaults
    type: vmess
    server: grpc.fixture.invalid
    port: 443
    uuid: synthetic-id
    network: grpc
    grpc-opts:
      grpc-service-name: null
      grpc-user-agent: null
      ping-interval: null
      max-connections: null
      min-streams: null
      max-streams: null
"#;
        let parsed = parse_profile_detailed(grpc).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert!(parsed.nodes[0].option("serviceName").is_none());

        let h2 = r#"proxies:
  - name: h2-null-defaults
    type: vmess
    server: h2.fixture.invalid
    port: 443
    uuid: synthetic-id
    network: h2
    h2-opts:
      host: null
      path: null
"#;
        let parsed = parse_profile_detailed(h2).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].option("h2_hosts").unwrap(),
            &serde_json::json!(["www.example.com"])
        );

        for (network, option) in [
            ("http", "http-opts"),
            ("ws", "ws-opts"),
            ("grpc", "grpc-opts"),
            ("h2", "h2-opts"),
        ] {
            let yaml = format!(
                "proxies:\n  - name: null-{network}-options\n    type: vmess\n    server: null.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    network: {network}\n    {option}: null\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(parsed.nodes.len(), 1, "{network}");
            assert!(parsed.skipped.is_empty(), "{network}");
        }
    }

    #[test]
    fn mihomo_http_upgrade_extension_is_archived_without_fake_transport() {
        let profile = r#"proxies:
  - name: opaque-http-upgrade-extension
    type: vmess
    server: upgrade.fixture.invalid
    port: 443
    uuid: synthetic-id
    http-upgrade-opts:
      host: upgrade.fixture.invalid
      path: /upgrade
"#;
        let parsed = parse_profile_detailed(profile).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].option("http-upgrade-opts").unwrap()["path"],
            "/upgrade"
        );
        assert_ne!(
            parsed.nodes[0].option("net"),
            Some(&serde_json::json!("httpupgrade"))
        );
    }

    #[test]
    fn mihomo_tlsmirror_timing_padding_and_enrolment_are_typed() {
        let valid = r#"proxies:
  - name: vmess-tlsmirror-nested
    type: vmess
    server: tlsmirror.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    tlsmirror-opts:
      primary-key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=
      defer-instance-derived-write-time:
        base-nanoseconds: 1000
        uniform-random-multiplier-nanoseconds: 200
      transport-layer-padding:
        enabled: false
      connection-enrolment:
        primary-ingress-outbound: ingress
        primary-egress-outbound: ""
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let weak_boolean_fields = valid
            .replace(
                "primary-key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
                "primary-key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n      sequence-watermarking-enabled: 1",
            )
            .replace("enabled: false", "enabled: 1");
        let parsed = parse_profile_detailed(&weak_boolean_fields).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        for fields in [
            "defer-instance-derived-write-time: { base-nanoseconds: -1 }",
            "transport-layer-padding: { enabled: 'false' }",
            "connection-enrolment: { primary-egress-outbound: 123 }",
            "transport-layer-padding: { enabled: true, extra: false }",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-tlsmirror-nested\n    type: vmess\n    server: tlsmirror.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    tls: true\n    tlsmirror-opts:\n      primary-key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n      {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn mihomo_tlsmirror_inactive_and_null_fields_follow_zero_defaults() {
        for options in [
            "null",
            "{}",
            r#"{ primary-key: null, embedded-traffic-generator: { steps: [{ host: example.com, method: GET }] } }"#,
        ] {
            let yaml = format!(
                "proxies:\n  - name: tlsmirror-inactive\n    type: vmess\n    server: tlsmirror.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    alpn: [h3]\n    tlsmirror-opts: {options}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(parsed.nodes.len(), 1, "{options}");
            assert!(parsed.skipped.is_empty(), "{options}");
        }

        let reality_with_inactive_tlsmirror = r#"proxies:
  - name: reality-with-inactive-tlsmirror
    type: vmess
    server: reality.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    reality-opts:
      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
      short-id: a1b2
    tlsmirror-opts: null
"#;
        let parsed = parse_profile_detailed(reality_with_inactive_tlsmirror).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let active_null_steps = r#"proxies:
  - name: tlsmirror-null-steps
    type: vmess
    server: tlsmirror.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    alpn: [h3]
    tlsmirror-opts:
      primary-key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=
      embedded-traffic-generator:
        steps: null
"#;
        let parsed = parse_profile_detailed(active_null_steps).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let active_null_defaults = r#"proxies:
  - name: tlsmirror-null-defaults
    type: vmess
    server: tlsmirror.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    alpn: [h2]
    tlsmirror-opts:
      primary-key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=
      explicit-nonce-ciphersuites: null
      sequence-watermarking-enabled: null
      defer-instance-derived-write-time:
        base-nanoseconds: null
        uniform-random-multiplier-nanoseconds: null
      transport-layer-padding:
        enabled: null
      connection-enrolment:
        primary-ingress-outbound: null
        primary-egress-outbound: null
      embedded-traffic-generator:
        steps:
          - host: example.com
            name: null
            path: null
            method: null
            headers:
              - name: X-Empty
                value: null
                values: [null]
            next-step: null
            connection-ready: null
            connection-recall-exit: null
            h2-do-not-wait-for-download-finish: null
            wait-time: null
"#;
        let parsed = parse_profile_detailed(active_null_defaults).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
    }

    #[test]
    fn mihomo_tlsmirror_embedded_traffic_generator_is_validated() {
        let valid = r#"proxies:
  - name: vmess-tlsmirror-traffic
    type: vmess
    server: tlsmirror.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    alpn: [h2, http/1.1]
    tlsmirror-opts:
      primary-key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=
      embedded-traffic-generator:
        steps:
          - name: carrier
            host: example.com:8443
            path: /carrier
            method: GET
            headers:
              - name: User-Agent
                value: mihomo
              - name: Accept
                value: text/plain
                values:
                  - text/html
                  - application/xhtml+xml
            connection-ready: true
            connection-recall-exit: true
            h2-do-not-wait-for-download-finish: false
            wait-time:
              base-nanoseconds: 1000000000
              uniform-random-multiplier-nanoseconds: 1000
            next-step:
              - weight: 1
                goto-location: 0
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let weak_boolean_flags = valid
            .replace("connection-ready: true", "connection-ready: 1")
            .replace("connection-recall-exit: true", "connection-recall-exit: 0")
            .replace("h2-do-not-wait-for-download-finish: false", "h2-do-not-wait-for-download-finish: 1");
        let parsed = parse_profile_detailed(&weak_boolean_flags).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let tlsmirror = parsed.nodes[0].option("tlsmirror_opts").unwrap();
        let steps = tlsmirror
            .get("embedded-traffic-generator")
            .and_then(serde_json::Value::as_object)
            .and_then(|generator| generator.get("steps"))
            .and_then(serde_json::Value::as_array)
            .unwrap();
        assert_eq!(steps.len(), 1);
        let headers = steps[0]
            .get("headers")
            .and_then(serde_json::Value::as_array)
            .unwrap();
        assert_eq!(headers.len(), 2);
        assert_eq!(
            headers[1].get("value"),
            Some(&serde_json::json!("text/plain"))
        );
        assert_eq!(
            headers[1].get("values"),
            Some(&serde_json::json!(["text/html", "application/xhtml+xml"]))
        );

        let invalid_generators = [
            "        unknown: true",
            "        steps: not-a-list",
            "        steps:\n          - path: /missing-host",
            "        steps:\n          - host: 'bad host'",
            "        steps:\n          - host: bad..host",
            "        steps:\n          - host: -bad.example",
            "        steps:\n          - host: bad_.example",
            "        steps:\n          - host: bad!.example",
            "        steps:\n          - host: example.com:0",
            "        steps:\n          - host: example.com:65536",
            "        steps:\n          - host: example.com\n            path: relative",
            "        steps:\n          - host: example.com\n            path: \"bad\\r\\npath\"",
            "        steps:\n          - host: example.com\n            method: 'BAD METHOD'",
            "        steps:\n          - host: example.com\n            name: 42",
            "        steps:\n          - host: example.com\n            headers: { name: User-Agent }",
            "        steps:\n          - host: example.com\n            headers:\n              - name: 'Bad Header'\n                value: x",
            "        steps:\n          - host: example.com\n            headers:\n              - name: X-Test\n                value: \"bad\\r\\nvalue\"",
            "        steps:\n          - host: example.com\n            headers:\n              - name: X-Test\n                values: not-a-list",
            "        steps:\n          - host: example.com\n            headers:\n              - name: X-Test\n                values: [ok, 42]",
            "        steps:\n          - host: example.com\n            headers:\n              - name: X-Test\n                value: x\n                unknown: y",
            "        steps:\n          - host: example.com\n            connection-ready: 'true'",
            "        steps:\n          - host: example.com\n            wait-time: { base-nanoseconds: -1 }",
            "        steps:\n          - host: example.com\n            wait-time: { base-nanoseconds: 9223372036854775807, uniform-random-multiplier-nanoseconds: 2 }",
            "        steps:\n          - host: example.com\n            next-step: not-a-list",
            "        steps:\n          - host: example.com\n            next-step: [{ weight: 0, goto-location: 0 }]",
            "        steps:\n          - host: example.com\n            next-step: [{ weight: -1, goto-location: 0 }]",
            "        steps:\n          - host: example.com\n            next-step: [{ weight: 1, goto-location: 1 }]",
            "        steps:\n          - host: example.com\n            next-step: [{ weight: 1, goto-location: 0, extra: true }]",
            "        steps:\n          - host: example.com\n            next-step: [{ weight: 2147483647, goto-location: 0 }, { weight: 1, goto-location: 0 }]",
        ];

        for generator in invalid_generators {
            let yaml = format!(
                "proxies:\n  - name: invalid-tlsmirror-traffic\n    type: vmess\n    server: tlsmirror.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    tls: true\n    alpn: [h2]\n    tlsmirror-opts:\n      primary-key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n      embedded-traffic-generator:\n{generator}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{generator}");
            assert_eq!(parsed.skipped.len(), 1, "{generator}");
        }

        let scalar_alpn = valid.replace("alpn: [h2, http/1.1]", "alpn: h2");
        let parsed = parse_profile_detailed(&scalar_alpn).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);

        let unsupported_alpn = valid.replace("alpn: [h2, http/1.1]", "alpn: [h3]");
        let parsed = parse_profile_detailed(&unsupported_alpn).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);

        let empty_alpn_id = valid.replace("alpn: [h2, http/1.1]", "alpn: [\"\"]");
        let parsed = parse_profile_detailed(&empty_alpn_id).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);

        let empty_alpn_list = valid.replace("alpn: [h2, http/1.1]", "alpn: []");
        let parsed = parse_profile_detailed(&empty_alpn_list).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let null_alpn = valid.replace("alpn: [h2, http/1.1]", "alpn: null");
        let parsed = parse_profile_detailed(&null_alpn).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let many_alpn = format!(
            "alpn: [{}]",
            std::iter::repeat_n("h2", 33).collect::<Vec<_>>().join(", ")
        );
        let many_alpn_yaml = valid.replace("alpn: [h2, http/1.1]", &many_alpn);
        let parsed = parse_profile_detailed(&many_alpn_yaml).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);

        let nested_alpn = valid
            .replace(
                "    tls: true",
                "    tls:\n      enabled: true\n      alpn: [h3]",
            )
            .replace("    alpn: [h2, http/1.1]\n", "");
        let parsed = parse_profile_detailed(&nested_alpn).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);

        let nested_alpn_with_null_top_level = valid
            .replace("    alpn: [h2, http/1.1]", "    alpn: null")
            .replace(
                "    tls: true",
                "    tls:\n      enabled: true\n      alpn: [h3]",
            );
        let parsed = parse_profile_detailed(&nested_alpn_with_null_top_level).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);

        let empty_steps = valid
            .replace("    alpn: [h2, http/1.1]", "    alpn: [h3]")
            .replace(
                "        steps:\n          - name: carrier\n            host: example.com:8443\n            path: /carrier\n            method: GET\n            headers:\n              - name: User-Agent\n                value: mihomo\n              - name: Accept\n                value: text/plain\n                values:\n                  - text/html\n                  - application/xhtml+xml\n            connection-ready: true\n            connection-recall-exit: true\n            h2-do-not-wait-for-download-finish: false\n            wait-time:\n              base-nanoseconds: 1000000000\n              uniform-random-multiplier-nanoseconds: 1000\n            next-step:\n              - weight: 1\n                goto-location: 0",
                "        steps: []",
            );
        let parsed = parse_profile_detailed(&empty_steps).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let options_path = valid
            .replace("path: /carrier", "path: \"*\"")
            .replace("method: GET", "method: OPTIONS");
        let parsed = parse_profile_detailed(&options_path).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let ipv6_host = valid.replace("example.com:8443", "\"[2001:db8::1]:8443\"");
        let parsed = parse_profile_detailed(&ipv6_host).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let idn_host = valid.replace("example.com:8443", "例子.测试:8443");
        let parsed = parse_profile_detailed(&idn_host).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let many_steps = (0..257)
            .map(|_| "          - host: example.com\n")
            .collect::<String>();
        let many_steps_yaml = format!(
            "proxies:\n  - name: too-many-steps\n    type: vmess\n    server: tlsmirror.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    tls: true\n    tlsmirror-opts:\n      primary-key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n      embedded-traffic-generator:\n        steps:\n{many_steps}"
        );
        let parsed = parse_profile_detailed(&many_steps_yaml).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);

        let many_headers = (0..257)
            .map(|_| "              - name: X-Test\n                value: x\n")
            .collect::<String>();
        let many_headers_yaml = format!(
            "proxies:\n  - name: too-many-headers\n    type: vmess\n    server: tlsmirror.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    tls: true\n    tlsmirror-opts:\n      primary-key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n      embedded-traffic-generator:\n        steps:\n          - host: example.com\n            headers:\n{many_headers}"
        );
        let parsed = parse_profile_detailed(&many_headers_yaml).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);

        let many_values = (0..257)
            .map(|_| "                  - value\n")
            .collect::<String>();
        let many_values_yaml = format!(
            "proxies:\n  - name: too-many-header-values\n    type: vmess\n    server: tlsmirror.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    tls: true\n    tlsmirror-opts:\n      primary-key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n      embedded-traffic-generator:\n        steps:\n          - host: example.com\n            headers:\n              - name: X-Test\n                values:\n{many_values}"
        );
        let parsed = parse_profile_detailed(&many_values_yaml).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);

        let many_candidates = (0..257)
            .map(|_| "              - weight: 1\n                goto-location: 0\n")
            .collect::<String>();
        let many_candidates_yaml = format!(
            "proxies:\n  - name: too-many-next-steps\n    type: vmess\n    server: tlsmirror.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    tls: true\n    tlsmirror-opts:\n      primary-key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n      embedded-traffic-generator:\n        steps:\n          - host: example.com\n            next-step:\n{many_candidates}"
        );
        let parsed = parse_profile_detailed(&many_candidates_yaml).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);

        for (field, value) in [
            ("name", "x".repeat(257)),
            ("path", format!("/{}", "x".repeat(4096))),
            ("method", "M".repeat(33)),
        ] {
            let yaml = format!(
                "proxies:\n  - name: long-traffic-field\n    type: vmess\n    server: tlsmirror.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    tls: true\n    tlsmirror-opts:\n      primary-key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n      embedded-traffic-generator:\n        steps:\n          - host: example.com\n            {field}: {value}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{field}");
            assert_eq!(parsed.skipped.len(), 1, "{field}");
        }

        let long_header = "x".repeat(8193);
        let long_header_yaml = format!(
            "proxies:\n  - name: long-traffic-header\n    type: vmess\n    server: tlsmirror.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    tls: true\n    tlsmirror-opts:\n      primary-key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n      embedded-traffic-generator:\n        steps:\n          - host: example.com\n            headers:\n              - name: X-Test\n                value: {long_header}\n"
        );
        let parsed = parse_profile_detailed(&long_header_yaml).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);

        let long_header_name = "X".repeat(257);
        let long_header_name_yaml = format!(
            "proxies:\n  - name: long-header-name\n    type: vmess\n    server: tlsmirror.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    tls: true\n    tlsmirror-opts:\n      primary-key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n      embedded-traffic-generator:\n        steps:\n          - host: example.com\n            headers:\n              - name: {long_header_name}\n                value: x\n"
        );
        let parsed = parse_profile_detailed(&long_header_name_yaml).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);
    }

    #[test]
    fn mihomo_tlsmirror_cipher_suite_list_and_watermark_flag_are_typed() {
        let valid = r#"proxies:
  - name: vmess-tlsmirror-ciphers
    type: vmess
    server: tlsmirror.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    tlsmirror-opts:
      primary-key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=
      explicit-nonce-ciphersuites: [156, 157, 49195]
      sequence-watermarking-enabled: true
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        for fields in [
            "explicit-nonce-ciphersuites: [156, -1]",
            "explicit-nonce-ciphersuites: [65536]",
            "explicit-nonce-ciphersuites: '156,157'",
            "sequence-watermarking-enabled: yes",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-tlsmirror-ciphers\n    type: vmess\n    server: tlsmirror.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    tls: true\n    tlsmirror-opts:\n      primary-key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n      {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn mihomo_tlsmirror_time_key_and_security_mode_edges_are_validated() {
        let valid_key_and_time = r#"proxies:
  - name: vmess-tlsmirror-time
    type: vmess
    server: tlsmirror.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    tlsmirror-opts:
      primary-key: |
        MDEyMzQ1Njc4
        OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=
      defer-instance-derived-write-time:
        base-nanoseconds: 9223372036854775807
        uniform-random-multiplier-nanoseconds: 1
"#;
        let parsed = parse_profile_detailed(valid_key_and_time).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        for time in [
            "base-nanoseconds: 9223372036854775807\n        uniform-random-multiplier-nanoseconds: 2",
            "base-nanoseconds: 18446744073709551615\n        uniform-random-multiplier-nanoseconds: 0",
            "base-nanoseconds: 0\n        uniform-random-multiplier-nanoseconds: 18446744073709551615",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-tlsmirror-time\n    type: vmess\n    server: tlsmirror.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    tls: true\n    tlsmirror-opts:\n      primary-key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n      defer-instance-derived-write-time:\n        {time}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{time}");
            assert_eq!(parsed.skipped.len(), 1, "{time}");
        }

        for security_mode in [
            "shadow-tls-opts:\n      version: 3\n      password: shadow-secret",
            "restls-opts:\n      password: restls-secret",
            "jls-opts:\n      username: jls-user\n      password: jls-secret",
            "reality-opts:\n      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ] {
            let yaml = format!(
                "proxies:\n  - name: conflicting-tlsmirror-mode\n    type: vmess\n    server: tlsmirror.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    tls: true\n    tlsmirror-opts:\n      primary-key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n    {security_mode}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{security_mode}");
            assert_eq!(parsed.skipped.len(), 1, "{security_mode}");
        }

        let multiple_modes = r#"proxies:
  - name: vmess-multiple-security-modes
    type: vmess
    server: tlsmirror.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    shadow-tls-opts:
      version: 3
      password: shadow-secret
    restls-opts:
      password: restls-secret
"#;
        let parsed = parse_profile_detailed(multiple_modes).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);
    }

    #[test]
    fn mihomo_tlsmirror_requires_vmess_tls_and_32_byte_primary_key() {
        let valid = r#"proxies:
  - name: vmess-tlsmirror
    type: vmess
    server: tlsmirror.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    tlsmirror-opts:
      primary-key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        for yaml in [
            r#"proxies:
  - name: vless-tlsmirror
    type: vless
    server: tlsmirror.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    tlsmirror-opts:
      primary-key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=
"#,
            r#"proxies:
  - name: vmess-tlsmirror-no-tls
    type: vmess
    server: tlsmirror.fixture.invalid
    port: 443
    uuid: synthetic-id
    tlsmirror-opts:
      primary-key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=
"#,
            r#"proxies:
  - name: vmess-tlsmirror-short-key
    type: vmess
    server: tlsmirror.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    tlsmirror-opts:
      primary-key: c2hvcnQ=
"#,
        ] {
            let parsed = parse_profile_detailed(yaml).unwrap();
            assert!(parsed.nodes.is_empty());
            assert_eq!(parsed.skipped.len(), 1);
        }
    }

    #[test]
    fn mihomo_vmess_mkcp_and_mekya_transports_are_typed_and_preserved() {
        let mkcp = r#"proxies:
  - name: vmess-mkcp
    type: vmess
    server: mkcp.fixture.invalid
    port: 443
    uuid: synthetic-id
    network: mkcp
    mkcp-opts:
      mtu: 1350
      tti: 50
      uplink-capacity: 5
      downlink-capacity: 20
      congestion: false
      write-buffer: 2097152
      read-buffer: 2097152
      seed: synthetic-seed
      header: wechat-video
"#;
        let parsed = parse_profile_detailed(mkcp).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].option("net"),
            Some(&serde_json::json!("mkcp"))
        );
        assert_eq!(
            parsed.nodes[0].option("mkcp_opts"),
            Some(&serde_json::json!({
                "mtu": 1350,
                "tti": 50,
                "uplink-capacity": 5,
                "downlink-capacity": 20,
                "congestion": false,
                "write-buffer": 2097152,
                "read-buffer": 2097152,
                "seed": "synthetic-seed",
                "header": "wechat-video"
            }))
        );

        let mekya = r#"proxies:
  - name: vmess-mekya
    type: vmess
    server: mekya.fixture.invalid
    port: 443
    uuid: synthetic-id
    network: mekya
    mekya-opts:
      url: https://mekya.fixture.invalid:443/path
      max-write-delay: 80
      max-request-size: 4294967296
      polling-interval-initial: 200
      h2-pool-size: 8
      kcp:
        mtu: 1350
        tti: 15
        uplink-capacity: 40
        downlink-capacity: 2000
        congestion: false
        write-buffer: 67108864
        read-buffer: 67108864
        seed: ""
        header: ""
"#;
        let parsed = parse_profile_detailed(mekya).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].option("mekya_opts").unwrap()["kcp"]["mtu"],
            1350
        );
        assert_eq!(
            parsed.nodes[0].option("mekya_opts").unwrap()["h2-pool-size"],
            8
        );
        assert_eq!(
            parsed.nodes[0].option("mekya_opts").unwrap()["max-request-size"],
            4294967296_u64
        );

        for fields in [
            "mtu: -1",
            "tti: 4294967296",
            "congestion: 'false'",
            "header: unknown",
            "seed: [not, a, string]",
            "unknown: true",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-mkcp\n    type: vmess\n    server: mkcp.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    network: mkcp\n    mkcp-opts:\n      {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }

        for fields in [
            "url: ftp://mekya.fixture.invalid",
            "url: https://bad host.invalid/path",
            "url: 42",
            "max-write-delay: -1",
            "max-request-size: 9223372036854775808",
            "polling-interval-initial: '200'",
            "h2-pool-size: -1",
            "kcp:\n        header: unknown",
            "unknown: true",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-mekya\n    type: vmess\n    server: mekya.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    network: mekya\n    mekya-opts:\n      {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }

        let missing_mekya_options = r#"proxies:
  - name: missing-mekya-options
    type: vmess
    server: mekya.fixture.invalid
    port: 443
    uuid: synthetic-id
    network: mekya
"#;
        let parsed = parse_profile_detailed(missing_mekya_options).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);

        for (protocol, network, options) in [
            ("vless", "mkcp", "mkcp-opts:\n      mtu: 1350"),
            (
                "trojan",
                "mekya",
                "mekya-opts:\n      url: https://mekya.fixture.invalid",
            ),
            ("vmess", "ws", "mkcp-opts:\n      mtu: 1350"),
            (
                "vmess",
                "mkcp",
                "mekya-opts:\n      url: https://mekya.fixture.invalid",
            ),
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-transport-pair\n    type: {protocol}\n    server: transport.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    password: synthetic-password\n    network: {network}\n    {options}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{protocol}/{network}/{options}");
            assert_eq!(parsed.skipped.len(), 1);
        }
    }

    #[test]
    fn mihomo_jls_options_require_tls_and_credentials() {
        let valid = r#"proxies:
  - name: jls
    type: vless
    server: jls.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    jls-opts:
      username: synthetic-user
      password: synthetic-password
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        for fields in [
            "tls: false\n    jls-opts:\n      username: synthetic\n      password: synthetic",
            "tls: true\n    jls-opts:\n      username: synthetic",
            "tls: true\n    jls-opts:\n      username: ''\n      password: synthetic",
            "tls: true\n    jls-opts:\n      username: synthetic\n      password: synthetic\n      extra: true",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-jls\n    type: vless\n    server: jls.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn mihomo_restls_options_require_tls_and_validate_fields() {
        let valid = r#"proxies:
  - name: restls
    type: vless
    server: restls.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    restls-opts:
      password: synthetic-password
      version-hint: tls13
      restls-script: "300?100<1,400~100"
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        // The pinned RestlsOptions.Parse activates when any option is
        // non-empty; NewRestlsConfig accepts an empty password when the
        // version hint is valid.
        let empty_password = r#"proxies:
  - name: restls-empty-password
    type: vless
    server: restls.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    restls-opts:
      version-hint: tls13
"#;
        let parsed = parse_profile_detailed(empty_password).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        for fields in [
            "tls: false\n    restls-opts:\n      password: synthetic",
            "tls: true\n    restls-opts:\n      password: synthetic\n      version-hint: tls14",
            "tls: true\n    restls-opts:\n      password: synthetic\n      restls-script: [invalid]",
            "tls: true\n    restls-opts:\n      password: synthetic\n      unknown: true",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-restls\n    type: vless\n    server: restls.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn mihomo_shadow_tls_options_require_tls_and_valid_version_password() {
        let valid = r#"proxies:
  - name: shadow-tls
    type: vless
    server: shadow-tls.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    shadow-tls-opts:
      version: 3
      password: synthetic-password
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].option("shadow_tls_opts").unwrap()["version"],
            3
        );

        // ShadowTLS Parse defaults version zero to v2 and NewConfig does
        // not require a password for any supported version.
        let empty_password = r#"proxies:
  - name: shadow-tls-empty-password
    type: vless
    server: shadow-tls.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    shadow-tls-opts:
      version: 2
"#;
        let parsed = parse_profile_detailed(empty_password).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].option("shadow_tls_opts").unwrap()["version"],
            2
        );

        for fields in [
            "tls: false\n    shadow-tls-opts:\n      password: synthetic",
            "tls: true\n    shadow-tls-opts:\n      version: 4\n      password: synthetic",
            "tls: true\n    shadow-tls-opts:\n      version: v4\n      password: synthetic",
            "tls: true\n    shadow-tls-opts:\n      version: 2\n      password: synthetic\n      unknown: true",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-shadow-tls\n    type: vless\n    server: shadow-tls.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn mihomo_anytls_outbound_fields_and_security_modes_are_validated() {
        let valid = r#"proxies:
  - name: anytls
    type: anytls
    server: anytls.fixture.invalid
    port: 443
    password: synthetic-password
    sni: anytls.fixture.invalid
    alpn: [h2, http/1.1]
    client-fingerprint: chrome
    name-cert-verify: verify.fixture.invalid
    skip-cert-verify: false
    udp: true
    client-metadata: synthetic-client
    idle-session-check-interval: 30
    idle-session-timeout: 60
    min-idle-session: 2
    disable-reuse: false
    shadow-tls-opts:
      version: 3
      password: synthetic-shadow-password
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].option("shadow_tls_opts").unwrap()["password"],
            "synthetic-shadow-password"
        );
        assert_eq!(
            parsed.nodes[0]
                .option("client-metadata")
                .and_then(serde_json::Value::as_str),
            Some("synthetic-client")
        );
        assert_eq!(
            parsed.nodes[0]
                .option("idle_session_check_interval")
                .and_then(serde_json::Value::as_str),
            Some("30")
        );

        for (source_field, normalized_field, nested) in [
            (
                "restls-opts",
                "restls_opts",
                "restls-opts:\n      password: synthetic-restls-password\n      version-hint: tls13",
            ),
            (
                "jls-opts",
                "jls_opts",
                "jls-opts:\n      username: synthetic-user\n      password: synthetic-jls-password",
            ),
        ] {
            let yaml = format!(
                "proxies:\n  - name: anytls-nested\n    type: anytls\n    server: anytls.fixture.invalid\n    port: 443\n    password: synthetic-password\n    {nested}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(parsed.nodes.len(), 1, "{source_field}");
            assert!(parsed.skipped.is_empty(), "{source_field}");
            assert!(
                parsed.nodes[0].option(normalized_field).is_some(),
                "{source_field}"
            );
        }

        let inherent_tls = r#"proxies:
  - name: anytls-inherent-tls
    type: anytls
    server: anytls.fixture.invalid
    port: 443
    password: synthetic-password
    tls: false
"#;
        let parsed = parse_profile_detailed(inherent_tls).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].option("tls"),
            Some(&serde_json::json!(false))
        );
        for password in ["''", "null", "123"] {
            let yaml = format!(
                "proxies:\n  - name: invalid-anytls-password\n    type: anytls\n    server: anytls.fixture.invalid\n    port: 443\n    password: {password}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{password}");
            assert_eq!(parsed.skipped.len(), 1, "{password}");
        }

        for fields in [
            "alpn: h2",
            "alpn: [h2, 1]",
            "skip-cert-verify: maybe",
            "udp: maybe",
            "disable-reuse: maybe",
            "client-metadata: [invalid]",
            "idle-session-check-interval: 1.5",
            "idle-session-check-interval: 9223372037",
            "idle-session-timeout: 9223372037",
            "min-idle-session: 4097",
            "shadow-tls-opts:\n      version: 3\n      password: secret\n    restls-opts:\n      password: secret",
            "reality-opts:\n      public-key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-anytls\n    type: anytls\n    server: anytls.fixture.invalid\n    port: 443\n    password: synthetic-password\n    {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }

        let ech = r#"proxies:
  - name: anytls-ech
    type: anytls
    server: anytls.fixture.invalid
    port: 443
    password: synthetic-password
    ech-opts:
      enable: true
      config: AA==
"#;
        let parsed = parse_profile_detailed(ech).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let invalid_ech = r#"proxies:
  - name: anytls-invalid-ech
    type: anytls
    server: anytls.fixture.invalid
    port: 443
    password: synthetic-password
    ech-opts:
      enable: true
      config: "not base64!"
"#;
        let parsed = parse_profile_detailed(invalid_ech).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);
        let null_defaults = r#"proxies:
  - name: anytls-null-defaults
    type: anytls
    server: anytls.fixture.invalid
    port: 443
    password: synthetic-password
    sni: null
    alpn: null
    skip-cert-verify: null
    udp: null
    disable-reuse: null
    client-metadata: null
    idle-session-check-interval: null
    idle-session-timeout: null
    min-idle-session: null
"#;
        let parsed = parse_profile_detailed(null_defaults).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert!(
            parsed.nodes[0]
                .option("idle_session_check_interval")
                .is_none()
        );
        let inactive_security = r#"proxies:
  - name: anytls-inactive-security
    type: anytls
    server: anytls.fixture.invalid
    port: 443
    password: synthetic-password
    shadow-tls-opts: null
    restls-opts: {}
    jls-opts:
      username: ""
      password: ""
"#;
        let parsed = parse_profile_detailed(inactive_security).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
    }

    #[test]
    fn mihomo_trojan_shadowsocks_fallback_matches_pinned_cipher_constructor() {
        let base = "proxies:\n  - name: trojan-ss-fallback\n    type: trojan\n    server: trojan.fixture.invalid\n    port: 443\n    password: synthetic-trojan-password\n";
        for fields in [
            "",
            "    ss-opts: null\n",
            "    ss-opts: {}\n",
            "    ss-opts:\n      enabled: false\n",
            "    ss-opts:\n      enabled: null\n      method: unknown\n      password: ''\n",
            "    ss-opts:\n      enabled: 0\n      method: unknown\n",
            "    ss-opts:\n      enabled: -1\n      password: synthetic-ss-password\n",
            "    ss-opts:\n      enabled: true\n      password: synthetic-ss-password\n",
            "    ss-opts:\n      enabled: true\n      method: ''\n      password: synthetic-ss-password\n",
            "    ss-opts:\n      enabled: true\n      method: AES-128-GCM\n      password: ' '\n",
            "    ss-opts:\n      enabled: false\n      method: unknown\n      password: ''\n",
        ] {
            let parsed = parse_profile_detailed(&format!("{base}{fields}")).unwrap();
            assert_eq!(parsed.nodes.len(), 1, "{fields}");
            assert!(parsed.skipped.is_empty(), "{fields}");
        }

        let supported_methods = [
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
        for method in supported_methods {
            let yaml = format!(
                "{base}    ss-opts:\n      enabled: true\n      method: {method}\n      password: synthetic-ss-password\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(parsed.nodes.len(), 1, "{method}");
            assert!(parsed.skipped.is_empty(), "{method}");
            assert_eq!(
                parsed.nodes[0].option("ss-opts").unwrap()["method"],
                method,
                "{method}"
            );
        }

        let case_insensitive = format!(
            "{base}    ss-opts:\n      enabled: true\n      method: aes-128-gcm\n      password: synthetic-ss-password\n"
        );
        let parsed = parse_profile_detailed(&case_insensitive).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        for fields in [
            "    ss-opts: true\n",
            "    ss-opts: []\n",
            "    ss-opts:\n      enabled: 'true'\n",
            "    ss-opts:\n      enabled: 1.0\n      password: synthetic-ss-password\n",
            "    ss-opts:\n      enabled: true\n",
            "    ss-opts:\n      enabled: true\n      password: null\n",
            "    ss-opts:\n      enabled: true\n      password: ''\n",
            "    ss-opts:\n      enabled: true\n      method: unsupported\n      password: synthetic-ss-password\n",
            "    ss-opts:\n      enabled: true\n      method: ' AES-128-GCM'\n      password: synthetic-ss-password\n",
            "    ss-opts:\n      enabled: 'false'\n",
            "    ss-opts:\n      enabled: true\n      method: 123\n      password: synthetic-ss-password\n",
            "    ss-opts:\n      enabled: true\n      method: AES-128-GCM\n      password: 123\n",
            "    ss-opts:\n      enabled: true\n      password: synthetic-ss-password\n      cipher: AES-128-GCM\n",
        ] {
            let parsed = parse_profile_detailed(&format!("{base}{fields}")).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }

        let secret_yaml = format!(
            "{base}    ss-opts:\n      enabled: true\n      method: AES-128-GCM\n      password: nested-private-password\n"
        );
        let parsed = parse_profile_detailed(&secret_yaml).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        let debug = format!("{:?}", parsed.nodes[0]);
        assert!(!debug.contains("nested-private-password"));
        assert!(!debug.contains("synthetic-trojan-password"));
        assert_eq!(
            parsed.nodes[0].option("ss-opts").unwrap()["password"],
            "nested-private-password"
        );
    }

    #[test]
    fn mihomo_client_tls_fingerprint_values_match_upstream_utls_map() {
        let valid = [
            ("chrome", "chrome", Some("chrome")),
            ("firefox", "firefox", Some("firefox")),
            ("safari", "safari", Some("safari")),
            ("ios", "ios", Some("ios")),
            ("android", "android", Some("android")),
            ("edge", "edge", Some("edge")),
            ("360", "360", Some("360")),
            ("float-360", "360.0", Some("360")),
            ("qq", "qq", Some("qq")),
            ("random", "random", Some("random")),
            ("chrome120", "chrome120", Some("chrome120")),
            ("firefox120", "firefox120", Some("firefox120")),
            ("safari16", "safari16", Some("safari16")),
            ("chrome_psk", "chrome_psk", Some("chrome_psk")),
            (
                "chrome_psk_shuffle",
                "chrome_psk_shuffle",
                Some("chrome_psk_shuffle"),
            ),
            (
                "chrome_padding_psk_shuffle",
                "chrome_padding_psk_shuffle",
                Some("chrome_padding_psk_shuffle"),
            ),
            ("chrome_pq", "chrome_pq", Some("chrome_pq")),
            ("chrome_pq_psk", "chrome_pq_psk", Some("chrome_pq_psk")),
            ("randomized", "randomized", Some("randomized")),
            ("empty", r#""""#, None),
            ("none", "none", None),
            ("null", "null", None),
        ];
        for (label, yaml_value, expected) in valid {
            let yaml = format!(
                "proxies:\n  - name: fingerprint\n    type: vless\n    server: tls.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    tls: true\n    client-fingerprint: {yaml_value}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(parsed.nodes.len(), 1, "{label}");
            assert!(parsed.skipped.is_empty(), "{label}");
            assert_eq!(
                parsed.nodes[0]
                    .option("fp")
                    .and_then(serde_json::Value::as_str),
                expected,
                "{label}"
            );
        }
        for fingerprint in ["unknown", "Chrome", "iOS", "chrome121"] {
            let yaml = format!(
                "proxies:\n  - name: invalid-fingerprint\n    type: vless\n    server: tls.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    tls: true\n    client-fingerprint: \"{fingerprint}\"\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fingerprint}");
            assert_eq!(parsed.skipped.len(), 1, "{fingerprint}");
        }
        let unsupported = r#"proxies:
  - name: unsupported-client-fingerprint
    type: hysteria
    server: tls.fixture.invalid
    port: 443
    up: 10 Mbps
    down: 50 Mbps
    client-fingerprint: chrome
"#;
        let parsed = parse_profile_detailed(unsupported).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);
    }

    #[test]
    fn mihomo_certificate_fingerprint_is_a_sha256_pin_not_a_client_profile() {
        let fingerprint = "0123456789abcdef".repeat(4);
        let colon_separated = fingerprint
            .as_bytes()
            .chunks(2)
            .map(|pair| std::str::from_utf8(pair).unwrap())
            .collect::<Vec<_>>()
            .join(":");
        let valid_values = [
            fingerprint.clone(),
            fingerprint.to_ascii_uppercase(),
            colon_separated.clone(),
            format!("  {colon_separated}  "),
        ];
        for value in valid_values {
            let yaml = format!(
                "proxies:\n  - name: certificate-pin\n    type: vless\n    server: tls.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    tls: true\n    fingerprint: \"{value}\"\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(parsed.nodes.len(), 1, "{value}");
            assert!(parsed.skipped.is_empty(), "{value}");
        }

        let multi_protocol = format!(
            "proxies:\n  - name: vmess-pin\n    type: vmess\n    server: tls.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    tls: true\n    fingerprint: \"{fingerprint}\"\n  - name: trojan-pin\n    type: trojan\n    server: tls.fixture.invalid\n    port: 443\n    password: synthetic-password\n    fingerprint: \"{fingerprint}\"\n    client-fingerprint: chrome\n  - name: anytls-pin\n    type: anytls\n    server: tls.fixture.invalid\n    port: 443\n    password: synthetic-password\n    fingerprint: \"{fingerprint}\"\n    client-fingerprint: chrome\n  - name: tuic-pin\n    type: tuic\n    server: tls.fixture.invalid\n    port: 443\n    token: synthetic-token\n    fingerprint: \"{fingerprint}\"\n  - name: trusttunnel-pin\n    type: trusttunnel\n    server: tls.fixture.invalid\n    port: 443\n    username: synthetic-user\n    password: synthetic-password\n    fingerprint: \"{fingerprint}\"\n    client-fingerprint: chrome\n"
        );
        let parsed = parse_profile_detailed(&multi_protocol).unwrap();
        assert_eq!(parsed.nodes.len(), 5);
        assert!(parsed.skipped.is_empty());
        assert_eq!(parsed.nodes[1].option("fp").unwrap(), "chrome");
        assert_eq!(parsed.nodes[2].option("fp").unwrap(), "chrome");
        assert_eq!(parsed.nodes[4].option("fp").unwrap(), "chrome");

        let tls_disabled = r#"proxies:
  - name: tls-disabled-pin-fields
    type: vless
    server: tls.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: false
    fingerprint: chrome
    client-fingerprint: not-a-client-profile
    certificate: /tmp/client.crt
"#;
        let parsed = parse_profile_detailed(tls_disabled).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert!(parsed.nodes[0].option("fp").is_none());

        for value in [
            "chrome".to_owned(),
            "0123".to_owned(),
            "g".repeat(64),
            "0".repeat(66),
            "null".to_owned(),
            "   ".to_owned(),
            ":".to_owned(),
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-certificate-pin\n    type: vless\n    server: tls.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    tls: true\n    fingerprint: \"{value}\"\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{value}");
            assert_eq!(parsed.skipped.len(), 1, "{value}");
        }

        let empty_fingerprint = r#"proxies:
  - name: disabled-certificate-pin
    type: vless
    server: tls.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    fingerprint: ""
"#;
        let parsed = parse_profile_detailed(empty_fingerprint).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let numeric = r#"proxies:
  - name: numeric-certificate-pin
    type: vless
    server: tls.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    fingerprint: 123
"#;
        let parsed = parse_profile_detailed(numeric).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);
    }

    #[test]
    fn mihomo_common_tls_name_and_client_certificate_pair_are_validated() {
        let valid = r#"proxies:
  - name: tls-client-cert
    type: vless
    server: tls.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    name-cert-verify: verify.fixture.invalid
    certificate: "-----BEGIN CERTIFICATE-----\nsynthetic\n-----END CERTIFICATE-----"
    private-key: /tmp/synthetic-client.key
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0]
                .option("name-cert-verify")
                .and_then(serde_json::Value::as_str),
            Some("verify.fixture.invalid")
        );

        let zero_pairs = r#"proxies:
  - name: null-client-cert-pair
    type: vless
    server: tls.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    certificate: null
    private-key: null
  - name: empty-client-cert-pair
    type: vless
    server: tls.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    certificate: ""
    private-key: ""
  - name: whitespace-client-cert-pair
    type: vless
    server: tls.fixture.invalid
    port: 443
    uuid: synthetic-id
    tls: true
    certificate: " "
    private-key: " "
"#;
        let parsed = parse_profile_detailed(zero_pairs).unwrap();
        assert_eq!(parsed.nodes.len(), 3);
        assert!(parsed.skipped.is_empty());

        for fields in [
            "certificate: /tmp/client.crt",
            "private-key: /tmp/client.key",
            "certificate: null\n    private-key: /tmp/client.key",
            "certificate: 123\n    private-key: /tmp/client.key",
            "certificate: /tmp/client.crt\n    private-key: ''",
            "certificate: \" \"\n    private-key: ''",
            "name-cert-verify: invalid host",
            "servername: invalid host",
            "name-cert-verify: []",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-tls-material\n    type: vless\n    server: tls.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    tls: true\n    {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn mihomo_common_udp_and_tcp_flags_follow_weak_bool_decoding() {
        let yaml = r#"proxies:
  - name: weak-common-bools
    type: vless
    server: weak-bools.fixture.invalid
    port: 443
    uuid: synthetic-id
    udp: 1
    tfo: 1
    mptcp: 0
"#;
        let parsed = parse_profile_detailed(yaml).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        for (field, expected) in [
            ("udp", serde_json::json!(1)),
            ("tfo", serde_json::json!(1)),
            ("mptcp", serde_json::json!(0)),
        ] {
            assert_eq!(parsed.nodes[0].option(field), Some(&expected), "{field}");
        }

        for field in ["udp: \"true\"", "tfo: \"true\"", "mptcp: yes"] {
            let yaml = format!(
                "proxies:\n  - name: invalid-weak-bool\n    type: vless\n    server: weak-bools.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    {field}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{field}");
            assert_eq!(parsed.skipped.len(), 1, "{field}");
        }
    }

    #[test]
    fn mihomo_common_null_options_follow_upstream_zero_value_defaults() {
        let yaml = r#"proxies:
  - name: null-common-options
    type: vless
    server: null-options.fixture.invalid
    port: 443
    uuid: synthetic-id
    udp: null
    dialer-proxy: null
    interface-name: null
    routing-mark: null
    tfo: null
    mptcp: null
    ip-version: null
"#;
        let parsed = parse_profile_detailed(yaml).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        for field in [
            "udp",
            "dialer-proxy",
            "interface-name",
            "routing-mark",
            "tfo",
            "mptcp",
            "ip-version",
        ] {
            assert_eq!(
                parsed.nodes[0].option(field),
                Some(&serde_json::Value::Null),
                "{field} must remain archived as source null"
            );
        }
    }

    #[test]
    fn mihomo_common_fields_follow_case_insensitive_key_replacement() {
        let yaml = r#"proxies:
  - name: shared-aliases
    type: vless
    server: aliases.fixture.invalid
    port: 443
    uuid: synthetic-id
    interface_name: eth0
    routing_mark: "0x4d"
    tfo: 1
    MPTCP: 0
    ip_version: IPv4
    dialer_proxy: relay-group
    udp: 1
"#;
        let parsed = parse_profile_detailed(yaml).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        let ambiguous = r#"proxies:
  - name: duplicate-shared-alias
    type: vless
    server: aliases.fixture.invalid
    port: 443
    uuid: synthetic-id
    interface-name: eth0
    interface_name: wlan0
"#;
        let parsed = parse_profile_detailed(ambiguous).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);
    }

    #[test]
    fn mihomo_common_ip_version_values_are_validated_and_preserved() {
        for version in ["dual", "ipv4", "ipv6", "ipv4-prefer", "ipv6-prefer"] {
            let yaml = format!(
                "proxies:\n  - name: ip-version\n    type: vless\n    server: ip-version.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    ip-version: {version}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(parsed.nodes.len(), 1, "{version}");
            assert!(parsed.skipped.is_empty(), "{version}");
            assert_eq!(
                parsed.nodes[0]
                    .option("ip-version")
                    .and_then(serde_json::Value::as_str),
                Some(version)
            );
        }
        for version in ["DUAL", "IPv4", "IPv6", "IPv4-Prefer", "IPv6-PREFER"] {
            let yaml = format!(
                "proxies:\n  - name: case-insensitive-ip-version\n    type: vless\n    server: ip-version.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    ip-version: {version}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert_eq!(parsed.nodes.len(), 1, "{version}");
            assert!(parsed.skipped.is_empty(), "{version}");
            assert_eq!(
                parsed.nodes[0]
                    .option("ip-version")
                    .and_then(serde_json::Value::as_str),
                Some(version)
            );
        }
        for value in ["unknown", "true", "123"] {
            let yaml = format!(
                "proxies:\n  - name: invalid-ip-version\n    type: vless\n    server: ip-version.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    ip-version: {value}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{value}");
            assert_eq!(parsed.skipped.len(), 1, "{value}");
        }
    }

    #[test]
    fn mihomo_yaml_flow_style_and_quoted_scalars_are_handled_consistently() {
        let yaml = r#"proxies: [{name: flow, type: vless, server: flow.fixture.invalid, port: 443, uuid: synthetic, tls: true, skip-cert-verify: false}]"#;
        let parsed = parse_profile(yaml).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name.as_deref(), Some("flow"));
        assert_eq!(
            parsed[0]
                .option("security")
                .and_then(|value| value.as_str()),
            Some("tls")
        );
        assert_eq!(
            parsed[0]
                .option("insecure")
                .and_then(|value| value.as_str()),
            Some("false")
        );

        let quoted = r#"proxies: [{name: "quoted", type: "vless", server: "quoted.fixture.invalid", port: 443, uuid: "synthetic", sni: "quoted-sni.fixture.invalid", alpn: ["h2", "http/1.1"]}]"#;
        let parsed = parse_profile(quoted).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed[0].option("sni").and_then(|value| value.as_str()),
            Some("quoted-sni.fixture.invalid")
        );
        assert_eq!(
            parsed[0].option("alpn"),
            Some(&serde_json::json!(["h2", "http/1.1"]))
        );
    }

    #[test]
    fn accepts_mihomo_numeric_string_and_integral_float_ports() {
        for port in ["\"443\"", "0443", "443.0", "4.43e2"] {
            let yaml = format!(
                "proxies:\n  - type: vless\n    server: fixture.invalid\n    port: {port}\n    uuid: synthetic\n"
            );
            let parsed = parse_profile(&yaml).unwrap();
            assert_eq!(parsed.len(), 1, "{port}");
            assert_eq!(parsed[0].port, 443, "{port}");
        }
    }

    #[test]
    fn rejects_wrong_scalar_types_in_required_yaml_fields() {
        for fields in [
            "port: true\n    uuid: synthetic",
            "port: 443.5\n    uuid: synthetic",
            "port: 65536\n    uuid: synthetic",
            "port: 0\n    uuid: synthetic",
            "port: -443\n    uuid: synthetic",
            "port: \" 443 \"\n    uuid: synthetic",
            "port: 443\n    uuid: [synthetic]",
        ] {
            let yaml = format!(
                "proxies:\n  - type: vless\n    server: edge.fixture.invalid\n    {fields}\n"
            );
            assert!(parse_profile(&yaml).unwrap().is_empty(), "{fields}");
        }
    }

    #[test]
    fn rejects_wrong_scalar_types_in_optional_transport_fields() {
        for fields in [
            "network: [ws]",
            "tls:\n      servername: 123",
            "ws-opts:\n      path: true",
            "grpc-opts:\n      grpc-service-name: [service]",
            "skip-cert-verify: \"false\"",
            "reality-opts:\n      public-key: 123",
        ] {
            let yaml = format!(
                "proxies:\n  - type: vless\n    server: edge.fixture.invalid\n    port: 443\n    uuid: synthetic\n    {fields}\n"
            );
            assert!(parse_profile(&yaml).unwrap().is_empty(), "{fields}");
        }
    }

    #[test]
    fn accepts_native_mihomo_boolean_tls_shape_and_skips_nested_tls_mapping() {
        let native = "proxies:\n  - name: native-tls\n    type: vless\n    server: native.fixture.invalid\n    port: 443\n    uuid: synthetic\n    tls: true\n    servername: native.fixture.invalid\n";
        let parsed = parse_profile_detailed(native).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(parsed.nodes[0].option("security").unwrap(), "tls");

        let non_native = "proxies:\n  - name: nested-tls\n    type: vless\n    server: nested.fixture.invalid\n    port: 443\n    uuid: synthetic\n    tls:\n      enabled: true\n      servername: nested.fixture.invalid\n";
        let parsed = parse_profile_detailed(non_native).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);
        assert!(
            parsed.skipped[0]
                .reason
                .contains("Mihomo expects `tls` to be a boolean")
        );
    }

    #[test]
    fn skips_non_mapping_and_missing_proxies() {
        let profile = parse_profile_detailed("proxies:\n - just-a-string\n").unwrap();
        assert_eq!(
            profile.skipped[0].reason,
            "proxy entry is not a YAML mapping"
        );
        assert_eq!(
            parse_profile("proxy-groups: []").unwrap_err(),
            ProfileError::MissingProxies
        );
    }
    #[test]
    fn wireguard_interface_and_allowed_ip_prefixes_require_valid_address_families() {
        for fields in [
            "ip: not-an-ip",
            "ip: 2001:db8::1/64",
            "ip: 10.0.0.2/33",
            "ipv6: 10.0.0.2/32",
            "ipv6: fd00::2/129",
            "ipv6: fd00::2/not-a-prefix",
        ] {
            let interface_ip = if fields.starts_with("ip:") {
                ""
            } else {
                "    ip: 10.0.0.2/32\n"
            };
            let yaml = format!(
                "proxies:\n  - name: invalid-wg-address\n    type: wireguard\n{interface_ip}    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n    peers:\n      - server: peer.fixture.invalid\n        port: 51820\n        public-key: AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=\n        allowed-ips: [0.0.0.0/0]\n    {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }

        for allowed in ["not-a-cidr", "10.0.0.0/33", "2001:db8::/129", "10.0.0.0/x"] {
            let yaml = format!(
                "proxies:\n  - name: invalid-wg-route\n    type: wireguard\n    ip: 10.0.0.2/32\n    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n    peers:\n      - server: peer.fixture.invalid\n        port: 51820\n        public-key: AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=\n        allowed-ips: [{allowed}]\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{allowed}");
            assert_eq!(parsed.skipped.len(), 1, "{allowed}");
        }
    }

    #[test]
    fn mihomo_hysteria_hysteria2_and_tuic_fields_follow_constructor_contracts() {
        let hysteria = r#"proxies:
  - name: hysteria
    type: hysteria
    server: hysteria.fixture.invalid
    port: 443
    up: 10 Mbps
    down: 50 Mbps
    auth-str: synthetic-auth
    protocol: udp
    obfs-protocol: wechat-video
    hop-interval: 15
    alpn: [hysteria]
"#;
        let parsed = parse_profile_detailed(hysteria).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty(), "{:?}", parsed.skipped);
        assert_eq!(
            parsed.nodes[0].secret.as_ref().map(SecretString::expose),
            Some("synthetic-auth")
        );
        assert_eq!(
            parsed.nodes[0].option("protocol"),
            Some(&serde_json::json!("wechat-video"))
        );
        assert_eq!(
            parsed.nodes[0].option("obfs_protocol"),
            Some(&serde_json::json!("wechat-video"))
        );

        let hysteria2 = r#"proxies:
  - name: hysteria2
    type: hysteria2
    server: hysteria2.fixture.invalid
    port: 443
    ports: 20000-20010
    password: synthetic-password
    obfs: salamander
    obfs-password: synthetic-obfs-password
    hop-interval: 5-10
    alpn: [h3]
    udp-mtu: 1200
    handshake-timeout: 10
    bbr-profile: standard
"#;
        let parsed = parse_profile_detailed(hysteria2).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty(), "{:?}", parsed.skipped);
        assert_eq!(
            parsed.nodes[0].secret.as_ref().map(SecretString::expose),
            Some("synthetic-password")
        );
        assert_eq!(
            parsed.nodes[0].option("obfs"),
            Some(&serde_json::json!("salamander"))
        );

        let tuic = r#"proxies:
  - name: tuic-token
    type: tuic
    server: tuic.fixture.invalid
    port: 443
    token: synthetic-token
    udp-relay-mode: native
    congestion-controller: bbr
    disable-sni: false
    udp-over-stream: true
    udp-over-stream-version: 2
    alpn: [h3]
"#;
        let parsed = parse_profile_detailed(tuic).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty(), "{:?}", parsed.skipped);
        assert_eq!(
            parsed.nodes[0].identity.as_ref().map(SecretString::expose),
            Some("synthetic-token")
        );
        assert_eq!(
            parsed.nodes[0].option("udp_relay_mode"),
            Some(&serde_json::json!("native"))
        );
        assert_eq!(
            parsed.nodes[0].option("udp_over_stream"),
            Some(&serde_json::json!(true))
        );
        assert_eq!(
            parsed.nodes[0].option("udp_over_stream_version"),
            Some(&serde_json::json!(2))
        );

        // Mihomo stores these as signed ints, but negative values are unsafe
        // for QUIC receive-window casts and invalid for packet/stream limits.
        for (field, value) in [
            ("request-timeout", -1),
            ("max-udp-relay-packet-size", -1),
            ("max-open-streams", -1),
            ("cwnd", -1),
            ("recv-window-conn", -1),
            ("recv-window", -1),
            ("max-datagram-frame-size", -1),
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-tuic-{field}\n    type: tuic\n    server: tuic.fixture.invalid\n    port: 443\n    token: synthetic-token\n    {field}: {value}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{field}");
            assert_eq!(parsed.skipped.len(), 1, "{field}");
        }

        for (kind, fields) in [
            (
                "hysteria",
                "up: 10 Mbps\n    down: 50 Mbps\n    auth: not-base64!\n",
            ),
            (
                "hysteria2",
                "password: synthetic-password\n    obfs: salamander\n",
            ),
            ("tuic", "token: synthetic-token\n    uuid: synthetic-uuid\n"),
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-{kind}\n    type: {kind}\n    server: fixture.invalid\n    port: 443\n    {fields}"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{kind}");
            assert_eq!(parsed.skipped.len(), 1, "{kind}");
        }
    }

    #[test]
    fn mihomo_tuic_empty_token_falls_back_to_uuid_password_auth() {
        let yaml = r#"proxies:
  - name: tuic-empty-token
    type: tuic
    server: tuic.fixture.invalid
    port: 443
    token: ""
    uuid: synthetic-uuid
    password: synthetic-password
"#;
        let parsed = parse_profile_detailed(yaml).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty(), "{:?}", parsed.skipped);
        assert_eq!(
            parsed.nodes[0].identity.as_ref().map(SecretString::expose),
            Some("synthetic-uuid")
        );
        assert_eq!(
            parsed.nodes[0].secret.as_ref().map(SecretString::expose),
            Some("synthetic-password")
        );
    }

    #[test]
    fn mihomo_trusttunnel_quic_and_reuse_options_are_typed_and_preserved() {
        let valid = r#"proxies:
  - name: trusttunnel-quic
    type: trusttunnel
    server: trust.fixture.invalid
    port: 443
    username: synthetic-user
    password: synthetic-password
    quic: true
    congestion-controller: bbr
    bbr-profile: aggressive
    max-streams: 0
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].option("quic"),
            Some(&serde_json::json!(true))
        );
        assert_eq!(
            parsed.nodes[0].option("congestion-controller"),
            Some(&serde_json::json!("bbr"))
        );
        assert_eq!(
            parsed.nodes[0].option("max-streams"),
            Some(&serde_json::json!(0))
        );

        for fields in [
            "quic: 'true'",
            "congestion-controller: unknown",
            "bbr-profile: extreme",
            "max-connections: 8\n    max-streams: 4",
            "min-streams: 0",
            "max-streams: 4294967296",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-trusttunnel\n    type: trusttunnel\n    server: trust.fixture.invalid\n    port: 443\n    username: synthetic-user\n    password: synthetic-password\n    {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn mihomo_shadowquic_transport_and_congestion_options_are_typed() {
        let valid = r#"proxies:
  - name: shadowquic
    type: shadowquic
    server: shadowquic.fixture.invalid
    port: 443
    username: synthetic-user
    password: synthetic-password
    quic-versions: [v1, v2]
    udp-over-stream: true
    zero-rtt: false
    keep-alive-interval: 10000
    congestion-controller: bbr
    up: "100 Mbps"
    down: "200 Mbps"
    cwnd: 32
    bbr-profile: standard
    max-datagram-frame-size: 1400
    max-open-streams: 1024
    recv-window-conn: 0
    recv-window: 0
    disable-mtu-discovery: false
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].option("quic-versions"),
            Some(&serde_json::json!(["v1", "v2"]))
        );
        assert_eq!(
            parsed.nodes[0].option("congestion-controller"),
            Some(&serde_json::json!("bbr"))
        );
        assert!(
            parse_profile(&valid.replace("    username: synthetic-user\n", ""))
                .unwrap()
                .is_empty()
        );
        assert!(
            parse_profile(&valid.replace("    password: synthetic-password\n", ""))
                .unwrap()
                .is_empty()
        );

        for fields in [
            "quic-versions: [v3]",
            "udp-over-stream: yes",
            "zero-rtt: 1",
            "keep-alive-interval: 0",
            "congestion-controller: unknown",
            "bbr-profile: extreme",
            "cwnd: -1",
            "max-datagram-frame-size: 0",
            "max-open-streams: 4294967296",
            "recv-window: -1",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-shadowquic\n    type: shadowquic\n    server: shadowquic.fixture.invalid\n    port: 443\n    username: synthetic-user\n    password: synthetic-password\n    {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn mihomo_sudoku_aead_padding_tables_and_httpmask_are_validated() {
        let valid = r#"proxies:
  - name: sudoku
    type: sudoku
    server: sudoku.fixture.invalid
    port: 443
    key: synthetic-client-key
    aead-method: chacha20-poly1305
    padding-min: 2
    padding-max: 7
    table-type: prefer_ascii
    custom-table: xpxvvpvv
    custom-tables: [xpxvvpvv, vxpvxvvp]
    multiplex: auto
    httpmask:
      disable: false
      mode: ws
      tls: true
      host: sudoku.fixture.invalid
      path-root: /edge
      multiplex: off
    enable-pure-downlink: false
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].option("aead-method"),
            Some(&serde_json::json!("chacha20-poly1305"))
        );
        assert_eq!(
            parsed.nodes[0].option("custom-table"),
            Some(&serde_json::json!("xpxvvpvv"))
        );

        for fields in [
            "aead-method: aes-256-gcm",
            "padding-min: 101",
            "padding-min: 8\n    padding-max: 7",
            "table-type: unknown",
            "custom-table: xpxvv",
            "custom-tables: [xpxvvpvv, invalid]",
            "multiplex: sometimes",
            "httpmask:\n      mode: unknown",
            "httpmask:\n      tls: yes",
            "enable-pure-downlink: yes",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-sudoku\n    type: sudoku\n    server: sudoku.fixture.invalid\n    port: 443\n    key: synthetic-client-key\n    {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn mihomo_masque_keys_address_family_and_transport_modes_are_validated() {
        let valid = r#"proxies:
  - name: masque
    type: masque
    server: masque.fixture.invalid
    port: 443
    private-key: c3ludGhldGljLXByaXZhdGU=
    public-key: c3ludGhldGljLXB1YmxpYw==
    ip: 10.0.0.2/32
    ipv6: fd00::2/128
    mtu: 1280
    udp: true
    ip-stack:
      mode: auto
      congestion-controller: cubic
    network: quic
    congestion-controller: bbr
    bbr-profile: standard
    handshake-timeout: 30
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].option("network"),
            Some(&serde_json::json!("quic"))
        );
        assert_eq!(
            parsed.nodes[0].option("mtu"),
            Some(&serde_json::json!(1280))
        );

        for (needle, replacement) in [
            (
                "private-key: c3ludGhldGljLXByaXZhdGU=",
                "private-key: not-base64!",
            ),
            ("ip: 10.0.0.2/32", "ip: 2001:db8::1/64"),
            ("ipv6: fd00::2/128", "ipv6: 10.0.0.2/32"),
            ("mtu: 1280", "mtu: 0"),
            ("network: quic", "network: unknown"),
            ("network: quic", "network: h3-l4proxy"),
            ("mode: auto", "mode: unknown"),
            ("handshake-timeout: 30", "handshake-timeout: -1"),
        ] {
            let yaml = valid.replace(needle, replacement);
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{replacement}");
            assert_eq!(parsed.skipped.len(), 1, "{replacement}");
        }
    }

    #[test]
    fn mihomo_ca_path_and_inline_material_are_typed_and_bounded() {
        for fields in [
            "ca: 123",
            "ca: [not, a, path]",
            "ca-str: 123",
            "ca-str: {pem: invalid}",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-ca\n    type: vless\n    server: ca.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn mihomo_root_and_nested_tls_aliases_reject_conflicting_values() {
        let valid = r#"proxies:
  - name: tls-aliases
    type: vless
    server: tls-alias.fixture.invalid
    port: 443
    uuid: synthetic-id
    servername: tls.fixture.invalid
    alpn: [h2, http/1.1]
    client-fingerprint: chrome
    tls:
      enabled: true
      server-name: tls.fixture.invalid
      alpn: [h2, http/1.1]
      client-fingerprint: chrome
"#;
        // parse_profile_detailed intentionally rejects mapping-valued tls:
        // the checked native Mihomo schema requires tls to be a boolean.
        // Exercise the lower-level alias validator directly so this test
        // still covers conflict handling without broadening native acceptance.
        let parsed: Value = serde_yaml::from_str(valid).unwrap();
        let entry = parsed
            .get("proxies")
            .and_then(Value::as_sequence)
            .and_then(|proxies| proxies.first())
            .unwrap();
        assert!(proxy::parse_proxy(entry).is_some());

        for fields in [
            "tls:\n      enabled: true\n      server-name: different.fixture.invalid",
            "tls:\n      enabled: true\n      alpn: [h3]",
            "tls:\n      enabled: true\n      client-fingerprint: firefox",
        ] {
            let yaml = format!(
                "proxies:\n  - name: conflicting-tls-alias\n    type: vless\n    server: tls-alias.fixture.invalid\n    port: 443\n    uuid: synthetic-id\n    servername: tls.fixture.invalid\n    alpn: [h2, http/1.1]\n    client-fingerprint: chrome\n    {fields}\n"
            );
            let parsed: Value = serde_yaml::from_str(&yaml).unwrap();
            let entry = parsed
                .get("proxies")
                .and_then(Value::as_sequence)
                .and_then(|proxies| proxies.first())
                .unwrap();
            assert!(proxy::parse_proxy(entry).is_none(), "{fields}");
        }
    }

    #[test]
    fn mihomo_mieru_transport_multiplexing_and_handshake_enums_are_strict() {
        let valid = r#"proxies:
  - name: mieru
    type: mieru
    server: mieru.fixture.invalid
    port: 2999
    transport: TCP
    username: synthetic-user
    password: synthetic-password
    multiplexing: MULTIPLEXING_HIGH
    handshake-mode: HANDSHAKE_NO_WAIT
    traffic-pattern: ""
"#;
        let parsed = parse_profile_detailed(valid).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());

        for fields in [
            "transport: SCTP",
            "multiplexing: MULTIPLEXING_EXTREME",
            "handshake-mode: HANDSHAKE_FAST",
            "traffic-pattern: not-base64!",
        ] {
            let yaml = format!(
                "proxies:\n  - name: invalid-mieru\n    type: mieru\n    server: mieru.fixture.invalid\n    port: 2999\n    username: synthetic-user\n    password: synthetic-password\n    {fields}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn mihomo_anytls_preserves_all_supported_fields_without_leaking_secrets() {
        let fingerprint = "0123456789abcdef".repeat(4);
        let yaml = format!(
            r#"proxies:
  - name: anytls-full
    type: anytls
    server: anytls.fixture.invalid
    port: 443
    password: "  synthetic password  "
    sni: anytls.fixture.invalid
    alpn: [h2, http/1.1]
    ech-opts:
      enable: true
      config: AA==
    shadow-tls-opts:
      version: 3
      password: synthetic-shadow-password
    client-fingerprint: chrome
    skip-cert-verify: true
    name-cert-verify: verify.fixture.invalid
    fingerprint: "{fingerprint}"
    certificate: /tmp/synthetic-client.crt
    private-key: /tmp/synthetic-client.key
    udp: true
    client-metadata: synthetic-metadata
    idle-session-check-interval: 30
    idle-session-timeout: 60
    min-idle-session: 2
    disable-reuse: true
"#
        );
        let parsed = parse_profile_detailed(&yaml).unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        let node = &parsed.nodes[0];
        assert_eq!(
            node.secret.as_ref().unwrap().expose(),
            "  synthetic password  "
        );
        assert!(node.option("password").is_none());
        assert_eq!(
            node.option("sni"),
            Some(&serde_json::json!("anytls.fixture.invalid"))
        );
        assert_eq!(
            node.option("alpn"),
            Some(&serde_json::json!(["h2", "http/1.1"]))
        );
        assert_eq!(
            node.option("ech-opts"),
            Some(&serde_json::json!({"enable": true, "config": "AA=="}))
        );
        assert_eq!(
            node.option("shadow_tls_opts").unwrap()["password"],
            "synthetic-shadow-password"
        );
        assert_eq!(node.option("fp"), Some(&serde_json::json!("chrome")));
        assert_eq!(node.option("insecure"), Some(&serde_json::json!("true")));
        assert_eq!(
            node.option("name-cert-verify"),
            Some(&serde_json::json!("verify.fixture.invalid"))
        );
        assert_eq!(
            node.option("fingerprint"),
            Some(&serde_json::json!(fingerprint))
        );
        assert_eq!(
            node.option("certificate"),
            Some(&serde_json::json!("/tmp/synthetic-client.crt"))
        );
        assert_eq!(
            node.option("private-key"),
            Some(&serde_json::json!("/tmp/synthetic-client.key"))
        );
        assert_eq!(node.option("udp"), Some(&serde_json::json!(true)));
        assert_eq!(
            node.option("client-metadata"),
            Some(&serde_json::json!("synthetic-metadata"))
        );
        assert_eq!(
            node.option("idle_session_check_interval"),
            Some(&serde_json::json!("30"))
        );
        assert_eq!(
            node.option("idle_session_timeout"),
            Some(&serde_json::json!("60"))
        );
        assert_eq!(
            node.option("min_idle_session"),
            Some(&serde_json::json!("2"))
        );
        assert_eq!(node.option("disable-reuse"), Some(&serde_json::json!(true)));
        let diagnostics = format!("{node:?}");
        assert!(!diagnostics.contains("synthetic password"));
        assert!(!diagnostics.contains("synthetic-shadow-password"));
        assert!(!diagnostics.contains("/tmp/synthetic-client.crt"));
        assert!(!diagnostics.contains("/tmp/synthetic-client.key"));
    }

    #[test]
    fn mihomo_anytls_preserves_password_whitespace_without_trimming() {
        let parsed = parse_profile_detailed(
            "proxies:\n  - name: anytls-whitespace-password\n    type: anytls\n    server: anytls.fixture.invalid\n    port: 443\n    password: \"   \"\n",
        )
        .unwrap();
        assert_eq!(parsed.nodes.len(), 1);
        assert!(parsed.skipped.is_empty());
        let password = parsed.nodes[0].secret.as_ref().unwrap();
        assert_eq!(password.expose(), "   ");
        assert_eq!(format!("{password:?}"), "[REDACTED]");

        for password_line in ["password: \"\"", "password: null", "password: 123"] {
            let parsed = parse_profile_detailed(&format!(
                "proxies:\n  - name: anytls-invalid-password\n    type: anytls\n    server: anytls.fixture.invalid\n    port: 443\n    {password_line}\n"
            ))
            .unwrap();
            assert!(parsed.nodes.is_empty(), "{password_line}");
            assert_eq!(parsed.skipped.len(), 1, "{password_line}");
        }

        let missing = parse_profile_detailed(
            "proxies:\n  - name: anytls-missing-password\n    type: anytls\n    server: anytls.fixture.invalid\n    port: 443\n",
        )
        .unwrap();
        assert!(missing.nodes.is_empty());
        assert_eq!(missing.skipped.len(), 1);
    }

    #[test]
    fn mihomo_anytls_accepts_inert_reality_and_rejects_active_reality() {
        let inert = r#"proxies:
  - name: anytls-empty-reality
    type: anytls
    server: anytls.fixture.invalid
    port: 443
    password: synthetic-password
    reality-opts: {}
  - name: anytls-null-reality
    type: anytls
    server: anytls.fixture.invalid
    port: 443
    password: synthetic-password
    reality-opts: null
  - name: anytls-empty-key-reality
    type: anytls
    server: anytls.fixture.invalid
    port: 443
    password: synthetic-password
    reality-opts:
      public-key: ""
"#;
        let parsed = parse_profile_detailed(inert).unwrap();
        assert_eq!(parsed.nodes.len(), 3);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].option("reality_opts"),
            Some(&serde_json::json!({}))
        );
        assert_eq!(
            parsed.nodes[1].option("reality_opts"),
            Some(&serde_json::json!(null))
        );
        assert_eq!(
            parsed.nodes[2].option("reality_opts"),
            Some(&serde_json::json!({"public-key": ""}))
        );
        for node in &parsed.nodes {
            assert!(node.option("security").is_none());
        }

        let active = r#"proxies:
  - name: anytls-active-reality
    type: anytls
    server: anytls.fixture.invalid
    port: 443
    password: synthetic-password
    reality-opts:
      public-key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=
"#;
        let parsed = parse_profile_detailed(active).unwrap();
        assert!(parsed.nodes.is_empty());
        assert_eq!(parsed.skipped.len(), 1);

        for extra in [
            "unknown: true",
            "short-id: 123",
            "support-x25519mlkem768: 1",
        ] {
            let yaml = format!(
                "proxies:\n  - name: anytls-inert-reality-invalid-field\n    type: anytls\n    server: anytls.fixture.invalid\n    port: 443\n    password: synthetic-password\n    reality-opts:\n      public-key: \"\"\n      {extra}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{extra}");
            assert_eq!(parsed.skipped.len(), 1, "{extra}");
        }

        for active_mode in [
            "shadow-tls-opts:\n      version: 3\n      password: synthetic-shadow-password",
            "restls-opts:\n      password: synthetic-restls-password\n      version-hint: tls13",
            "jls-opts:\n      username: synthetic-user\n      password: synthetic-jls-password",
        ] {
            let yaml = format!(
                "proxies:\n  - name: anytls-reality-mode-conflict\n    type: anytls\n    server: anytls.fixture.invalid\n    port: 443\n    password: synthetic-password\n    reality-opts:\n      public-key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n    {active_mode}\n"
            );
            let parsed = parse_profile_detailed(&yaml).unwrap();
            assert!(parsed.nodes.is_empty(), "{active_mode}");
            assert_eq!(parsed.skipped.len(), 1, "{active_mode}");
        }
    }

    #[test]
    fn mihomo_anytls_validates_alpn_and_client_metadata_boundaries() {
        let parse_anytls = |fields: &str| {
            parse_profile_detailed(&format!(
                "proxies:\n  - name: anytls-boundary\n    type: anytls\n    server: anytls.fixture.invalid\n    port: 443\n    password: synthetic-password\n    {fields}\n"
            ))
            .unwrap()
        };

        let protocols = (0..32).map(|index| format!("p{index}")).collect::<Vec<_>>();
        let parsed = parse_anytls(&format!("alpn: [{}]", protocols.join(", ")));
        assert_eq!(parsed.nodes.len(), 1);
        assert_eq!(
            parsed.nodes[0]
                .option("alpn")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len),
            Some(32)
        );
        let too_many = (0..33).map(|index| format!("p{index}")).collect::<Vec<_>>();
        let parsed = parse_anytls(&format!("alpn: [{}]", too_many.join(", ")));
        assert!(parsed.nodes.is_empty());

        for (protocol, valid) in [
            ("p".repeat(255), true),
            ("p".repeat(256), false),
            (format!("{}x", "é".repeat(127)), true),
            ("é".repeat(128), false),
        ] {
            let parsed = parse_anytls(&format!("alpn: [\"{protocol}\"]"));
            assert_eq!(parsed.nodes.len(), usize::from(valid), "{protocol}");
            assert_eq!(parsed.skipped.len(), usize::from(!valid), "{protocol}");
        }
        let empty_protocol = parse_anytls("alpn: [\"\"]");
        assert_eq!(empty_protocol.nodes.len(), 1);
        assert_eq!(
            empty_protocol.nodes[0].option("alpn"),
            Some(&serde_json::json!([""]))
        );
        let control = serde_json::to_string("h2\u{1}").unwrap();
        let parsed = parse_anytls(&format!("alpn: [{control}]"));
        assert!(parsed.nodes.is_empty());

        let empty_semantics = r#"proxies:
  - name: anytls-empty-alpn
    type: anytls
    server: anytls.fixture.invalid
    port: 443
    password: synthetic-password
    alpn: []
  - name: anytls-null-alpn
    type: anytls
    server: anytls.fixture.invalid
    port: 443
    password: synthetic-password
    alpn: null
  - name: anytls-absent-alpn
    type: anytls
    server: anytls.fixture.invalid
    port: 443
    password: synthetic-password
"#;
        let parsed = parse_profile_detailed(empty_semantics).unwrap();
        assert_eq!(parsed.nodes.len(), 3);
        assert!(parsed.skipped.is_empty());
        assert_eq!(parsed.nodes[0].option("alpn"), Some(&serde_json::json!([])));
        assert!(parsed.nodes[1].option("alpn").is_none());
        assert!(parsed.nodes[2].option("alpn").is_none());

        let empty_metadata = parse_anytls("client-metadata: \"\"");
        assert_eq!(empty_metadata.nodes.len(), 1);
        assert_eq!(
            empty_metadata.nodes[0].option("client-metadata"),
            Some(&serde_json::json!(""))
        );
        let max_metadata = parse_anytls(&format!("client-metadata: \"{}\"", "m".repeat(1024)));
        assert_eq!(max_metadata.nodes.len(), 1);
        assert_eq!(
            max_metadata.nodes[0]
                .option("client-metadata")
                .and_then(serde_json::Value::as_str)
                .map(str::len),
            Some(1024)
        );
        let multibyte_metadata = parse_anytls(&format!("client-metadata: \"{}\"", "é".repeat(512)));
        assert_eq!(multibyte_metadata.nodes.len(), 1);
        let too_long_metadata = parse_anytls(&format!("client-metadata: \"{}\"", "m".repeat(1025)));
        assert!(too_long_metadata.nodes.is_empty());
        let too_long_multibyte_metadata =
            parse_anytls(&format!("client-metadata: \"{}\"", "é".repeat(513)));
        assert!(too_long_multibyte_metadata.nodes.is_empty());
        let control_metadata = parse_anytls(&format!(
            "client-metadata: {}",
            serde_json::to_string("m\u{1}").unwrap()
        ));
        assert!(control_metadata.nodes.is_empty());
        let non_string_metadata = parse_anytls("client-metadata: 123");
        assert!(non_string_metadata.nodes.is_empty());
    }

    #[test]
    fn mihomo_anytls_validates_tls_names_fingerprints_and_client_certificates() {
        let parse_anytls = |fields: &str| {
            parse_profile_detailed(&format!(
                "proxies:\n  - name: anytls-tls\n    type: anytls\n    server: anytls.fixture.invalid\n    port: 443\n    password: synthetic-password\n    {fields}\n"
            ))
            .unwrap()
        };

        for (sni, valid) in [("s".repeat(253), true), ("s".repeat(254), false)] {
            let parsed = parse_anytls(&format!("sni: \"{sni}\""));
            assert_eq!(parsed.nodes.len(), usize::from(valid));
        }
        for fields in ["sni: \"bad host\"", "sni: 123"] {
            let parsed = parse_anytls(fields);
            assert!(parsed.nodes.is_empty(), "{fields}");
        }
        let null_sni = parse_anytls("sni: null");
        assert_eq!(null_sni.nodes.len(), 1);
        assert_eq!(
            null_sni.nodes[0].option("sni"),
            Some(&serde_json::json!(null))
        );
        let empty_sni = parse_anytls("sni: \"\"");
        assert_eq!(empty_sni.nodes.len(), 1);
        assert_eq!(
            empty_sni.nodes[0].option("sni"),
            Some(&serde_json::json!(""))
        );
        let absent_sni = parse_anytls("");
        assert_eq!(absent_sni.nodes.len(), 1);
        assert!(absent_sni.nodes[0].option("sni").is_none());
        let undeclared_servername = parse_anytls("servername: other.fixture.invalid");
        assert_eq!(undeclared_servername.nodes.len(), 1);
        assert!(undeclared_servername.nodes[0].option("sni").is_none());
        let explicit_sni_with_servername =
            parse_anytls("sni: explicit.fixture.invalid\n    servername: other.fixture.invalid");
        assert_eq!(explicit_sni_with_servername.nodes.len(), 1);
        assert_eq!(
            explicit_sni_with_servername.nodes[0].option("sni"),
            Some(&serde_json::json!("explicit.fixture.invalid"))
        );

        let named = parse_anytls("name-cert-verify: verify.fixture.invalid");
        assert_eq!(named.nodes.len(), 1);
        assert_eq!(
            named.nodes[0].option("name-cert-verify"),
            Some(&serde_json::json!("verify.fixture.invalid"))
        );
        for fields in [
            "name-cert-verify: \"bad host\"",
            "name-cert-verify: 123",
            &format!("name-cert-verify: \"{}\"", "n".repeat(254)),
        ] {
            let parsed = parse_anytls(fields);
            assert!(parsed.nodes.is_empty(), "{fields}");
        }

        let fingerprint = "0123456789abcdef".repeat(4);
        let valid_identity = format!(
            "client-fingerprint: chrome\n    fingerprint: \"{fingerprint}\"\n    skip-cert-verify: false"
        );
        let parsed = parse_anytls(&valid_identity);
        assert_eq!(parsed.nodes.len(), 1);
        assert_eq!(
            parsed.nodes[0].option("fp"),
            Some(&serde_json::json!("chrome"))
        );
        assert_eq!(
            parsed.nodes[0].option("fingerprint"),
            Some(&serde_json::json!(fingerprint))
        );
        assert_eq!(
            parsed.nodes[0].option("insecure"),
            Some(&serde_json::json!("false"))
        );
        let null_identity = parse_anytls("client-fingerprint: null\n    fingerprint: null");
        assert_eq!(null_identity.nodes.len(), 1);
        assert!(null_identity.nodes[0].option("fp").is_none());
        assert_eq!(
            null_identity.nodes[0].option("fingerprint"),
            Some(&serde_json::json!(null))
        );
        for (value, expected) in [("360", Some("360")), ("360.0", Some("360"))] {
            let numeric = parse_anytls(&format!("client-fingerprint: {value}"));
            assert_eq!(numeric.nodes.len(), 1);
            assert_eq!(
                numeric.nodes[0]
                    .option("fp")
                    .and_then(serde_json::Value::as_str),
                expected
            );
        }
        for value in ["\"\"", "none"] {
            let disabled = parse_anytls(&format!("client-fingerprint: {value}"));
            assert_eq!(disabled.nodes.len(), 1);
            assert!(disabled.nodes[0].option("fp").is_none());
        }
        let colon_fingerprint = "01:23:45:67:89:ab:cd:ef".repeat(4);
        let colon_pin = parse_anytls(&format!("fingerprint: \"{colon_fingerprint}\""));
        assert_eq!(colon_pin.nodes.len(), 1);
        let empty_pin = parse_anytls("fingerprint: \"\"");
        assert_eq!(empty_pin.nodes.len(), 1);
        assert_eq!(
            empty_pin.nodes[0].option("fingerprint"),
            Some(&serde_json::json!(""))
        );

        for fields in [
            "client-fingerprint: unknown",
            "client-fingerprint: Chrome",
            "client-fingerprint: 123",
            "fingerprint: chrome",
            "fingerprint: 123",
            "tls: false\n    client-fingerprint: unknown",
            "tls: false\n    fingerprint: chrome",
            "tls: false\n    ech-opts:\n      enable: true\n      config: not-base64!",
        ] {
            let parsed = parse_anytls(fields);
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
        let tls_false_valid = parse_anytls(
            "tls: false\n    client-fingerprint: chrome\n    shadow-tls-opts:\n      version: 3\n      password: synthetic-shadow-password",
        );
        assert_eq!(tls_false_valid.nodes.len(), 1);
        assert!(tls_false_valid.skipped.is_empty());
        assert_eq!(
            tls_false_valid.nodes[0].option("tls"),
            Some(&serde_json::json!(false))
        );
        assert_eq!(
            tls_false_valid.nodes[0].option("fp"),
            Some(&serde_json::json!("chrome"))
        );
        let tls_true = parse_anytls("tls: true\n    client-fingerprint: chrome");
        assert_eq!(tls_true.nodes.len(), 1);
        assert!(tls_true.skipped.is_empty());
        assert_eq!(
            tls_true.nodes[0].option("tls"),
            Some(&serde_json::json!(true))
        );
        assert_eq!(
            tls_true.nodes[0].option("fp"),
            Some(&serde_json::json!("chrome"))
        );
        assert!(tls_true.nodes[0].option("security").is_none());

        // AnyTLS has no structured tls field in its pinned source option
        // type. Null is inert; scalar values are preserved opaquely above.
        // Do not infer support for an undocumented nested tls mapping.
        {
            let inert_tls = "tls: null";
            let parsed = parse_anytls(&format!("sni: explicit.fixture.invalid\n    {inert_tls}"));
            assert_eq!(parsed.nodes.len(), 1, "{inert_tls}");
            assert!(parsed.skipped.is_empty(), "{inert_tls}");
            assert!(parsed.nodes[0].option("security").is_none(), "{inert_tls}");
            assert!(parsed.nodes[0].option("tls").is_some(), "{inert_tls}");
            assert_eq!(
                parsed.nodes[0].option("sni"),
                Some(&serde_json::json!("explicit.fixture.invalid")),
                "{inert_tls}"
            );
            assert!(parsed.nodes[0].option("alpn").is_none(), "{inert_tls}");
            assert!(parsed.nodes[0].option("fp").is_none(), "{inert_tls}");
        }

        let ech_query = parse_anytls(
            "ech-opts:\n      enable: true\n      query-server-name: ech.fixture.invalid",
        );
        assert_eq!(ech_query.nodes.len(), 1);
        assert_eq!(
            ech_query.nodes[0].option("ech-opts").unwrap()["query-server-name"],
            "ech.fixture.invalid"
        );
        let ech_query_with_config = parse_anytls(
            "ech-opts:\n      enable: true\n      config: AA==\n      query-server-name: ech.fixture.invalid",
        );
        assert_eq!(ech_query_with_config.nodes.len(), 1);
        assert_eq!(
            ech_query_with_config.nodes[0].option("ech-opts").unwrap()["query-server-name"],
            "ech.fixture.invalid"
        );
        let ech_disabled_malformed = parse_anytls(
            "ech-opts:\n      enable: false\n      config: not-base64!\n      query-server-name: \"bad host\"",
        );
        assert_eq!(ech_disabled_malformed.nodes.len(), 1);
        assert!(ech_disabled_malformed.skipped.is_empty());
        let ech_disabled_zero = parse_anytls(
            "ech-opts:\n      enable: 0\n      config: not-base64!\n      query-server-name: \"bad host\"",
        );
        assert_eq!(ech_disabled_zero.nodes.len(), 1);
        assert!(ech_disabled_zero.skipped.is_empty());
        let ech_enabled_numeric = parse_anytls("ech-opts:\n      enable: 1\n      config: AA==");
        assert_eq!(ech_enabled_numeric.nodes.len(), 1);
        let ech_enabled_negative = parse_anytls("ech-opts:\n      enable: -1\n      config: AA==");
        assert_eq!(ech_enabled_negative.nodes.len(), 1);
        let ech_null = parse_anytls("ech-opts: null");
        assert_eq!(ech_null.nodes.len(), 1);
        assert_eq!(
            ech_null.nodes[0].option("ech-opts"),
            Some(&serde_json::json!(null))
        );
        let invalid_ech_query = parse_anytls(
            "tls: false\n    ech-opts:\n      enable: true\n      query-server-name: \"bad host\"",
        );
        assert!(invalid_ech_query.nodes.is_empty());
        let invalid_ech_numeric =
            parse_anytls("ech-opts:\n      enable: 1\n      config: not-base64!");
        assert!(invalid_ech_numeric.nodes.is_empty());

        let valid_pairs = r#"proxies:
  - name: anytls-null-pair
    type: anytls
    server: anytls.fixture.invalid
    port: 443
    password: synthetic-password
    certificate: null
    private-key: null
  - name: anytls-empty-pair
    type: anytls
    server: anytls.fixture.invalid
    port: 443
    password: synthetic-password
    certificate: ""
    private-key: ""
  - name: anytls-whitespace-pair
    type: anytls
    server: anytls.fixture.invalid
    port: 443
    password: synthetic-password
    certificate: " "
    private-key: " "
  - name: anytls-provided-pair
    type: anytls
    server: anytls.fixture.invalid
    port: 443
    password: synthetic-password
    certificate: /tmp/synthetic-client.crt
    private-key: /tmp/synthetic-client.key
"#;
        let parsed = parse_profile_detailed(valid_pairs).unwrap();
        assert_eq!(parsed.nodes.len(), 4);
        assert!(parsed.skipped.is_empty());
        assert_eq!(
            parsed.nodes[0].option("certificate"),
            Some(&serde_json::json!(null))
        );
        assert_eq!(
            parsed.nodes[0].option("private-key"),
            Some(&serde_json::json!(null))
        );
        assert_eq!(
            parsed.nodes[1].option("certificate"),
            Some(&serde_json::json!(""))
        );
        assert_eq!(
            parsed.nodes[1].option("private-key"),
            Some(&serde_json::json!(""))
        );
        assert_eq!(
            parsed.nodes[3].option("certificate"),
            Some(&serde_json::json!("/tmp/synthetic-client.crt"))
        );
        assert_eq!(
            parsed.nodes[3].option("private-key"),
            Some(&serde_json::json!("/tmp/synthetic-client.key"))
        );
        let pair_debug = format!("{:?}", parsed.nodes[3]);
        assert!(!pair_debug.contains("/tmp/synthetic-client.crt"));
        assert!(!pair_debug.contains("/tmp/synthetic-client.key"));

        let null_name_verify = parse_anytls("name-cert-verify: null");
        assert_eq!(null_name_verify.nodes.len(), 1);
        assert_eq!(
            null_name_verify.nodes[0].option("name-cert-verify"),
            Some(&serde_json::json!(null))
        );
        let null_skip_verify = parse_anytls("skip-cert-verify: null");
        assert_eq!(null_skip_verify.nodes.len(), 1);
        assert!(null_skip_verify.nodes[0].option("insecure").is_none());

        for fields in [
            "certificate: /tmp/synthetic-client.crt",
            "private-key: /tmp/synthetic-client.key",
            "certificate: /tmp/synthetic-client.crt\n    private-key: \"\"",
            "certificate: \"\"\n    private-key: /tmp/synthetic-client.key",
            "certificate: null\n    private-key: /tmp/synthetic-client.key",
            "certificate: \" \"\n    private-key: \"\"",
            "certificate: 123\n    private-key: /tmp/synthetic-client.key",
            "certificate: /tmp/synthetic-client.crt\n    private-key: 123",
        ] {
            let parsed = parse_anytls(fields);
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn mihomo_anytls_validates_nested_mode_boundaries() {
        let parse_anytls = |fields: &str| {
            parse_profile_detailed(&format!(
                "proxies:\n  - name: anytls-mode\n    type: anytls\n    server: anytls.fixture.invalid\n    port: 443\n    password: synthetic-password\n    {fields}\n"
            ))
            .unwrap()
        };

        let inactive = parse_anytls(
            "shadow-tls-opts:\n      version: 0\n      password: \"\"\n    restls-opts:\n      password: \"\"\n      version-hint: \"\"\n      restls-script: \"\"\n    jls-opts:\n      username: \"\"\n      password: \"\"",
        );
        assert_eq!(inactive.nodes.len(), 1);
        assert!(inactive.skipped.is_empty());
        assert!(inactive.nodes[0].option("shadow_tls_opts").is_some());
        assert!(inactive.nodes[0].option("restls_opts").is_some());
        assert!(inactive.nodes[0].option("jls_opts").is_some());

        let inactive_nulls =
            parse_anytls("shadow-tls-opts: null\n    restls-opts: null\n    jls-opts: null");
        assert_eq!(inactive_nulls.nodes.len(), 1);
        assert!(inactive_nulls.skipped.is_empty());
        assert_eq!(
            inactive_nulls.nodes[0].option("shadow_tls_opts"),
            Some(&serde_json::json!(null))
        );
        assert_eq!(
            inactive_nulls.nodes[0].option("restls_opts"),
            Some(&serde_json::json!(null))
        );
        assert_eq!(
            inactive_nulls.nodes[0].option("jls_opts"),
            Some(&serde_json::json!(null))
        );

        let shadow_version_without_password =
            parse_anytls("shadow-tls-opts:\n      version: 3\n      password: \"\"");
        assert_eq!(shadow_version_without_password.nodes.len(), 1);
        assert!(shadow_version_without_password.skipped.is_empty());
        let restls_active = parse_anytls(
            "restls-opts:\n      password: synthetic-restls-password\n      version-hint: tls13",
        );
        assert_eq!(restls_active.nodes.len(), 1);
        assert!(restls_active.skipped.is_empty());
        let shadow_whitespace_password =
            parse_anytls("shadow-tls-opts:\n      version: 0\n      password: \"   \"");
        assert_eq!(shadow_whitespace_password.nodes.len(), 1);
        assert!(shadow_whitespace_password.skipped.is_empty());
        let restls_uppercase_or_passwordless = parse_anytls(
            "restls-opts:\n      password: synthetic-restls-password\n      version-hint: TLS13\n      restls-script: 100?10<1,200~50",
        );
        assert_eq!(restls_uppercase_or_passwordless.nodes.len(), 1);
        assert!(restls_uppercase_or_passwordless.skipped.is_empty());
        let restls_passwordless = parse_anytls("restls-opts:\n      version-hint: tls13");
        assert_eq!(restls_passwordless.nodes.len(), 1);
        assert!(restls_passwordless.skipped.is_empty());
        let restls_all_empty_script =
            parse_anytls("restls-opts:\n      version-hint: tls13\n      restls-script: \"\"");
        assert_eq!(restls_all_empty_script.nodes.len(), 1);
        let jls_whitespace =
            parse_anytls("jls-opts:\n      username: \" \"\n      password: \" \"");
        assert_eq!(jls_whitespace.nodes.len(), 1);
        assert!(jls_whitespace.skipped.is_empty());

        let control_script = serde_json::to_string("bad\u{1}script").unwrap();
        let long_script = "s".repeat(4097);
        let invalid_fields = [
            "shadow-tls-opts:\n      version: 4\n      password: synthetic-shadow-password"
                .to_owned(),
            "shadow-tls-opts:\n      version: \"3\"\n      password: synthetic-shadow-password"
                .to_owned(),
            "shadow-tls-opts:\n      version: 3.0\n      password: synthetic-shadow-password"
                .to_owned(),
            "shadow-tls-opts:\n      version: v3\n      password: synthetic-shadow-password"
                .to_owned(),
            "shadow-tls-opts:\n      version: 3\n      password: synthetic-shadow-password\n      unexpected: true".to_owned(),
            "shadow-tls-opts:\n      version: 3\n      password: 123".to_owned(),
            "restls-opts:\n      password: synthetic-restls-password".to_owned(),
            "restls-opts:\n      password: synthetic-restls-password\n      version-hint: tls14".to_owned(),
            "restls-opts:\n      password: synthetic-restls-password\n      version-hint: tls13\n      restls-script: garbage".to_owned(),
            "restls-opts:\n      password: synthetic-restls-password\n      version-hint: tls13\n      restls-script: '250?100<255'".to_owned(),
            format!("restls-opts:\n      password: synthetic-restls-password\n      version-hint: tls13\n      restls-script: {control_script}"),
            format!("restls-opts:\n      password: synthetic-restls-password\n      version-hint: tls13\n      restls-script: \"{long_script}\""),
            "restls-opts:\n      password: synthetic-restls-password\n      version-hint: tls13\n      unexpected: true".to_owned(),
            "jls-opts:\n      username: synthetic-user".to_owned(),
            "jls-opts:\n      password: synthetic-jls-password".to_owned(),
            "jls-opts:\n      username: \" \"\n      password: \"\"".to_owned(),
            "jls-opts:\n      username: synthetic-user\n      password: 123".to_owned(),
            "jls-opts:\n      username: synthetic-user\n      password: synthetic-jls-password\n      unexpected: true".to_owned(),
            "shadow-tls-opts:\n      version: 3\n      password: synthetic-shadow-password\n    jls-opts:\n      username: synthetic-user\n      password: synthetic-jls-password".to_owned(),
            "restls-opts:\n      password: synthetic-restls-password\n      version-hint: tls13\n    jls-opts:\n      username: synthetic-user\n      password: synthetic-jls-password".to_owned(),
        ];
        for fields in invalid_fields {
            let parsed = parse_anytls(&fields);
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }
    }

    #[test]
    fn mihomo_anytls_validates_session_and_boolean_boundaries() {
        let parse_anytls = |fields: &str| {
            parse_profile_detailed(&format!(
                "proxies:\n  - name: anytls-session\n    type: anytls\n    server: anytls.fixture.invalid\n    port: 443\n    password: synthetic-password\n    {fields}\n"
            ))
            .unwrap()
        };

        let max = parse_anytls(
            "idle-session-check-interval: 9223372036\n    idle-session-timeout: 9223372036\n    min-idle-session: 4096",
        );
        assert_eq!(max.nodes.len(), 1);
        assert_eq!(
            max.nodes[0].option("idle_session_check_interval"),
            Some(&serde_json::json!("9223372036"))
        );
        assert_eq!(
            max.nodes[0].option("idle_session_timeout"),
            Some(&serde_json::json!("9223372036"))
        );
        assert_eq!(
            max.nodes[0].option("min_idle_session"),
            Some(&serde_json::json!("4096"))
        );
        let zero = parse_anytls(
            "idle-session-check-interval: 0\n    idle-session-timeout: 0\n    min-idle-session: 0",
        );
        assert_eq!(zero.nodes.len(), 1);
        assert_eq!(
            zero.nodes[0].option("idle_session_check_interval"),
            Some(&serde_json::json!("0"))
        );
        assert_eq!(
            zero.nodes[0].option("idle_session_timeout"),
            Some(&serde_json::json!("0"))
        );
        assert_eq!(
            zero.nodes[0].option("min_idle_session"),
            Some(&serde_json::json!("0"))
        );
        let negative = parse_anytls(
            "idle-session-check-interval: -1\n    idle-session-timeout: -1\n    min-idle-session: -1",
        );
        assert_eq!(negative.nodes.len(), 1);
        assert_eq!(
            negative.nodes[0].option("idle_session_check_interval"),
            Some(&serde_json::json!("-1"))
        );
        assert_eq!(
            negative.nodes[0].option("idle_session_timeout"),
            Some(&serde_json::json!("-1"))
        );
        assert_eq!(
            negative.nodes[0].option("min_idle_session"),
            Some(&serde_json::json!("-1"))
        );
        for fields in [
            "idle-session-check-interval: -1",
            "idle-session-timeout: -1",
            "idle-session-timeout: 60",
            "min-idle-session: -1",
            "min-idle-session: 4096",
            "idle-session-timeout: 1\n    min-idle-session: 4096",
        ] {
            let parsed = parse_anytls(fields);
            assert_eq!(parsed.nodes.len(), 1, "{fields}");
            assert!(parsed.skipped.is_empty(), "{fields}");
        }

        for fields in [
            "idle-session-check-interval: 9223372037",
            "idle-session-check-interval: -9223372037",
            "idle-session-timeout: 9223372037",
            "idle-session-timeout: -9223372037",
            "min-idle-session: 4097",
            "min-idle-session: 18446744073709551615",
            "idle-session-check-interval: 1.5",
            "idle-session-check-interval: \"30\"",
            "idle-session-check-interval: true",
            "idle-session-timeout: 1.5",
            "idle-session-timeout: \"60\"",
            "idle-session-timeout: true",
            "min-idle-session: 1.5",
            "min-idle-session: \"2\"",
            "min-idle-session: true",
        ] {
            let parsed = parse_anytls(fields);
            assert!(parsed.nodes.is_empty(), "{fields}");
            assert_eq!(parsed.skipped.len(), 1, "{fields}");
        }

        let booleans =
            parse_anytls("skip-cert-verify: true\n    udp: false\n    disable-reuse: true");
        assert_eq!(booleans.nodes.len(), 1);
        assert_eq!(
            booleans.nodes[0].option("insecure"),
            Some(&serde_json::json!("true"))
        );
        assert_eq!(
            booleans.nodes[0].option("udp"),
            Some(&serde_json::json!(false))
        );
        assert_eq!(
            booleans.nodes[0].option("disable-reuse"),
            Some(&serde_json::json!(true))
        );
        for field in ["skip-cert-verify", "udp", "disable-reuse"] {
            for value in ["\"true\"", "1", "[true]"] {
                let fields = format!("{field}: {value}");
                let parsed = parse_anytls(&fields);
                assert!(parsed.nodes.is_empty(), "{fields}");
                assert_eq!(parsed.skipped.len(), 1, "{fields}");
            }
        }
    }
}
