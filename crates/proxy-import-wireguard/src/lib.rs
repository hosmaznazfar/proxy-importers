//! WireGuard / AmneziaWG configuration importer.
use proxy_import_api::{
    DetectionResult, ImportDocument, ImportError, ImportInput, ImportOptions, Importer,
    ImporterMetadata,
};
use proxy_import_model::{
    ImportSource, ImportedProfile, OptionEntry, ProfileSection, Protocol, ProxyNode, SecretString,
};
use proxy_import_report::{
    ImportLocation, ImportWarning, WarningCategory, WarningSeverity, WarningSource,
    analyze_node_security,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{collections::BTreeMap, net::IpAddr};
const MAX_BYTES: usize = 2 * 1024 * 1024;
const MAX_PEERS: usize = 128;
const AWG_KEYS: &[&str] = &[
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
    "headerprotectionkey",
    "randomtrailers",
    "disablecookies",
    "contentpaddingaddition",
];
#[derive(Clone)]
struct Section {
    name: String,
    fields: Vec<(String, String)>,
}
fn sections(t: &str) -> Result<Vec<Section>, &'static str> {
    let mut out = Vec::new();
    let mut cur: Option<Section> = None;
    for raw in t.lines() {
        let l = raw.split('#').next().unwrap_or("").trim();
        if l.is_empty() {
            continue;
        }
        if l.starts_with('[') && l.ends_with(']') {
            if let Some(s) = cur.take() {
                out.push(s);
            }
            let name = l[1..l.len() - 1].trim().to_ascii_lowercase();
            if !matches!(name.as_str(), "interface" | "peer") {
                return Err("configuration contains an unsupported section");
            }
            cur = Some(Section {
                name,
                fields: Vec::new(),
            });
            continue;
        }
        let Some((k, v)) = l.split_once('=') else {
            return Err("invalid key/value line");
        };
        let key = k.trim().to_ascii_lowercase();
        if matches!(
            key.as_str(),
            "postup" | "postdown" | "preup" | "predown" | "saveconfig"
        ) {
            return Err("configuration contains a prohibited command/hook directive");
        }
        let section = cur.as_mut().ok_or("fields outside section")?;
        if section.fields.iter().any(|(existing, _)| existing == &key)
            && !matches!((section.name.as_str(), key.as_str()), ("interface", "address" | "dns") | ("peer", "allowedips"))
        {
            return Err("configuration contains a duplicate key in one section");
        }
        section.fields.push((key, v.trim().to_string()));
    }
    if let Some(s) = cur {
        out.push(s);
    }
    Ok(out)
}
fn get<'a>(s: &'a Section, k: &str) -> Option<&'a str> {
    s.fields
        .iter()
        .rev()
        .find(|(key, _)| key == k)
        .map(|(_, v)| v.as_str())
}
fn values(s: &Section, k: &str) -> Vec<String> {
    s.fields
        .iter()
        .filter(|(key, _)| key == k)
        .map(|(_, v)| v.clone())
        .collect()
}
fn awg(i: &Section) -> bool {
    i.fields.iter().any(|(k, _)| AWG_KEYS.contains(&k.as_str()))
}
fn detect_awg(t: &str) -> Option<bool> {
    let parsed = sections(t).ok()?;
    let interface = parsed.iter().find(|s| s.name == "interface")?;
    Some(awg(interface))
}
fn val(v: &str) -> Value {
    if v.contains(',') {
        json!(v.split(',').map(str::trim).collect::<Vec<_>>())
    } else {
        json!(v)
    }
}
fn valid_key(value: &str) -> bool {
    let Ok(decoded) = STANDARD.decode(value) else {
        return false;
    };
    decoded.len() == 32 && STANDARD.encode(decoded) == value
}
fn valid_host(value: &str) -> bool {
    if value.parse::<IpAddr>().is_ok() {
        return true;
    }
    let value = value.trim_end_matches('.');
    if value.is_empty() || value.len() > 253 {
        return false;
    }
    value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.as_bytes()[0].is_ascii_alphanumeric()
            && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}
fn parse_endpoint(value: &str) -> Result<(String, u16), &'static str> {
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let (host, suffix) = rest.split_once(']').ok_or("invalid bracketed endpoint")?;
        let port = suffix.strip_prefix(':').ok_or("Endpoint must include host and port")?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("bracketed endpoint host must be an IPv6 address");
        }
        (host, port)
    } else {
        let (host, port) = value.split_once(':').ok_or("Endpoint must include host and port")?;
        if port.contains(':') {
            return Err("IPv6 endpoints must use brackets");
        }
        (host, port)
    };
    if !valid_host(host) {
        return Err("invalid endpoint host");
    }
    let port = port.parse::<u16>().map_err(|_| "invalid endpoint port")?;
    if port == 0 {
        return Err("invalid endpoint port");
    }
    Ok((host.to_string(), port))
}
fn valid_ip_prefix(value: &str, allow_host: bool) -> bool {
    let (ip, prefix) = match value.split_once('/') {
        Some((ip, prefix)) => (ip, Some(prefix)),
        None if allow_host => (value, None),
        None => return false,
    };
    let Ok(address) = ip.parse::<IpAddr>() else {
        return false;
    };
    let Some(prefix) = prefix else {
        return true;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    prefix <= if address.is_ipv4() { 32 } else { 128 }
}
fn validate_interface_fields(section: &Section) -> Result<(), &'static str> {
    let private = get(section, "privatekey").ok_or("Interface missing PrivateKey")?;
    if !valid_key(private) {
        return Err("Interface PrivateKey must be canonical base64 encoding of exactly 32 bytes");
    }
    for value in values(section, "address") {
        for address in value.split(',').map(str::trim) {
            if !valid_ip_prefix(address, true) {
                return Err("Interface Address contains an invalid IP address or prefix");
            }
        }
    }
    for value in values(section, "dns") {
        for server in value.split(',').map(str::trim) {
            if server.is_empty() || !(server.parse::<IpAddr>().is_ok() || valid_host(server)) {
                return Err("Interface DNS contains an invalid IP address or search domain");
            }
        }
    }
    Ok(())
}
fn validate_peer_fields(section: &Section) -> Result<(), &'static str> {
    let public = get(section, "publickey").ok_or("Peer missing PublicKey")?;
    if !valid_key(public) {
        return Err("Peer PublicKey must be canonical base64 encoding of exactly 32 bytes");
    }
    if let Some(key) = get(section, "presharedkey") {
        if !valid_key(key) {
            return Err("Peer PresharedKey must be canonical base64 encoding of exactly 32 bytes");
        }
    }
    for value in values(section, "allowedips") {
        for network in value.split(',').map(str::trim) {
            if !valid_ip_prefix(network, false) {
                return Err("Peer AllowedIPs contains an invalid IP network or prefix");
            }
        }
    }
    if let Some(keepalive) = get(section, "persistentkeepalive") {
        if keepalive != "off" && keepalive.parse::<u16>().is_err() {
            return Err("PersistentKeepalive must be off or an integer from 0 to 65535");
        }
    }
    Ok(())
}
fn parse(t: &str, want_awg: bool) -> Result<ImportDocument, &'static str> {
    if t.len() > MAX_BYTES {
        return Err("configuration exceeds 2 MiB limit");
    }
    let ss = sections(t)?;
    let is = ss
        .iter()
        .filter(|s| s.name == "interface")
        .collect::<Vec<_>>();
    let ps = ss.iter().filter(|s| s.name == "peer").collect::<Vec<_>>();
    if is.len() != 1 || ps.is_empty() {
        return Err("must contain one [Interface] and at least one [Peer] section");
    }
    if ps.len() > MAX_PEERS {
        return Err("too many peers");
    }
    let i = is[0];
    let private = get(i, "privatekey").ok_or("Interface missing PrivateKey")?;
    if values(i, "address").is_empty() {
        return Err("Interface missing Address");
    }
    validate_interface_fields(i)?;
    let is_awg = awg(i);
    if is_awg != want_awg {
        return Err(if is_awg {
            "AmneziaWG-specific parameters found; select AmneziaWG"
        } else {
            "no AmneziaWG parameters detected"
        });
    }
    let mut pf = BTreeMap::new();
    for (k, v) in &i.fields {
        pf.insert(
            k.clone(),
            if k == "privatekey" {
                json!("[REDACTED]")
            } else {
                val(v)
            },
        );
    }
    let mut nodes = Vec::new();
    for (idx, p) in ps.iter().enumerate() {
        validate_peer_fields(p)?;
        let ep = get(p, "endpoint").ok_or("Peer missing Endpoint")?;
        let (h, port) = parse_endpoint(ep)?;
        let pubkey = get(p, "publickey").ok_or("Peer missing PublicKey")?;
        let mut ent = Vec::new();
        for (k, v) in &i.fields {
            if k != "privatekey" {
                ent.push(OptionEntry {
                    key: format!("interface.{k}"),
                    value: val(v),
                });
            }
        }
        for (k, v) in &p.fields {
            ent.push(OptionEntry {
                key: format!("peer.{k}"),
                value: val(v),
            });
        }
        nodes.push(
            ProxyNode::new(
                Protocol::WireGuard,
                h.into(),
                port,
                Some(format!("WireGuard peer {}", idx + 1)),
                Some(SecretString::new(pubkey)),
                Some(SecretString::new(private)),
                BTreeMap::new(),
                SecretString::new(""),
            )
            .with_option_entries(ent),
        );
    }
    pf.insert("addresses".into(), json!(values(i, "address")));
    pf.insert("dns".into(), json!(values(i, "dns")));
    pf.insert("peer_count".into(), json!(ps.len()));
    let fmt = if is_awg { "amneziawg" } else { "wireguard" };
    let mut d = ImportDocument {
        nodes,
        source: Some(ImportSource {
            importer_id: fmt.into(),
            format: fmt.into(),
            format_version: None,
            display_name: None,
        }),
        profile: Some(ImportedProfile {
            name: None,
            format: fmt.into(),
            format_version: None,
            sections: BTreeMap::from([("interface".into(), ProfileSection { fields: pf })]),
        }),
        ..ImportDocument::default()
    };
    d.report.imported_entries = d.nodes.len();
    for (nidx, n) in d.nodes.iter().enumerate() {
        for mut w in analyze_node_security(n) {
            w.importer_id = Some(fmt.into());
            w.location = Some(ImportLocation {
                entry: Some(nidx + 1),
                path: None,
                label: Some(format!("peer {}", nidx + 1)),
            });
            d.report.push_warning(w);
        }
    }
    if is_awg {
        d.report.push_warning(ImportWarning{source:WarningSource::Format,category:WarningCategory::UnsupportedSettings,severity:WarningSeverity::Warning,message:"AmneziaWG obfuscation parameters are preserved; destination must support the matching AmneziaWG version.".into(),developer_detail:Some("AWG-specific configuration fields are preserved in profile data; execution compatibility is consumer-specific.".into()),location:None,importer_id:Some("amneziawg".into())});
    }
    Ok(d)
}
pub fn parse_wireguard(t: &str) -> Result<ImportDocument, &'static str> {
    parse(t, false)
}
pub fn parse_amneziawg(t: &str) -> Result<ImportDocument, &'static str> {
    parse(t, true)
}
fn imp(i: &ImportInput<'_>, o: &ImportOptions, a: bool) -> Result<ImportDocument, ImportError> {
    if o.max_input_bytes.is_some_and(|m| i.bytes.len() > m) {
        return Err(ImportError::ResourceLimitExceeded(
            "input exceeds configured size limit".into(),
        ));
    }
    parse(i.text()?, a).map_err(|e| ImportError::InvalidInput(e.into()))
}
pub struct WireGuardImporter;
pub struct AmneziaWgImporter;
impl Importer for WireGuardImporter {
    fn metadata(&self) -> ImporterMetadata {
        ImporterMetadata {
            id: "wireguard".into(),
            display_name: "WireGuard configuration".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            extensions: vec!["conf".into()],
            mime_types: vec!["text/plain".into()],
            formats: vec!["WireGuard".into(), "WGTunnel".into()],
        }
    }
    fn detect(&self, i: &ImportInput<'_>) -> DetectionResult {
        if i.text().is_ok_and(|t| detect_awg(t) == Some(false)) {
            DetectionResult::probable("wireguard")
        } else {
            DetectionResult::none()
        }
    }
    fn import(
        &self,
        i: &ImportInput<'_>,
        o: &ImportOptions,
    ) -> Result<ImportDocument, ImportError> {
        imp(i, o, false)
    }
}
impl Importer for AmneziaWgImporter {
    fn metadata(&self) -> ImporterMetadata {
        ImporterMetadata {
            id: "amneziawg".into(),
            display_name: "AmneziaWG configuration".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            extensions: vec!["conf".into()],
            mime_types: vec!["text/plain".into()],
            formats: vec!["AmneziaWG".into()],
        }
    }
    fn detect(&self, i: &ImportInput<'_>) -> DetectionResult {
        if i.text().is_ok_and(|t| detect_awg(t) == Some(true)) {
            DetectionResult::probable("amneziawg")
        } else {
            DetectionResult::none()
        }
    }
    fn import(
        &self,
        i: &ImportInput<'_>,
        o: &ImportOptions,
    ) -> Result<ImportDocument, ImportError> {
        imp(i, o, true)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const WG: &str = "[Interface]\nPrivateKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress=10.8.0.2/32\nDNS=1.1.1.1\n[Peer]\nPublicKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nEndpoint=example.invalid:51820\nPresharedKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAllowedIPs=0.0.0.0/0, ::/0\n";
    const AW: &str = "[Interface]\nPrivateKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress=10.8.0.2/32\nJc=4\nS1=86\nH1=100-200\nI1=<r 128>\n[Peer]\nPublicKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nEndpoint=example.invalid:443\nAllowedIPs=0.0.0.0/0\n";
    #[test]
    fn wg() {
        let d = parse_wireguard(WG).unwrap();
        assert_eq!(d.nodes[0].port, 51820);
        assert_eq!(
            d.nodes[0].option("peer.presharedkey").unwrap(),
            &json!(KEY)
        );
        assert!(!format!("{:?}", d.nodes[0]).contains(KEY));
        assert_eq!(d.profile.unwrap().format, "wireguard");
    }
    #[test]
    fn awg_preserved() {
        let d = parse_amneziawg(AW).unwrap();
        assert_eq!(d.profile.unwrap().format, "amneziawg");
        assert_eq!(
            d.nodes[0].option("interface.h1").unwrap(),
            &json!("100-200")
        );
    }
    #[test]
    fn rejects_unknown_sections_and_duplicate_keys() {
        let unknown = format!("{WG}[PeerExtra]\nPublicKey=ignored\n");
        assert!(parse_wireguard(&unknown).is_err());

        let duplicate = WG.replace(
            "PrivateKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
            "PrivateKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nPrivateKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
        );
        assert!(parse_wireguard(&duplicate).is_err());

        let duplicate_peer = WG.replace(
            "Endpoint=example.invalid:51820\n",
            "Endpoint=example.invalid:51820\nEndpoint=other.invalid:51820\n",
        );
        assert!(parse_wireguard(&duplicate_peer).is_err());
    }

    #[test]
    fn rejects_empty_or_whitespace_endpoint_hosts() {
        for endpoint in [":51820", "bad host:51820"] {
            let input = WG.replace("example.invalid:51820", endpoint);
            assert!(parse_wireguard(&input).is_err());
        }
    }

    #[test]
    fn repeated_wg_quick_fields_and_allowed_ips_are_preserved() {
        let input = WG.replace("Address=10.8.0.2/32\\n", "Address=10.8.0.2/32\\nAddress=fd00::2/128\\n")
            .replace("DNS=1.1.1.1\\n", "DNS=1.1.1.1\\nDNS=example.org\\n")
            .replace("AllowedIPs=0.0.0.0/0, ::/0\\n", "AllowedIPs=0.0.0.0/0\\nAllowedIPs=::/0\\n");
        let d = parse_wireguard(&input).unwrap();
        assert_eq!(d.nodes[0].option_entries.iter().filter(|e| e.key == "peer.allowedips").count(), 2);
        let profile = d.profile.unwrap();
        assert_eq!(profile.sections["interface"].fields["addresses"].as_array().unwrap().len(), 2);
        assert_eq!(profile.sections["interface"].fields["dns"].as_array().unwrap().len(), 2);
    }
    #[test]
    fn validates_wireguard_key_endpoint_network_and_keepalive_fields() {
        for (from, to) in [
            ("PublicKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "PublicKey=not-base64"),
            ("Endpoint=example.invalid:51820", "Endpoint=bad..host:51820"),
            ("AllowedIPs=0.0.0.0/0, ::/0", "AllowedIPs=10.0.0.0/33"),
        ] {
            assert!(parse_wireguard(&WG.replace(from, to)).is_err());
        }
        let invalid_keepalive = WG.replace("AllowedIPs=0.0.0.0/0, ::/0\\n", "AllowedIPs=0.0.0.0/0\\nPersistentKeepalive=65536\\n");
        assert!(parse_wireguard(&invalid_keepalive).is_err());
    }
    #[test]
    fn parses_bracketed_ipv6_endpoint() {
        let input = WG.replace("example.invalid:51820", "[2001:db8::1]:51820");
        let d = parse_wireguard(&input).unwrap();
        assert_eq!(d.nodes[0].server, "2001:db8::1");
    }
    #[test]
    fn reject_script_directives() {
        assert!(parse_wireguard("[Interface]\nPrivateKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress=1.2.3.4\nPostUp=script\n[Peer]\nPublicKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nEndpoint=host:123\n").is_err());
    }
    #[test]
    fn awg_rejected_by_standard() {
        assert!(parse_wireguard(AW).is_err());
    }
    #[test]
    fn awg_detection_is_scoped_to_interface_section() {
        let ordinary = "[Interface]
PrivateKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address=10.0.0.1/32
[Peer]
PublicKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Endpoint=host:123
Jc=4
";
        assert_eq!(detect_awg(ordinary), Some(false));
        assert_eq!(detect_awg(AW), Some(true));
    }
}
