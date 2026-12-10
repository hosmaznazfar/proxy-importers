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
use serde_json::{Value, json};
use std::collections::BTreeMap;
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
        if section.fields.iter().any(|(existing, _)| existing == &key) {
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
        let ep = get(p, "endpoint").ok_or("Peer missing Endpoint")?;
        let (h, po) = ep
            .rsplit_once(':')
            .ok_or("Endpoint must include host and port")?;
        let h = h.trim_matches(['[', ']']);
        if h.is_empty() || h.chars().any(char::is_whitespace) {
            return Err("invalid endpoint host");
        }
        let port = po.parse::<u16>().map_err(|_| "invalid endpoint port")?;
        if port == 0 {
            return Err("invalid endpoint port");
        }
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
    const WG: &str = "[Interface]\nPrivateKey=private-fixture\nAddress=10.8.0.2/32\nDNS=1.1.1.1\n[Peer]\nPublicKey=public-fixture\nEndpoint=example.invalid:51820\nPresharedKey=psk-fixture\nAllowedIPs=0.0.0.0/0, ::/0\n";
    const AW: &str = "[Interface]\nPrivateKey=private-fixture\nAddress=10.8.0.2/32\nJc=4\nS1=86\nH1=100-200\nI1=<r 128>\n[Peer]\nPublicKey=public-fixture\nEndpoint=example.invalid:443\nAllowedIPs=0.0.0.0/0\n";
    #[test]
    fn wg() {
        let d = parse_wireguard(WG).unwrap();
        assert_eq!(d.nodes[0].port, 51820);
        assert_eq!(
            d.nodes[0].option("peer.presharedkey").unwrap(),
            &json!("psk-fixture")
        );
        assert!(!format!("{:?}", d.nodes[0]).contains("psk-fixture"));
        assert!(!format!("{:?}", d.nodes[0]).contains("private-fixture"));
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
            "PrivateKey=private-fixture\n",
            "PrivateKey=private-fixture\nPrivateKey=other-key\n",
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
    fn reject_script_directives() {
        assert!(parse_wireguard("[Interface]\nPrivateKey=x\nAddress=1.2.3.4\nPostUp=script\n[Peer]\nPublicKey=y\nEndpoint=host:123\n").is_err());
    }
    #[test]
    fn awg_rejected_by_standard() {
        assert!(parse_wireguard(AW).is_err());
    }
    #[test]
    fn awg_detection_is_scoped_to_interface_section() {
        let ordinary = "[Interface]
PrivateKey=x
Address=10.0.0.1/32
[Peer]
PublicKey=y
Endpoint=host:123
Jc=4
";
        assert_eq!(detect_awg(ordinary), Some(false));
        assert_eq!(detect_awg(AW), Some(true));
    }
}
