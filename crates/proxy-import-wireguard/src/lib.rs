//! WireGuard / AmneziaWG configuration importer.
use base64::{Engine as _, engine::general_purpose::STANDARD};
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
    "rekeyaftertime",
    "rekeytimeout",
    "rejectaftertime",
    "keepalivetimeout",
    "maxhandshakeattempts",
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
        if matches!(key.as_str(), "postup" | "postdown" | "preup" | "predown") {
            return Err("configuration contains a prohibited command/hook directive");
        }
        let section = cur.as_mut().ok_or("fields outside section")?;
        if section.fields.iter().any(|(existing, _)| existing == &key)
            && !matches!(
                (section.name.as_str(), key.as_str()),
                ("interface", "address" | "dns") | ("peer", "allowedips")
            )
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
fn awg_generation(section: &Section) -> &'static str {
    if section.fields.iter().any(|(key, _)| {
        matches!(
            key.as_str(),
            "headerprotectionkey"
                | "contentpaddingaddition"
                | "rekeyaftertime"
                | "rekeytimeout"
                | "rejectaftertime"
                | "keepalivetimeout"
                | "maxhandshakeattempts"
                | "randomtrailers"
                | "disablecookies"
        )
    }) {
        "3.1"
    } else if section.fields.iter().any(|(key, value)| {
        matches!(key.as_str(), "s3" | "s4")
            || (matches!(key.as_str(), "h1" | "h2" | "h3" | "h4") && value.contains('-'))
    }) {
        "2.0"
    } else if section
        .fields
        .iter()
        .any(|(key, _)| matches!(key.as_str(), "i1" | "i2" | "i3" | "i4" | "i5"))
    {
        "1.5"
    } else {
        "1.x"
    }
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
    let value = value.strip_suffix('.').unwrap_or(value);
    if value.is_empty() || value.ends_with('.') || value.len() > 253 {
        return false;
    }
    value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.as_bytes()[0].is_ascii_alphanumeric()
            && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}
fn parse_endpoint(value: &str) -> Result<(String, u16), &'static str> {
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let (host, suffix) = rest.split_once(']').ok_or("invalid bracketed endpoint")?;
        let port = suffix
            .strip_prefix(':')
            .ok_or("Endpoint must include host and port")?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("bracketed endpoint host must be an IPv6 address");
        }
        (host, port)
    } else {
        let (host, port) = value
            .split_once(':')
            .ok_or("Endpoint must include host and port")?;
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
    if let Some(port) = get(section, "listenport")
        && port.parse::<u16>().is_err()
    {
        return Err("Interface ListenPort must be an unsigned 16-bit port");
    }
    if let Some(mark) = get(section, "fwmark")
        && !valid_fwmark(mark)
    {
        return Err(
            "Interface FwMark must be off or a 32-bit unsigned integer (decimal or 0x-prefixed hexadecimal)",
        );
    }
    if let Some(mtu) = get(section, "mtu")
        && !mtu.parse::<u32>().is_ok_and(|mtu| mtu > 0)
    {
        return Err("Interface MTU must be a non-zero unsigned 32-bit integer");
    }
    if let Some(table) = get(section, "table")
        && table != "auto"
        && table != "off"
        && table.parse::<u32>().is_err()
    {
        return Err("Interface Table must be auto, off, or an unsigned 32-bit table ID");
    }
    if let Some(save) = get(section, "saveconfig")
        && !matches!(save.to_ascii_lowercase().as_str(), "true" | "false")
    {
        return Err("Interface SaveConfig must be true or false");
    }
    Ok(())
}
fn valid_fwmark(value: &str) -> bool {
    if matches!(value, "off" | "0") {
        return true;
    }
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        !hex.is_empty() && u32::from_str_radix(hex, 16).is_ok()
    } else {
        value.parse::<u32>().is_ok()
    }
}
fn validate_peer_fields(section: &Section) -> Result<(), &'static str> {
    let public = get(section, "publickey").ok_or("Peer missing PublicKey")?;
    if !valid_key(public) {
        return Err("Peer PublicKey must be canonical base64 encoding of exactly 32 bytes");
    }
    if let Some(key) = get(section, "presharedkey")
        && !valid_key(key)
    {
        return Err("Peer PresharedKey must be canonical base64 encoding of exactly 32 bytes");
    }
    for value in values(section, "allowedips") {
        for network in value.split(',').map(str::trim) {
            if !valid_ip_prefix(network, false) {
                return Err("Peer AllowedIPs contains an invalid IP network or prefix");
            }
        }
    }
    if let Some(keepalive) = get(section, "persistentkeepalive")
        && keepalive != "off"
        && keepalive.parse::<u16>().is_err()
    {
        return Err("PersistentKeepalive must be off or an integer from 0 to 65535");
    }
    Ok(())
}
fn parse_range_u16(value: &str) -> Option<(u16, u16)> {
    if matches!(value, "off" | "(off)") {
        return Some((0, 0));
    }
    let (min, max) = match value.split_once('-') {
        Some((min, max)) => (min.parse::<u16>().ok()?, max.parse::<u16>().ok()?),
        None => {
            let value = value.parse::<u16>().ok()?;
            (value, value)
        }
    };
    (min <= max).then_some((min, max))
}
fn parse_range_u32(value: &str) -> Option<(u32, u32)> {
    if matches!(value, "off" | "(off)") {
        return Some((0, 0));
    }
    let (min, max) = match value.split_once('-') {
        Some((min, max)) => (min.parse::<u32>().ok()?, max.parse::<u32>().ok()?),
        None => {
            let value = value.parse::<u32>().ok()?;
            (value, value)
        }
    };
    (min <= max).then_some((min, max))
}
fn valid_cps(value: &str) -> bool {
    let mut remaining = value.trim();
    if remaining.is_empty() {
        return false;
    }
    let mut timestamp_seen = false;
    while !remaining.is_empty() {
        let Some(after_open) = remaining.strip_prefix('<') else {
            return false;
        };
        let Some((tag, tail)) = after_open.split_once('>') else {
            return false;
        };
        let mut parts = tag.split_ascii_whitespace();
        let Some(kind) = parts.next() else {
            return false;
        };
        let argument = parts.next();
        if parts.next().is_some() {
            return false;
        }
        let valid = match (kind, argument) {
            ("t", None) if !timestamp_seen => {
                timestamp_seen = true;
                true
            }
            ("b", Some(bytes)) => {
                let hex = bytes.strip_prefix("0x").unwrap_or(bytes);
                !hex.is_empty() && hex.len() % 2 == 0 && hex.bytes().all(|b| b.is_ascii_hexdigit())
            }
            ("r" | "rc" | "rd", Some(length)) => {
                length.parse::<u16>().is_ok_and(|length| length <= 1000)
            }
            _ => false,
        };
        if !valid {
            return false;
        }
        remaining = tail.trim_start();
    }
    true
}
fn validate_amneziawg_fields(section: &Section) -> Result<(), &'static str> {
    for (key, value) in &section.fields {
        if matches!(
            key.as_str(),
            "jc" | "jmin" | "jmax" | "s1" | "s2" | "s3" | "s4"
        ) && value.parse::<u16>().is_err()
        {
            return Err("AmneziaWG Jc/Jmin/Jmax/S1-S4 values must be unsigned 16-bit integers");
        }
        if matches!(key.as_str(), "h1" | "h2" | "h3" | "h4") && parse_range_u32(value).is_none() {
            return Err("AmneziaWG H1-H4 values must be uint32 values or ascending uint32 ranges");
        }
        if matches!(
            key.as_str(),
            "contentpaddingaddition"
                | "rekeyaftertime"
                | "rekeytimeout"
                | "rejectaftertime"
                | "keepalivetimeout"
                | "maxhandshakeattempts"
        ) && parse_range_u16(value).is_none()
        {
            return Err(
                "AmneziaWG padding and timing values must be uint16 values or ascending uint16 ranges",
            );
        }
        if matches!(key.as_str(), "randomtrailers" | "disablecookies")
            && !matches!(value.as_str(), "on" | "off")
        {
            return Err("AmneziaWG RandomTrailers and DisableCookies must be on or off");
        }
        if key == "headerprotectionkey" && !valid_key(value) {
            return Err(
                "AmneziaWG HeaderProtectionKey must be canonical base64 encoding of exactly 32 bytes",
            );
        }
        if matches!(key.as_str(), "i1" | "i2" | "i3" | "i4" | "i5") && !valid_cps(value) {
            return Err(
                "AmneziaWG CPS I1-I5 contains invalid tag syntax or an out-of-range length",
            );
        }
    }
    let junk_min = get(section, "jmin")
        .unwrap_or("0")
        .parse::<u16>()
        .map_err(|_| "AmneziaWG Jmin must be an unsigned 16-bit integer")?;
    let junk_max = get(section, "jmax")
        .unwrap_or("0")
        .parse::<u16>()
        .map_err(|_| "AmneziaWG Jmax must be an unsigned 16-bit integer")?;
    if junk_min > junk_max {
        return Err("AmneziaWG Jmin must not be greater than Jmax");
    }
    let mut headers = Vec::new();
    for (index, key) in ["h1", "h2", "h3", "h4"].iter().enumerate() {
        let default = (index as u32 + 1, index as u32 + 1);
        let range = get(section, key)
            .and_then(parse_range_u32)
            .filter(|range| *range != (0, 0))
            .unwrap_or(default);
        headers.push(range);
    }
    for left in 0..headers.len() {
        for right in left + 1..headers.len() {
            if headers[left].0 <= headers[right].1 && headers[right].0 <= headers[left].1 {
                return Err("AmneziaWG H1-H4 header ranges must not overlap");
            }
        }
    }
    if get(section, "headerprotectionkey").is_some() {
        for key in ["s1", "s2", "s3", "s4"] {
            if get(section, key)
                .and_then(|v| v.parse::<u16>().ok())
                .is_none_or(|v| v < 12)
            {
                return Err("AmneziaWG HeaderProtectionKey requires S1-S4 to each be at least 12");
            }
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
    if is_awg {
        validate_amneziawg_fields(i)?;
    }
    if is_awg != want_awg {
        return Err(if is_awg {
            "AmneziaWG-specific parameters found; select AmneziaWG"
        } else {
            "no AmneziaWG parameters detected"
        });
    }
    let mut pf = BTreeMap::new();
    if is_awg {
        pf.insert(
            "minimum_feature_generation".into(),
            json!(awg_generation(i)),
        );
    }
    for (k, v) in &i.fields {
        pf.insert(
            k.clone(),
            if matches!(k.as_str(), "privatekey" | "headerprotectionkey") {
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
                h,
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
        assert_eq!(d.nodes[0].option("peer.presharedkey").unwrap(), &json!(KEY));
        assert!(!format!("{:?}", d.nodes[0]).contains(KEY));
        assert_eq!(d.profile.unwrap().format, "wireguard");
    }
    #[test]
    fn awg_preserved() {
        let d = parse_amneziawg(AW).unwrap();
        assert_eq!(d.profile.as_ref().unwrap().format, "amneziawg");
        assert_eq!(
            d.profile.as_ref().unwrap().sections["interface"].fields["minimum_feature_generation"],
            json!("2.0")
        );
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
        for endpoint in [":51820", "bad host:51820", "example.invalid..:51820"] {
            let input = WG.replace("example.invalid:51820", endpoint);
            assert!(parse_wireguard(&input).is_err());
        }
    }

    #[test]
    fn repeated_wg_quick_fields_and_allowed_ips_are_preserved() {
        let input = WG
            .replace(
                "Address=10.8.0.2/32\n",
                "Address=10.8.0.2/32\nAddress=fd00::2/128\n",
            )
            .replace("DNS=1.1.1.1\n", "DNS=1.1.1.1\nDNS=example.org\n")
            .replace(
                "AllowedIPs=0.0.0.0/0, ::/0\n",
                "AllowedIPs=0.0.0.0/0\nAllowedIPs=::/0\n",
            );
        let d = parse_wireguard(&input).unwrap();
        assert_eq!(
            d.nodes[0]
                .option_entries
                .iter()
                .filter(|e| e.key == "peer.allowedips")
                .count(),
            2
        );
        let profile = d.profile.unwrap();
        assert_eq!(
            profile.sections["interface"].fields["addresses"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            profile.sections["interface"].fields["dns"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }
    #[test]
    fn validates_wireguard_interface_listen_port_fwmark_and_wg_quick_fields() {
        for valid in [
            "ListenPort=0",
            "ListenPort=65535",
            "FwMark=off",
            "FwMark=0xffffffff",
            "FwMark=4294967295",
            "MTU=1420",
            "Table=auto",
            "Table=off",
            "Table=100",
            "SaveConfig=true",
            "SaveConfig=FALSE",
        ] {
            let input = WG.replace(
                "Address=10.8.0.2/32",
                &format!("Address=10.8.0.2/32\n{valid}"),
            );
            assert!(
                parse_wireguard(&input).is_ok(),
                "expected valid field: {valid}"
            );
        }
        for invalid in [
            "ListenPort=65536",
            "ListenPort=-1",
            "FwMark=0x",
            "FwMark=0x100000000",
            "FwMark=4294967296",
            "FwMark=invalid",
            "MTU=0",
            "MTU=large",
            "Table=default",
            "SaveConfig=yes",
        ] {
            let input = WG.replace(
                "Address=10.8.0.2/32",
                &format!("Address=10.8.0.2/32\n{invalid}"),
            );
            assert!(
                parse_wireguard(&input).is_err(),
                "expected invalid field: {invalid}"
            );
        }
    }

    #[test]
    fn validates_wireguard_key_endpoint_network_and_keepalive_fields() {
        for (from, to) in [
            (
                "PublicKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "PublicKey=not-base64",
            ),
            ("Endpoint=example.invalid:51820", "Endpoint=bad..host:51820"),
            ("AllowedIPs=0.0.0.0/0, ::/0", "AllowedIPs=10.0.0.0/33"),
        ] {
            assert!(parse_wireguard(&WG.replace(from, to)).is_err());
        }
        let invalid_keepalive = WG.replace(
            "AllowedIPs=0.0.0.0/0, ::/0\n",
            "AllowedIPs=0.0.0.0/0\nPersistentKeepalive=65536\n",
        );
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
    fn validates_amneziawg_numeric_ranges_cps_and_boolean_fields() {
        for input in [
            AW.replace("Jc=4", "Jc=65536"),
            AW.replace("H1=100-200", "H1=200-100"),
            AW.replace("I1=<r 128>", "I1=<r 1001>"),
            AW.replace("I1=<r 128>", "I1=<unknown 2>"),
            AW.replace("I1=<r 128>", "I1=<t><t>"),
        ] {
            assert!(parse_amneziawg(&input).is_err());
        }
    }
    #[test]
    fn validates_amneziawg_junk_header_overlap_and_header_protection_dependencies() {
        let bad_junk = AW.replace("Jc=4", "Jc=4\nJmin=20\nJmax=10");
        assert!(parse_amneziawg(&bad_junk).is_err());
        let overlap = AW.replace("H1=100-200", "H1=2-200");
        assert!(parse_amneziawg(&overlap).is_err());
        let protection = AW.replace("H1=100-200", "H1=1\nS2=12\nS3=12\nS4=11\nHeaderProtectionKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        assert!(parse_amneziawg(&protection).is_err());
        let valid = AW.replace("H1=100-200", "H1=1\nH2=2\nH3=3\nH4=4\nS2=12\nS3=12\nS4=12\nHeaderProtectionKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        assert!(parse_amneziawg(&valid).is_ok());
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
