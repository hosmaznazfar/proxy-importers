//! Protocol URL and structured-profile parsing.

mod schemes;

use thiserror::Error;

use proxy_import_model::{Protocol, ProxyNode};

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
}

/// Parse one supported proxy URL into a normalized node.
pub fn parse_proxy_url(input: &str) -> Result<ProxyNode, ParseError> {
    let input = input.trim();
    if input.is_empty() {
        return Err(ParseError::MalformedUrl);
    }

    let scheme = input
        .split_once("://")
        .map(|(scheme, _)| scheme)
        .ok_or(ParseError::MalformedUrl)?;

    let protocol = Protocol::from_scheme(scheme).ok_or(ParseError::UnsupportedScheme)?;

    match protocol {
        Protocol::Vmess => schemes::vmess::parse(input),
        Protocol::Shadowsocks => schemes::shadowsocks::parse(input),
        Protocol::ShadowsocksR => schemes::shadowsocksr::parse(input),
        Protocol::Vless
        | Protocol::Trojan
        | Protocol::Hysteria2
        | Protocol::Hysteria
        | Protocol::Tuic
        | Protocol::AnyTls
        | Protocol::Socks
        | Protocol::Http
        | Protocol::Naive
        | Protocol::WireGuard
        | Protocol::Juicity => schemes::uri::parse(input, protocol),
        Protocol::Snell
        | Protocol::Ssh
        | Protocol::Mieru
        | Protocol::TrustTunnel
        | Protocol::Masque
        | Protocol::ShadowQuic
        | Protocol::Sudoku
        | Protocol::OpenVpn => Err(ParseError::UnsupportedScheme),
    }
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
            ],
        }
    }
    fn detect(&self, input: &ImportInput<'_>) -> DetectionResult {
        let Ok(text) = input.text() else {
            return DetectionResult::none();
        };
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut has_supported_scheme = false;
        for line in text
            .lines()
            .take(100)
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
        {
            if parse_proxy_url(line).is_ok() {
                return DetectionResult::certain("share-link-list");
            }
            has_supported_scheme |= line
                .split_once("://")
                .is_some_and(|(scheme, _)| Protocol::from_scheme(scheme).is_some());
        }
        if has_supported_scheme {
            DetectionResult::probable("share-link-list")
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
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        if options
            .max_input_bytes
            .is_some_and(|m| input.bytes.len() > m)
        {
            return Err(ImportError::ResourceLimitExceeded(
                "input exceeds the configured size limit".into(),
            ));
        }
        let mut doc = ImportDocument {
            source: Some(proxy_import_model::ImportSource {
                importer_id: "share-link".into(),
                format: "share-link-list".into(),
                format_version: None,
                display_name: input.name.map(str::to_owned),
            }),
            ..ImportDocument::default()
        };
        for (i, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match parse_proxy_url(line) {
                Ok(node) => {
                    doc.nodes.push(node);
                }
                Err(_) => doc.report.skipped.push(SkippedEntry {
                    location: Some(ImportLocation {
                        entry: Some(i + 1),
                        path: None,
                        label: Some(format!("line {}", i + 1)),
                    }),
                    reason: "line is not a supported proxy share link".into(),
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
    }
}
