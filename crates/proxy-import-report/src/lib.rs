//! Shared diagnostics: one structured warning feeds both user and developer presentation.
use proxy_import_model::ProxyNode;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WarningSource {
    Security,
    CoreCompatibility,
    Conversion,
    Format,
    Importer,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WarningSeverity {
    Info,
    Warning,
    High,
    Critical,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WarningCategory {
    IdentityExposure,
    CredentialExposure,
    PrivateEndpoint,
    InsecureTls,
    MissingTransportSecurity,
    UnsupportedSettings,
    InvalidSettings,
    LossyConversion,
    UnknownField,
    EncryptedProfile,
    PotentialScriptExecution,
    Other,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImportLocation {
    pub entry: Option<usize>,
    pub path: Option<String>,
    pub label: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImportWarning {
    pub source: WarningSource,
    pub category: WarningCategory,
    pub severity: WarningSeverity,
    pub message: String,
    /// Safe diagnostic only. Secret values must never be included, even in developer mode.
    pub developer_detail: Option<String>,
    pub location: Option<ImportLocation>,
    pub importer_id: Option<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SkippedEntry {
    pub location: Option<ImportLocation>,
    pub reason: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImportReport {
    pub warnings: Vec<ImportWarning>,
    pub skipped: Vec<SkippedEntry>,
    pub imported_entries: usize,
    pub rejected_entries: usize,
}

impl ImportReport {
    pub fn push_warning(&mut self, warning: ImportWarning) {
        if !self.warnings.iter().any(|existing| existing == &warning) {
            self.warnings.push(warning);
        }
    }
}

/// Analyze node-level privacy and transport-security risks without exposing values.
pub fn analyze_node_security(node: &ProxyNode) -> Vec<ImportWarning> {
    let mut keys = Vec::new();
    if node.option_entries.is_empty() {
        keys.extend(node.options.keys().map(String::as_str));
    } else {
        for entry in &node.option_entries {
            keys.push(entry.key.as_str());
            collect_keys(&entry.value, &mut keys);
        }
    }
    keys.sort_unstable();
    keys.dedup();
    let mut out = Vec::new();
    let identity = keys
        .iter()
        .filter(|k| is_identity_key(k))
        .copied()
        .collect::<Vec<_>>();
    let normalized_identity = node.identity.is_some()
        && !matches!(
            node.protocol,
            proxy_import_model::Protocol::Shadowsocks
                | proxy_import_model::Protocol::ShadowsocksR
                | proxy_import_model::Protocol::WireGuard
        );
    if !identity.is_empty() || normalized_identity {
        let detail = if identity.is_empty() {
            "A normalized account/client identity field is present. Its value is intentionally omitted.".to_owned()
        } else {
            format!(
                "Identity-bearing option names detected: {}. Values are intentionally omitted.",
                identity.join(", ")
            )
        };
        out.push(warning(WarningCategory::IdentityExposure, WarningSeverity::Warning,
            "Imported settings contain an account identifier or client identity. Sharing this configuration may reveal who it belongs to.", detail));
    }
    let credentials = keys
        .iter()
        .filter(|k| is_credential_key(k))
        .copied()
        .collect::<Vec<_>>();
    let normalized_credential = node
        .secret
        .as_ref()
        .is_some_and(|secret| !secret.is_empty());
    if !credentials.is_empty() || normalized_credential {
        let detail = if credentials.is_empty() {
            "A normalized password, private key, or credential field is present. Its value is intentionally omitted.".to_owned()
        } else {
            format!(
                "Credential-bearing option names detected: {}. No values are displayed.",
                credentials.join(", ")
            )
        };
        out.push(warning(WarningCategory::CredentialExposure, WarningSeverity::High,
            "Imported settings contain a password, private key, or other credential. Keep this configuration and its exports private.", detail));
    }
    if is_private_endpoint(&node.server) {
        out.push(warning(WarningCategory::PrivateEndpoint, WarningSeverity::Warning,
        "This node uses a private, loopback, or link-local IP address. Sharing it may reveal internal network details.",
        "The endpoint belongs to a non-public IP range; its value is intentionally omitted.".into()));
    }
    let tls = ["security", "tls"].iter().any(|key| {
        node.option(key).is_some_and(|v| match v {
            serde_json::Value::Bool(x) => *x,
            serde_json::Value::Number(x) => x.as_i64() == Some(1),
            serde_json::Value::String(x) => matches!(
                x.to_ascii_lowercase().as_str(),
                "tls" | "true" | "1" | "reality"
            ),
            serde_json::Value::Object(x) => x
                .get("enabled")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true),
            _ => false,
        })
    }) || node.option("reality-opts").is_some();
    let insecure = ["insecure", "allowInsecure", "skip-cert-verify"]
        .iter()
        .any(|key| {
            node.option(key).is_some_and(|v| match v {
                serde_json::Value::Bool(x) => *x,
                serde_json::Value::Number(x) => x.as_i64() == Some(1),
                serde_json::Value::String(x) => {
                    matches!(x.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
                }
                _ => false,
            })
        });
    if matches!(
        node.protocol,
        proxy_import_model::Protocol::Vless | proxy_import_model::Protocol::Vmess
    ) && !tls
        && node.option("pbk").is_none()
        && node.option("publicKey").is_none()
    {
        out.push(warning(WarningCategory::MissingTransportSecurity, WarningSeverity::Warning,
            "This link does not enable TLS or REALITY. Traffic protection depends on the proxy protocol and server configuration.",
            "No TLS or REALITY security mode was detected in the imported options.".into()));
    }
    if tls && insecure {
        out.push(warning(WarningCategory::InsecureTls, WarningSeverity::High,
        "TLS certificate verification is disabled. This makes interception by an untrusted network easier.",
        "An insecure/allowInsecure option disables peer certificate verification.".into()));
    }
    out
}

fn warning(
    category: WarningCategory,
    severity: WarningSeverity,
    message: &str,
    detail: String,
) -> ImportWarning {
    ImportWarning {
        source: WarningSource::Security,
        category,
        severity,
        message: message.into(),
        developer_detail: Some(detail),
        location: None,
        importer_id: None,
    }
}
fn collect_keys<'a>(v: &'a serde_json::Value, out: &mut Vec<&'a str>) {
    match v {
        serde_json::Value::Object(m) => {
            for (k, v) in m {
                out.push(k);
                collect_keys(v, out);
            }
        }
        serde_json::Value::Array(a) => {
            for v in a {
                collect_keys(v, out);
            }
        }
        _ => {}
    }
}
fn normalize(k: &str) -> String {
    let mut s = String::new();
    for (i, c) in k.trim().chars().enumerate() {
        if c.is_ascii_uppercase() && i > 0 {
            s.push('-');
        }
        s.push(c.to_ascii_lowercase());
    }
    s.replace(['_', ' '], "-")
}
fn is_identity_key(k: &str) -> bool {
    let normalized = normalize(k);
    let key = normalized.rsplit(['.', '/']).next().unwrap_or(&normalized);
    matches!(
        key,
        "email"
            | "e-mail"
            | "uuid"
            | "client-uuid"
            | "username"
            | "user-name"
            | "user-id"
            | "userid"
            | "account"
            | "account-id"
            | "client-id"
            | "device-id"
            | "device-name"
            | "machine-id"
            | "peer-id"
            | "owner"
            | "phone"
            | "phone-number"
            | "mac-address"
            | "hardware-id"
            | "serial-number"
            | "subscriber-id"
    )
}
fn is_credential_key(key: &str) -> bool {
    let normalized = normalize(key);
    let key = normalized.rsplit(['.', '/']).next().unwrap_or(&normalized);
    matches!(
        key,
        "password"
            | "passwd"
            | "passphrase"
            | "token"
            | "access-token"
            | "refresh-token"
            | "auth"
            | "authorization"
            | "private-key"
            | "privatekey"
            | "client-key"
            | "clientkey"
            | "client-cert"
            | "client-certificate"
            | "certificate"
            | "cert"
            | "psk"
            | "preshared-key"
            | "presharedkey"
            | "header-protection-key"
            | "headerprotectionkey"
            | "secret"
            | "api-key"
            | "apikey"
    )
}
fn is_private_endpoint(s: &str) -> bool {
    use std::net::IpAddr;
    let Ok(ip) = s.parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(x) => {
            x.is_private() || x.is_loopback() || x.is_link_local() || x.is_unspecified()
        }
        IpAddr::V6(x) => {
            x.is_loopback()
                || x.is_unique_local()
                || x.is_unicast_link_local()
                || x.is_unspecified()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxy_import_model::{OptionEntry, Protocol, SecretString};
    use std::collections::BTreeMap;

    fn node(options: Vec<OptionEntry>, server: &str, protocol: Protocol) -> ProxyNode {
        ProxyNode::new(
            protocol,
            server.into(),
            443,
            None,
            Some(SecretString::new("private-identity")),
            Some(SecretString::new("private-secret")),
            BTreeMap::new(),
            SecretString::new("private-url"),
        )
        .with_option_entries(options)
    }

    #[test]
    fn warning_details_classify_risks_without_revealing_values() {
        let n = node(
            vec![
                OptionEntry {
                    key: "client-id".into(),
                    value: serde_json::json!("private-client-id"),
                },
                OptionEntry {
                    key: "password".into(),
                    value: serde_json::json!("private-password"),
                },
                OptionEntry {
                    key: "tls".into(),
                    value: serde_json::json!(true),
                },
                OptionEntry {
                    key: "insecure".into(),
                    value: serde_json::json!(true),
                },
            ],
            "10.0.0.4",
            Protocol::Vless,
        );
        let warnings = analyze_node_security(&n);
        assert!(
            warnings
                .iter()
                .any(|w| w.category == WarningCategory::IdentityExposure)
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.category == WarningCategory::CredentialExposure)
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.category == WarningCategory::PrivateEndpoint)
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.category == WarningCategory::InsecureTls)
        );
        let rendered = format!("{warnings:?}");
        for secret in [
            "private-client-id",
            "private-password",
            "private-identity",
            "private-secret",
            "private-url",
        ] {
            assert!(!rendered.contains(secret));
        }
    }

    #[test]
    fn vless_without_tls_or_reality_gets_transport_security_warning() {
        let n = node(vec![], "example.invalid", Protocol::Vless);
        assert!(
            analyze_node_security(&n)
                .iter()
                .any(|w| w.category == WarningCategory::MissingTransportSecurity)
        );
    }

    #[test]
    fn report_deduplicates_identical_warnings() {
        let warning = ImportWarning {
            source: WarningSource::Security,
            category: WarningCategory::PrivateEndpoint,
            severity: WarningSeverity::Warning,
            message: "private endpoint".into(),
            developer_detail: None,
            location: None,
            importer_id: None,
        };
        let mut report = ImportReport::default();
        report.push_warning(warning.clone());
        report.push_warning(warning);
        assert_eq!(report.warnings.len(), 1);
    }
}

#[cfg(test)]
mod normalized_secret_tests {
    use super::*;
    use proxy_import_model::{Protocol, SecretString};
    #[test]
    fn normalized_vless_identity_and_password_are_reported_without_values() {
        let mut node = ProxyNode::new(
            Protocol::Vless,
            "edge.invalid".into(),
            443,
            None,
            Some(SecretString::new("private-uuid")),
            Some(SecretString::new("private-password")),
            Default::default(),
            SecretString::new("private-url"),
        );
        let warnings = analyze_node_security(&node);
        assert!(
            warnings
                .iter()
                .any(|w| w.category == WarningCategory::IdentityExposure)
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.category == WarningCategory::CredentialExposure)
        );
        let debug = format!("{warnings:?}");
        for secret in ["private-uuid", "private-password", "private-url"] {
            assert!(!debug.contains(secret));
        }
        node.identity = None;
        node.secret = None;
    }
    #[test]
    fn namespaced_wireguard_peer_secrets_are_reported_as_credentials() {
        let node = ProxyNode::new(
            Protocol::WireGuard,
            "edge.invalid".into(),
            51820,
            None,
            Some(SecretString::new("public-key")),
            Some(SecretString::new("private-key")),
            Default::default(),
            SecretString::new(""),
        )
        .with_option_entries(vec![
            proxy_import_model::OptionEntry {
                key: "peer.presharedkey".into(),
                value: serde_json::json!("sensitive-psk"),
            },
            proxy_import_model::OptionEntry {
                key: "interface.headerprotectionkey".into(),
                value: serde_json::json!("sensitive-header-key"),
            },
        ]);
        let warnings = analyze_node_security(&node);
        assert!(warnings.iter().any(|warning| {
            warning.category == WarningCategory::CredentialExposure
                && warning.message.contains("credential")
        }));
        let rendered = format!("{warnings:?}");
        assert!(!rendered.contains("sensitive-psk"));
        assert!(!rendered.contains("sensitive-header-key"));
    }

    #[test]
    fn shadowsocks_method_and_wireguard_public_key_are_not_misclassified_as_identity() {
        let ss = ProxyNode::new(
            Protocol::Shadowsocks,
            "edge.invalid".into(),
            8388,
            None,
            Some(SecretString::new("aes-128-gcm")),
            Some(SecretString::new("password")),
            Default::default(),
            SecretString::new(""),
        );
        assert!(
            !analyze_node_security(&ss)
                .iter()
                .any(|w| w.category == WarningCategory::IdentityExposure)
        );
        let wg = ProxyNode::new(
            Protocol::WireGuard,
            "edge.invalid".into(),
            51820,
            None,
            Some(SecretString::new("public-key")),
            Some(SecretString::new("private-key")),
            Default::default(),
            SecretString::new(""),
        );
        let warnings = analyze_node_security(&wg);
        assert!(
            !warnings
                .iter()
                .any(|w| w.category == WarningCategory::IdentityExposure)
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.category == WarningCategory::CredentialExposure)
        );
    }
}
