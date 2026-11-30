//! Core-independent normalized transport semantics.

use std::{collections::BTreeMap, fmt};

use serde_json::Value;

/// Transport selected by a source protocol configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransportKind {
    Tcp,
    WebSocket,
    Grpc,
    Http2,
    HttpUpgrade,
    XHttp,
    Unknown(String),
}

/// Normalized transport settings. Host headers are deliberately distinct from TLS SNI.
#[derive(Clone, Eq, PartialEq)]
pub struct Transport {
    pub kind: TransportKind,
    pub path: Option<String>,
    pub headers: BTreeMap<String, String>,
    /// HTTP/2 authority host alternatives, distinct from WebSocket headers and TLS SNI.
    pub hosts: Vec<String>,
    /// HTTP Upgrade authority host, distinct from TLS SNI.
    pub host: Option<String>,
    /// gRPC authority; not the HTTP Host header and not TLS SNI.
    pub authority: Option<String>,
    pub service_name: Option<String>,
    pub mode: Option<String>,
    pub max_early_data: Option<u32>,
    pub early_data_header_name: Option<String>,
    /// Structured XHTTP extra settings retained from share-link metadata.
    pub xhttp_extra: Option<Value>,
}

impl Transport {
    pub fn tcp() -> Self {
        Self {
            kind: TransportKind::Tcp,
            path: None,
            headers: BTreeMap::new(),
            hosts: Vec::new(),
            host: None,
            authority: None,
            service_name: None,
            mode: None,
            max_early_data: None,
            early_data_header_name: None,
            xhttp_extra: None,
        }
    }
}

impl fmt::Debug for Transport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Transport")
            .field("kind", &self.kind)
            .field("has_path", &self.path.is_some())
            .field("header_count", &self.headers.len())
            .field("host_count", &self.hosts.len())
            .field("has_host", &self.host.is_some())
            .field("has_authority", &self.authority.is_some())
            .field("has_service_name", &self.service_name.is_some())
            .field("mode", &self.mode.as_ref().map(|_| "[REDACTED]"))
            .field("max_early_data", &self.max_early_data)
            .field(
                "has_early_data_header",
                &self.early_data_header_name.is_some(),
            )
            .field("has_xhttp_extra", &self.xhttp_extra.is_some())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn debug_does_not_reveal_headers_or_transport_values() {
        let mut transport = Transport::tcp();
        transport
            .headers
            .insert("Authorization".into(), "private-token".into());
        transport.path = Some("/private-path".into());
        transport.xhttp_extra = Some(serde_json::json!({"secret":"private-secret"}));
        let debug = format!("{transport:?}");
        assert!(!debug.contains("private-token"));
        assert!(!debug.contains("private-path"));
        assert!(!debug.contains("private-secret"));
    }
}
