use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};

/// A protocol identifier represented in normalized imported connection data.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protocol {
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    ShadowsocksR,
    Hysteria2,
    Hysteria,
    Tuic,
    AnyTls,
    Socks,
    Http,
    Naive,
    WireGuard,
    Juicity,
    Snell,
    ShadowTls,
    Ssh,
    Mieru,
    TrustTunnel,
    Masque,
    ShadowQuic,
    Sudoku,
    OpenVpn,
    OpenConnect,
    Dnstt,
    VayDns,
    MasterDns,
    PingTunnel,
    Chain,
}

impl Protocol {
    /// Parse a URL scheme into a supported protocol.
    pub fn from_scheme(scheme: &str) -> Option<Self> {
        match scheme.to_ascii_lowercase().as_str() {
            "vless" => Some(Self::Vless),
            "vmess" => Some(Self::Vmess),
            "trojan" => Some(Self::Trojan),
            "ss" | "shadowsocks" => Some(Self::Shadowsocks),
            "ssr" | "shadowsocksr" => Some(Self::ShadowsocksR),
            "hysteria2" | "hy2" | "hysteria2+realm" | "hysteria2+realm+http" => {
                Some(Self::Hysteria2)
            }
            "hysteria" => Some(Self::Hysteria),
            "tuic" => Some(Self::Tuic),
            "anytls" => Some(Self::AnyTls),
            "socks" | "socks4" | "socks4a" | "socks5" | "socks5h" => Some(Self::Socks),
            "http" | "https" => Some(Self::Http),
            "naive+https" | "naive+quic" | "naive" => Some(Self::Naive),
            "wireguard" | "wg" => Some(Self::WireGuard),
            "juicity" => Some(Self::Juicity),
            "snell" => Some(Self::Snell),
            "shadowtls" | "shadow-tls" => Some(Self::ShadowTls),
            "ssh" => Some(Self::Ssh),
            "mieru" => Some(Self::Mieru),
            "trusttunnel" | "trust-tunnel" => Some(Self::TrustTunnel),
            "masque" => Some(Self::Masque),
            "shadowquic" | "shadow-quic" => Some(Self::ShadowQuic),
            "sudoku" => Some(Self::Sudoku),
            "openvpn" | "open-vpn" => Some(Self::OpenVpn),
            "openconnect" | "oc" => Some(Self::OpenConnect),
            "dnstt" => Some(Self::Dnstt),
            "vaydns" => Some(Self::VayDns),
            "masterdns" => Some(Self::MasterDns),
            "pingtunnel" | "ping" => Some(Self::PingTunnel),
            "chain" => Some(Self::Chain),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Vless => "vless",
            Self::Vmess => "vmess",
            Self::Trojan => "trojan",
            Self::Shadowsocks => "shadowsocks",
            Self::ShadowsocksR => "shadowsocksr",
            Self::Hysteria2 => "hysteria2",
            Self::Hysteria => "hysteria",
            Self::Tuic => "tuic",
            Self::AnyTls => "anytls",
            Self::Socks => "socks",
            Self::Http => "http",
            Self::Naive => "naive",
            Self::WireGuard => "wireguard",
            Self::Juicity => "juicity",
            Self::Snell => "snell",
            Self::ShadowTls => "shadowtls",
            Self::Ssh => "ssh",
            Self::Mieru => "mieru",
            Self::TrustTunnel => "trusttunnel",
            Self::Masque => "masque",
            Self::ShadowQuic => "shadowquic",
            Self::Sudoku => "sudoku",
            Self::OpenVpn => "openvpn",
            Self::OpenConnect => "openconnect",
            Self::Dnstt => "dnstt",
            Self::VayDns => "vaydns",
            Self::MasterDns => "masterdns",
            Self::PingTunnel => "pingtunnel",
            Self::Chain => "chain",
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for Protocol {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::from_scheme(value).ok_or(())
    }
}

#[cfg(test)]
mod client_scheme_tests {
    use super::Protocol;

    #[test]
    fn recognizes_every_url_scheme_advertised_by_installed_throne_and_v2rayn() {
        // Extracted from the installed Throne 1.4.5 and v2rayN 8.0.2
        // application binaries. This checks scheme recognition, not GUI import.
        let throne = [
            "anytls",
            "http",
            "hy2",
            "hysteria",
            "hysteria2",
            "mieru",
            "shadowtls",
            "snell",
            "socks",
            "ss",
            "ssh",
            "trojan",
            "tuic",
            "vless",
            "vmess",
            "wireguard",
        ];
        let v2rayn = [
            "anytls",
            "http",
            "hy2",
            "hysteria2",
            "naive",
            "socks",
            "ss",
            "trojan",
            "tuic",
            "vless",
            "vmess",
            "wireguard",
        ];
        for scheme in throne.into_iter().chain(v2rayn) {
            assert!(
                Protocol::from_scheme(scheme).is_some(),
                "unrecognized client scheme: {scheme}"
            );
        }
    }
}
