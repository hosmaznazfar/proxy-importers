//! Bounded importer for certificate-based OpenVPN client profiles (`.ovpn`).
use proxy_import_model::{
    ImportedProfile, OptionEntry, ProfileSection, Protocol, ProxyNode, SecretString,
};
use serde_json::Value;

const MAX_PROFILE_BYTES: usize = 2 * 1024 * 1024;
const MAX_REMOTES: usize = 128;
const MAX_INLINE_CREDENTIAL_BYTES: usize = 8 * 1024;
const MAX_INLINE_MATERIAL_BYTES: usize = 256 * 1024;
const MAX_PROFILE_MATERIAL_BYTES: usize = 256 * 1024;

fn valid_remote_host(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || host.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return false;
    }
    let address = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    if address.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if address
        .chars()
        .any(|ch| matches!(ch, '[' | ']' | ':' | '/' | '\\'))
    {
        return false;
    }
    let hostname = address.strip_suffix('.').unwrap_or(address);
    !hostname.is_empty()
        && hostname.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// Parse an OpenVPN client profile into one node per remote endpoint.
/// Inline CA/certificate/key and inline username/password blocks are supported. External
/// credential/certificate files and settings that change the actual tunnel are rejected.
/// Client-local routing and tuning directives are ignored with explicit conversion warnings.
fn parse_profile_flat(input: &str) -> Result<(Vec<ProxyNode>, Vec<String>), &'static str> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    if input.len() > MAX_PROFILE_BYTES {
        return Err("OpenVPN profile exceeds the 2 MiB limit");
    }
    let mut directives = std::collections::BTreeMap::<String, String>::new();
    let mut remotes = Vec::<(String, Option<u16>, Option<String>)>::new();
    let mut blocks = std::collections::BTreeMap::<String, String>::new();
    let mut active_block: Option<String> = None;
    let mut block_content = String::new();
    let mut is_client = false;
    let mut in_connection = false;
    let mut connection_remote_start = 0usize;
    let mut connection_proto: Option<String> = None;
    let mut connection_port: Option<u16> = None;
    let mut external_auth_user_pass = false;
    let mut ignored_directives = std::collections::BTreeSet::<String>::new();

    for line in input.lines() {
        let trimmed = line.trim();
        if let Some(block) = active_block.as_ref() {
            let closing = format!("</{block}>");
            if trimmed.eq_ignore_ascii_case(&closing) {
                let content = std::mem::take(&mut block_content);
                if let Some(existing) = blocks.get(block) {
                    if existing != &content {
                        return Err("OpenVPN profile contains conflicting repeated inline blocks");
                    }
                } else {
                    blocks.insert(block.clone(), content);
                }
                active_block = None;
            } else {
                block_content.push_str(line);
                block_content.push('\n');
                let limit = if block == "auth-user-pass" {
                    MAX_INLINE_CREDENTIAL_BYTES
                } else {
                    MAX_INLINE_MATERIAL_BYTES
                };
                if block_content.len() > limit {
                    return Err("OpenVPN inline block exceeds its size limit");
                }
            }
            continue;
        }
        if trimmed.eq_ignore_ascii_case("</connection>") {
            if !in_connection {
                return Err("OpenVPN profile contains an unmatched </connection> block");
            }
            if let Some(port) = connection_port.take() {
                for (_, remote_port, _) in &mut remotes[connection_remote_start..] {
                    if remote_port.is_none() {
                        *remote_port = Some(port);
                    }
                }
            }
            if let Some(proto) = connection_proto.take() {
                for (_, _, remote_proto) in &mut remotes[connection_remote_start..] {
                    if remote_proto.is_none() {
                        *remote_proto = Some(proto.clone());
                    }
                }
            }
            in_connection = false;
            continue;
        }
        if trimmed.eq_ignore_ascii_case("<connection>") {
            if in_connection {
                return Err("OpenVPN profile contains nested <connection> blocks");
            }
            in_connection = true;
            connection_remote_start = remotes.len();
            connection_proto = None;
            connection_port = None;
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('<') && trimmed.ends_with('>') && !trimmed.starts_with("</") {
            let block = trimmed[1..trimmed.len() - 1].to_ascii_lowercase();
            if !matches!(
                block.as_str(),
                "ca" | "cert"
                    | "key"
                    | "tls-auth"
                    | "tls-crypt"
                    | "tls-crypt-v2"
                    | "auth-user-pass"
            ) {
                return Err("OpenVPN profile contains an unsupported inline block");
            }
            if active_block.is_some() {
                return Err("OpenVPN profile contains nested inline blocks");
            }
            active_block = Some(block);
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(key) = parts.next() else { continue };
        let key = key.to_ascii_lowercase();
        let rest = parts.collect::<Vec<_>>();
        match key.as_str() {
            "client" => {
                if !rest.is_empty() {
                    return Err("OpenVPN client directive does not accept arguments");
                }
                is_client = true;
            }
            "remote" => {
                if remotes.len() >= MAX_REMOTES {
                    return Err("OpenVPN profile contains too many remote endpoints");
                }
                let Some(host) = rest.first() else {
                    return Err("OpenVPN remote directive is missing a host");
                };
                if !valid_remote_host(host) {
                    return Err("OpenVPN remote host is invalid or exceeds the hostname limit");
                }
                if rest.len() > 3 {
                    return Err("OpenVPN remote directive contains unsupported extra arguments");
                }
                let port = rest
                    .get(1)
                    .filter(|value| {
                        !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
                    })
                    .and_then(|value| value.parse::<u16>().ok());
                if rest.get(1).is_some() && port.is_none_or(|value| value == 0) {
                    return Err("OpenVPN remote port is invalid");
                }
                if let Some(remote_proto) = rest.get(2) {
                    normalize_transport(remote_proto)?;
                }
                remotes.push((
                    (*host).to_owned(),
                    port,
                    rest.get(2).map(|value| (*value).to_owned()),
                ));
            }
            "proto"
            | "cipher"
            | "data-ciphers"
            | "data-ciphers-fallback"
            | "auth"
            | "comp-lzo"
            | "key-direction"
            | "ping"
            | "ping-restart"
            | "tran-window"
            | "connect-timeout"
            | "dev"
            | "tun-mtu"
            | "mtu"
            | "port" => {
                if key == "proto" && rest.len() != 1 {
                    return Err("OpenVPN proto requires exactly one transport value");
                }
                if rest.len() != 1 {
                    return Err("OpenVPN directive requires exactly one argument");
                }
                if let Some(value) = rest.first() {
                    let value = value.trim_matches('"');
                    let value = match key.as_str() {
                        "cipher" | "data-ciphers-fallback" | "auth" => value.to_ascii_uppercase(),
                        "comp-lzo" | "dev" => value.to_ascii_lowercase(),
                        _ => value.to_owned(),
                    };
                    if in_connection && key == "proto" {
                        normalize_transport(&value)?;
                        connection_proto = Some(value);
                    } else if in_connection && key == "port" {
                        let port = value.parse::<u16>().ok().filter(|port| *port > 0)
                            .ok_or("OpenVPN connection port is invalid")?;
                        connection_port = Some(port);
                    } else {
                        directives.insert(key, value);
                    }
                }
            }
            "http-proxy" | "socks-proxy" | "http-proxy-option" => {
                return Err(
                    "OpenVPN HTTP/SOCKS proxy chaining cannot be represented by the current Mihomo node model",
                );
            }
            "auth-user-pass" => {
                if !rest.is_empty() {
                    return Err(
                        "OpenVPN external auth-user-pass files are not imported; use an inline <auth-user-pass> block with credentials",
                    );
                }
                external_auth_user_pass = true;
            }
            // Client-local routing and socket options do not belong in Proxyctl's outbound.
            "client-cert-not-required"
            | "connect-retry"
            | "connect-retry-max"
            | "inactive"
            | "mssfix"
            | "mute-replay-warnings"
            | "push-peer-info"
            | "rcvbuf"
            | "sndbuf"
            | "setenv"
            | "script-security"
            | "route"
            | "route-delay"
            | "route-method"
            | "redirect-gateway"
            | "dhcp-option"
            | "lport"
            | "rport"
            | "dev-type"
            | "bind"
            | "float"
            | "fragment"
            | "link-mtu"
            | "local"
            | "mtu-disc"
            | "tun-mtu-extra" => {
                let valid = match key.as_str() {
                    "client-cert-not-required"
                    | "mute-replay-warnings"
                    | "push-peer-info"
                    | "bind"
                    | "float" => rest.is_empty(),
                    "connect-retry" => (1..=2).contains(&rest.len()),
                    "connect-retry-max" | "inactive" | "rcvbuf" | "sndbuf" | "script-security"
                    | "route-method" | "lport" | "rport" | "dev-type" | "link-mtu" | "local"
                    | "mtu-disc" | "tun-mtu-extra" => rest.len() == 1,
                    "route-delay" => rest.len() <= 2,
                    "fragment" => (1..=2).contains(&rest.len()),
                    "setenv" => (2..=3).contains(&rest.len()),
                    "route" => (1..=4).contains(&rest.len()),
                    "redirect-gateway" => rest.len() <= 3,
                    "dhcp-option" => (1..=3).contains(&rest.len()),
                    "mssfix" => rest.len() <= 1,
                    _ => true,
                };
                if !valid {
                    return Err("OpenVPN client-local directive has an invalid argument count");
                }
                if key == "dev-type" && !rest[0].eq_ignore_ascii_case("tun") {
                    return Err("Mihomo OpenVPN supports only dev-type tun");
                }
                if key == "dev-type" {
                    directives.insert("dev".into(), "tun".into());
                }
                ignored_directives.insert(key);
            }
            // Common operational directives that do not alter the imported proxy endpoint.
            "resolv-retry"
            | "nobind"
            | "persist-key"
            | "persist-tun"
            | "remote-cert-tls"
            | "verb"
            | "mute"
            | "explicit-exit-notify"
            | "auth-nocache"
            | "reneg-sec"
            | "remote-random"
            | "remote-random-hostname"
            | "persist-remote-ip"
            | "allow-pull-fqdn"
            | "pull"
            | "client-to-client" => {
                let valid = match key.as_str() {
                    "resolv-retry" | "verb" | "mute" | "reneg-sec" | "remote-cert-tls" => {
                        rest.len() == 1
                    }
                    "explicit-exit-notify" => rest.len() <= 1,
                    _ => rest.is_empty(),
                };
                if !valid {
                    return Err("OpenVPN operational directive has an invalid argument count");
                }
                if key == "remote-cert-tls"
                    && !rest
                        .first()
                        .is_some_and(|value| value.eq_ignore_ascii_case("server"))
                {
                    return Err("OpenVPN client remote-cert-tls must specify server");
                }
                ignored_directives.insert(key);
            }
            "fast-io" => {
                if !rest.is_empty() {
                    return Err("OpenVPN fast-io does not accept arguments");
                }
                ignored_directives.insert(key);
            }
            "keepalive" => {
                if rest.len() != 2 {
                    return Err("OpenVPN keepalive requires interval and timeout seconds");
                }
                let interval = rest[0]
                    .parse::<u32>()
                    .ok()
                    .filter(|value| *value > 0)
                    .ok_or("OpenVPN keepalive interval is invalid")?;
                let timeout = rest[1]
                    .parse::<u32>()
                    .ok()
                    .filter(|value| *value > 0)
                    .ok_or("OpenVPN keepalive timeout is invalid")?;
                directives.insert("ping".into(), interval.to_string());
                directives.insert("ping-restart".into(), timeout.to_string());
            }
            "compress" => {
                if rest.len() > 1 {
                    return Err("OpenVPN compress accepts at most one mode");
                }
                match rest.first().map(|value| value.to_ascii_lowercase()) {
                    None => {
                        directives.insert("comp-lzo".into(), "yes".into());
                    }
                    Some(value) if value == "lzo" => {
                        directives.insert("comp-lzo".into(), "yes".into());
                    }
                    Some(value) if value == "stub" || value == "stub-v2" => {
                        directives.insert("comp-lzo".into(), "no".into());
                    }
                    _ => {
                        return Err(
                            "OpenVPN compress mode cannot be represented by Mihomo's comp-lzo option; this compression algorithm is preserved as an unsupported profile rather than silently dropped",
                        );
                    }
                }
            }
            _ => return Err("OpenVPN profile contains an unsupported directive"),
        }
    }
    if active_block.is_some() {
        return Err("OpenVPN profile has an unterminated inline block");
    }
    if in_connection {
        return Err("OpenVPN profile has an unterminated <connection> block");
    }
    if !is_client || remotes.is_empty() {
        return Err("OpenVPN profile must contain client and remote directives");
    }
    let ca = blocks
        .get("ca")
        .filter(|value| !value.trim().is_empty())
        .ok_or("OpenVPN profile requires an inline CA certificate")?;
    let mut cert = blocks.get("cert").filter(|value| !value.trim().is_empty());
    let key = blocks.get("key").filter(|value| !value.trim().is_empty());
    let auth_user_pass = blocks.get("auth-user-pass").and_then(|value| {
        let mut lines = value.lines().map(str::trim).filter(|line| !line.is_empty());
        let username = lines.next().unwrap_or_default();
        let password = lines.next().unwrap_or_default();
        if username.is_empty()
            || password.is_empty()
            || username.len() > 1024
            || password.len() > 4096
            || username.chars().any(char::is_control)
            || password.chars().any(char::is_control)
            || lines.next().is_some()
        {
            None
        } else {
            Some((username.to_owned(), password.to_owned()))
        }
    });
    if external_auth_user_pass && auth_user_pass.is_none() {
        return Err(
            "OpenVPN auth-user-pass requires an external credentials file; Proxyctl needs a two-line inline <auth-user-pass> block",
        );
    }
    if cert.is_some() != key.is_some() {
        if cert.is_some()
            && key.is_none()
            && auth_user_pass.is_some()
            && ignored_directives.contains("client-cert-not-required")
        {
            cert = None;
            ignored_directives.insert("optional client certificate without a private key".into());
        } else {
            return Err("OpenVPN profile requires both inline client certificate and private key");
        }
    }
    if cert.is_none() && auth_user_pass.is_none() {
        return Err(
            "OpenVPN profile requires inline client certificate/key or a two-line inline auth-user-pass block",
        );
    }
    validate_directive_options(&directives)?;
    validate_port_directive(&directives)?;
    let proto_value = directives.get("proto").map(String::as_str).unwrap_or("udp");
    let (proto, family_restricted) = normalize_transport(proto_value)?;
    if family_restricted {
        ignored_directives.insert("IP-family restriction in proto".into());
    }
    if let Some(tls_auth) = blocks.get("tls-auth") {
        if tls_auth.trim().is_empty() {
            return Err("OpenVPN tls-auth block must not be empty");
        }
        if blocks.contains_key("tls-crypt") || blocks.contains_key("tls-crypt-v2") {
            return Err("OpenVPN tls-auth conflicts with tls-crypt modes");
        }
    }
    if blocks.contains_key("tls-crypt") && blocks.contains_key("tls-crypt-v2") {
        return Err("OpenVPN tls-crypt and tls-crypt-v2 are mutually exclusive");
    }
    for block in ["tls-crypt", "tls-crypt-v2"] {
        if blocks
            .get(block)
            .is_some_and(|value| value.trim().is_empty())
        {
            return Err("OpenVPN TLS control-key blocks must not be empty");
        }
    }
    if directives.contains_key("key-direction") && !blocks.contains_key("tls-auth") {
        return Err("OpenVPN key-direction requires an inline tls-auth block");
    }

    let mut entries = vec![OptionEntry {
        key: "proto".into(),
        value: Value::String(proto.into()),
    }];
    for (source, target) in [
        ("cipher", "cipher"),
        ("data-ciphers", "data-ciphers"),
        ("data-ciphers-fallback", "data-ciphers-fallback"),
        ("auth", "auth"),
        ("comp-lzo", "comp-lzo"),
        ("key-direction", "key-direction"),
        ("ping", "ping"),
        ("ping-restart", "ping-restart"),
        ("tran-window", "tran-window"),
        ("dev", "dev"),
        ("tun-mtu", "mtu"),
        ("mtu", "mtu"),
    ] {
        if let Some(value) = directives.get(source) {
            entries.retain(|entry| entry.key != target);
            let option_value = if source == "data-ciphers" {
                let ciphers = value
                    .split([':', ','])
                    .map(str::trim)
                    .filter(|cipher| !cipher.is_empty())
                    .map(|cipher| Value::String(cipher.to_ascii_uppercase()))
                    .collect::<Vec<_>>();
                if ciphers.is_empty() || ciphers.len() > 32 {
                    return Err("OpenVPN data-ciphers must contain between 1 and 32 cipher names");
                }
                Value::Array(ciphers)
            } else {
                Value::String(value.clone())
            };
            entries.push(OptionEntry {
                key: target.into(),
                value: option_value,
            });
        }
    }
    entries.push(OptionEntry {
        key: "ca".into(),
        value: Value::String(ca.clone()),
    });
    for block in ["cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2"] {
        if (block == "cert" && cert.is_none()) || (block == "key" && key.is_none()) {
            continue;
        }
        if let Some(value) = blocks.get(block) {
            entries.push(OptionEntry {
                key: block.into(),
                value: Value::String(value.clone()),
            });
        }
    }
    entries.push(OptionEntry {
        key: "udp".into(),
        value: Value::Bool(proto == "udp"),
    });

    let mut nodes = Vec::with_capacity(remotes.len());
    for (host, remote_port, remote_proto) in remotes {
        if let Some(value) = directives.get("connect-timeout") {
            ignored_directives.insert(format!("connect-timeout={value}s for {host}"));
        }
        let mut node_entries = entries.clone();
        if let Some(remote_proto) = remote_proto {
            let (remote_proto, family_restricted) = normalize_transport(&remote_proto)?;
            if family_restricted {
                ignored_directives.insert("IP-family restriction in remote transport".into());
            }
            node_entries.retain(|entry| entry.key != "proto" && entry.key != "udp");
            node_entries.push(OptionEntry {
                key: "proto".into(),
                value: Value::String(remote_proto.into()),
            });
            node_entries.push(OptionEntry {
                key: "udp".into(),
                value: Value::Bool(remote_proto == "udp"),
            });
        }
        let name = Some(format!("OpenVPN {host}"));
        let (identity, secret) = auth_user_pass.as_ref().map_or(
            (None, SecretString::new("")),
            |(username, password)| {
                (
                    Some(SecretString::new(username)),
                    SecretString::new(password),
                )
            },
        );
        nodes.push(
            ProxyNode::new(
                Protocol::OpenVpn,
                host,
                remote_port.unwrap_or_else(|| {
                    directives
                        .get("port")
                        .and_then(|value| value.parse::<u16>().ok())
                        .unwrap_or(1194)
                }),
                name,
                identity,
                Some(secret),
                Default::default(),
                SecretString::new(""),
            )
            .with_option_entries(node_entries),
        );
    }
    Ok((nodes, ignored_directives.into_iter().collect()))
}

fn normalize_transport(value: &str) -> Result<(&'static str, bool), &'static str> {
    match value.to_ascii_lowercase().as_str() {
        "udp" | "udp-client" => Ok(("udp", false)),
        "udp4" | "udp6" | "udp4-client" | "udp6-client" => Ok(("udp", true)),
        "tcp" | "tcp-client" => Ok(("tcp", false)),
        "tcp4" | "tcp6" | "tcp4-client" | "tcp6-client" => Ok(("tcp", true)),
        _ => Err("OpenVPN transport must select a supported TCP or UDP client mode"),
    }
}

fn valid_cipher(value: &str) -> bool {
    matches!(
        value.to_ascii_uppercase().as_str(),
        "AES-128-GCM"
            | "AES-256-GCM"
            | "AES-128-CBC"
            | "AES-256-CBC"
            | "AES-CBC"
            | "CHACHA20-POLY1305"
    )
}

fn valid_data_cipher(value: &str) -> bool {
    let cipher = value.strip_prefix('?').unwrap_or(value);
    !cipher.is_empty() && !cipher.starts_with('?') && valid_cipher(cipher)
}

fn validate_directive_options(
    directives: &std::collections::BTreeMap<String, String>,
) -> Result<(), &'static str> {
    for key in ["cipher", "data-ciphers-fallback"] {
        if let Some(value) = directives.get(key)
            && !valid_cipher(value)
        {
            return Err("OpenVPN cipher directive contains an unsupported Mihomo cipher");
        }
    }
    if let Some(value) = directives.get("data-ciphers") {
        let ciphers = value.split([':', ',']).map(str::trim).collect::<Vec<_>>();
        if ciphers.is_empty()
            || ciphers.len() > 32
            || ciphers
                .iter()
                .any(|cipher| cipher.is_empty() || !valid_data_cipher(cipher))
        {
            return Err("OpenVPN data-ciphers must contain 1 to 32 supported cipher names");
        }
    }
    if let Some(value) = directives.get("auth")
        && !matches!(
            value.to_ascii_uppercase().as_str(),
            "MD5" | "SHA1" | "SHA256" | "SHA384" | "SHA512"
        )
    {
        return Err("OpenVPN auth directive contains an unsupported Mihomo digest");
    }
    if let Some(value) = directives.get("comp-lzo")
        && !matches!(
            value.to_ascii_lowercase().as_str(),
            "yes" | "no" | "adaptive"
        )
    {
        return Err("OpenVPN comp-lzo must be yes, no, or adaptive");
    }
    if let Some(value) = directives.get("key-direction")
        && !matches!(value.as_str(), "0" | "1")
    {
        return Err("OpenVPN key-direction must be 0 or 1");
    }
    if let Some(value) = directives.get("dev")
        && !value.eq_ignore_ascii_case("tun")
    {
        return Err("Mihomo OpenVPN supports only dev tun");
    }
    for key in ["ping", "ping-restart", "tran-window", "connect-timeout"] {
        if let Some(value) = directives.get(key) {
            let parsed = value
                .parse::<u32>()
                .map_err(|_| "OpenVPN timer directives must be unsigned 32-bit seconds")?;
            if key == "connect-timeout" && parsed == 0 {
                return Err("OpenVPN connect-timeout must be greater than zero");
            }
        }
    }
    for key in ["mtu", "tun-mtu"] {
        if let Some(value) = directives.get(key) {
            let parsed = value
                .parse::<u32>()
                .map_err(|_| "OpenVPN MTU must be an unsigned integer")?;
            if !(576..=65_535).contains(&parsed) {
                return Err("OpenVPN MTU must be between 576 and 65535");
            }
        }
    }
    Ok(())
}

fn validate_port_directive(
    directives: &std::collections::BTreeMap<String, String>,
) -> Result<(), &'static str> {
    if let Some(value) = directives.get("port")
        && !value.parse::<u16>().is_ok_and(|port| port > 0)
    {
        return Err("OpenVPN port must be between 1 and 65535");
    }
    Ok(())
}

fn is_connection_option(key: &str) -> bool {
    matches!(
        key,
        "bind"
            | "connect-retry"
            | "connect-retry-max"
            | "connect-timeout"
            | "explicit-exit-notify"
            | "float"
            | "fragment"
            | "http-proxy"
            | "http-proxy-option"
            | "key-direction"
            | "link-mtu"
            | "local"
            | "lport"
            | "mssfix"
            | "mtu-disc"
            | "nobind"
            | "port"
            | "proto"
            | "remote"
            | "rport"
            | "socks-proxy"
            | "tls-auth"
            | "tls-crypt"
            | "tls-crypt-v2"
            | "tun-mtu"
            | "tun-mtu-extra"
    )
}

/// Expand ordered OpenVPN connection blocks. Only connection-scoped options use
/// forward-only defaults; profile-wide settings and credentials apply to every block.
fn parse_profile_detailed(input: &str) -> Result<(Vec<ProxyNode>, Vec<String>), &'static str> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    if input.len() > MAX_PROFILE_BYTES {
        return Err("OpenVPN profile exceeds the 2 MiB limit");
    }
    let mut global_settings = Vec::<String>::new();
    let mut global_material = Vec::<String>::new();
    let mut connection_defaults = Vec::<String>::new();
    let mut active_global_material: Option<(String, Vec<String>)> = None;
    let mut active_connection_material: Option<(String, Vec<String>)> = None;
    let mut active_local_material: Option<String> = None;
    let mut profiles = Vec::<(Vec<String>, Vec<String>)>::new();
    let mut current = Vec::<String>::new();
    let mut in_connection = false;
    let mut saw_connection = false;
    let mut outside_remote = false;

    for line in input.lines() {
        let trimmed = line.trim();
        if let Some(block) = active_local_material.as_ref() {
            current.push(line.to_owned());
            if trimmed.eq_ignore_ascii_case(&format!("</{block}>")) {
                active_local_material = None;
            }
            continue;
        }
        if active_global_material.is_some() {
            let closes_block = {
                let (block, contents) = active_global_material
                    .as_mut()
                    .expect("active profile material block");
                contents.push(line.to_owned());
                trimmed.eq_ignore_ascii_case(&format!("</{block}>"))
            };
            if closes_block {
                let (_, mut contents) = active_global_material
                    .take()
                    .expect("active profile material block");
                global_material.append(&mut contents);
                if global_material.iter().map(String::len).sum::<usize>()
                    > MAX_PROFILE_MATERIAL_BYTES
                {
                    return Err(
                        "OpenVPN profile-level certificate and credential material exceeds the aggregate size limit",
                    );
                }
            }
            continue;
        }
        if active_connection_material.is_some() {
            let closes_block = {
                let (block, contents) = active_connection_material
                    .as_mut()
                    .expect("active connection material block");
                contents.push(line.to_owned());
                trimmed.eq_ignore_ascii_case(&format!("</{block}>"))
            };
            if closes_block {
                let (_, mut contents) = active_connection_material
                    .take()
                    .expect("active connection material block");
                connection_defaults.append(&mut contents);
                if connection_defaults.iter().map(String::len).sum::<usize>()
                    > MAX_PROFILE_MATERIAL_BYTES
                {
                    return Err(
                        "OpenVPN connection-level TLS key material exceeds the aggregate size limit",
                    );
                }
            }
            continue;
        }
        if !in_connection
            && trimmed.starts_with('<')
            && trimmed.ends_with('>')
            && !trimmed.starts_with("</")
        {
            let block = trimmed[1..trimmed.len() - 1].to_ascii_lowercase();
            if matches!(block.as_str(), "ca" | "cert" | "key" | "auth-user-pass") {
                active_global_material = Some((block, vec![line.to_owned()]));
                continue;
            }
            if matches!(block.as_str(), "tls-auth" | "tls-crypt" | "tls-crypt-v2") {
                active_connection_material = Some((block, vec![line.to_owned()]));
                continue;
            }
        }
        if in_connection
            && trimmed.starts_with('<')
            && trimmed.ends_with('>')
            && !trimmed.starts_with("</")
        {
            let block = trimmed[1..trimmed.len() - 1].to_ascii_lowercase();
            if matches!(block.as_str(), "ca" | "cert" | "key" | "auth-user-pass") {
                return Err(
                    "OpenVPN CA/certificate/key and auth-user-pass blocks must be profile-level, not inside <connection>",
                );
            }
            if matches!(block.as_str(), "tls-auth" | "tls-crypt" | "tls-crypt-v2") {
                current.push(line.to_owned());
                active_local_material = Some(block);
                continue;
            }
        }
        if trimmed.eq_ignore_ascii_case("<connection>") {
            if in_connection {
                return Err("OpenVPN profile contains nested <connection> blocks");
            }
            in_connection = true;
            saw_connection = true;
            current.clear();
            continue;
        }
        if trimmed.eq_ignore_ascii_case("</connection>") {
            if !in_connection {
                return Err("OpenVPN profile contains an unmatched </connection> block");
            }
            if profiles.len() >= MAX_REMOTES {
                return Err("OpenVPN profile contains too many connection blocks");
            }
            profiles.push((connection_defaults.clone(), std::mem::take(&mut current)));
            in_connection = false;
            continue;
        }
        if in_connection {
            if !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.starts_with(';') {
                let key = trimmed
                    .split_whitespace()
                    .next()
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if !is_connection_option(&key) {
                    return Err(
                        "OpenVPN profile contains a directive that is not valid inside a <connection> block",
                    );
                }
            }
            current.push(line.to_owned());
        } else {
            let key = trimmed.split_whitespace().next().unwrap_or_default();
            if key.eq_ignore_ascii_case("remote") {
                // OpenVPN excludes remote from defaults inherited by connection blocks.
                outside_remote = true;
            } else if is_connection_option(&key.to_ascii_lowercase()) {
                connection_defaults.push(line.to_owned());
            } else {
                // Non-connection options are profile-wide regardless of their position.
                global_settings.push(line.to_owned());
            }
        }
    }
    if active_global_material.is_some()
        || active_connection_material.is_some()
        || active_local_material.is_some()
    {
        return Err("OpenVPN profile has an unterminated inline credential or TLS key block");
    }
    if in_connection {
        return Err("OpenVPN profile has an unterminated <connection> block");
    }
    if !saw_connection {
        return parse_profile_flat(input);
    }

    let mut nodes = Vec::new();
    let mut ignored = std::collections::BTreeSet::<String>::new();
    if outside_remote {
        ignored.insert("remote outside <connection>".into());
    }
    for (profile_defaults, profile_lines) in profiles {
        let mut merged = global_settings.join("\n");
        if !merged.is_empty() {
            merged.push('\n');
        }
        merged.push_str(&global_material.join("\n"));
        if !global_material.is_empty() {
            merged.push('\n');
        }
        merged.push_str(&profile_defaults.join("\n"));
        if !profile_defaults.is_empty() {
            merged.push('\n');
        }
        merged.push_str(&profile_lines.join("\n"));
        let (mut profile_nodes, profile_ignored) = parse_profile_flat(&merged)?;
        nodes.append(&mut profile_nodes);
        if nodes.len() > MAX_REMOTES {
            return Err("OpenVPN profile contains too many remote endpoints");
        }
        ignored.extend(profile_ignored);
    }
    if nodes.is_empty() {
        return Err("OpenVPN profile must contain at least one remote inside a <connection> block");
    }
    Ok((nodes, ignored.into_iter().collect()))
}

pub fn parse_profile(input: &str) -> Result<Vec<ProxyNode>, &'static str> {
    parse_profile_detailed(input).map(|(nodes, _)| nodes)
}

use proxy_import_api::{
    DetectionResult, ImportDocument, ImportError, ImportInput, ImportOptions, Importer,
    ImporterMetadata,
};
use proxy_import_report::{
    ImportLocation, ImportWarning, WarningCategory, WarningSeverity, WarningSource,
    analyze_node_security,
};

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

pub struct OpenVpnImporter;
impl Importer for OpenVpnImporter {
    fn metadata(&self) -> ImporterMetadata {
        ImporterMetadata {
            id: "openvpn-profile".into(),
            display_name: "OpenVPN client profile".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            extensions: vec!["ovpn".into()],
            mime_types: vec!["application/x-openvpn-profile".into()],
            formats: vec!["OpenVPN client profile".into()],
        }
    }
    fn detect(&self, input: &ImportInput<'_>) -> DetectionResult {
        let Ok(t) = input.text() else {
            return DetectionResult::none();
        };
        let mut client = false;
        let mut remote = false;
        for line in t.lines().map(str::trim) {
            if line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            client |= line.eq_ignore_ascii_case("client");
            remote |= line
                .split_whitespace()
                .next()
                .is_some_and(|key| key.eq_ignore_ascii_case("remote"));
        }
        if client && remote {
            DetectionResult::probable("openvpn-profile")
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
        let t = t.strip_prefix('\u{feff}').unwrap_or(t);
        if options
            .max_input_bytes
            .is_some_and(|m| input.bytes.len() > m)
        {
            return Err(ImportError::ResourceLimitExceeded(
                "input exceeds the configured size limit".into(),
            ));
        }
        let (nodes, ignored_directives) =
            parse_profile_detailed(t).map_err(|reason| ImportError::InvalidInput(reason.into()))?;
        let mut doc = ImportDocument {
            source: Some(proxy_import_model::ImportSource {
                importer_id: "openvpn-profile".into(),
                format: "openvpn-profile".into(),
                format_version: None,
                display_name: input.name.map(str::to_owned),
            }),
            ..ImportDocument::default()
        };
        doc.nodes = nodes;
        let safe_option_keys = [
            "proto",
            "udp",
            "cipher",
            "data-ciphers",
            "data-ciphers-fallback",
            "auth",
            "comp-lzo",
            "key-direction",
            "ping",
            "ping-restart",
            "tran-window",
            "dev",
            "mtu",
        ];
        let connections = doc
            .nodes
            .iter()
            .map(|node| {
                let options = safe_option_keys
                    .iter()
                    .filter_map(|key| {
                        node.option(key)
                            .map(|value| ((*key).to_owned(), value.clone()))
                    })
                    .collect::<serde_json::Map<_, _>>();
                serde_json::json!({
                    "server": node.server.clone(),
                    "port": node.port,
                    "options": options,
                })
            })
            .collect::<Vec<_>>();
        let mut profile_fields = std::collections::BTreeMap::new();
        profile_fields.insert(
            "archive_kind".into(),
            serde_json::Value::String("normalized_non_secret_profile_view".into()),
        );
        profile_fields.insert("runtime_applied".into(), serde_json::Value::Bool(false));
        profile_fields.insert("connections".into(), serde_json::Value::Array(connections));
        profile_fields.insert(
            "ignored_directives".into(),
            serde_json::Value::Array(
                ignored_directives
                    .iter()
                    .cloned()
                    .map(serde_json::Value::String)
                    .collect(),
            ),
        );
        doc.profile = Some(ImportedProfile {
            name: input.name.map(str::to_owned),
            format: "openvpn-profile".into(),
            format_version: None,
            sections: std::collections::BTreeMap::from([(
                "openvpn".into(),
                ProfileSection {
                    fields: profile_fields,
                },
            )]),
        });
        doc.report.imported_entries = doc.nodes.len();
        report_nodes(&doc.nodes, &mut doc.report, "openvpn-profile");
        for directive in ignored_directives {
            doc.report.push_warning(ImportWarning {
                source: WarningSource::Conversion,
                category: WarningCategory::UnsupportedSettings,
                severity: if directive.starts_with("remote-cert-tls") {
                    WarningSeverity::High
                } else {
                    WarningSeverity::Warning
                },
                message: if directive.starts_with("remote-cert-tls") {
                    "OpenVPN remote-cert-tls certificate-role verification is not represented by the current Mihomo adapter; verify the generated core configuration before use.".into()
                } else {
                    format!(
                        "OpenVPN setting '{directive}' is not represented in the normalized proxy node; its source name is archived in the profile and no system routing or client-side socket behavior is applied."
                    )
                },
                developer_detail: Some(format!("Ignored OpenVPN directive: {directive}")),
                location: Some(ImportLocation {
                    entry: None,
                    path: Some(directive),
                    label: Some("OpenVPN profile".into()),
                }),
                importer_id: Some("openvpn-profile".into()),
            });
        }
        Ok(doc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_multiple_remotes_and_preserves_inline_credentials() {
        let input = r#"client
proto udp
remote vpn-a.example 1194 udp
remote vpn-b.example 443 tcp-client
<ca>
-----BEGIN CERTIFICATE-----
synthetic-ca
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
synthetic-cert
-----END CERTIFICATE-----
</cert>
<key>
-----BEGIN PRIVATE KEY-----
synthetic-key
-----END PRIVATE KEY-----
</key>
<tls-auth>
-----BEGIN OpenVPN Static key V1-----
synthetic-tls-auth
-----END OpenVPN Static key V1-----
</tls-auth>
key-direction 1
cipher AES-256-GCM
"#;
        let nodes = parse_profile(input).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].server, "vpn-a.example");
        assert_eq!(nodes[0].port, 1194);
        assert_eq!(
            nodes[0].option("proto").and_then(Value::as_str),
            Some("udp")
        );
        assert_eq!(nodes[1].server, "vpn-b.example");
        assert_eq!(nodes[1].port, 443);
        assert_eq!(
            nodes[1].option("proto").and_then(Value::as_str),
            Some("tcp")
        );
        assert!(
            nodes[0]
                .option("ca")
                .and_then(Value::as_str)
                .unwrap()
                .contains("synthetic-ca")
        );
        assert!(
            nodes[0]
                .option("key")
                .and_then(Value::as_str)
                .unwrap()
                .contains("synthetic-key")
        );
    }

    #[test]
    fn imports_inline_auth_user_pass_credentials_without_certificate_pair() {
        let input = r#"client
remote vpn-auth.example 443 tcp-client
<ca>
-----BEGIN CERTIFICATE-----
synthetic-ca
-----END CERTIFICATE-----
</ca>
<auth-user-pass>
fixture-user
fixture-password
</auth-user-pass>
"#;
        let nodes = parse_profile(input).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].identity.as_ref().unwrap().expose(), "fixture-user");
        assert_eq!(
            nodes[0].secret.as_ref().unwrap().expose(),
            "fixture-password"
        );
        assert!(nodes[0].option("cert").is_none());
        assert!(nodes[0].option("key").is_none());
    }

    #[test]
    fn imports_connection_blocks_and_inline_credentials_with_local_options_warning_data() {
        let input = r#"client
connect-retry 3
<connection>
remote vpn-connection.example 443 tcp-client
proto tcp-client
</connection>
<ca>
-----BEGIN CERTIFICATE-----
synthetic-ca
-----END CERTIFICATE-----
</ca>
<auth-user-pass>
fixture-user
fixture-password
</auth-user-pass>
auth-user-pass
redirect-gateway def1
"#;
        let (nodes, ignored) = parse_profile_detailed(input).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].server, "vpn-connection.example");
        assert_eq!(nodes[0].port, 443);
        assert_eq!(
            nodes[0].option("proto").and_then(Value::as_str),
            Some("tcp")
        );
        assert_eq!(nodes[0].identity.as_ref().unwrap().expose(), "fixture-user");
        assert!(ignored.contains(&"connect-retry".to_owned()));
        assert!(ignored.contains(&"redirect-gateway".to_owned()));
    }

    #[test]
    fn maps_keepalive_and_accepts_remote_udp_client_transport() {
        let input = r#"client
remote vpn-keepalive.example 8443 udp-client
proto udp
keepalive 10 60
<ca>
ca
</ca>
<auth-user-pass>
fixture-user
fixture-password
</auth-user-pass>
fast-io
dev-type tun
"#;
        let (nodes, ignored) = parse_profile_detailed(input).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].option("ping").and_then(Value::as_str), Some("10"));
        assert_eq!(
            nodes[0].option("ping-restart").and_then(Value::as_str),
            Some("60")
        );
        assert!(ignored.contains(&"fast-io".to_owned()));
        assert!(ignored.contains(&"dev-type".to_owned()));
    }

    #[test]
    fn converts_openvpn_data_ciphers_to_the_mihomo_list_shape() {
        let input = r#"client
remote vpn-ciphers.example 443 tcp-client
data-ciphers AES-256-GCM:AES-128-GCM:?CHACHA20-POLY1305
data-ciphers-fallback AES-256-CBC
<ca>
ca
</ca>
<auth-user-pass>
fixture-user
fixture-password
</auth-user-pass>
"#;
        let nodes = parse_profile(input).unwrap();
        let ciphers = nodes[0].option("data-ciphers").unwrap();
        assert_eq!(
            ciphers,
            &Value::Array(vec![
                Value::String("AES-256-GCM".into()),
                Value::String("AES-128-GCM".into()),
                Value::String("?CHACHA20-POLY1305".into()),
            ])
        );
        assert_eq!(
            nodes[0]
                .option("data-ciphers-fallback")
                .and_then(Value::as_str),
            Some("AES-256-CBC")
        );
    }

    #[test]
    fn openvpn_optional_data_cipher_prefix_is_supported_only_once() {
        let base = r#"client
remote vpn-optional-cipher.example 443 tcp-client
data-ciphers ?CHACHA20-POLY1305:AES-256-GCM
<ca>
ca
</ca>
<auth-user-pass>
fixture-user
fixture-password
</auth-user-pass>
"#;
        let nodes = parse_profile(base).unwrap();
        assert_eq!(
            nodes[0].option("data-ciphers").unwrap(),
            &Value::Array(vec![
                Value::String("?CHACHA20-POLY1305".into()),
                Value::String("AES-256-GCM".into()),
            ])
        );

        let invalid = base.replace("?CHACHA20-POLY1305", "??CHACHA20-POLY1305");
        assert!(parse_profile(&invalid).is_err());
    }

    #[test]
    fn accepts_repeated_identical_inline_blocks_but_rejects_conflicts() {
        let base = r#"client
remote vpn-repeat.example 443 tcp-client
<ca>
identical-ca
</ca>
<ca>
identical-ca
</ca>
<auth-user-pass>
fixture-user
fixture-password
</auth-user-pass>
<auth-user-pass>
fixture-user
fixture-password
</auth-user-pass>
"#;
        assert_eq!(parse_profile(base).unwrap().len(), 1);
        let conflicting = base.replacen(
            "<ca>\nidentical-ca\n</ca>\n<auth-user-pass>",
            "<ca>\ndifferent-ca\n</ca>\n<auth-user-pass>",
            1,
        );
        assert!(parse_profile(&conflicting).is_err());
    }

    #[test]
    fn permits_certificate_and_inline_user_pass_together() {
        let input = r#"client
remote vpn-both.example 1194 udp
<ca>
ca
</ca>
<cert>
cert
</cert>
<key>
key
</key>
<auth-user-pass>
fixture-user
fixture-password
</auth-user-pass>
"#;
        let nodes = parse_profile(input).unwrap();
        assert_eq!(nodes.len(), 1);
        assert!(nodes[0].option("cert").is_some());
        assert!(nodes[0].option("key").is_some());
        assert_eq!(nodes[0].identity.as_ref().unwrap().expose(), "fixture-user");
    }

    #[test]
    fn optional_certificate_without_key_is_ignored_only_when_explicitly_optional() {
        let input = r#"client
remote vpn-optional.example 443 tcp-client
client-cert-not-required
<ca>
ca
</ca>
<cert>
cert
</cert>
<auth-user-pass>
fixture-user
fixture-password
</auth-user-pass>
"#;
        let (nodes, ignored) = parse_profile_detailed(input).unwrap();
        assert_eq!(nodes.len(), 1);
        assert!(nodes[0].option("cert").is_none());
        assert!(
            ignored
                .iter()
                .any(|entry| entry.contains("optional client certificate"))
        );
    }

    #[test]
    fn validates_remote_hosts_and_accepts_dns_ipv4_and_ipv6() {
        for host in [
            "vpn.example",
            "vpn.example.",
            "192.0.2.10",
            "2001:db8::1",
            "[2001:db8::1]",
        ] {
            let input = format!(
                "client\nremote {host} 1194 udp\n<ca>\nca\n</ca>\n<auth-user-pass>\nuser\npass\n</auth-user-pass>\n"
            );
            assert!(parse_profile(&input).is_ok(), "{host}");
        }
        for host in [
            "",
            "-bad.example",
            "bad-.example",
            "bad..example",
            "bad host.example",
            "bad/host",
            "bad:host",
        ] {
            assert!(!valid_remote_host(host), "{host}");
        }
        assert!(!valid_remote_host(&"a".repeat(254)));
    }

    #[test]
    fn rejects_remote_extra_arguments_and_non_decimal_or_overflow_ports() {
        for remote in [
            "remote vpn.example 1194 udp extra",
            "remote vpn.example +1194 udp",
            "remote vpn.example 65536 udp",
            "remote vpn.example 0 udp",
        ] {
            let input = format!(
                "client\n{remote}\n<ca>\nca\n</ca>\n<auth-user-pass>\nuser\npass\n</auth-user-pass>\n"
            );
            assert!(parse_profile(&input).is_err(), "{remote}");
        }
    }

    #[test]
    fn rejects_proto_directive_with_missing_or_extra_arguments() {
        for proto in ["proto", "proto udp tcp"] {
            let input = format!(
                "client\nremote vpn.example 1194\n{proto}\n<ca>\nca\n</ca>\n<auth-user-pass>\nuser\npass\n</auth-user-pass>\n"
            );
            assert!(parse_profile(&input).is_err(), "{proto}");
        }
    }

    #[test]
    fn bounds_inline_auth_user_pass_credentials_and_rejects_controls() {
        let oversized = format!("{}\npass", "u".repeat(1025));
        let extra_line = "user\npass\nextra".to_owned();
        let control = "user\u{0001}name\npass".to_owned();
        for credentials in [oversized, extra_line, control] {
            let input = format!(
                "client\nremote vpn.example 1194\n<ca>\nca\n</ca>\n<auth-user-pass>\n{credentials}\n</auth-user-pass>\n"
            );
            assert!(parse_profile(&input).is_err());
        }
    }

    #[test]
    fn bounds_inline_certificate_and_key_material_blocks() {
        let large_ca = "x".repeat(MAX_INLINE_MATERIAL_BYTES + 1);
        let input = format!(
            "client\nremote vpn.example 1194\n<ca>\n{large_ca}\n</ca>\n<auth-user-pass>\nuser\npass\n</auth-user-pass>\n"
        );
        assert!(parse_profile(&input).is_err());
    }

    #[test]
    fn normalizes_openvpn_transport_aliases_without_claiming_ip_family_support() {
        for (alias, expected) in [
            ("udp", "udp"),
            ("udp-client", "udp"),
            ("udp4", "udp"),
            ("udp6", "udp"),
            ("udp4-client", "udp"),
            ("udp6-client", "udp"),
            ("tcp", "tcp"),
            ("tcp-client", "tcp"),
            ("tcp4", "tcp"),
            ("tcp6", "tcp"),
            ("tcp4-client", "tcp"),
            ("tcp6-client", "tcp"),
        ] {
            let input = format!(
                "client\nproto {alias}\nremote vpn.example 1194\n<ca>\nca\n</ca>\n<auth-user-pass>\nuser\npass\n</auth-user-pass>\n"
            );
            let (nodes, ignored) = parse_profile_detailed(&input).unwrap();
            assert_eq!(
                nodes[0].option("proto").and_then(Value::as_str),
                Some(expected),
                "{alias}"
            );
            if alias.ends_with('4')
                || alias.ends_with('6')
                || alias.contains("4-")
                || alias.contains("6-")
            {
                assert!(
                    ignored.iter().any(|value| value.contains("IP-family")),
                    "{alias}"
                );
            }
        }
        for alias in ["tcp-server", "udp-server", "sctp"] {
            assert!(normalize_transport(alias).is_err(), "{alias}");
        }
    }

    #[test]
    fn validates_openvpn_directive_types_enums_and_numeric_ranges() {
        let base = "client\nremote vpn.example\n<ca>\nca\n</ca>\n<auth-user-pass>\nuser\npass\n</auth-user-pass>\n";
        for directive in [
            "cipher NOT-A-CIPHER",
            "data-ciphers AES-256-GCM:NOT-A-CIPHER",
            "data-ciphers-fallback NOT-A-CIPHER",
            "auth SHA3-256",
            "comp-lzo lz4",
            "key-direction 2\n<tls-auth>\nstatic-key\n</tls-auth>",
            "dev tap",
            "dev-type tap",
            "mtu 100",
            "tun-mtu 70000",
            "ping -1",
            "ping-restart 4294967296",
            "connect-timeout 0",
            "port 65536",
            "proto sctp",
        ] {
            assert!(
                parse_profile(&format!("client\n{directive}\n{base}")).is_err(),
                "{directive}"
            );
        }
        let valid = format!(
            "client\nproto udp4\ncipher AES-256-GCM\ndata-ciphers AES-256-GCM:AES-128-GCM\nauth SHA512\ncomp-lzo adaptive\ndev tun\nmtu 1400\nport 8443\n{base}"
        );
        let nodes = parse_profile(&valid).unwrap();
        assert_eq!(nodes[0].port, 8443);
        assert_eq!(nodes[0].option("mtu").and_then(Value::as_str), Some("1400"));
    }

    #[test]
    fn connection_blocks_keep_remote_and_defaults_scoped_in_file_order() {
        let input = r#"client
proto udp4
port 1194
<ca>
ca
</ca>
<auth-user-pass>
user
pass
</auth-user-pass>
<connection>
remote first.example 443 tcp6-client
connect-timeout 15
</connection>
proto tcp
port 8443
ping 20
<connection>
remote second.example
</connection>
"#;
        let (nodes, ignored) = parse_profile_detailed(input).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].server, "first.example");
        assert_eq!(nodes[0].port, 443);
        assert_eq!(
            nodes[0].option("proto").and_then(Value::as_str),
            Some("tcp")
        );
        assert!(nodes[0].option("handshake-timeout").is_none());
        assert!(
            ignored
                .iter()
                .any(|value| value == "connect-timeout=15s for first.example")
        );
        assert_eq!(nodes[0].option("ping").and_then(Value::as_str), Some("20"));
        assert_eq!(nodes[1].server, "second.example");
        assert_eq!(nodes[1].port, 8443);
        assert_eq!(
            nodes[1].option("proto").and_then(Value::as_str),
            Some("tcp")
        );
        assert_eq!(nodes[1].option("ping").and_then(Value::as_str), Some("20"));
        assert!(ignored.iter().any(|value| value.contains("IP-family")));
    }

    #[test]
    fn remote_proto_and_connection_local_tls_settings_override_global_defaults() {
        let input = r#"client
proto udp
<ca>
ca
</ca>
<auth-user-pass>
user
pass
</auth-user-pass>
<connection>
remote one.example
port 9443
proto tcp4
<tls-auth>
static-one
</tls-auth>
key-direction 1
</connection>
<connection>
remote two.example 443 udp6
<tls-crypt>
static-two
</tls-crypt>
</connection>
"#;
        let (nodes, ignored) = parse_profile_detailed(input).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].port, 9443);
        assert_eq!(
            nodes[0].option("proto").and_then(Value::as_str),
            Some("tcp")
        );
        assert_eq!(
            nodes[0]
                .option("tls-auth")
                .and_then(Value::as_str)
                .map(str::trim),
            Some("static-one")
        );
        assert_eq!(
            nodes[0].option("key-direction").and_then(Value::as_str),
            Some("1")
        );
        assert_eq!(
            nodes[1].option("proto").and_then(Value::as_str),
            Some("udp")
        );
        assert_eq!(
            nodes[1]
                .option("tls-crypt")
                .and_then(Value::as_str)
                .map(str::trim),
            Some("static-two")
        );
        assert!(ignored.iter().any(|value| value.contains("IP-family")));
    }

    #[test]
    fn profile_level_credentials_after_connection_blocks_apply_to_every_profile() {
        let input = r#"client
<connection>
remote first.example 1194 udp
</connection>
remote-cert-tls server
<connection>
remote second.example 443 tcp
</connection>
<ca>
global-ca
</ca>
<auth-user-pass>
late-user
late-password
</auth-user-pass>
"#;
        let (nodes, ignored) = parse_profile_detailed(input).unwrap();
        assert_eq!(nodes.len(), 2);
        assert!(ignored.contains(&"remote-cert-tls".to_owned()));
        for node in nodes {
            assert_eq!(node.identity.as_ref().unwrap().expose(), "late-user");
            assert_eq!(node.secret.as_ref().unwrap().expose(), "late-password");
            assert_eq!(
                node.option("ca").and_then(Value::as_str).map(str::trim),
                Some("global-ca")
            );
        }
    }

    #[test]
    fn rejects_profile_wide_directives_inside_connection_blocks() {
        let input = r#"client
<connection>
remote inside.example 443 tcp
keepalive 10 60
</connection>
<ca>
ca
</ca>
<auth-user-pass>
user
pass
</auth-user-pass>
"#;
        assert!(parse_profile(input).is_err());
    }

    #[test]
    fn global_remote_is_not_inherited_by_connection_blocks() {
        let input = r#"client
remote outside.example 1194 udp
<ca>
ca
</ca>
<auth-user-pass>
user
pass
</auth-user-pass>
<connection>
remote inside.example 443 tcp
</connection>
"#;
        let (nodes, ignored) = parse_profile_detailed(input).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].server, "inside.example");
        assert!(ignored.contains(&"remote outside <connection>".to_owned()));
    }

    #[test]
    fn archives_safe_profile_fields_and_reports_lossy_settings_without_values() {
        let input = r#"client
remote-cert-tls server
remote vpn-archive.example 1194 udp4
redirect-gateway def1
<ca>
ca-material-private
</ca>
<auth-user-pass>
private-user
private-password
</auth-user-pass>
"#;
        let bytes = input.as_bytes();
        let import_input = ImportInput {
            name: Some("profile.ovpn"),
            bytes,
        };
        let document = OpenVpnImporter
            .import(&import_input, &ImportOptions::default())
            .unwrap();
        let profile = document.profile.expect("profile archive");
        let section = profile.sections.get("openvpn").unwrap();
        let connections = section
            .fields
            .get("connections")
            .unwrap()
            .as_array()
            .unwrap();
        assert_eq!(connections.len(), 1);
        let serialized = serde_json::to_string(&section.fields).unwrap();
        assert!(serialized.contains("vpn-archive.example"));
        assert!(serialized.contains("remote-cert-tls"));
        assert!(!serialized.contains("private-user"));
        assert!(!serialized.contains("private-password"));
        assert!(!serialized.contains("ca-material-private"));
        assert!(document.report.warnings.iter().any(|warning| {
            warning.severity == WarningSeverity::High && warning.message.contains("remote-cert-tls")
        }));
        assert!(
            document
                .report
                .warnings
                .iter()
                .any(|warning| warning.message.contains("redirect-gateway"))
        );
    }

    #[test]
    fn rejects_empty_or_conflicting_tls_control_material_and_orphan_key_direction() {
        let base = "client\nremote vpn.example 1194\n<ca>\nca\n</ca>\n<auth-user-pass>\nuser\npass\n</auth-user-pass>\n";
        assert!(parse_profile(&format!("{base}key-direction 1\n")).is_err());
        assert!(parse_profile(&format!("{base}<tls-auth>\n</tls-auth>\n")).is_err());
        assert!(parse_profile(&format!("{base}<tls-crypt>\n</tls-crypt>\n")).is_err());
        assert!(
            parse_profile(&format!(
                "{base}<tls-auth>\na\n</tls-auth>\n<tls-crypt>\nb\n</tls-crypt>\n"
            ))
            .is_err()
        );
    }

    #[test]
    fn rejects_external_auth_user_pass_and_missing_certificate_material() {
        let base = "client\nremote vpn.example 1194\n<ca>\nca\n</ca>\n";
        assert!(parse_profile(&format!("{base}auth-user-pass credentials.txt\n")).is_err());
        assert!(parse_profile(base).is_err());
    }
}
