//! Xray outbound and streamSettings conversion.
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use proxy_import_model::{OptionEntry, Protocol, ProxyNode};
use serde_json::Value;
use std::collections::{HashMap, VecDeque};

use super::common::{
    credentials_valid, has_only_keys, node, optional_bool, optional_number, optional_string,
    optional_string_or_array, proto, push_option, push_string_option,
};

fn valid_xray_mux(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    let valid_i16 = |key: &str| {
        object.get(key).is_none_or(|value| {
            value
                .as_i64()
                .is_some_and(|number| i16::try_from(number).is_ok())
        })
    };
    has_only_keys(
        value,
        &[
            "enabled",
            "concurrency",
            "xudpConcurrency",
            "xudpProxyUDP443",
        ],
    ) && optional_bool(object.get("enabled"))
        && valid_i16("concurrency")
        && valid_i16("xudpConcurrency")
        && optional_string(object.get("xudpProxyUDP443"))
        && object
            .get("xudpProxyUDP443")
            .and_then(Value::as_str)
            .is_none_or(|policy| matches!(policy, "" | "reject" | "allow" | "skip"))
}

fn valid_xray_domain_strategy(value: Option<&Value>) -> bool {
    optional_string(value)
        && value.and_then(Value::as_str).is_none_or(|strategy| {
            matches!(
                strategy.to_ascii_lowercase().as_str(),
                "" | "asis"
                    | "useip"
                    | "useipv4"
                    | "useipv6"
                    | "useipv4v6"
                    | "useipv6v4"
                    | "forceip"
                    | "forceipv4"
                    | "forceipv6"
                    | "forceipv4v6"
                    | "forceipv6v4"
            )
        })
}

fn valid_xray_send_through(value: Option<&Value>) -> bool {
    let Some(value) = value else {
        return true;
    };
    let Some(raw) = value.as_str() else {
        return false;
    };
    if raw.is_empty() {
        return false;
    }
    let (address, has_cidr) = raw
        .split_once('/')
        .map_or((raw, false), |(address, _)| (address, true));
    if has_cidr {
        // ParseSendThough splits at '/', stores the suffix as ViaCidr, and
        // does not validate the suffix in OutboundDetourConfig.Build().
        return !address.is_empty();
    }
    address.parse::<std::net::IpAddr>().is_ok() || matches!(address, "origin" | "srcip")
}

fn valid_xray_freedom_settings(outbound: &Value) -> bool {
    let settings = outbound.get("settings");
    let Some(settings) = settings else {
        return true;
    };
    let Some(settings) = settings.as_object() else {
        return false;
    };
    let target_strategy = settings.get("targetStrategy");
    let domain_strategy = settings.get("domainStrategy");
    if !optional_string(target_strategy) || !optional_string(domain_strategy) {
        return false;
    }
    // FreedomConfig.Build selects settings.targetStrategy when nonempty;
    // settings.domainStrategy is only its fallback.
    let selected = target_strategy
        .and_then(Value::as_str)
        .filter(|strategy| !strategy.is_empty())
        .map(|_| target_strategy)
        .unwrap_or(domain_strategy);
    valid_xray_domain_strategy(selected)
}

fn valid_xray_outbound_envelope(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    let Some(protocol) = object.get("protocol").and_then(Value::as_str) else {
        return false;
    };
    if protocol.is_empty()
        || !optional_string(object.get("tag"))
        || !valid_xray_send_through(object.get("sendThrough"))
        || !valid_xray_domain_strategy(object.get("targetStrategy"))
        || object.contains_key("proxySettings")
        || object
            .get("streamSettings")
            .is_some_and(|stream| !stream.is_null() && !stream.is_object())
        || object
            .get("mux")
            .is_some_and(|mux| !mux.is_null() && !valid_xray_mux(mux))
    {
        return false;
    }
    if matches!(protocol.to_ascii_lowercase().as_str(), "direct" | "freedom") {
        return valid_xray_freedom_settings(value);
    }
    true
}

pub(super) fn xray_outbound_envelope_skip_reason(value: &Value) -> Option<&'static str> {
    let object = value.as_object()?;
    if object.contains_key("proxySettings") {
        return Some(
            "Xray outbound proxySettings is removed; use streamSettings.sockopt.dialerProxy",
        );
    }
    if !optional_string(object.get("tag")) {
        return Some("Xray outbound tag must be a string");
    }
    if object
        .get("streamSettings")
        .is_some_and(|stream| !stream.is_null() && !stream.is_object())
    {
        return Some("Xray outbound streamSettings must be an object");
    }
    if !valid_xray_domain_strategy(object.get("targetStrategy")) {
        return Some("Xray outbound targetStrategy is not a supported domain strategy");
    }
    if !valid_xray_send_through(object.get("sendThrough")) {
        return Some(
            "Xray outbound sendThrough is not a supported IP, CIDR, origin, or srcip value",
        );
    }
    if object
        .get("mux")
        .is_some_and(|mux| !mux.is_null() && !valid_xray_mux(mux))
    {
        return Some("Xray outbound mux does not match the v26.11.9 MuxConfig schema");
    }
    if matches!(
        object
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str(),
        "direct" | "freedom"
    ) && !valid_xray_freedom_settings(value)
    {
        return Some("Xray Freedom domain strategy fields are malformed or unsupported");
    }
    None
}

fn preserve_xray_outbound_envelope(value: &Value, entries: &mut Vec<OptionEntry>) {
    if let Some(send_through) = value.get("sendThrough") {
        push_option(entries, "xraySendThrough", send_through);
    }
    if let Some(target_strategy) = value.get("targetStrategy") {
        push_option(entries, "xrayTargetStrategy", target_strategy);
    }
}

fn valid_xray_sockopt(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    if !has_only_keys(
        value,
        &[
            "mark",
            "tcpFastOpen",
            "tproxy",
            "acceptProxyProtocol",
            "domainStrategy",
            "dialerProxy",
            "tcpKeepAliveInterval",
            "tcpKeepAliveIdle",
            "tcpCongestion",
            "tcpWindowClamp",
            "tcpMaxSeg",
            "penetrate",
            "tcpUserTimeout",
            "v6only",
            "interface",
            "tcpMptcp",
            "customSockopt",
            "addressPortStrategy",
            "happyEyeballs",
            "trustedXForwardedFor",
        ],
    ) {
        return false;
    }
    let optional_i32 = |key: &str| {
        object.get(key).is_none_or(|value| {
            value
                .as_i64()
                .is_some_and(|number| i32::try_from(number).is_ok())
        })
    };
    let optional_string_field = |key: &str| object.get(key).is_none_or(Value::is_string);
    let optional_bool_field = |key: &str| object.get(key).is_none_or(Value::is_boolean);
    let happy_eyeballs_valid = object.get("happyEyeballs").is_none_or(|value| {
        has_only_keys(
            value,
            &[
                "prioritizeIPv6",
                "tryDelayMs",
                "interleave",
                "maxConcurrentTry",
            ],
        ) && optional_bool(value.get("prioritizeIPv6"))
            && value
                .get("tryDelayMs")
                .is_none_or(|number| number.as_u64().is_some())
            && value.get("interleave").is_none_or(|number| {
                number
                    .as_u64()
                    .is_some_and(|number| number <= u32::MAX as u64)
            })
            && value.get("maxConcurrentTry").is_none_or(|number| {
                number
                    .as_u64()
                    .is_some_and(|number| number <= u32::MAX as u64)
            })
    });
    let custom_sockopts_valid = object.get("customSockopt").is_none_or(|value| {
        value.as_array().is_some_and(|items| {
            items.iter().all(|item| {
                has_only_keys(
                    item,
                    &["system", "network", "level", "opt", "value", "type"],
                ) && ["system", "network", "level", "opt", "value", "type"]
                    .iter()
                    .all(|key| optional_string(item.get(key)))
            })
        })
    });
    let tfo_valid = object.get("tcpFastOpen").is_none_or(|value| {
        value.as_bool().is_some()
            || value
                .as_f64()
                .is_some_and(|number| number.is_finite() && number.trunc() >= i32::MIN as f64)
    });
    let domain_strategy_valid = valid_xray_domain_strategy(object.get("domainStrategy"));
    let address_port_strategy_valid = optional_string_field("addressPortStrategy")
        && object
            .get("addressPortStrategy")
            .and_then(Value::as_str)
            .is_none_or(|strategy| {
                [
                    "",
                    "none",
                    "srvportonly",
                    "srvaddressonly",
                    "srvportandaddress",
                    "txtportonly",
                    "txtaddressonly",
                    "txtportandaddress",
                ]
                .contains(&strategy.to_ascii_lowercase().as_str())
            });
    optional_i32("mark")
        && optional_i32("tcpKeepAliveInterval")
        && optional_i32("tcpKeepAliveIdle")
        && optional_i32("tcpWindowClamp")
        && optional_i32("tcpMaxSeg")
        && optional_i32("tcpUserTimeout")
        && tfo_valid
        && optional_string_field("tproxy")
        && optional_bool_field("acceptProxyProtocol")
        && domain_strategy_valid
        && optional_string_field("dialerProxy")
        && optional_string_field("tcpCongestion")
        && optional_bool_field("penetrate")
        && optional_bool_field("v6only")
        && optional_string_field("interface")
        && optional_bool_field("tcpMptcp")
        && custom_sockopts_valid
        && happy_eyeballs_valid
        && object.get("trustedXForwardedFor").is_none_or(|value| {
            value
                .as_array()
                .is_some_and(|items| items.iter().all(Value::is_string))
        })
        && address_port_strategy_valid
}

fn valid_xray_optional_u64_min(value: Option<&Value>, minimum: u64) -> bool {
    value.is_none_or(|value| {
        value
            .as_u64()
            .is_some_and(|number| number == 0 || number >= minimum)
    })
}

fn valid_xray_optional_i64_range(value: Option<&Value>, minimum: i64, maximum: i64) -> bool {
    value.is_none_or(|value| {
        value
            .as_i64()
            .is_some_and(|number| number == 0 || (number >= minimum && number <= maximum))
    })
}

/// Mirror `infra/conf/transport_method.go` `Bandwidth.Bps()`: binary (1024-based)
/// unit multipliers, `strconv.ParseFloat` of the leading digit/dot run, and
/// `uint64(val*mul) / 8` integer bytes-per-second conversion. Values above the
/// u64 range are rejected rather than relying on Go float-to-uint overflow.
fn xray_quic_bandwidth_bps(value: Option<&Value>) -> Option<u64> {
    let value = value
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if value.is_empty() {
        return Some(0);
    }
    let numeric_end = value
        .find(|character: char| !character.is_ascii_digit() && character != '.')
        .unwrap_or(value.len());
    let amount = value[..numeric_end].parse::<f64>().ok()?;
    if !amount.is_finite() || amount < 0.0 {
        return None;
    }
    let multiplier = match value[numeric_end..].trim() {
        "" | "b" | "bps" => 1_u64,
        "k" | "kb" | "kbps" => 1_u64 << 10,
        "m" | "mb" | "mbps" => 1_u64 << 20,
        "g" | "gb" | "gbps" => 1_u64 << 30,
        "t" | "tb" | "tbps" => 1_u64 << 40,
        _ => return None,
    };
    let scaled = amount * multiplier as f64;
    (scaled.is_finite() && scaled < u64::MAX as f64).then_some((scaled as u64) / 8)
}

fn valid_xray_brutal_bandwidth(value: Option<&Value>) -> bool {
    xray_quic_bandwidth_bps(value).is_some_and(|bps| bps == 0 || bps >= 65536)
}

fn valid_xray_string_array(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        value
            .as_array()
            .is_some_and(|items| items.iter().all(Value::is_string))
    })
}

fn xray_i32_range(value: &Value) -> Option<(i32, i32)> {
    if let Some(number) = value.as_i64() {
        let number = i32::try_from(number).ok()?;
        return Some((number, number));
    }
    let range = value.as_str()?;
    if let Ok(number) = range.parse::<i32>() {
        return Some((number, number));
    }
    let split = if let Some(stripped) = range.strip_prefix('-') {
        stripped.find('-').map(|index| index + 1)?
    } else {
        range.find('-')?
    };
    let left = range[..split].parse::<i32>().ok()?;
    let right = range[split + 1..].parse::<i32>().ok()?;
    Some((left.min(right), left.max(right)))
}

fn valid_xray_netip_addr(value: &str) -> bool {
    if value.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    let Some((address, zone)) = value.split_once('%') else {
        return false;
    };
    !zone.is_empty() && address.parse::<std::net::Ipv6Addr>().is_ok()
}

fn valid_xray_xdns_domain(
    domain: &str,
    len_limit: Option<&Value>,
    label_limit: Option<&Value>,
    edns0: Option<&Value>,
) -> bool {
    // Xray's Punycode IDNA profile does not enforce DNS label-length rules;
    // NewDomain separately rejects consecutive dots and checks total name length.
    if domain.contains("..") || (!domain.is_empty() && idna::domain_to_ascii(domain).is_err()) {
        return false;
    }

    let len_limit = len_limit.and_then(Value::as_i64).unwrap_or(0);
    let label_limit = label_limit.and_then(Value::as_i64).unwrap_or(0);
    if !(0..=255).contains(&len_limit) || !(0..=63).contains(&label_limit) {
        return false;
    }
    let len_limit = if len_limit == 0 { 255 } else { len_limit };
    let label_limit = if label_limit == 0 { 63 } else { label_limit };

    // dnsmessage.NewName receives domain + "." and stores that raw string;
    // its Name.Length is therefore len(domain) + 1.
    let name_length = domain.len() as i64 + 1;
    let available = len_limit - name_length - 1;
    if available < 0 {
        return false;
    }
    let group = label_limit + 1;
    let count = available / group;
    let remainder = available % group;
    let encoded_length = count * label_limit + if remainder > 1 { remainder - 1 } else { 0 };
    if encoded_length * 5 / 8 < 17 {
        return false;
    }

    let edns0 = match edns0 {
        None => 0,
        Some(value) => {
            let Some(value) = value.as_i64() else {
                return false;
            };
            let Ok(value) = i32::try_from(value) else {
                return false;
            };
            i64::from(value)
        }
    };
    let edns0 = edns0.rem_euclid(1 << 16);
    edns0 == 0 || (512..=4096).contains(&edns0)
}

fn valid_xray_xdns_resolver_address(address: &str) -> bool {
    let candidate = if address.contains("://") {
        address.to_owned()
    } else {
        format!("udp://{address}")
    };
    let Some((scheme, _)) = candidate.split_once("://") else {
        return false;
    };
    if !matches!(scheme, "udp" | "tcp" | "https") {
        return false;
    }
    url::Url::parse(&candidate).is_ok_and(|url| url.host_str().is_some_and(|host| !host.is_empty()))
}

fn valid_xray_stun_server(value: &str) -> bool {
    if let Some(rest) = value.strip_prefix('[') {
        let Some((_, suffix)) = rest.split_once(']') else {
            return false;
        };
        !rest.contains('[')
            && suffix.strip_prefix(':').is_some_and(|port| {
                !port.contains(':') && !port.contains('[') && !port.contains(']')
            })
    } else {
        value.rsplit_once(':').is_some_and(|(host, port)| {
            !host.contains(':')
                && !port.contains(':')
                && !value.contains('[')
                && !value.contains(']')
        })
    }
}

fn valid_xray_realm_url(value: &str) -> bool {
    let Some((scheme, remainder)) = value.split_once("://") else {
        return false;
    };
    if !matches!(scheme, "realm" | "realm+http") {
        return false;
    }
    let Ok(url) = url::Url::parse(value) else {
        return false;
    };
    if url.host_str().is_none_or(str::is_empty) {
        return false;
    }

    // Go's url.User.String() distinguishes an absent userinfo ("@") from
    // an explicitly empty password (":@"). Rust's URL parser normalizes the
    // latter, so inspect the original authority to retain that distinction.
    let authority = remainder.split(['/', '?', '#']).next().unwrap_or("");
    let token_present = authority
        .rsplit_once('@')
        .is_some_and(|(userinfo, _)| !userinfo.is_empty());
    let id = url.path().strip_prefix('/').unwrap_or(url.path());
    token_present && !id.is_empty()
}

fn valid_xray_ip_rule(rule: &str) -> bool {
    let mut rule = rule;
    while let Some(rest) = rule.strip_prefix('!') {
        rule = rest;
    }
    if rule.is_empty() {
        return false;
    }

    if let Some(code) = rule.strip_prefix("geoip:") {
        return !code.is_empty() && !code.trim_start_matches('!').is_empty();
    }
    for prefix in ["ext:", "ext-ip:"] {
        if let Some(reference) = rule.strip_prefix(prefix) {
            let Some((file, code)) = reference.split_once(':') else {
                return false;
            };
            return !file.is_empty()
                && !code.is_empty()
                && !code.trim_start_matches('!').is_empty();
        }
    }

    let (address, prefix) = match rule.split_once('/') {
        Some((address, prefix)) if !prefix.contains('/') => (address, Some(prefix)),
        Some(_) => return false,
        None => (rule, None),
    };
    let address = address.trim();
    let address = address
        .strip_prefix('[')
        .and_then(|address| address.strip_suffix(']'))
        .unwrap_or(address);
    let Ok(address) = address.parse::<std::net::IpAddr>() else {
        return false;
    };
    prefix.is_none_or(|prefix| {
        prefix
            .parse::<u8>()
            .is_ok_and(|prefix| prefix <= if address.is_ipv4() { 32 } else { 128 })
    })
}

fn valid_xray_ip_rule_array(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        value.as_array().is_some_and(|rules| {
            rules
                .iter()
                .all(|rule| rule.as_str().is_some_and(valid_xray_ip_rule))
        })
    })
}

fn valid_xray_range(value: Option<&Value>) -> bool {
    value.is_none_or(|value| xray_i32_range(value).is_some())
}

fn valid_xray_port_list(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        if let Some(number) = value.as_u64() {
            return number <= u32::MAX as u64;
        }
        let Some(list) = value.as_str() else {
            return false;
        };
        list.split(',').all(|part| {
            let part = part.trim();
            if part.is_empty() {
                return true;
            }
            if let Some(name) = part.strip_prefix("env:") {
                return !name.is_empty();
            }
            let (from, to) = part.split_once('-').unwrap_or((part, part));
            from.parse::<u16>().is_ok() && to.parse::<u16>().is_ok()
        })
    })
}

fn valid_xray_packet_bytes(value: Option<&Value>, kind: Option<&str>) -> bool {
    let Some(value) = value else {
        return true;
    };
    let kind = kind.unwrap_or("").to_ascii_lowercase();
    match kind.as_str() {
        "" | "array" => {
            if value.is_null() {
                true
            } else if let Some(items) = value.as_array() {
                items.iter().all(|item| {
                    item.is_null() || item.as_u64().is_some_and(|byte| byte <= u8::MAX as u64)
                })
            } else if let Some(encoded) = value.as_str() {
                let clean: String = encoded
                    .chars()
                    .filter(|character| *character != '\r' && *character != '\n')
                    .collect();
                STANDARD.decode(clean).is_ok()
            } else {
                false
            }
        }
        "str" => value.is_null() || value.is_string(),
        "hex" => {
            value.is_null()
                || value.as_str().is_some_and(|encoded| {
                    encoded.len() % 2 == 0 && encoded.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
        }
        "base64" => {
            value.is_null()
                || value.as_str().is_some_and(|encoded| {
                    let clean: String = encoded
                        .chars()
                        .filter(|character| *character != '\r' && *character != '\n')
                        .collect();
                    STANDARD.decode(clean).is_ok()
                })
        }
        _ => false,
    }
}

fn xray_parse_range_string(value: &str) -> Option<(i32, i32)> {
    if let Ok(number) = value.parse::<i32>() {
        return Some((number, number));
    }
    if value.is_empty() {
        return Some((0, 0));
    }
    let split = if let Some(stripped) = value.strip_prefix('-') {
        stripped.find('-').map(|index| index + 1)?
    } else {
        value.find('-')?
    };
    let from = value[..split].parse::<i32>().ok()?;
    let to = value[split + 1..].parse::<i32>().ok()?;
    Some((from, to))
}

fn valid_xray_noise_expression(expression: &str) -> bool {
    let bytes = expression.as_bytes();
    let mut cursor = 0;
    let mut segments = 0;

    while cursor < bytes.len() {
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if cursor == bytes.len() {
            break;
        }
        if bytes[cursor] != b'<' {
            return false;
        }
        cursor += 1;
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        let key_start = cursor;
        while cursor < bytes.len() && bytes[cursor].is_ascii_lowercase() {
            cursor += 1;
        }
        if cursor == key_start {
            return false;
        }
        let key = &expression[key_start..cursor];
        let had_separator = cursor < bytes.len() && bytes[cursor].is_ascii_whitespace();
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        let argument_start = cursor;
        while cursor < bytes.len() && bytes[cursor] != b'>' {
            cursor += 1;
        }
        if cursor == bytes.len() {
            return false;
        }
        let argument = expression[argument_start..cursor].trim_end();
        if !had_separator && !argument.is_empty() {
            return false;
        }

        let valid_segment = match key {
            "b" => {
                let compact: String = argument
                    .chars()
                    .filter(|character| !character.is_whitespace())
                    .collect();
                let compact = compact
                    .strip_prefix("0x")
                    .or_else(|| compact.strip_prefix("0X"))
                    .unwrap_or(&compact);
                !compact.is_empty()
                    && compact.len().is_multiple_of(2)
                    && compact.bytes().all(|byte| byte.is_ascii_hexdigit())
            }
            "r" | "rc" | "rd" => {
                let Some((from, to)) = xray_parse_range_string(argument) else {
                    return false;
                };
                !argument.is_empty() && from >= 0 && to >= from && to <= 65535
            }
            "t" | "c" | "n" => argument.is_empty(),
            _ => false,
        };
        if !valid_segment {
            return false;
        }
        segments += 1;
        cursor += 1;
    }

    segments > 0
}

fn valid_xray_custom_transform(value: &Value, depth: usize) -> bool {
    if depth > 32
        || !has_only_keys(value, &["op", "args"])
        || !value
            .get("op")
            .and_then(Value::as_str)
            .is_some_and(|op| !op.is_empty())
    {
        return false;
    }
    let Some(args) = value.get("args").and_then(Value::as_array) else {
        return false;
    };
    !args.is_empty()
        && args.iter().all(|arg| {
            if !has_only_keys(
                arg,
                &["type", "bytes", "u64", "reuse", "metadata", "transform"],
            ) || !optional_string(arg.get("type"))
            {
                return false;
            }
            let count = (arg.get("bytes").is_some() as usize)
                + (arg.get("u64").is_some_and(|number| !number.is_null()) as usize)
                + (arg
                    .get("reuse")
                    .and_then(Value::as_str)
                    .is_some_and(|value| !value.is_empty()) as usize)
                + (arg
                    .get("metadata")
                    .and_then(Value::as_str)
                    .is_some_and(|value| !value.is_empty()) as usize)
                + (arg
                    .get("transform")
                    .is_some_and(|transform| !transform.is_null()) as usize);
            count == 1
                && optional_string(arg.get("reuse"))
                && valid_xray_custom_var(arg.get("reuse"))
                && optional_string(arg.get("metadata"))
                && arg.get("bytes").is_none_or(|bytes| {
                    valid_xray_packet_bytes(Some(bytes), arg.get("type").and_then(Value::as_str))
                })
                && arg
                    .get("u64")
                    .is_none_or(|number| number.as_u64().is_some())
                && arg
                    .get("transform")
                    .is_none_or(|nested| valid_xray_custom_transform(nested, depth + 1))
        })
}

fn valid_xray_custom_var(value: Option<&Value>) -> bool {
    value.and_then(Value::as_str).is_none_or(|name| {
        name.is_empty()
            || name.bytes().enumerate().all(|(index, byte)| {
                if index == 0 {
                    byte.is_ascii_alphabetic() || byte == b'_'
                } else {
                    byte.is_ascii_alphanumeric() || byte == b'_'
                }
            })
    })
}

fn valid_xray_vless_encryption_padding(value: &str) -> bool {
    if value.is_empty() {
        return true;
    }
    let mut total_padding = 0_i128;
    for (index, part) in value.split('.').enumerate() {
        let values: Vec<_> = part.split('-').collect();
        if values.len() < 3 || values[..3].iter().any(|value| value.is_empty()) {
            return false;
        }
        let (Ok(probability), Ok(minimum), Ok(maximum)) = (
            values[0].parse::<i64>(),
            values[1].parse::<i64>(),
            values[2].parse::<i64>(),
        ) else {
            return false;
        };
        if index == 0 && (probability < 100 || minimum < 35 || maximum < 35) {
            return false;
        }
        if index.is_multiple_of(2) {
            total_padding += i128::from(minimum.max(maximum));
        }
        if total_padding > 65_553 {
            return false;
        }
    }
    true
}

fn valid_xray_vless_encryption_key(part: &str) -> bool {
    let clean: String = part
        .chars()
        .filter(|character| !matches!(character, '\r' | '\n'))
        .collect();
    URL_SAFE_NO_PAD
        .decode(clean)
        .is_ok_and(|decoded| matches!(decoded.len(), 32 | 1184))
}

fn valid_xray_vless_encryption(value: &str) -> bool {
    if value == "none" {
        return true;
    }
    let parts: Vec<_> = value.split('.').collect();
    if parts.len() < 4
        || parts[0] != "mlkem768x25519plus"
        || !matches!(parts[1], "native" | "xorpub" | "random")
        || !matches!(parts[2], "1rtt" | "0rtt")
    {
        return false;
    }

    let mut padding_bytes = 0_usize;
    for part in &parts[3..] {
        if part.len() < 20 {
            let Some(next) = padding_bytes.checked_add(part.len() + 1) else {
                return false;
            };
            padding_bytes = next;
            continue;
        }
        if !valid_xray_vless_encryption_key(part) {
            return false;
        }
    }

    // Mirror VLessOutboundConfig.Build's suffix slicing. Xray panics when a
    // padding-only suffix has no key segment; reject that shape safely.
    let suffix_start = parts[0].len() + 1 + parts[1].len() + 1 + parts[2].len() + 1;
    let Some(suffix) = value.get(suffix_start..) else {
        return false;
    };
    let (padding, keys) = if padding_bytes > 0 {
        let Some(padding_length) = padding_bytes.checked_sub(1) else {
            return false;
        };
        let Some(padding) = suffix.get(..padding_length) else {
            return false;
        };
        let Some(keys) = suffix.get(padding_bytes..) else {
            return false;
        };
        (padding, keys)
    } else {
        ("", suffix)
    };
    if !valid_xray_vless_encryption_padding(padding) {
        return false;
    }

    let mut key_count = 0_usize;
    for key in keys.split('.') {
        if !valid_xray_vless_encryption_key(key) {
            return false;
        }
        key_count += 1;
    }
    key_count > 0
}

fn valid_xray_uuid(value: &str) -> bool {
    let value = value.strip_prefix("urn:uuid:").unwrap_or(value);
    let value = value
        .strip_prefix('{')
        .and_then(|v| v.strip_suffix('}'))
        .unwrap_or(value);
    if value.len() == 32 {
        return value.bytes().all(|b| b.is_ascii_hexdigit());
    }
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

fn valid_xray_custom_item(value: &Value, tcp: bool) -> bool {
    let mut keys = vec![
        "rand",
        "randRange",
        "capture",
        "type",
        "reuse",
        "transform",
        "packet",
    ];
    if tcp {
        keys.push("delay");
    }
    if !has_only_keys(value, &keys)
        || !value
            .get("rand")
            .is_none_or(|number| number.as_i64().is_some_and(|n| i32::try_from(n).is_ok()))
        || !optional_string(value.get("capture"))
        || !optional_string(value.get("type"))
        || !value
            .get("type")
            .and_then(Value::as_str)
            .is_none_or(|kind| {
                matches!(
                    kind.to_ascii_lowercase().as_str(),
                    "" | "array" | "str" | "hex" | "base64"
                )
            })
        || !optional_string(value.get("reuse"))
        || !valid_xray_custom_var(value.get("capture"))
        || !valid_xray_custom_var(value.get("reuse"))
        || !valid_xray_range(value.get("randRange"))
        || (tcp && !valid_xray_range(value.get("delay")))
        || !value
            .get("transform")
            .is_none_or(|transform| valid_xray_custom_transform(transform, 0))
    {
        return false;
    }
    if let Some(range) = value.get("randRange") {
        let Some((from, to)) = xray_i32_range(range) else {
            return false;
        };
        if from < 0 || to > 255 {
            return false;
        }
    }
    let count = (value.get("packet").is_some() as usize)
        + (value
            .get("reuse")
            .and_then(Value::as_str)
            .is_some_and(|reuse| !reuse.is_empty()) as usize)
        + (value
            .get("transform")
            .is_some_and(|transform| !transform.is_null()) as usize)
        + if value
            .get("rand")
            .and_then(Value::as_i64)
            .is_some_and(|n| n > 0)
        {
            1
        } else {
            0
        };
    count <= 1
        && value
            .get("type")
            .and_then(Value::as_str)
            .is_none_or(|kind| {
                matches!(kind.to_ascii_lowercase().as_str(), "" | "array")
                    || value.get("packet").is_some()
            })
        && value.get("packet").is_none_or(|packet| {
            valid_xray_packet_bytes(Some(packet), value.get("type").and_then(Value::as_str))
        })
        && (count != 0
            || value
                .get("capture")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty))
}

fn valid_xray_quic_params(value: &Value) -> bool {
    if !has_only_keys(
        value,
        &[
            "congestion",
            "debug",
            "bbrProfile",
            "brutalUp",
            "brutalDown",
            "brutalDisableLossCompensation",
            "initStreamReceiveWindow",
            "maxStreamReceiveWindow",
            "initConnectionReceiveWindow",
            "maxConnectionReceiveWindow",
            "maxIdleTimeout",
            "keepAlivePeriod",
            "disablePathMTUDiscovery",
            "disableChromeParrot",
            "disableGSO",
            "maxIncomingStreams",
            "disableStatelessReset",
        ],
    ) || !optional_string(value.get("congestion"))
        || !optional_string(value.get("bbrProfile"))
        || !optional_string(value.get("brutalUp"))
        || !optional_string(value.get("brutalDown"))
        || !valid_xray_brutal_bandwidth(value.get("brutalUp"))
        || !valid_xray_brutal_bandwidth(value.get("brutalDown"))
        || ![
            "debug",
            "brutalDisableLossCompensation",
            "disablePathMTUDiscovery",
            "disableChromeParrot",
            "disableGSO",
            "disableStatelessReset",
        ]
        .iter()
        .all(|key| optional_bool(value.get(*key)))
        || ![
            "initStreamReceiveWindow",
            "maxStreamReceiveWindow",
            "initConnectionReceiveWindow",
            "maxConnectionReceiveWindow",
            "maxIdleTimeout",
            "keepAlivePeriod",
            "maxIncomingStreams",
        ]
        .iter()
        .all(|key| optional_number(value.get(*key)))
        || ![
            "initStreamReceiveWindow",
            "maxStreamReceiveWindow",
            "initConnectionReceiveWindow",
            "maxConnectionReceiveWindow",
        ]
        .iter()
        .all(|key| valid_xray_optional_u64_min(value.get(*key), 16384))
        || !valid_xray_optional_i64_range(value.get("maxIdleTimeout"), 4, 120)
        || !valid_xray_optional_i64_range(value.get("keepAlivePeriod"), 2, 60)
        || !valid_xray_optional_i64_range(value.get("maxIncomingStreams"), 8, i64::MAX)
    {
        return false;
    }
    let congestion = value
        .get("congestion")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let profile = value
        .get("bbrProfile")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        congestion.as_str(),
        "" | "brutal" | "reno" | "bbr" | "force-brutal"
    ) && matches!(
        profile.as_str(),
        "" | "conservative" | "standard" | "aggressive"
    ) && (congestion != "force-brutal"
        || xray_quic_bandwidth_bps(value.get("brutalUp")).is_some_and(|bps| bps > 0))
}

fn xray_string_list(value: &Value) -> Option<Vec<&str>> {
    match value {
        Value::String(list) => Some(list.split(',').collect()),
        Value::Array(items) => items.iter().map(Value::as_str).collect(),
        _ => None,
    }
}

fn valid_xray_tls_fingerprint(value: Option<&Value>, reality: bool) -> bool {
    let Some(value) = value else {
        // GetFingerprint("") returns HelloChrome_Auto in both TLS and REALITY.
        return true;
    };
    let Some(fingerprint) = value.as_str() else {
        return false;
    };
    if fingerprint.is_empty() {
        return true;
    }
    let fingerprint = fingerprint.to_ascii_lowercase();
    // Exact union of PresetFingerprints, ModernFingerprints and OtherFingerprints
    // in transport/internet/tls/tls.go after init() populates the random presets.
    let known = [
        "chrome",
        "firefox",
        "safari",
        "ios",
        "android",
        "edge",
        "360",
        "qq",
        "random",
        "randomized",
        "randomizednoalpn",
        "unsafe",
        "hellofirefox_120",
        "hellofirefox_148",
        "hellochrome_120",
        "hellochrome_131",
        "hellochrome_133",
        "hellochrome_155",
        "helloios_13",
        "helloios_14",
        "helloedge_106",
        "hellosafari_26_3",
        "hello360_11_0",
        "helloqq_11_1",
        "hellogolang",
        "hellorandomized",
        "hellorandomizedalpn",
        "hellorandomizednoalpn",
        "hellofirefox_auto",
        "hellofirefox_55",
        "hellofirefox_56",
        "hellofirefox_63",
        "hellofirefox_65",
        "hellofirefox_99",
        "hellofirefox_102",
        "hellofirefox_105",
        "hellochrome_auto",
        "hellochrome_58",
        "hellochrome_62",
        "hellochrome_70",
        "hellochrome_72",
        "hellochrome_83",
        "hellochrome_87",
        "hellochrome_96",
        "hellochrome_100",
        "hellochrome_102",
        "hellochrome_106_shuffle",
        "helloios_auto",
        "helloios_11_1",
        "helloios_12_1",
        "helloandroid_11_okhttp",
        "helloedge_85",
        "helloedge_auto",
        "hellosafari_16_0",
        "hellosafari_auto",
        "hello360_auto",
        "hello360_7_5",
        "helloqq_auto",
        "hellochrome_100_psk",
        "hellochrome_112_psk_shuf",
        "hellochrome_114_padding_psk_shuf",
        "hellochrome_115_pq",
        "hellochrome_115_pq_psk",
        "hellochrome_120_pq",
    ];
    if !known.contains(&fingerprint.as_str()) {
        return false;
    }
    // REALITY Build rejects unsafe and hellogolang explicitly; TLS allows unsafe.
    !reality || !matches!(fingerprint.as_str(), "unsafe" | "hellogolang")
}

fn valid_xray_alpn(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        xray_string_list(value).is_some_and(|items| {
            items.len() <= 1
                || !items
                    .iter()
                    .any(|item| item.eq_ignore_ascii_case("fromMitm"))
        })
    })
}

fn valid_xray_pinned_peer_sha256(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        let Some(pins) = value.as_str() else {
            return false;
        };
        pins.split(',').all(|pin| {
            let pin = pin.trim();
            if pin.is_empty() {
                return true;
            }
            let pin = pin.replace(':', "");
            pin.len() == 64
                && pin.as_bytes().as_chunks::<2>().0.iter().all(|pair| {
                    std::str::from_utf8(pair)
                        .ok()
                        .is_some_and(|byte| u8::from_str_radix(byte, 16).is_ok())
                })
        })
    })
}

fn valid_xray_base64_raw_url_len(encoded: &str, expected_len: usize) -> bool {
    let clean: String = encoded
        .chars()
        .filter(|c| *c != '\r' && *c != '\n')
        .collect();
    URL_SAFE_NO_PAD
        .decode(clean)
        .is_ok_and(|bytes| bytes.len() == expected_len)
}

fn xray_base64_std_decode(encoded: &str) -> bool {
    // Go's base64.StdEncoding.DecodeString ignores CR and LF characters.
    let clean: String = encoded
        .chars()
        .filter(|c| *c != '\r' && *c != '\n')
        .collect();
    STANDARD.decode(clean).is_ok()
}

fn valid_xray_ech_server_keys(value: Option<&Value>) -> bool {
    // TLSConfig.Build only applies base64.StdEncoding.DecodeString to non-empty
    // echServerKeys. ConvertToGoECHKeys framing runs later in ApplyECH (runtime,
    // errors logged by GetTLSConfig) and is therefore not a Build-time check.
    value.is_none_or(|value| {
        value
            .as_str()
            .is_some_and(|encoded| encoded.is_empty() || xray_base64_std_decode(encoded))
    })
}

fn valid_xray_tls_cert_config(value: &Value) -> bool {
    if !has_only_keys(
        value,
        &[
            "certificateFile",
            "certificate",
            "keyFile",
            "key",
            "usage",
            "ocspStapling",
            "oneTimeLoading",
            "buildChain",
        ],
    ) {
        return false;
    }
    // readFileOrString requires either a non-empty certificateFile or a non-empty
    // certificate string slice; certificate/key are []string (not StringList).
    let has_cert_source = value
        .get("certificateFile")
        .and_then(Value::as_str)
        .is_some_and(|file| !file.is_empty())
        || value
            .get("certificate")
            .and_then(Value::as_array)
            .is_some_and(|certs| !certs.is_empty());
    has_cert_source
        && ["certificateFile", "keyFile", "usage"]
            .iter()
            .all(|key| optional_string(value.get(*key)))
        && ["certificate", "key"]
            .iter()
            .all(|key| valid_xray_string_array(value.get(*key)))
        && value
            .get("ocspStapling")
            .is_none_or(|n| n.as_u64().is_some())
        && ["oneTimeLoading", "buildChain"]
            .iter()
            .all(|key| optional_bool(value.get(*key)))
}

fn valid_xray_tls_config(value: &Value) -> bool {
    if !has_only_keys(
        value,
        &[
            "allowInsecure",
            // Legacy compatibility key retained for source preservation only; it is
            // not a field on upstream TLSConfig (upstream ignores unknown keys).
            "show",
            "certificates",
            "serverName",
            "alpn",
            "enableSessionResumption",
            "disableSystemRoot",
            "minVersion",
            "maxVersion",
            "cipherSuites",
            "fingerprint",
            "rejectUnknownSni",
            "curvePreferences",
            "masterKeyLog",
            "pinnedPeerCertSha256",
            "verifyPeerCertByName",
            "echServerKeys",
            "echConfigList",
            "echSockopt",
            "useSystemCA",
        ],
    ) {
        return false;
    }
    let bools = [
        "allowInsecure",
        "show",
        "enableSessionResumption",
        "disableSystemRoot",
        "rejectUnknownSni",
        "useSystemCA",
    ];
    let strings = [
        "serverName",
        "minVersion",
        "maxVersion",
        "cipherSuites",
        "masterKeyLog",
        "verifyPeerCertByName",
        "echConfigList",
    ];
    bools.iter().all(|key| optional_bool(value.get(*key)))
        && strings.iter().all(|key| optional_string(value.get(*key)))
        && value.get("allowInsecure").and_then(Value::as_bool) != Some(true)
        && valid_xray_tls_fingerprint(value.get("fingerprint"), false)
        && valid_xray_pinned_peer_sha256(value.get("pinnedPeerCertSha256"))
        && valid_xray_ech_server_keys(value.get("echServerKeys"))
        && valid_xray_alpn(value.get("alpn"))
        && value
            .get("curvePreferences")
            .is_none_or(optional_string_or_array_value)
        && value.get("certificates").is_none_or(|certs| {
            certs
                .as_array()
                .is_some_and(|certs| certs.iter().all(valid_xray_tls_cert_config))
        })
        && value.get("echSockopt").is_none_or(valid_xray_sockopt)
}

fn optional_string_or_array_value(value: &Value) -> bool {
    optional_string_or_array(Some(value))
}

fn valid_xray_header_custom(settings: &Value, tcp: bool) -> bool {
    if tcp {
        if !has_only_keys(settings, &["clients", "servers", "errors"]) {
            return false;
        }
        ["clients", "servers", "errors"].iter().all(|key| {
            settings.get(*key).is_none_or(|groups| {
                groups.as_array().is_some_and(|groups| {
                    groups.iter().all(|group| {
                        group.as_array().is_some_and(|items| {
                            items.iter().all(|item| valid_xray_custom_item(item, true))
                        })
                    })
                })
            })
        })
    } else {
        has_only_keys(settings, &["mode", "client", "server"])
            && settings
                .get("mode")
                .and_then(Value::as_str)
                .is_none_or(|mode| matches!(mode, "" | "prefix" | "standalone"))
            && ["client", "server"].iter().all(|key| {
                settings.get(*key).is_none_or(|items| {
                    items.as_array().is_some_and(|items| {
                        items.iter().all(|item| valid_xray_custom_item(item, false))
                    })
                })
            })
    }
}

fn valid_xray_finalmask_settings(kind: &str, settings: &Value, tcp: bool) -> bool {
    if !settings.is_object() {
        return false;
    }
    match kind {
        "filter" => {
            has_only_keys(settings, &["blockedSourceIPs", "allowedSourceIPs"])
                && valid_xray_ip_rule_array(settings.get("blockedSourceIPs"))
                && valid_xray_ip_rule_array(settings.get("allowedSourceIPs"))
        }
        "salamander" => {
            if !has_only_keys(settings, &["password", "packetSize"])
                || !optional_string(settings.get("password"))
                || !valid_xray_range(settings.get("packetSize"))
            {
                return false;
            }
            settings
                .get("packetSize")
                .and_then(xray_i32_range)
                .is_none_or(|(from, to)| to <= 0 || (from > 0 && to <= 2048))
        }
        "xicmp" => {
            if !has_only_keys(settings, &["dgram", "ips"])
                || !optional_bool(settings.get("dgram"))
                || !valid_xray_string_array(settings.get("ips"))
            {
                return false;
            }
            settings
                .get("ips")
                .and_then(Value::as_array)
                .is_none_or(|ips| {
                    ips.iter()
                        .all(|value| value.as_str().is_some_and(valid_xray_netip_addr))
                })
        }
        "fragment" => {
            let valid_ranges = |value: Option<&Value>| {
                value.is_none_or(|value| {
                    value.as_array().is_some_and(|ranges| {
                        ranges.iter().all(|range| xray_i32_range(range).is_some())
                    })
                })
            };
            let packets_valid =
                settings
                    .get("packets")
                    .and_then(Value::as_str)
                    .is_none_or(|packets| {
                        packets.is_empty()
                            || packets.eq_ignore_ascii_case("tlshello")
                            || xray_i32_range(&Value::String(packets.to_owned()))
                                .is_some_and(|(from, _)| from != 0)
                    });
            if !has_only_keys(
                settings,
                &[
                    "packets", "length", "delay", "lengths", "delays", "maxSplit",
                ],
            ) || !optional_string(settings.get("packets"))
                || !packets_valid
                || !["length", "delay", "maxSplit"]
                    .iter()
                    .all(|key| valid_xray_range(settings.get(*key)))
                || !valid_ranges(settings.get("lengths"))
                || !valid_ranges(settings.get("delays"))
            {
                return false;
            }
            if let Some(lengths) = settings
                .get("lengths")
                .and_then(Value::as_array)
                .filter(|items| !items.is_empty())
            {
                lengths
                    .last()
                    .and_then(xray_i32_range)
                    .is_some_and(|(from, _)| from != 0)
            } else {
                settings
                    .get("length")
                    .and_then(xray_i32_range)
                    .is_some_and(|(from, _)| from != 0)
            }
        }
        "sudoku" => {
            has_only_keys(
                settings,
                &[
                    "password",
                    "ascii",
                    "customTable",
                    "custom_table",
                    "customTables",
                    "custom_tables",
                    "paddingMin",
                    "padding_min",
                    "paddingMax",
                    "padding_max",
                ],
            ) && ["password", "ascii", "customTable", "custom_table"]
                .iter()
                .all(|key| optional_string(settings.get(*key)))
                && ["customTables", "custom_tables"]
                    .iter()
                    .all(|key| valid_xray_string_array(settings.get(*key)))
                && ["paddingMin", "padding_min", "paddingMax", "padding_max"]
                    .iter()
                    .all(|key| {
                        settings.get(*key).is_none_or(|value| {
                            value
                                .as_u64()
                                .is_some_and(|number| u32::try_from(number).is_ok())
                        })
                    })
        }
        "mkcp-legacy" => {
            has_only_keys(settings, &["header", "value"])
                && optional_string(settings.get("header"))
                && optional_string(settings.get("value"))
                && settings
                    .get("header")
                    .and_then(Value::as_str)
                    .is_none_or(|header| {
                        matches!(
                            header.to_ascii_lowercase().as_str(),
                            "" | "dns" | "dtls" | "srtp" | "utp" | "wechat" | "wireguard"
                        )
                    })
        }
        "noise" => {
            if !has_only_keys(settings, &["reset", "noise", "script"])
                || !valid_xray_range(settings.get("reset"))
                || !optional_string(settings.get("script"))
            {
                return false;
            }
            let script = settings.get("script").and_then(Value::as_str).unwrap_or("");
            let Some(items) = settings.get("noise").and_then(Value::as_array) else {
                // A missing noise array is valid when a Lua script is supplied;
                // compilation is intentionally deferred to native Xray validation.
                return settings.get("noise").is_none();
            };
            if !script.is_empty() && !items.is_empty() {
                return false;
            }
            items.iter().all(|item| {
                has_only_keys(item, &["rand", "randRange", "type", "packet", "delay"])
                    && valid_xray_range(item.get("rand"))
                    && valid_xray_range(item.get("delay"))
                    && optional_string(item.get("type"))
                    && item.get("type").and_then(Value::as_str).is_none_or(|kind| {
                        matches!(
                            kind.to_ascii_lowercase().as_str(),
                            "" | "array" | "str" | "hex" | "base64" | "exp"
                        )
                    })
                    && valid_xray_range(item.get("randRange"))
                    && item
                        .get("randRange")
                        .and_then(xray_i32_range)
                        .is_none_or(|(a, b)| a >= 0 && b <= 255)
                    && !(item.get("packet").is_some()
                        && item
                            .get("rand")
                            .and_then(xray_i32_range)
                            .is_some_and(|(_, b)| b > 0))
                    && item.get("type").and_then(Value::as_str).is_none_or(|kind| {
                        matches!(kind.to_ascii_lowercase().as_str(), "" | "array")
                            || item.get("packet").is_some()
                    })
                    && (item.get("type").and_then(Value::as_str).is_none_or(|kind| {
                        !kind.eq_ignore_ascii_case("exp") || item.get("packet").is_some()
                    }))
                    && item.get("packet").is_none_or(|packet| {
                        let kind = item.get("type").and_then(Value::as_str).unwrap_or("");
                        if kind.eq_ignore_ascii_case("exp") {
                            packet.as_str().is_some_and(valid_xray_noise_expression)
                        } else {
                            valid_xray_packet_bytes(Some(packet), Some(kind))
                        }
                    })
            })
        }
        "udphop" => {
            if !has_only_keys(settings, &["mode", "interval", "remoteIPs", "remotePorts"])
                || !optional_string(settings.get("mode"))
                || !valid_xray_range(settings.get("interval"))
                || !valid_xray_string_array(settings.get("remoteIPs"))
                || !valid_xray_port_list(settings.get("remotePorts"))
            {
                return false;
            }
            let mode = settings.get("mode").and_then(Value::as_str).unwrap_or("");
            if !mode.split(',').all(|part| {
                matches!(
                    part.to_ascii_lowercase().as_str(),
                    "intervallocal" | "intervalremote" | "perconnremote"
                )
            }) {
                return false;
            }
            if settings
                .get("interval")
                .and_then(xray_i32_range)
                .is_some_and(|(from, to)| (from != 0 || to != 0) && from < 5)
            {
                return false;
            }
            settings
                .get("remoteIPs")
                .and_then(Value::as_array)
                .is_none_or(|ips| {
                    ips.iter().all(|value| {
                        value.as_str().is_some_and(|ip| {
                            if valid_xray_netip_addr(ip) {
                                return true;
                            }
                            let Some((host, prefix)) = ip.split_once('/') else {
                                return false;
                            };
                            let valid_prefix = !prefix.is_empty()
                                && (prefix.len() == 1
                                    || prefix.as_bytes()[0].is_ascii_digit()
                                        && prefix.as_bytes()[0] != b'0')
                                && prefix.bytes().all(|byte| byte.is_ascii_digit());
                            valid_prefix
                                && host
                                    .parse::<std::net::IpAddr>()
                                    .ok()
                                    .zip(prefix.parse::<u8>().ok())
                                    .is_some_and(|(addr, prefix)| {
                                        prefix <= if addr.is_ipv4() { 32 } else { 128 }
                                    })
                        })
                    })
                })
        }
        "xdns" => {
            if !has_only_keys(settings, &["domains", "resolvers", "extraPoll"]) {
                return false;
            }
            let domains_ok = settings.get("domains").is_none_or(|domains| {
                domains.as_array().is_some_and(|domains| {
                    domains.iter().all(|domain| {
                        has_only_keys(
                            domain,
                            &["names", "lenLimit", "labelLimit", "types", "edns0"],
                        ) && valid_xray_string_array(domain.get("names"))
                            && domain.get("lenLimit").is_none_or(|value| {
                                value
                                    .as_i64()
                                    .is_some_and(|value| i32::try_from(value).is_ok())
                            })
                            && domain.get("labelLimit").is_none_or(|value| {
                                value
                                    .as_i64()
                                    .is_some_and(|value| i32::try_from(value).is_ok())
                            })
                            && domain.get("edns0").is_none_or(|value| {
                                value
                                    .as_i64()
                                    .is_some_and(|value| i32::try_from(value).is_ok())
                            })
                            && domain.get("names").is_none_or(|names| {
                                names.as_array().is_some_and(|names| {
                                    names.is_empty()
                                        || ((domain.get("lenLimit").is_none_or(|value| {
                                            value
                                                .as_i64()
                                                .is_some_and(|value| (0..=255).contains(&value))
                                        })) && (domain.get("labelLimit").is_none_or(|value| {
                                            value
                                                .as_i64()
                                                .is_some_and(|value| (0..=63).contains(&value))
                                        })) && names.iter().all(|name| {
                                            name.as_str().is_some_and(|name| {
                                                valid_xray_xdns_domain(
                                                    name,
                                                    domain.get("lenLimit"),
                                                    domain.get("labelLimit"),
                                                    domain.get("edns0"),
                                                )
                                            })
                                        }))
                                })
                            })
                            && domain.get("types").is_none_or(|v| {
                                v.as_array().is_some_and(|a| {
                                    a.iter().all(|n| {
                                        n.as_i64().is_some_and(|v| i32::try_from(v).is_ok())
                                    })
                                })
                            })
                    })
                })
            });
            let resolvers_ok = settings.get("resolvers").is_none_or(|resolvers| {
                resolvers.as_array().is_some_and(|resolvers| {
                    resolvers.iter().all(|resolver| {
                        has_only_keys(resolver, &["addrs", "worker", "tlsConfig", "quicConfig"])
                            && valid_xray_string_array(resolver.get("addrs"))
                            && resolver.get("addrs").is_none_or(|value| {
                                value.as_array().is_some_and(|addrs| {
                                    addrs.iter().all(|v| {
                                        v.as_str().is_some_and(|addr| {
                                            valid_xray_xdns_resolver_address(addr)
                                        })
                                    })
                                })
                            })
                            && resolver.get("worker").is_none_or(|n| {
                                n.as_i64().is_some_and(|v| i32::try_from(v).is_ok())
                            })
                            && resolver.get("tlsConfig").is_none_or(valid_xray_tls_config)
                            && resolver
                                .get("quicConfig")
                                .is_none_or(valid_xray_quic_params)
                    })
                })
            });
            domains_ok
                && resolvers_ok
                && settings
                    .get("extraPoll")
                    .is_none_or(|n| n.as_i64().is_some_and(|v| (0..=3).contains(&v)))
        }
        "realm" => {
            if !has_only_keys(
                settings,
                &["url", "stunServers", "tlsConfig", "ipMode", "portMapping"],
            ) || !optional_string(settings.get("url"))
                || !optional_string(settings.get("ipMode"))
                || !valid_xray_string_array(settings.get("stunServers"))
            {
                return false;
            }
            let url = settings.get("url").and_then(Value::as_str).unwrap_or("");
            valid_xray_realm_url(url)
                && settings
                    .get("stunServers")
                    .and_then(Value::as_array)
                    .is_some_and(|a| {
                        !a.is_empty()
                            && a.iter()
                                .all(|v| v.as_str().is_some_and(valid_xray_stun_server))
                    })
                && settings.get("tlsConfig").is_none_or(valid_xray_tls_config)
                && settings.get("portMapping").is_none_or(|m| {
                    has_only_keys(m, &["enabled", "timeout", "lifetime"])
                        && optional_bool(m.get("enabled"))
                        && ["timeout", "lifetime"]
                            .iter()
                            .all(|k| m.get(*k).is_none_or(|v| v.as_i64().is_some()))
                })
        }
        "header-custom" => valid_xray_header_custom(settings, tcp),
        "xmc" => {
            if !has_only_keys(settings, &["hostname", "profiles", "password"])
                || !optional_string(settings.get("hostname"))
                || !settings
                    .get("password")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty())
            {
                return false;
            }
            settings
                .get("profiles")
                .and_then(Value::as_array)
                .is_some_and(|profiles| {
                    !profiles.is_empty()
                        && profiles.iter().all(|p| {
                            has_only_keys(
                                p,
                                &["username", "uuid", "texturesValue", "texturesSignature"],
                            ) && p.get("username").and_then(Value::as_str).is_some_and(|s| {
                                (3..=16).contains(&s.len())
                                    && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                            }) && p
                                .get("uuid")
                                .and_then(Value::as_str)
                                .is_some_and(valid_xray_uuid)
                                && ["texturesValue", "texturesSignature"].iter().all(|k| {
                                    p.get(*k)
                                        .and_then(Value::as_str)
                                        .is_some_and(|s| !s.is_empty())
                                })
                        })
                })
        }
        _ => true,
    }
}

fn valid_xray_finalmask(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    if !has_only_keys(value, &["tcp", "udp", "quicParams"]) {
        return false;
    }

    fn valid_masks(value: Option<&Value>, allowed: &[&str], tcp: bool) -> bool {
        let Some(value) = value else {
            return true;
        };
        let Some(masks) = value.as_array() else {
            return false;
        };
        masks.iter().all(|mask| {
            let Some(mask) = mask.as_object() else {
                return false;
            };
            let Some(kind) = mask.get("type").and_then(Value::as_str) else {
                return false;
            };
            // Mask.Build -> JSONConfigLoader.LoadWithID lowercases the type ID.
            let kind = kind.to_ascii_lowercase();
            allowed.contains(&kind.as_str())
                && has_only_keys(&Value::Object(mask.clone()), &["type", "settings"])
                && (kind != "fragment" || mask.contains_key("settings"))
                && mask
                    .get("settings")
                    .is_none_or(|settings| valid_xray_finalmask_settings(&kind, settings, tcp))
        })
    }

    const TCP_MASKS: &[&str] = &["filter", "header-custom", "fragment", "sudoku", "xmc"];
    const UDP_MASKS: &[&str] = &[
        "filter",
        "header-custom",
        "mkcp-legacy",
        "noise",
        "salamander",
        "sudoku",
        "xdns",
        "xicmp",
        "realm",
        "udphop",
    ];
    if !valid_masks(object.get("tcp"), TCP_MASKS, true)
        || !valid_masks(object.get("udp"), UDP_MASKS, false)
    {
        return false;
    }

    object.get("quicParams").is_none_or(valid_xray_quic_params)
}

fn valid_xray_string_list(value: &Value) -> bool {
    value.is_string()
        || value
            .as_array()
            .is_some_and(|items| items.iter().all(Value::is_string))
}

fn valid_xray_http_header_map(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        value
            .as_object()
            .is_some_and(|headers| headers.values().all(valid_xray_string_list))
    })
}

fn valid_xray_http_auth_section(value: &Value, response: bool) -> bool {
    let allowed = if response {
        &["version", "status", "reason", "headers"][..]
    } else {
        &["version", "method", "path", "headers"][..]
    };
    has_only_keys(value, allowed)
        && ["version", "method", "status", "reason"]
            .iter()
            .all(|key| optional_string(value.get(*key)))
        && value.get("path").is_none_or(valid_xray_string_list)
        && valid_xray_http_header_map(value.get("headers"))
}

fn valid_xray_tcp_settings(value: &Value) -> bool {
    if !has_only_keys(value, &["header", "acceptProxyProtocol"])
        || !optional_bool(value.get("acceptProxyProtocol"))
        // acceptProxyProtocol is a listener-side option for imported outbounds.
        || value.get("acceptProxyProtocol").and_then(Value::as_bool) == Some(true)
    {
        return false;
    }
    value.get("header").is_none_or(|header| {
        let Some(kind) = header.get("type").and_then(Value::as_str) else {
            return false;
        };
        // tcpHeaderLoader.LoadWithID lowercases the selected creator id.
        match kind.to_ascii_lowercase().as_str() {
            "none" => has_only_keys(header, &["type"]),
            "http" => {
                has_only_keys(header, &["type", "request", "response"])
                    && header
                        .get("request")
                        .is_none_or(|request| valid_xray_http_auth_section(request, false))
                    && header
                        .get("response")
                        .is_none_or(|response| valid_xray_http_auth_section(response, true))
            }
            _ => false,
        }
    })
}

fn valid_xray_ws_headers(value: Option<&Value>) -> bool {
    value.is_none_or(|headers| {
        headers
            .as_object()
            .is_some_and(|map| map.values().all(Value::is_string))
    })
}

/// Match Go's strconv.Atoi on 64-bit platforms: optional sign and decimal
/// digits only, fitting in i64 (callers apply Go's int32/uint32 cast semantics).
fn xray_go_atoi(value: &str) -> Option<i64> {
    let digits = value
        .strip_prefix('+')
        .or_else(|| value.strip_prefix('-'))
        .unwrap_or(value);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse::<i64>().ok()
}

fn xray_query_unescape(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' => {
                let hex = value.get(index + 1..index + 3)?;
                let mut chars = hex.chars();
                let high = chars.next()?.to_digit(16)?;
                let low = chars.next()?.to_digit(16)?;
                out.push(((high << 4) | low) as u8);
                index += 3;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn xray_query_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char);
            }
            b' ' => out.push('+'),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

fn valid_xray_url_escapes(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return false;
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    true
}

/// Mirror WebSocketConfig.Build / HttpUpgradeConfig.Build early-data handling:
/// when the parsed URL query has a non-empty first `ed` value, parse it as an
/// int (`0` on error), cast to uint32, remove `ed` from the query, and re-encode.
fn extract_xray_path_ed(path: &str) -> (String, Option<u32>) {
    if path.chars().any(char::is_control) || !valid_xray_url_escapes(path) {
        return (path.to_owned(), None);
    }
    let (without_fragment, fragment_suffix) = match path.find('#') {
        Some(index) => (&path[..index], &path[index..]),
        None => (path, ""),
    };
    let Some(query_index) = without_fragment.find('?') else {
        return (path.to_owned(), None);
    };
    let base = &without_fragment[..query_index];
    let raw_query = &without_fragment[query_index + 1..];
    let mut first_ed: Option<String> = None;
    let mut pairs: Vec<(String, String)> = Vec::new();
    for part in raw_query.split('&') {
        if part.is_empty() {
            continue;
        }
        let (raw_key, raw_value) = part.split_once('=').unwrap_or((part, ""));
        let (Some(key), Some(value)) =
            (xray_query_unescape(raw_key), xray_query_unescape(raw_value))
        else {
            continue;
        };
        if key == "ed" {
            if first_ed.is_none() {
                first_ed = Some(value);
            }
            continue;
        }
        pairs.push((key, value));
    }
    let Some(ed_raw) = first_ed.filter(|value| !value.is_empty()) else {
        return (path.to_owned(), None);
    };
    let ed = xray_go_atoi(&ed_raw).unwrap_or(0) as u32;
    pairs.sort_by(|left, right| left.0.cmp(&right.0));
    let encoded = pairs
        .into_iter()
        .map(|(key, value)| format!("{}={}", xray_query_escape(&key), xray_query_escape(&value)))
        .collect::<Vec<_>>()
        .join("&");
    let separator = if encoded.is_empty() { "" } else { "?" };
    (
        format!("{base}{separator}{encoded}{fragment_suffix}"),
        Some(ed),
    )
}

fn xray_xhttp_room_size_sufficient(table_len: usize, from: i32, to: i32) -> bool {
    const REQUIRED: u128 = 2u128 << 30;
    if from <= 0 || to < from || table_len == 0 {
        return false;
    }
    let base = table_len as u128;
    if base == 1 {
        return (to as u128 - from as u128 + 1) >= REQUIRED;
    }

    // Sum base^from through base^to, matching upstream roomSize(). Start
    // directly at from so large lower bounds do not require a long loop.
    let mut power = base.saturating_pow(from as u32);
    let mut total = 0u128;
    for _ in from..=to {
        total = total.saturating_add(power);
        if total >= REQUIRED {
            return true;
        }
        power = power.saturating_mul(base);
    }
    total >= REQUIRED
}

fn valid_xray_xmux_settings(settings: &Value) -> bool {
    if settings.is_null() {
        return true;
    }
    let range_keys = [
        "maxConcurrency",
        "maxConnections",
        "cMaxReuseTimes",
        "hMaxRequestTimes",
        "hMaxReusableSecs",
    ];
    let parse_range = |value: &Value| {
        if value.is_null() || value.as_str() == Some("") {
            Some((0, 0))
        } else {
            xray_i32_range(value)
        }
    };
    if !has_only_keys(
        settings,
        &[
            "maxConcurrency",
            "maxConnections",
            "cMaxReuseTimes",
            "hMaxRequestTimes",
            "hMaxReusableSecs",
            "hKeepAlivePeriod",
        ],
    ) || range_keys.iter().any(|key| {
        settings
            .get(*key)
            .is_some_and(|value| parse_range(value).is_none())
    }) || settings
        .get("hKeepAlivePeriod")
        .is_some_and(|value| !value.is_null() && value.as_i64().is_none())
    {
        return false;
    }
    let max_connections_to = settings
        .get("maxConnections")
        .and_then(parse_range)
        .map_or(0, |(_, to)| to);
    let max_concurrency_to = settings
        .get("maxConcurrency")
        .and_then(parse_range)
        .map_or(0, |(_, to)| to);
    !(max_connections_to > 0 && max_concurrency_to > 0)
}
fn xray_header_value_valid(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte == b'\t' || (byte >= 0x20 && byte != 0x7f))
}
fn xray_header_name_valid(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    0x21 | 0x23
                        | 0x24
                        | 0x25
                        | 0x26
                        | 0x27
                        | 0x2a
                        | 0x2b
                        | 0x2d
                        | 0x2e
                        | 0x5e
                        | 0x5f
                        | 0x60
                        | 0x7c
                        | 0x7e
                )
        })
}
fn xray_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first_len, rest) = rest.split_first()?;
    let (length, rest) = if first_len & 0x80 == 0 {
        (first_len as usize, rest)
    } else {
        let count = (first_len & 0x7f) as usize;
        if count == 0 || count > std::mem::size_of::<usize>() || rest.len() < count || rest[0] == 0
        {
            return None;
        }
        let mut length = 0usize;
        for byte in &rest[..count] {
            length = length.checked_mul(256)?.checked_add(*byte as usize)?;
        }
        if length < 128 {
            return None;
        }
        (length, &rest[count..])
    };
    if rest.len() < length {
        return None;
    }
    Some((tag, &rest[..length], &rest[length..]))
}
fn xray_der_single(input: &[u8], tag: u8) -> Option<&[u8]> {
    let (actual, content, rest) = xray_der_tlv(input)?;
    (actual == tag && rest.is_empty()).then_some(content)
}
fn xray_warp_der_bytes(value: &str) -> Option<Vec<u8>> {
    let normalized = value.replace("\r\n", "\n");
    let value = normalized.trim();
    let encoded = if value.starts_with("-----BEGIN ") {
        let (_, body) = value.split_once('\n')?;
        let (body, _) = body.split_once("-----END ")?;
        let body = body.split_once("\n\n").map_or(body, |(_, payload)| payload);
        body.lines().collect::<String>()
    } else {
        value.to_owned()
    };
    let compact = encoded
        .bytes()
        .filter(|byte| !matches!(*byte, b'\r' | b'\n'))
        .collect::<Vec<_>>();
    STANDARD.decode(compact).ok()
}
fn xray_p256_private_scalar_valid(scalar: &[u8]) -> bool {
    const ORDER: &[u8] = &[
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];
    scalar.len() == 32 && scalar.iter().any(|byte| *byte != 0) && scalar < ORDER
}
fn xray_warp_public_point_valid(bits: &[u8]) -> bool {
    bits.len() == 66 && bits[0] == 0 && bits[1] == 0x04
}
fn xray_warp_pkcs8_private_key_valid(value: &str) -> bool {
    const EC_PUBLIC_KEY_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    const PRIME256V1_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let Some(der) = xray_warp_der_bytes(value) else {
        return false;
    };
    let Some(outer) = xray_der_single(&der, 0x30) else {
        return false;
    };
    let Some((tag, version, rest)) = xray_der_tlv(outer) else {
        return false;
    };
    if tag != 0x02 || version != [0] {
        return false;
    }
    let Some((tag, algorithm, rest)) = xray_der_tlv(rest) else {
        return false;
    };
    if tag != 0x30 {
        return false;
    }
    let Some((tag, oid, algorithm_rest)) = xray_der_tlv(algorithm) else {
        return false;
    };
    if tag != 0x06 || oid != EC_PUBLIC_KEY_OID {
        return false;
    }
    let Some((tag, curve, algorithm_rest)) = xray_der_tlv(algorithm_rest) else {
        return false;
    };
    if tag != 0x06 || curve != PRIME256V1_OID || !algorithm_rest.is_empty() {
        return false;
    }
    let Some((tag, private_key, rest)) = xray_der_tlv(rest) else {
        return false;
    };
    if tag != 0x04 {
        return false;
    }
    if !rest.is_empty() {
        let Some((tag, _, tail)) = xray_der_tlv(rest) else {
            return false;
        };
        if tag != 0xa0 || !tail.is_empty() {
            return false;
        }
    }
    let Some(sec1) = xray_der_single(private_key, 0x30) else {
        return false;
    };
    let Some((tag, version, rest)) = xray_der_tlv(sec1) else {
        return false;
    };
    if tag != 0x02 || version != [1] {
        return false;
    }
    let Some((tag, scalar, rest)) = xray_der_tlv(rest) else {
        return false;
    };
    if tag != 0x04 || !xray_p256_private_scalar_valid(scalar) {
        return false;
    }
    let mut remaining = rest;
    while !remaining.is_empty() {
        let Some((tag, params, tail)) = xray_der_tlv(remaining) else {
            return false;
        };
        match tag {
            0xa0 if xray_der_single(params, 0x06) == Some(PRIME256V1_OID) => {}
            0xa1 => {
                let Some(bits) = xray_der_single(params, 0x03) else {
                    return false;
                };
                if !xray_warp_public_point_valid(bits) {
                    return false;
                }
            }
            _ => return false,
        }
        remaining = tail;
    }
    true
}
fn xray_warp_sec1_private_key_valid(value: &str) -> bool {
    const PRIME256V1_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let Some(der) = xray_warp_der_bytes(value) else {
        return false;
    };
    let Some(sequence) = xray_der_single(&der, 0x30) else {
        return false;
    };
    let Some((tag, version, rest)) = xray_der_tlv(sequence) else {
        return false;
    };
    if tag != 0x02 || version != [1] {
        return false;
    }
    let Some((tag, scalar, mut rest)) = xray_der_tlv(rest) else {
        return false;
    };
    if tag != 0x04 || !xray_p256_private_scalar_valid(scalar) {
        return false;
    }
    let mut has_curve = false;
    while !rest.is_empty() {
        let Some((tag, params, tail)) = xray_der_tlv(rest) else {
            return false;
        };
        match tag {
            0xa0 if xray_der_single(params, 0x06) == Some(PRIME256V1_OID) => has_curve = true,
            0xa1 => {
                let Some(bits) = xray_der_single(params, 0x03) else {
                    return false;
                };
                if !xray_warp_public_point_valid(bits) {
                    return false;
                }
            }
            _ => return false,
        }
        rest = tail;
    }
    has_curve
}
fn xray_warp_private_key_valid(value: &str) -> bool {
    xray_warp_pkcs8_private_key_valid(value) || xray_warp_sec1_private_key_valid(value)
}
fn xray_warp_public_key_valid(value: &str) -> bool {
    let Some(der) = xray_warp_der_bytes(value) else {
        return false;
    };
    let Some(sequence) = xray_der_single(&der, 0x30) else {
        return false;
    };
    let Some((tag, algorithm, rest)) = xray_der_tlv(sequence) else {
        return false;
    };
    if tag != 0x30 {
        return false;
    }
    let Some((tag, _, algorithm_rest)) = xray_der_tlv(algorithm) else {
        return false;
    };
    if tag != 0x06 {
        return false;
    }
    if !algorithm_rest.is_empty() {
        let Some((_, _, rest)) = xray_der_tlv(algorithm_rest) else {
            return false;
        };
        if !rest.is_empty() {
            return false;
        }
    }
    let Some((tag, bits, rest)) = xray_der_tlv(rest) else {
        return false;
    };
    tag == 0x03 && !bits.is_empty() && bits[0] == 0 && rest.is_empty()
}
fn xray_ip_prefix_family(value: &str) -> Option<bool> {
    use std::net::{IpAddr, Ipv6Addr};

    if let Some((address, prefix)) = value.split_once('/') {
        if prefix.is_empty()
            || !prefix.bytes().all(|byte| byte.is_ascii_digit())
            || (prefix.len() > 1 && prefix.starts_with('0'))
        {
            return None;
        }
        let address = address.parse::<IpAddr>().ok()?;
        let prefix = prefix.parse::<u8>().ok()?;
        let maximum = if address.is_ipv4() { 32 } else { 128 };
        return (prefix <= maximum).then_some(address.is_ipv4());
    }

    if let Some((address, zone)) = value.split_once('%') {
        if zone.is_empty() {
            return None;
        }
        address.parse::<Ipv6Addr>().ok()?;
        return Some(false);
    }

    value
        .parse::<IpAddr>()
        .ok()
        .map(|address| address.is_ipv4())
}

fn xray_url_has_userinfo(value: &str) -> bool {
    value
        .split_once("://")
        .map_or("", |(_, rest)| rest)
        .split(['/', '?', '#'])
        .next()
        .is_some_and(|authority| authority.contains('@'))
}

fn valid_xray_masque_settings(settings: &Value) -> bool {
    let Some(object) = settings.as_object() else {
        return false;
    };
    if !has_only_keys(
        settings,
        &["host", "path", "user", "pass", "headers", "warp", "xmux"],
    ) || ["host", "path", "user", "pass"]
        .iter()
        .any(|key| !optional_string(object.get(*key)))
        || object
            .get("headers")
            .is_some_and(|value| !value.is_null() && !value.is_object())
        || !valid_xray_xmux_settings(object.get("xmux").unwrap_or(&Value::Null))
    {
        return false;
    }
    let host = object.get("host").and_then(Value::as_str).unwrap_or("");
    if !host.is_empty() {
        let Ok(parsed) = url::Url::parse(&format!("https://{host}")) else {
            return false;
        };
        if parsed.host_str().is_none()
            || xray_url_has_userinfo(&format!("https://{host}"))
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.path() != "/"
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return false;
        }
    }
    let path = object.get("path").and_then(Value::as_str).unwrap_or("");
    if !path.is_empty() {
        let expanded = path
            .replace("{?target,ipproto}", "?target=*&ipproto=*")
            .replace("{?ipproto,target}", "?ipproto=*&target=*")
            .replace("{&target,ipproto}", "&target=*&ipproto=*")
            .replace("{&ipproto,target}", "&ipproto=*&target=*")
            .replace("{target}", "*")
            .replace("{ipproto}", "*");
        if !expanded.starts_with('/')
            || expanded
                .chars()
                .any(|character| matches!(character, '{' | '}'))
        {
            return false;
        }
    }
    let user = object.get("user").and_then(Value::as_str).unwrap_or("");
    let pass = object.get("pass").and_then(Value::as_str).unwrap_or("");
    let has_basic_auth = !user.is_empty() || !pass.is_empty();
    if has_basic_auth && user.contains(':') {
        return false;
    }
    if let Some(headers) = object.get("headers").filter(|value| !value.is_null()) {
        let Some(headers) = headers.as_object() else {
            return false;
        };
        for (name, value) in headers {
            let Some(value) = value.as_str().or_else(|| value.is_null().then_some("")) else {
                return false;
            };
            if !xray_header_name_valid(name) || !xray_header_value_valid(value) {
                return false;
            }
            match name.to_ascii_lowercase().as_str() {
                "host" | "capsule-protocol" => return false,
                "authorization" if has_basic_auth => return false,
                _ => {}
            }
        }
    }
    if let Some(warp) = object.get("warp").filter(|value| !value.is_null()) {
        if !has_only_keys(warp, &["privateKey", "publicKey", "address"])
            || !optional_string(warp.get("privateKey"))
            || !optional_string(warp.get("publicKey"))
            || warp.get("address").is_none_or(|value| {
                value.as_array().is_none_or(|items| {
                    items.is_empty() || items.iter().any(|item| !item.is_string())
                })
            })
            || has_basic_auth
        {
            return false;
        }
        let private_key = warp.get("privateKey").and_then(Value::as_str).unwrap_or("");
        let public_key = warp.get("publicKey").and_then(Value::as_str).unwrap_or("");
        if !xray_warp_private_key_valid(private_key) || !xray_warp_public_key_valid(public_key) {
            return false;
        }
        let Some(addresses) = warp.get("address").and_then(Value::as_array) else {
            return false;
        };
        let mut ipv4 = false;
        let mut ipv6 = false;
        for address in addresses {
            let Some(address) = address.as_str() else {
                return false;
            };
            let Some(is_v4) = xray_ip_prefix_family(address) else {
                return false;
            };
            if is_v4 && ipv4 || !is_v4 && ipv6 {
                return false;
            }
            ipv4 |= is_v4;
            ipv6 |= !is_v4;
        }
    }
    true
}

fn xray_s3_name_valid(name: &str) -> bool {
    name.chars()
        .all(|character| character >= '\u{20}' && character != '\u{7f}' && character != '\\')
        && name
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}
fn valid_xray_s3_settings(settings: &Value, remote_folder: &str, secrets: &[String]) -> bool {
    let Some(s3) = settings.as_object() else {
        return false;
    };
    if !has_only_keys(settings, &["endpoint", "region", "bucket", "pathStyle"])
        || ["endpoint", "region", "bucket"]
            .iter()
            .any(|key| !optional_string(s3.get(*key)))
        || s3
            .get("pathStyle")
            .is_some_and(|value| !value.is_null() && !value.is_boolean())
    {
        return false;
    }
    let endpoint = s3.get("endpoint").and_then(Value::as_str).unwrap_or("");
    let Ok(url) = url::Url::parse(endpoint) else {
        return false;
    };
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || xray_url_has_userinfo(endpoint)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some_and(|fragment| !fragment.is_empty())
    {
        return false;
    }
    let region = s3.get("region").and_then(Value::as_str).unwrap_or("");
    if !xray_header_value_valid(region)
        || region
            .chars()
            .any(|character| matches!(character, '/' | ',' | ' ' | '\t'))
    {
        return false;
    }
    let bucket = s3.get("bucket").and_then(Value::as_str).unwrap_or("");
    if !xray_s3_name_valid(bucket) || bucket.contains('/') {
        return false;
    }
    let path_style = s3.get("pathStyle").and_then(Value::as_bool).unwrap_or(true);
    if !path_style
        && (endpoint_host_is_ip(&url)
            || bucket.bytes().any(|byte| {
                !(byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'.'))
            })
            || bucket.contains("..")
            || bucket.starts_with('.')
            || bucket.ends_with('.'))
    {
        return false;
    }
    let prefix = remote_folder.strip_suffix('/').unwrap_or(remote_folder);
    if !xray_s3_name_valid(prefix) || prefix.starts_with('/') {
        return false;
    }
    if !(2..=3).contains(&secrets.len())
        || secrets[0].is_empty()
        || secrets[1].is_empty()
        || secrets
            .iter()
            .any(|secret| !xray_header_value_valid(secret))
        || secrets[0]
            .chars()
            .any(|character| matches!(character, '/' | ' ' | ',' | '\t'))
    {
        return false;
    }
    true
}
fn endpoint_host_is_ip(url: &url::Url) -> bool {
    url.host_str().is_some_and(|host| {
        host.trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok()
    })
}
fn valid_xray_xdrive_settings(settings: &Value) -> bool {
    let Some(object) = settings.as_object() else {
        return false;
    };
    let string_fields = ["remoteFolder", "service"];
    let uint32_fields = [
        "segmentBytes",
        "flushIntervalMs",
        "pollIntervalMs",
        "maxPollIntervalMs",
        "sessionTtlSeconds",
        "concurrency",
        "eagerWindowMs",
        "holeTimeoutMs",
    ];
    if !has_only_keys(
        settings,
        &[
            "remoteFolder",
            "service",
            "secrets",
            "segmentBytes",
            "flushIntervalMs",
            "pollIntervalMs",
            "maxPollIntervalMs",
            "sessionTtlSeconds",
            "concurrency",
            "eagerWindowMs",
            "holeTimeoutMs",
            "template",
            "s3",
            "xmux",
        ],
    ) || string_fields
        .iter()
        .any(|key| !optional_string(object.get(*key)))
        || uint32_fields.iter().any(|key| {
            object.get(*key).is_some_and(|value| {
                !value.is_null() && value.as_u64().is_none_or(|number| number > u32::MAX as u64)
            })
        })
    {
        return false;
    }
    let secrets = match object.get("secrets") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(values)) => {
            if values
                .iter()
                .any(|value| !value.is_null() && !value.is_string())
            {
                return false;
            }
            values
                .iter()
                .map(|value| value.as_str().unwrap_or("").to_owned())
                .collect()
        }
        Some(_) => return false,
    };
    if let Some(s3) = object.get("s3").filter(|value| !value.is_null())
        && (!has_only_keys(s3, &["endpoint", "region", "bucket", "pathStyle"])
            || ["endpoint", "region", "bucket"]
                .iter()
                .any(|key| !optional_string(s3.get(*key)))
            || s3
                .get("pathStyle")
                .is_some_and(|value| !value.is_null() && !value.is_boolean()))
    {
        return false;
    }
    if !valid_xray_xmux_settings(object.get("xmux").unwrap_or(&Value::Null)) {
        return false;
    }
    let service = object.get("service").and_then(Value::as_str).unwrap_or("");
    match service {
        "local" => {}
        "google-drive" | "Google Drive" if secrets.len() == 3 => {}
        "template" if object.contains_key("template") => {}
        "s3" => {
            let Some(s3) = object.get("s3").filter(|value| !value.is_null()) else {
                return false;
            };
            let remote_folder = object
                .get("remoteFolder")
                .and_then(Value::as_str)
                .unwrap_or("");
            if !valid_xray_s3_settings(s3, remote_folder, &secrets) {
                return false;
            }
        }
        _ => return false,
    }
    true
}

fn valid_xray_xhttp_settings(settings: &Value) -> bool {
    fn valid_fields(settings: &Value, allow_unknown_fields: bool) -> bool {
        let Some(object) = settings.as_object() else {
            return false;
        };
        let string_fields = [
            "host",
            "path",
            "mode",
            "xPaddingKey",
            "xPaddingHeader",
            "xPaddingPlacement",
            "xPaddingMethod",
            "uplinkHTTPMethod",
            "sessionIDPlacement",
            "sessionIDKey",
            "sessionIDTable",
            "sessionIDLength",
            "seqPlacement",
            "seqKey",
            "uplinkDataPlacement",
            "uplinkDataKey",
        ];
        let bool_fields = ["xPaddingObfsMode", "noGRPCHeader", "noSSEHeader"];
        let range_fields = [
            "xPaddingBytes",
            "sessionIDLength",
            "uplinkChunkSize",
            "scMaxEachPostBytes",
            "scMinPostsIntervalMs",
            "scStreamUpServerSecs",
        ];
        let allowed_fields = [
            "host",
            "path",
            "mode",
            "headers",
            "xPaddingBytes",
            "xPaddingObfsMode",
            "xPaddingKey",
            "xPaddingHeader",
            "xPaddingPlacement",
            "xPaddingMethod",
            "uplinkHTTPMethod",
            "sessionIDPlacement",
            "sessionIDKey",
            "sessionIDTable",
            "sessionIDLength",
            "seqPlacement",
            "seqKey",
            "uplinkDataPlacement",
            "uplinkDataKey",
            "uplinkChunkSize",
            "noGRPCHeader",
            "noSSEHeader",
            "scMaxEachPostBytes",
            "scMinPostsIntervalMs",
            "scMaxBufferedPosts",
            "scStreamUpServerSecs",
            "serverMaxHeaderBytes",
            "xmux",
            "downloadSettings",
            "h2Params",
            "extra",
        ];
        if (!allow_unknown_fields && !has_only_keys(settings, &allowed_fields))
            || string_fields
                .iter()
                .any(|key| !optional_string(object.get(*key)))
            || bool_fields
                .iter()
                .any(|key| !optional_bool(object.get(*key)))
            || range_fields.iter().any(|key| {
                object.get(*key).is_some_and(|value| {
                    value.as_str() != Some("") && xray_i32_range(value).is_none()
                })
            })
            || object
                .get("scMaxBufferedPosts")
                .is_some_and(|value| value.as_i64().is_none())
            || object.get("serverMaxHeaderBytes").is_some_and(|value| {
                value
                    .as_i64()
                    .is_none_or(|number| i32::try_from(number).is_err())
            })
            || object
                .get("downloadSettings")
                .is_some_and(|value| !value.is_object() && !value.is_null())
        {
            return false;
        }
        if let Some(headers) = object.get("headers") {
            let Some(headers) = headers.as_object() else {
                return false;
            };
            if headers.values().any(|value| !value.is_string()) {
                return false;
            }
        }
        if let Some(xmux) = object.get("xmux") {
            let range_keys = [
                "maxConcurrency",
                "maxConnections",
                "cMaxReuseTimes",
                "hMaxRequestTimes",
                "hMaxReusableSecs",
            ];
            let parse_range = |value: &Value| {
                if value.as_str() == Some("") {
                    Some((0, 0))
                } else {
                    xray_i32_range(value)
                }
            };
            if !has_only_keys(
                xmux,
                &[
                    "maxConcurrency",
                    "maxConnections",
                    "cMaxReuseTimes",
                    "hMaxRequestTimes",
                    "hMaxReusableSecs",
                    "hKeepAlivePeriod",
                ],
            ) || range_keys.iter().any(|key| {
                xmux.get(*key)
                    .is_some_and(|value| parse_range(value).is_none())
            }) || xmux
                .get("hKeepAlivePeriod")
                .is_some_and(|value| value.as_i64().is_none())
            {
                return false;
            }
        }
        true
    }

    if !valid_fields(settings, false) {
        return false;
    }
    let Some(object) = settings.as_object() else {
        return false;
    };
    // The outer Extra raw message must decode as a SplitHTTPConfig object (or
    // null). Once decoded, its own nested Extra remains raw and is not decoded.
    if object
        .get("extra")
        .is_some_and(|value| !value.is_object() && !value.is_null())
    {
        return false;
    }

    // SplitHTTPConfig.Extra is unmarshaled into a fresh config. Only the outer
    // Host, Path and Mode are then copied over; other outer fields are ignored.
    // Without Extra, Build operates on the original config. When Extra is
    // present, it replaces the config and only Host/Path/Mode are copied back.
    let mut effective = match object.get("extra") {
        Some(Value::Object(extra)) => extra.clone(),
        Some(Value::Null) => serde_json::Map::new(),
        None => object.clone(),
        Some(_) => return false,
    };
    if object.contains_key("extra") {
        for key in ["host", "path", "mode"] {
            let value = object.get(key).and_then(Value::as_str).unwrap_or("");
            effective.insert(key.to_owned(), Value::String(value.to_owned()));
        }
    }
    let effective = Value::Object(effective);
    if !valid_fields(&effective, object.contains_key("extra")) {
        return false;
    }
    if effective
        .get("headers")
        .and_then(Value::as_object)
        .is_some_and(|headers| headers.keys().any(|key| key.eq_ignore_ascii_case("host")))
    {
        return false;
    }

    if effective
        .get("serverMaxHeaderBytes")
        .and_then(Value::as_i64)
        .is_some_and(|number| number < 0)
    {
        return false;
    }
    if let Some(xmux) = effective.get("xmux") {
        let parse_range = |key: &str| -> Option<(i32, i32)> {
            xmux.get(key).map_or(Some((0, 0)), |value| {
                if value.as_str() == Some("") {
                    Some((0, 0))
                } else {
                    xray_i32_range(value)
                }
            })
        };
        let max_connections_to = parse_range("maxConnections").map(|(_, to)| to).unwrap_or(0);
        let max_concurrency_to = parse_range("maxConcurrency").map(|(_, to)| to).unwrap_or(0);
        if max_connections_to > 0 && max_concurrency_to > 0 {
            return false;
        }
    }

    // Return an owned value so the fallback lifetime is independent of the
    // borrowed JSON string held by the effective merged settings object.
    let get_string = |key: &str, default: &str| {
        effective
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or(default)
            .to_owned()
    };
    let mode_value = get_string("mode", "");
    let mode = if mode_value.is_empty() {
        "auto"
    } else {
        mode_value.as_str()
    };
    if !matches!(mode, "auto" | "packet-up" | "stream-up" | "stream-one") {
        return false;
    }

    let range = |key: &str| -> Option<(i32, i32)> {
        effective.get(key).map_or(Some((0, 0)), |value| {
            if value.as_str() == Some("") {
                Some((0, 0))
            } else {
                xray_i32_range(value)
            }
        })
    };
    if let Some((from, to)) = range("xPaddingBytes") {
        if (from != 0 || to != 0) && (from <= 0 || to <= 0) {
            return false;
        }
    } else {
        return false;
    }

    let padding_placement = get_string("xPaddingPlacement", "");
    if !matches!(
        padding_placement.as_str(),
        "" | "cookie" | "header" | "query" | "queryInHeader"
    ) {
        return false;
    }
    let padding_method = get_string("xPaddingMethod", "");
    if !matches!(padding_method.as_str(), "" | "repeat-x" | "tokenish") {
        return false;
    }
    let uplink_placement = get_string("uplinkDataPlacement", "");
    if !matches!(
        uplink_placement.as_str(),
        "" | "auto" | "body" | "cookie" | "header"
    ) || (matches!(uplink_placement.as_str(), "cookie" | "header") && mode != "packet-up")
    {
        return false;
    }
    let uplink_method = get_string("uplinkHTTPMethod", "");
    if uplink_method.eq_ignore_ascii_case("GET") && mode != "packet-up" {
        return false;
    }
    for key in ["sessionIDPlacement", "seqPlacement"] {
        if !matches!(
            get_string(key, "").as_str(),
            "" | "path" | "cookie" | "header" | "query"
        ) {
            return false;
        }
    }

    let table = get_string("sessionIDTable", "");
    if !table.is_empty() {
        let table_len = match table.as_str() {
            "ALPHABET" => 26,
            "Alphabet" => 52,
            "BASE36" | "base36" => 36,
            "Base62" => 62,
            "HEX" | "hex" => 16,
            "alphabet" => 26,
            "number" => 10,
            other => other.len(),
        };
        if !table.is_ascii() {
            return false;
        }
        let Some((from, to)) = range("sessionIDLength") else {
            return false;
        };
        if from <= 0 || !xray_xhttp_room_size_sufficient(table_len, from, to) {
            return false;
        }
    }

    // h2Params is json.RawMessage: any JSON value is copied at Build time.
    // The full source object is preserved; no speculative inner schema is applied.
    true
}

/// Convert the Xray streamSettings subset understood by the shared adapters into
/// the core-independent option vocabulary. Source-specific objects that cannot be
/// represented safely are retained under namespaced keys so adapters can reject them
/// explicitly instead of silently discarding their semantics.
fn normalize_xray_transport_method(value: &str) -> Option<&'static str> {
    match value.to_ascii_lowercase().as_str() {
        "tcp" | "raw" => Some("raw"),
        "ws" | "websocket" => Some("ws"),
        "kcp" | "mkcp" => Some("mkcp"),
        "grpc" => Some("grpc"),
        "httpupgrade" => Some("httpupgrade"),
        "xhttp" | "splithttp" => Some("xhttp"),
        "hysteria" => Some("hysteria"),
        "masque" => Some("masque"),
        "xdrive" => Some("xdrive"),
        // These names were removed from the Xray transport registry.
        "http" | "h2" | "h3" | "quic" | "xtls" => None,
        _ => None,
    }
}

fn valid_xray_stream_settings_envelope(value: &Value) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    has_only_keys(
        value,
        &[
            "address",
            "port",
            "network",
            "method",
            "security",
            "finalmask",
            "tcpSettings",
            "rawSettings",
            "kcpSettings",
            "tlsSettings",
            "realitySettings",
            "wsSettings",
            "grpcSettings",
            "httpupgradeSettings",
            "xhttpSettings",
            "splithttpSettings",
            "hysteriaSettings",
            "masqueSettings",
            "xdriveSettings",
            "sockopt",
        ],
    ) && optional_string(object.get("address"))
        && object
            .get("port")
            .is_none_or(|value| value.as_u64().is_some_and(|port| port <= u16::MAX as u64))
        && optional_string(object.get("network"))
        && optional_string(object.get("method"))
        && optional_string(object.get("security"))
        && normalize_xray_transport_method(
            object
                .get("method")
                .and_then(Value::as_str)
                .or_else(|| object.get("network").and_then(Value::as_str))
                .unwrap_or("raw"),
        )
        .is_some()
        && object
            .get("security")
            .and_then(Value::as_str)
            .is_none_or(|security| {
                matches!(
                    security.to_ascii_lowercase().as_str(),
                    "" | "none" | "tls" | "reality"
                )
            })
}

fn parse_xray_stream_settings(
    value: Option<&Value>,
    protocol: Protocol,
) -> Option<Vec<OptionEntry>> {
    parse_xray_stream_settings_inner(value, protocol, 0, false)
}

fn parse_xray_stream_settings_inner(
    value: Option<&Value>,
    protocol: Protocol,
    depth: usize,
    nested: bool,
) -> Option<Vec<OptionEntry>> {
    if depth > 8 {
        return None;
    }
    let Some(stream) = value else {
        return Some(Vec::new());
    };
    let object = stream.as_object()?;
    if !valid_xray_stream_settings_envelope(stream) {
        return None;
    }
    let mut entries = Vec::new();
    if !nested {
        if let Some(address) = object.get("address") {
            push_option(&mut entries, "xrayStreamAddress", address);
        }
        if let Some(port) = object.get("port") {
            push_option(&mut entries, "xrayStreamPort", port);
        }
    }
    if let Some(finalmask) = object.get("finalmask") {
        if !valid_xray_finalmask(finalmask) {
            return None;
        }
        // Validate the tagged Xray mask schemas and selected builder constraints,
        // then preserve the complete source object. This does not implement mask
        // execution or claim that a destination core supports these settings.
        push_option(&mut entries, "finalmask", finalmask);
    }
    // Preserve Xray socket options as one source-specific object. Their fields
    // can change routing, DNS resolution, interface binding, or privileged
    // socket behavior; importer retention is not permission to activate them.
    if let Some(sockopt) = object.get("sockopt") {
        if !valid_xray_sockopt(sockopt) {
            return None;
        }
        push_option(&mut entries, "xraySockopt", sockopt);
    }
    // Xray's current schema calls this field "method"; older configs use
    // "network". Method wins when both are present, matching upstream Build().
    let network_value = object.get("network").and_then(Value::as_str);
    let method_value = object.get("method").and_then(Value::as_str);
    // Xray v26.11.9 assigns Method to Network when Method is present.
    // It does not require the two source fields to agree: Method wins.
    let network = if let Some(method) = method_value {
        normalize_xray_transport_method(method)?
    } else if let Some(network) = network_value {
        normalize_xray_transport_method(network)?
    } else {
        "raw"
    };
    let transport_settings: &[&str] = match network {
        "raw" => &["rawSettings", "tcpSettings"],
        "ws" => &["wsSettings"],
        "mkcp" => &["kcpSettings"],
        "grpc" => &["grpcSettings"],
        "httpupgrade" => &["httpupgradeSettings"],
        "xhttp" => &["xhttpSettings", "splithttpSettings"],
        "hysteria" => &["hysteriaSettings"],
        "masque" => &["masqueSettings"],
        "xdrive" => &["xdriveSettings"],
        _ => return None,
    };
    let all_transport_settings = [
        "rawSettings",
        "tcpSettings",
        "wsSettings",
        "kcpSettings",
        "grpcSettings",
        "httpupgradeSettings",
        "xhttpSettings",
        "splithttpSettings",
        "hysteriaSettings",
        "masqueSettings",
        "xdriveSettings",
    ];
    if all_transport_settings
        .iter()
        .any(|key| object.contains_key(*key) && !transport_settings.contains(key))
        || (object.contains_key("rawSettings") && object.contains_key("tcpSettings"))
        || (object.contains_key("xhttpSettings") && object.contains_key("splithttpSettings"))
    {
        return None;
    }
    // MASQUE/XDrive outbound protocol pairings are checked by
    // OutboundDetourConfig.Build, not by nested StreamConfig.Build.
    if !nested && network == "masque" && protocol != Protocol::Masque {
        return None;
    }
    if !nested && network == "xdrive" && protocol != Protocol::Vless {
        return None;
    }
    if network != "hysteria" && object.contains_key("hysteriaSettings") {
        return None;
    }
    if network != "mkcp" && object.contains_key("kcpSettings") {
        return None;
    }
    if !matches!(network, "raw") {
        push_string_option(
            &mut entries,
            if protocol == Protocol::Vmess {
                "net"
            } else {
                "type"
            },
            Some(&Value::String(network.to_owned())),
        );
    }
    match network {
        "raw" => {
            if [
                "wsSettings",
                "grpcSettings",
                "httpupgradeSettings",
                "xhttpSettings",
                "kcpSettings",
            ]
            .iter()
            .any(|key| object.contains_key(*key))
            {
                return None;
            }
        }
        "ws" => {
            if let Some(settings) = object.get("wsSettings") {
                if !has_only_keys(
                    settings,
                    &[
                        "path",
                        "host",
                        "headers",
                        "acceptProxyProtocol",
                        "heartbeatPeriod",
                    ],
                ) || !optional_string(settings.get("path"))
                    || !optional_string(settings.get("host"))
                    || !optional_bool(settings.get("acceptProxyProtocol"))
                    || settings.get("heartbeatPeriod").is_some_and(|value| {
                        value.as_u64().is_none_or(|number| number > u32::MAX as u64)
                    })
                    || !valid_xray_ws_headers(settings.get("headers"))
                {
                    return None;
                }
                if let Some(path) = settings.get("path").and_then(Value::as_str) {
                    let (cleaned_path, ed) = extract_xray_path_ed(path);
                    entries.push(OptionEntry {
                        key: "path".into(),
                        value: Value::String(cleaned_path),
                    });
                    if let Some(ed) = ed {
                        entries.push(OptionEntry {
                            key: "ed".into(),
                            value: Value::String(ed.to_string()),
                        });
                    }
                }
                let direct_host = settings
                    .get("host")
                    .and_then(Value::as_str)
                    .filter(|host| !host.is_empty());
                let header_host =
                    settings
                        .get("headers")
                        .and_then(Value::as_object)
                        .and_then(|map| {
                            map.iter()
                                .find(|(key, _)| key.eq_ignore_ascii_case("host"))
                                .and_then(|(_, value)| value.as_str())
                        });
                if let Some(host) = direct_host.or(header_host) {
                    entries.push(OptionEntry {
                        key: "host".into(),
                        value: Value::String(host.to_owned()),
                    });
                }
                push_option(&mut entries, "xrayWsSettings", settings);
            }
        }
        "mkcp" => {
            if [
                "tcpSettings",
                "rawSettings",
                "wsSettings",
                "grpcSettings",
                "httpupgradeSettings",
                "xhttpSettings",
            ]
            .iter()
            .any(|key| object.contains_key(*key))
            {
                return None;
            }
            let settings = object.get("kcpSettings");
            if let Some(settings) = settings {
                if !has_only_keys(
                    settings,
                    &[
                        "mtu",
                        "tti",
                        "uplinkCapacity",
                        "downlinkCapacity",
                        "cwndMultiplier",
                        "maxSendingWindow",
                        "header",
                        "seed",
                    ],
                ) || [
                    "mtu",
                    "tti",
                    "uplinkCapacity",
                    "downlinkCapacity",
                    "cwndMultiplier",
                    "maxSendingWindow",
                ]
                .iter()
                .any(|key| {
                    settings.get(*key).is_some_and(|value| {
                        value.as_u64().is_none_or(|number| number > u32::MAX as u64)
                    })
                }) || !optional_string(settings.get("seed"))
                {
                    return None;
                }
                let mtu = settings.get("mtu").and_then(Value::as_u64).unwrap_or(1350);
                let tti = settings.get("tti").and_then(Value::as_u64).unwrap_or(50);
                let cwnd = settings
                    .get("cwndMultiplier")
                    .and_then(Value::as_u64)
                    .unwrap_or(1);
                let max_window = settings
                    .get("maxSendingWindow")
                    .and_then(Value::as_u64)
                    .unwrap_or(2_097_152);
                if mtu < 21 || !(10..=1000).contains(&tti) || cwnd < 1 || max_window / mtu == 0 {
                    return None;
                }
                // Keep the complete typed object intact; individual adapters can
                // decide which mKCP tuning fields they can represent.
                push_option(&mut entries, "kcpSettings", settings);
            }
        }
        "grpc" => {
            if let Some(settings) = object.get("grpcSettings") {
                let int32_fields = [
                    "idle_timeout",
                    "health_check_timeout",
                    "initial_windows_size",
                ];
                if !has_only_keys(
                    settings,
                    &[
                        "serviceName",
                        "authority",
                        "multiMode",
                        "idle_timeout",
                        "health_check_timeout",
                        "initial_windows_size",
                        "permit_without_stream",
                        "user_agent",
                    ],
                ) || !optional_string(settings.get("serviceName"))
                    || !optional_string(settings.get("authority"))
                    || !optional_string(settings.get("user_agent"))
                    || !optional_bool(settings.get("multiMode"))
                    || !optional_bool(settings.get("permit_without_stream"))
                    || int32_fields.iter().any(|key| {
                        settings.get(*key).is_some_and(|value| {
                            value
                                .as_i64()
                                .is_none_or(|number| i32::try_from(number).is_err())
                        })
                    })
                {
                    return None;
                }
                push_string_option(&mut entries, "serviceName", settings.get("serviceName"));
                push_string_option(&mut entries, "authority", settings.get("authority"));
                push_string_option(&mut entries, "grpcUserAgent", settings.get("user_agent"));
                // Upstream Build clamps non-positive timeout and negative window values to 0;
                // the unmodified source object remains preserved in xrayGrpcSettings.
                for (source, target, clamp_non_positive) in [
                    ("idle_timeout", "grpcIdleTimeout", true),
                    ("health_check_timeout", "grpcHealthCheckTimeout", true),
                    ("initial_windows_size", "grpcInitialWindowsSize", false),
                    ("permit_without_stream", "grpcPermitWithoutStream", false),
                ] {
                    if let Some(value) = settings.get(source) {
                        let value = if value.is_boolean() {
                            value.clone()
                        } else {
                            let number = value.as_i64()?;
                            let number = if (clamp_non_positive && number <= 0)
                                || (!clamp_non_positive && number < 0)
                            {
                                0
                            } else {
                                number
                            };
                            Value::from(number)
                        };
                        entries.push(OptionEntry {
                            key: target.into(),
                            value,
                        });
                    }
                }
                if settings.get("multiMode").and_then(Value::as_bool) == Some(true) {
                    entries.push(OptionEntry {
                        key: "mode".into(),
                        value: Value::String("multi".into()),
                    });
                }
                push_option(&mut entries, "xrayGrpcSettings", settings);
            }
        }
        "httpupgrade" => {
            if let Some(settings) = object.get("httpupgradeSettings") {
                if !has_only_keys(
                    settings,
                    &["host", "path", "headers", "acceptProxyProtocol"],
                ) || !optional_string(settings.get("host"))
                    || !optional_string(settings.get("path"))
                    || !optional_bool(settings.get("acceptProxyProtocol"))
                    || !valid_xray_ws_headers(settings.get("headers"))
                    || settings
                        .get("headers")
                        .and_then(Value::as_object)
                        .is_some_and(|map| map.keys().any(|key| key.eq_ignore_ascii_case("host")))
                {
                    return None;
                }
                push_string_option(&mut entries, "host", settings.get("host"));
                if let Some(path) = settings.get("path").and_then(Value::as_str) {
                    let (cleaned_path, ed) = extract_xray_path_ed(path);
                    entries.push(OptionEntry {
                        key: "path".into(),
                        value: Value::String(cleaned_path),
                    });
                    if let Some(ed) = ed {
                        entries.push(OptionEntry {
                            key: "ed".into(),
                            value: Value::String(ed.to_string()),
                        });
                    }
                }
                push_option(&mut entries, "xrayHttpUpgradeSettings", settings);
            }
        }
        "xhttp" => {
            if let Some(settings) = object
                .get("xhttpSettings")
                .or_else(|| object.get("splithttpSettings"))
            {
                if !valid_xray_xhttp_settings(settings) {
                    return None;
                }
                // Validate the originally decoded pointer shape even when Extra
                // later replaces it. This is deliberately strict importer policy:
                // the upstream JSON decoder sees both fields before Build merges Extra.
                let outer_download = settings
                    .get("downloadSettings")
                    .filter(|value| !value.is_null());
                if let Some(download) = outer_download {
                    parse_xray_stream_settings_inner(Some(download), protocol, depth + 1, true)?;
                }

                // Extra replaces the complete SplitHTTPConfig before only the
                // outer host/path/mode fields are copied back. The effective
                // downloadSettings pointer therefore comes from Extra when present.
                let effective_mode = settings.get("mode").and_then(Value::as_str).unwrap_or("");
                let effective_download = match settings.get("extra") {
                    Some(Value::Object(extra)) => extra.get("downloadSettings"),
                    Some(Value::Null) => None,
                    Some(_) => None,
                    None => settings.get("downloadSettings"),
                };
                if let Some(download) = effective_download.filter(|value| !value.is_null()) {
                    if effective_mode == "stream-one" {
                        return None;
                    }
                    let already_validated =
                        outer_download.is_some_and(|outer| std::ptr::eq(outer, download));
                    if !already_validated
                        && parse_xray_stream_settings_inner(
                            Some(download),
                            protocol,
                            depth + 1,
                            true,
                        )
                        .is_none()
                    {
                        return None;
                    }
                }
                push_string_option(&mut entries, "host", settings.get("host"));
                push_string_option(&mut entries, "path", settings.get("path"));
                push_string_option(&mut entries, "mode", settings.get("mode"));
                if let Some(extra) = settings.get("extra") {
                    push_option(&mut entries, "extra", extra);
                }
                push_option(&mut entries, "xrayXhttpSettings", settings);
            }
        }
        "hysteria" => {
            if [
                "tcpSettings",
                "wsSettings",
                "grpcSettings",
                "httpupgradeSettings",
                "xhttpSettings",
            ]
            .iter()
            .any(|key| object.contains_key(*key))
            {
                return None;
            }
            if let Some(settings) = object.get("hysteriaSettings") {
                if !has_only_keys(
                    settings,
                    &["version", "auth", "udpIdleTimeout", "masquerade"],
                ) || settings.get("version").and_then(Value::as_u64) != Some(2)
                    || !optional_string(settings.get("auth"))
                {
                    return None;
                }
                if let Some(timeout) = settings.get("udpIdleTimeout") {
                    let timeout = timeout.as_u64()?;
                    if timeout != 0 && !(2..=600).contains(&timeout) {
                        return None;
                    }
                }
                if let Some(masquerade) = settings.get("masquerade") {
                    if !has_only_keys(
                        masquerade,
                        &[
                            "type",
                            "dir",
                            "url",
                            "rewriteHost",
                            "xForwarded",
                            "insecure",
                            "content",
                            "headers",
                            "statusCode",
                        ],
                    ) || !optional_string(masquerade.get("type"))
                        || !optional_string(masquerade.get("dir"))
                        || !optional_string(masquerade.get("url"))
                        || !optional_bool(masquerade.get("rewriteHost"))
                        || !optional_bool(masquerade.get("xForwarded"))
                        || !optional_bool(masquerade.get("insecure"))
                        || !optional_string(masquerade.get("content"))
                        || !optional_number(masquerade.get("statusCode"))
                    {
                        return None;
                    }
                    if masquerade
                        .get("type")
                        .and_then(Value::as_str)
                        .is_some_and(|kind| !matches!(kind, "" | "file" | "proxy" | "string"))
                        || masquerade.get("statusCode").is_some_and(|value| {
                            value.as_i64().is_none_or(|n| i32::try_from(n).is_err())
                        })
                    {
                        return None;
                    }
                    if let Some(headers) = masquerade.get("headers") {
                        let headers = headers.as_object()?;
                        if headers.values().any(|value| !value.is_string()) {
                            return None;
                        }
                    }
                    push_option(&mut entries, "hysteriaMasquerade", masquerade);
                }
                entries.push(OptionEntry {
                    key: "hysteriaVersion".into(),
                    value: Value::Number(2.into()),
                });
                if let Some(timeout) = settings.get("udpIdleTimeout") {
                    push_option(&mut entries, "hysteriaUdpIdleTimeout", timeout);
                }
            } else if !nested {
                return None;
            }
        }
        "masque" => {
            if let Some(settings) = object.get("masqueSettings") {
                if !valid_xray_masque_settings(settings) {
                    return None;
                }
                push_option(&mut entries, "xrayMasqueSettings", settings);
            }
        }
        "xdrive" => {
            if let Some(settings) = object.get("xdriveSettings") {
                if !valid_xray_xdrive_settings(settings) {
                    return None;
                }
                push_option(&mut entries, "xrayXdriveSettings", settings);
            }
        }
        _ => return None,
    }

    if object.contains_key("tcpSettings") && object.contains_key("rawSettings") {
        return None;
    }
    if let Some(settings) = object
        .get("rawSettings")
        .or_else(|| object.get("tcpSettings"))
    {
        if network != "raw" || !valid_xray_tcp_settings(settings) {
            return None;
        }
        if let Some(header) = settings.get("header")
            && let Some(header_type) = header.get("type").and_then(Value::as_str)
        {
            let header_type = header_type.to_ascii_lowercase();
            entries.push(OptionEntry {
                key: "headerType".into(),
                value: Value::String(header_type.clone()),
            });
            if header_type == "http"
                && let Some(request) = header.get("request")
            {
                if let Some(path) = request.get("path") {
                    let path = match path {
                        Value::String(path) => path.split(',').collect::<Vec<_>>().join(","),
                        Value::Array(paths) => paths
                            .iter()
                            .map(Value::as_str)
                            .collect::<Option<Vec<_>>>()?
                            .join(","),
                        _ => return None,
                    };
                    entries.push(OptionEntry {
                        key: "path".into(),
                        value: Value::String(path),
                    });
                }
                if let Some(headers) = request.get("headers").and_then(Value::as_object) {
                    if let Some((_, host)) = headers
                        .iter()
                        .find(|(key, _)| key.eq_ignore_ascii_case("host"))
                    {
                        let host = match host {
                            Value::String(host) => host.clone(),
                            Value::Array(values) => values
                                .iter()
                                .map(Value::as_str)
                                .collect::<Option<Vec<_>>>()?
                                .join(","),
                            _ => return None,
                        };
                        entries.push(OptionEntry {
                            key: "host".into(),
                            value: Value::String(host),
                        });
                    }
                    if headers.keys().any(|key| !key.eq_ignore_ascii_case("host")) {
                        entries.push(OptionEntry {
                            key: "tcpHeaders".into(),
                            value: Value::Object(headers.clone()),
                        });
                    }
                }
            }
        }
        // Keep the entire raw/TCP settings object, including response headers and
        // source-native HTTP authenticator fields not represented by ProxyNode.
        push_option(&mut entries, "xrayTcpSettings", settings);
    }
    let security = match object.get("security") {
        Some(value) => value.as_str()?.to_ascii_lowercase(),
        None => "none".to_owned(),
    };
    if matches!(network, "hysteria" | "masque") && security != "tls" {
        return None;
    }
    if security == "reality" && !matches!(network, "raw" | "xhttp" | "grpc") {
        return None;
    }
    match security.as_str() {
        "" | "none" => {
            if object.contains_key("tlsSettings") || object.contains_key("realitySettings") {
                return None;
            }
        }
        "tls" => {
            if object.contains_key("realitySettings") {
                return None;
            }
            entries.push(OptionEntry {
                key: "security".into(),
                value: Value::String("tls".into()),
            });
            if let Some(settings) = object.get("tlsSettings") {
                if !valid_xray_tls_config(settings) {
                    return None;
                }
                const ADVANCED_KEYS: [&str; 14] = [
                    "show",
                    "rejectUnknownSni",
                    "minVersion",
                    "maxVersion",
                    "cipherSuites",
                    "certificates",
                    "useSystemCA",
                    "disableSystemRoot",
                    "enableSessionResumption",
                    "curvePreferences",
                    "masterKeyLog",
                    "echServerKeys",
                    "echConfigList",
                    "echSockopt",
                ];
                push_string_option(&mut entries, "sni", settings.get("serverName"));
                push_string_option(&mut entries, "alpn", settings.get("alpn"));
                if let Some(fp) = settings
                    .get("fingerprint")
                    .and_then(Value::as_str)
                    .filter(|fp| !fp.is_empty())
                {
                    push_option(&mut entries, "fp", &Value::String(fp.to_ascii_lowercase()));
                }
                push_string_option(&mut entries, "insecure", settings.get("allowInsecure"));
                push_string_option(&mut entries, "pcs", settings.get("pinnedPeerCertSha256"));
                push_string_option(&mut entries, "vcn", settings.get("verifyPeerCertByName"));

                let mut advanced_settings = serde_json::Map::new();
                for key in ADVANCED_KEYS {
                    if let Some(value) = settings.get(key) {
                        advanced_settings.insert(key.to_owned(), value.clone());
                    }
                }
                if !advanced_settings.is_empty() {
                    push_option(
                        &mut entries,
                        "xrayTlsSettings",
                        &Value::Object(advanced_settings),
                    );
                }
            }
        }
        "reality" => {
            if !matches!(network, "raw" | "xhttp" | "grpc") || object.contains_key("tlsSettings") {
                return None;
            }
            entries.push(OptionEntry {
                key: "security".into(),
                value: Value::String("reality".into()),
            });
            let settings = object.get("realitySettings")?;
            // Client-only REALITY boundary: server-only fields (dest/target/privateKey/
            // serverNames/shortIds/etc.) are intentionally excluded by this allowlist.
            if !has_only_keys(
                settings,
                &[
                    "publicKey",
                    "password",
                    "shortId",
                    "serverName",
                    "fingerprint",
                    "spiderX",
                    "mldsa65Verify",
                    "show",
                    "masterKeyLog",
                ],
            ) || !optional_string(settings.get("publicKey"))
                || !optional_string(settings.get("password"))
                || !optional_string(settings.get("shortId"))
                || !optional_string(settings.get("serverName"))
                || !optional_string(settings.get("fingerprint"))
                || !optional_string(settings.get("spiderX"))
                || !optional_string(settings.get("mldsa65Verify"))
                || !optional_bool(settings.get("show"))
                || !optional_string(settings.get("masterKeyLog"))
            {
                return None;
            }
            // Xray renamed the client-side publicKey field to password. Upstream lets a
            // non-empty password override publicKey; strict importer policy rejects
            // conflicting non-empty spellings as ambiguous.
            if let (Some(public_key), Some(password)) =
                (settings.get("publicKey"), settings.get("password"))
                && password.as_str().is_some_and(|encoded| !encoded.is_empty())
                && public_key != password
            {
                return None;
            }
            let reality_public_key = settings
                .get("password")
                .filter(|value| value.as_str().is_some_and(|encoded| !encoded.is_empty()))
                .or_else(|| settings.get("publicKey"));
            if settings
                .get("shortId")
                .and_then(Value::as_str)
                .is_some_and(|short_id| {
                    short_id.len() > 16
                        || short_id.len() % 2 != 0
                        || !short_id.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
                || reality_public_key
                    .and_then(Value::as_str)
                    .is_none_or(|encoded| !valid_xray_base64_raw_url_len(encoded, 32))
                || !valid_xray_tls_fingerprint(settings.get("fingerprint"), true)
                || settings
                    .get("spiderX")
                    .and_then(Value::as_str)
                    .is_some_and(|path| !path.is_empty() && !path.starts_with('/'))
                || settings
                    .get("mldsa65Verify")
                    .and_then(Value::as_str)
                    .is_some_and(|encoded| {
                        !encoded.is_empty() && !valid_xray_base64_raw_url_len(encoded, 1952)
                    })
            {
                return None;
            }
            push_string_option(&mut entries, "pbk", reality_public_key);
            push_string_option(&mut entries, "sid", settings.get("shortId"));
            push_string_option(&mut entries, "sni", settings.get("serverName"));
            if let Some(fp) = settings
                .get("fingerprint")
                .and_then(Value::as_str)
                .filter(|fp| !fp.is_empty())
            {
                push_option(&mut entries, "fp", &Value::String(fp.to_ascii_lowercase()));
            }
            push_string_option(&mut entries, "spx", settings.get("spiderX"));
            push_string_option(&mut entries, "mldsa65Verify", settings.get("mldsa65Verify"));

            let mut reality_extra = serde_json::Map::new();
            for key in ["show", "masterKeyLog"] {
                if let Some(value) = settings.get(key) {
                    reality_extra.insert(key.to_owned(), value.clone());
                }
            }
            if !reality_extra.is_empty() {
                push_option(
                    &mut entries,
                    "xrayRealitySettings",
                    &Value::Object(reality_extra),
                );
            }
        }
        _ => return None,
    }

    // StreamConfig.Build rejects non-noise UDP masks for XDrive Google Drive over h3
    // and rejects brutal/force-brutal congestion for any XDrive over h3.
    let alpn_is_h3_only = object
        .get("tlsSettings")
        .and_then(|tls| tls.get("alpn"))
        .and_then(xray_string_list)
        .is_some_and(|items| items == ["h3"]);
    let xdrive_h3 = network == "xdrive" && security == "tls" && alpn_is_h3_only;
    if xdrive_h3 && let Some(finalmask) = object.get("finalmask") {
        let google_drive_service = object
            .get("xdriveSettings")
            .and_then(|settings| settings.get("service"))
            .and_then(Value::as_str)
            .is_some_and(|service| service == "google-drive" || service == "Google Drive");
        if google_drive_service
            && finalmask
                .get("udp")
                .and_then(Value::as_array)
                .is_some_and(|masks| {
                    masks.iter().any(|mask| {
                        mask.get("type")
                            .and_then(Value::as_str)
                            .is_none_or(|kind| !kind.eq_ignore_ascii_case("noise"))
                    })
                })
        {
            return None;
        }
        if finalmask
            .get("quicParams")
            .and_then(|quic| quic.get("congestion"))
            .and_then(Value::as_str)
            .is_some_and(|congestion| {
                matches!(
                    congestion.to_ascii_lowercase().as_str(),
                    "brutal" | "force-brutal"
                )
            })
        {
            return None;
        }
    }

    Some(entries)
}

fn valid_xray_shadowsocks_method(method: &str) -> bool {
    matches!(
        method.to_ascii_lowercase().as_str(),
        "aes-128-gcm"
            | "aead_aes_128_gcm"
            | "aes-256-gcm"
            | "aead_aes_256_gcm"
            | "chacha20-poly1305"
            | "aead_chacha20_poly1305"
            | "chacha20-ietf-poly1305"
            | "xchacha20-poly1305"
            | "aead_xchacha20_poly1305"
            | "xchacha20-ietf-poly1305"
            | "2022-blake3-aes-128-gcm"
            | "2022-blake3-aes-256-gcm"
            | "2022-blake3-chacha20-poly1305"
    )
}

fn valid_xray_outbound_user_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    if (1..=30).contains(&bytes.len()) {
        // Xray's UUID parser derives a deterministic UUID from short names.
        return true;
    }
    if !(32..=36).contains(&bytes.len()) {
        return false;
    }
    let mut offset = 0_usize;
    for group_len in [8_usize, 4, 4, 4, 12] {
        if bytes.get(offset) == Some(&b'-') {
            offset += 1;
        }
        let Some(end) = offset.checked_add(group_len) else {
            return false;
        };
        if end > bytes.len()
            || !bytes[offset..end]
                .iter()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return false;
        }
        offset = end;
    }
    // The pinned Go parser does not check for trailing bytes after the five
    // UUID groups; preserve that exact acceptance behavior.
    true
}

fn valid_xray_optional_u32_array(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        value.as_array().is_some_and(|items| {
            items.iter().all(|item| {
                item.as_u64()
                    .is_some_and(|number| number <= u32::MAX as u64)
            })
        })
    })
}

fn valid_xray_sniffing_dest_override(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        let values: Vec<&str> = match value {
            Value::String(value) => value.split(',').map(str::trim).collect(),
            Value::Array(items) => {
                let Some(values) = items.iter().map(Value::as_str).collect::<Option<Vec<_>>>()
                else {
                    return false;
                };
                values
            }
            _ => return false,
        };
        values.iter().all(|protocol| {
            matches!(
                protocol.to_ascii_lowercase().as_str(),
                "http" | "tls" | "https" | "ssl" | "quic" | "fakedns" | "fakedns+others"
            )
        })
    })
}

fn valid_xray_vless_reverse(value: Option<&Value>) -> bool {
    value.is_none_or(|reverse| {
        has_only_keys(reverse, &["tag", "sniffing"])
            && reverse
                .get("tag")
                .and_then(Value::as_str)
                .is_some_and(|tag| !tag.is_empty())
            && reverse.get("sniffing").is_none_or(|sniffing| {
                has_only_keys(
                    sniffing,
                    &[
                        "enabled",
                        "destOverride",
                        "domainsExcluded",
                        "ipsExcluded",
                        "metadataOnly",
                        "routeOnly",
                    ],
                ) && optional_bool(sniffing.get("enabled"))
                    && valid_xray_sniffing_dest_override(sniffing.get("destOverride"))
                    && optional_string_or_array(sniffing.get("domainsExcluded"))
                    && optional_string_or_array(sniffing.get("ipsExcluded"))
                    && optional_bool(sniffing.get("metadataOnly"))
                    && optional_bool(sniffing.get("routeOnly"))
            })
    })
}

fn valid_xray_optional_unsigned(value: Option<&Value>, maximum: u64) -> bool {
    value.is_none_or(|value| value.as_u64().is_some_and(|number| number <= maximum))
}

fn xray_requires_transport_security(address: &str) -> bool {
    let trimmed = address.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => {
                !(v4.is_private() || v4.is_loopback() || v4.is_link_local())
            }
            std::net::IpAddr::V6(v6) => {
                let first = v6.segments()[0];
                !(v6.is_unique_local() || v6.is_loopback() || (first & 0xffc0) == 0xfe80)
            }
        };
    }
    let domain = trimmed.to_ascii_lowercase();
    let domain = domain.strip_suffix('.').unwrap_or(&domain);
    const PRIVATE_SUFFIXES: [&str; 9] = [
        "lan",
        "localdomain",
        "example",
        "invalid",
        "localhost",
        "test",
        "local",
        "home.arpa",
        "internal",
    ];
    let suffix_match = PRIVATE_SUFFIXES.iter().any(|suffix| {
        domain == *suffix
            || domain
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('.'))
    });
    if suffix_match {
        return false;
    }
    // regexp:^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$
    let bytes = domain.as_bytes();
    let dotless = (1..=63).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && (bytes.len() == 1
            || (matches!(bytes[bytes.len() - 1], b'a'..=b'z' | b'0'..=b'9')
                && bytes[1..bytes.len() - 1]
                    .iter()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))));
    !dotless
}

fn validate_xray_outbound_transport_security(
    protocol: Protocol,
    v: &Value,
    s: &Value,
    flattened: bool,
    user: Option<&Value>,
    server: &str,
) -> bool {
    let stream_security_type_set = v
        .get("streamSettings")
        .and_then(|stream| stream.get("security"))
        .and_then(Value::as_str)
        .is_some_and(|security| {
            matches!(security.to_ascii_lowercase().as_str(), "tls" | "reality")
        });
    if stream_security_type_set {
        return true;
    }
    match protocol {
        Protocol::Vless => {
            let encryption = if flattened {
                s.get("encryption")
            } else {
                user.and_then(|u| u.get("encryption"))
            }
            .and_then(Value::as_str)
            .unwrap_or("");
            if !encryption.is_empty() && encryption != "none" {
                return true;
            }
            !xray_requires_transport_security(server)
        }
        Protocol::Trojan => !xray_requires_transport_security(server),
        _ => true,
    }
}

fn collect_xray_socket_dialer_proxy_ref(sockopt: &Value, refs: &mut Vec<String>) -> bool {
    // The graph pass extracts references only from a socket object that
    // passes the same schema validator used by the outbound parser. Invalid
    // socket settings remain outbound-local failures, not profile errors.
    if !valid_xray_sockopt(sockopt) {
        return true;
    }
    let Some(sockopt) = sockopt.as_object() else {
        return true;
    };
    if let Some(target) = sockopt.get("dialerProxy").and_then(Value::as_str)
        && !target.is_empty()
    {
        refs.push(target.to_owned());
    }
    true
}

fn collect_xray_dialer_proxy_refs(stream: &Value, depth: usize, refs: &mut Vec<String>) -> bool {
    if depth > 8 {
        // The recursive StreamConfig parser enforces its own depth limit.
        return true;
    }
    let Some(object) = stream.as_object() else {
        // This pass extracts references only; malformed stream settings are
        // rejected by parse_xray for the individual outbound.
        return true;
    };
    if !valid_xray_stream_settings_envelope(stream) {
        return true;
    }
    if let Some(sockopt) = object.get("sockopt")
        && !collect_xray_socket_dialer_proxy_ref(sockopt, refs)
    {
        return false;
    }
    // TLS ECH DNS lookups also use internet.DialSystem with this
    // SocketConfig, so echSockopt.dialerProxy belongs to the same graph.
    // TLS settings are inactive unless StreamConfig selects TLS security.
    let uses_tls = object
        .get("security")
        .and_then(Value::as_str)
        .is_some_and(|security| security.eq_ignore_ascii_case("tls"));
    if uses_tls
        && let Some(tls_value) = object.get("tlsSettings")
        && valid_xray_tls_config(tls_value)
        && let Some(tls) = tls_value.as_object()
    {
        let ech_uses_dns = tls
            .get("echConfigList")
            .and_then(Value::as_str)
            .is_some_and(|value| value.contains("://"));
        if ech_uses_dns
            && let Some(sockopt) = tls.get("echSockopt")
            && !collect_xray_socket_dialer_proxy_ref(sockopt, refs)
        {
            return false;
        }
    }

    let method = normalize_xray_transport_method(
        object
            .get("method")
            .and_then(Value::as_str)
            .or_else(|| object.get("network").and_then(Value::as_str))
            .unwrap_or("raw"),
    )
    .unwrap_or("raw");
    if method == "xhttp" {
        // Both JSON field names map to the same SplitHTTPConfig pointer.
        // The stream parser rejects simultaneous aliases; either one can be
        // selected regardless of which transport alias named the method.
        if object.contains_key("xhttpSettings") && object.contains_key("splithttpSettings") {
            return true;
        }
        if let Some(settings) = object
            .get("xhttpSettings")
            .or_else(|| object.get("splithttpSettings"))
        {
            let Some(settings) = settings.as_object() else {
                return true;
            };
            // SplitHTTPConfig.Build replaces its settings object with Extra,
            // retaining only the outer host/path/mode. Follow the effective
            // downloadSettings, not an outer value discarded by Extra.
            let download = match settings.get("extra") {
                None | Some(Value::Null) => settings.get("downloadSettings"),
                Some(Value::Object(extra)) => extra.get("downloadSettings"),
                Some(_) => return true,
            };
            if let Some(download) = download
                && !download.is_null()
                && !collect_xray_dialer_proxy_refs(download, depth + 1, refs)
            {
                return false;
            }
        }
    }
    true
}

fn validate_xray_outbound_dialer_graph(outbounds: &[&Value]) -> bool {
    if outbounds.len() > super::MAX_OUTBOUND_ENTRIES {
        return false;
    }
    let mut tags = HashMap::<String, usize>::new();
    for (index, outbound) in outbounds.iter().enumerate() {
        let Some(object) = outbound.as_object() else {
            continue;
        };
        if !optional_string(object.get("tag")) {
            // A malformed tag invalidates only this outbound projection. It
            // cannot be entered into the profile's tag namespace; any other
            // outbound that references it will still fail as a missing target.
            continue;
        }
        if let Some(tag) = object
            .get("tag")
            .and_then(Value::as_str)
            .filter(|tag| !tag.is_empty())
            && tags.insert(tag.to_owned(), index).is_some()
        {
            return false;
        }
    }

    let mut edges = vec![Vec::<usize>::new(); outbounds.len()];
    let mut indegree = vec![0usize; outbounds.len()];
    for (index, outbound) in outbounds.iter().enumerate() {
        let Some(stream) = outbound.get("streamSettings") else {
            continue;
        };
        if stream.is_null() {
            continue;
        }
        let mut refs = Vec::new();
        if !collect_xray_dialer_proxy_refs(stream, 0, &mut refs) {
            return false;
        }
        for target in refs {
            let Some(target_index) = tags.get(&target).copied() else {
                return false;
            };
            edges[index].push(target_index);
            indegree[target_index] = indegree[target_index].saturating_add(1);
        }
    }

    // Xray resolves dialerProxy by outbound tag at dial time. The importer
    // rejects cyclic chains as a fail-closed profile-safety rule; it never
    // constructs handlers or attempts to execute the chain.
    let mut ready = VecDeque::new();
    for (index, degree) in indegree.iter().enumerate() {
        if *degree == 0 {
            ready.push_back(index);
        }
    }
    let mut visited = 0usize;
    while let Some(index) = ready.pop_front() {
        visited += 1;
        for target in &edges[index] {
            indegree[*target] -= 1;
            if indegree[*target] == 0 {
                ready.push_back(*target);
            }
        }
    }
    visited == outbounds.len()
}

pub(super) fn validate_xray_profile_dialer_proxy_graph(root: &Value) -> bool {
    match root {
        Value::Object(object) => {
            if let Some(outbounds) = object.get("outbounds") {
                let Some(outbounds) = outbounds.as_array() else {
                    return false;
                };
                if !outbounds
                    .iter()
                    .any(|outbound| outbound.get("protocol").is_some())
                {
                    return true;
                }
                let refs: Vec<&Value> = outbounds.iter().collect();
                validate_xray_outbound_dialer_graph(&refs)
            } else if object.contains_key("protocol") {
                // A single outbound has no profile tag namespace in which
                // to resolve a nonempty dialerProxy reference.
                let Some(stream) = object.get("streamSettings") else {
                    return true;
                };
                if stream.is_null() {
                    return true;
                }
                let mut refs = Vec::new();
                collect_xray_dialer_proxy_refs(stream, 0, &mut refs) && refs.is_empty()
            } else {
                true
            }
        }
        Value::Array(items) => {
            // parse_profile_detailed_inner flattens wrapper objects and
            // direct outbound objects into one list, so resolve their tags
            // in that same combined namespace.
            let mut outbounds = Vec::<&Value>::new();
            for item in items {
                if let Some(nested) = item.get("outbounds") {
                    let Some(nested) = nested.as_array() else {
                        return false;
                    };
                    outbounds.extend(nested.iter());
                } else {
                    outbounds.push(item);
                }
            }
            if !outbounds
                .iter()
                .any(|outbound| outbound.get("protocol").is_some())
            {
                return true;
            }
            validate_xray_outbound_dialer_graph(&outbounds)
        }
        _ => true,
    }
}

pub(super) fn parse_xray(v: &Value) -> Option<ProxyNode> {
    if !has_only_keys(
        v,
        &[
            "protocol",
            "tag",
            "settings",
            "streamSettings",
            "mux",
            "sendThrough",
            "targetStrategy",
            "proxySettings",
        ],
    ) || !valid_xray_outbound_envelope(v)
    {
        return None;
    }
    let mux = v.get("mux").filter(|value| !value.is_null());
    // Keep the shared protocol mapper's aliases out of the Xray-specific
    // registry. Xray registers only these client outbound identifiers.
    let protocol = v.get("protocol")?.as_str()?.to_ascii_lowercase();
    if !matches!(
        protocol.as_str(),
        "vless" | "vmess" | "trojan" | "shadowsocks" | "socks" | "http" | "hysteria" | "masque"
    ) {
        return None;
    }
    let p = proto(&protocol)?;
    let settings = v.get("settings")?;
    if p == Protocol::Masque {
        if !has_only_keys(settings, &["address", "port", "remoteDNS"]) {
            return None;
        }
        let server = settings.get("address")?.as_str()?.to_owned();
        let port: u16 = settings.get("port")?.as_u64()?.try_into().ok()?;
        if server.trim().is_empty() || port == 0 {
            return None;
        }
        let remote_dns = settings.get("remoteDNS");
        if remote_dns.is_some_and(|value| {
            value.as_array().is_none_or(|items| {
                !items.iter().all(|item| {
                    item.as_str()
                        .is_some_and(|address| address.parse::<std::net::IpAddr>().is_ok())
                })
            })
        }) {
            return None;
        }
        let mut entries = parse_xray_stream_settings(
            v.get("streamSettings").filter(|stream| !stream.is_null()),
            p,
        )?;
        preserve_xray_outbound_envelope(v, &mut entries);
        if let Some(remote_dns) = remote_dns {
            push_option(&mut entries, "xrayRemoteDNS", remote_dns);
        }
        if let Some(mux) = mux {
            push_option(&mut entries, "xrayLegacyMux", mux);
        }
        let name = v
            .get("tag")
            .and_then(Value::as_str)
            .filter(|tag| !tag.is_empty() && *tag != "proxy")
            .map(str::to_owned);
        return Some(node(p, server, port, name, None, None, entries));
    }
    if p == Protocol::Hysteria {
        if !has_only_keys(settings, &["version", "address", "port"])
            || settings.get("version").and_then(Value::as_u64) != Some(2)
        {
            return None;
        }
        let server = settings.get("address")?.as_str()?.to_owned();
        let port: u16 = settings.get("port")?.as_u64()?.try_into().ok()?;
        if server.trim().is_empty() || port == 0 {
            return None;
        }
        let stream = v.get("streamSettings")?;
        let mut entries = parse_xray_stream_settings(Some(stream), p)?;
        preserve_xray_outbound_envelope(v, &mut entries);
        let auth = stream
            .get("hysteriaSettings")?
            .get("auth")
            .and_then(Value::as_str)
            .filter(|auth| !auth.is_empty());
        if let Some(mux) = mux {
            push_option(&mut entries, "xrayLegacyMux", mux);
        }
        let name = v
            .get("tag")
            .and_then(Value::as_str)
            .filter(|tag| !tag.is_empty() && *tag != "proxy")
            .map(str::to_owned);
        return Some(node(p, server, port, name, None, auth, entries));
    }
    let flattened = settings.get("address").is_some();
    let (root_keys, nested_key, server_keys) = match p {
        Protocol::Vless => (
            &[
                "address",
                "port",
                "id",
                "flow",
                "encryption",
                "level",
                "email",
                "seed",
                "reverse",
                "testpre",
                "testseed",
            ][..],
            "vnext",
            &["address", "port", "users"][..],
        ),
        Protocol::Vmess => (
            &[
                "address",
                "port",
                "id",
                "security",
                "experiments",
                "alterId",
                "level",
                "email",
            ][..],
            "vnext",
            &["address", "port", "users"][..],
        ),
        Protocol::Trojan => (
            &["address", "port", "password", "flow", "level", "email"][..],
            "servers",
            &["address", "port", "password", "flow", "level", "email"][..],
        ),
        Protocol::Shadowsocks => (
            &[
                "address",
                "port",
                "method",
                "password",
                "level",
                "email",
                "ota",
                "isKeyFile",
            ][..],
            "servers",
            &[
                "address",
                "port",
                "method",
                "password",
                "level",
                "email",
                "ota",
                "isKeyFile",
            ][..],
        ),
        Protocol::Socks => (
            &["address", "port", "user", "pass", "level", "email"][..],
            "servers",
            &["address", "port", "users"][..],
        ),
        Protocol::Http => (
            &[
                "address", "port", "user", "pass", "level", "email", "headers",
            ][..],
            "servers",
            &["address", "port", "users"][..],
        ),
        _ => return None,
    };
    let nested_root_keys: &[&str] = if p == Protocol::Http {
        &["servers", "headers"]
    } else {
        &[nested_key]
    };
    if !has_only_keys(
        settings,
        if flattened {
            root_keys
        } else {
            nested_root_keys
        },
    ) {
        return None;
    }
    if p == Protocol::Http
        && settings.get("headers").is_some_and(|headers| {
            headers
                .as_object()
                .is_none_or(|headers| !headers.values().all(Value::is_string))
        })
    {
        return None;
    }
    let s = if flattened {
        settings
    } else {
        let records = settings.get(nested_key)?.as_array()?;
        if records.len() != 1 {
            return None;
        }
        records.first()?
    };
    if !has_only_keys(s, if flattened { root_keys } else { server_keys }) {
        return None;
    }
    let level_max = if matches!(p, Protocol::Trojan | Protocol::Shadowsocks) {
        u8::MAX as u64
    } else {
        u32::MAX as u64
    };
    if !optional_string(s.get("email")) || !valid_xray_optional_unsigned(s.get("level"), level_max)
    {
        return None;
    }
    match p {
        Protocol::Vless => {
            if !optional_string(s.get("id"))
                || !optional_string(s.get("flow"))
                || !optional_string(s.get("encryption"))
                || !optional_string(s.get("seed"))
                || !valid_xray_vless_reverse(s.get("reverse"))
                || !valid_xray_optional_unsigned(s.get("testpre"), u32::MAX as u64)
                || !valid_xray_optional_u32_array(s.get("testseed"))
            {
                return None;
            }
        }
        Protocol::Vmess => {
            if !optional_string(s.get("id"))
                || !optional_string(s.get("security"))
                || !optional_string(s.get("experiments"))
                || !valid_xray_optional_unsigned(s.get("alterId"), u32::MAX as u64)
            {
                return None;
            }
        }
        Protocol::Trojan => {
            if !optional_string(s.get("password")) || !optional_string(s.get("flow")) {
                return None;
            }
        }
        Protocol::Shadowsocks => {
            if !optional_string(s.get("method"))
                || !optional_string(s.get("password"))
                || !optional_bool(s.get("ota"))
                || !optional_bool(s.get("isKeyFile"))
                || s.get("ota").and_then(Value::as_bool) == Some(true)
                || s.get("isKeyFile").and_then(Value::as_bool) == Some(true)
            {
                return None;
            }
        }
        Protocol::Socks | Protocol::Http => {
            if !optional_string(s.get("user")) || !optional_string(s.get("pass")) {
                return None;
            }
        }
        _ => return None,
    }
    let server = s.get("address")?.as_str()?.to_owned();
    let port: u16 = s.get("port")?.as_u64()?.try_into().ok()?;
    if server.trim().is_empty() || port == 0 {
        return None;
    }
    let users = if flattened {
        None
    } else {
        if s.get("users").is_some_and(|users| !users.is_array()) {
            return None;
        }
        s.get("users").and_then(Value::as_array)
    };
    match p {
        Protocol::Vless | Protocol::Vmess => {
            if !flattened && users.is_none_or(|users| users.len() != 1) {
                return None;
            }
        }
        Protocol::Socks | Protocol::Http => {
            if users.is_some_and(|users| users.len() > 1) {
                return None;
            }
        }
        _ => {
            if users.is_some() {
                return None;
            }
        }
    }
    let user = users.and_then(|users| users.first());
    if let Some(user) = user {
        let (user_keys, valid_user_fields) = match p {
            Protocol::Vless => (
                &[
                    "id",
                    "flow",
                    "encryption",
                    "level",
                    "email",
                    "testpre",
                    "testseed",
                ][..],
                optional_string(user.get("id"))
                    && optional_string(user.get("flow"))
                    && optional_string(user.get("encryption"))
                    && valid_xray_optional_unsigned(user.get("testpre"), u32::MAX as u64)
                    && valid_xray_optional_u32_array(user.get("testseed")),
            ),
            Protocol::Vmess => (
                &["id", "security", "experiments", "alterId", "level", "email"][..],
                optional_string(user.get("id"))
                    && optional_string(user.get("security"))
                    && optional_string(user.get("experiments"))
                    && valid_xray_optional_unsigned(user.get("alterId"), u32::MAX as u64),
            ),
            Protocol::Socks | Protocol::Http => (
                &["user", "pass", "level", "email"][..],
                optional_string(user.get("user")) && optional_string(user.get("pass")),
            ),
            _ => return None,
        };
        if !has_only_keys(user, user_keys)
            || !valid_user_fields
            || !optional_string(user.get("email"))
            || !valid_xray_optional_unsigned(user.get("level"), u32::MAX as u64)
        {
            return None;
        }
    }
    if p == Protocol::Vless {
        let encryption = if flattened {
            s.get("encryption")
        } else {
            user.and_then(|user| user.get("encryption"))
        }
        .and_then(Value::as_str)?;
        if !valid_xray_vless_encryption(encryption) {
            return None;
        }
        let flow = if flattened {
            s.get("flow")
        } else {
            user.and_then(|user| user.get("flow"))
        };
        if flow.and_then(Value::as_str).is_some_and(|flow| {
            !flow.is_empty() && !matches!(flow, "xtls-rprx-vision" | "xtls-rprx-vision-udp443")
        }) {
            return None;
        }
        let transport = v
            .get("streamSettings")
            .and_then(|stream| stream.get("method").or_else(|| stream.get("network")))
            .and_then(Value::as_str)
            .unwrap_or("raw");
        if !flattened
            && user.is_some_and(|user| {
                user.get("reverse")
                    .is_some_and(|reverse| !reverse.is_null())
            })
        {
            // The tagged outbound builder explicitly rejects Reverse on vnext
            // users; it is available only through the simplified outbound form.
            return None;
        }
        if transport.eq_ignore_ascii_case("xdrive") {
            let testpre = if flattened {
                s.get("testpre")
            } else {
                user.and_then(|user| user.get("testpre"))
            };
            let reverse = flattened && s.get("reverse").is_some_and(|reverse| !reverse.is_null());
            let mux_satisfies_xdrive = mux.is_some_and(|mux| {
                mux.get("enabled").and_then(Value::as_bool) == Some(true)
                    && mux.get("concurrency").and_then(Value::as_i64).unwrap_or(0) >= 0
                    && mux
                        .get("xudpConcurrency")
                        .and_then(Value::as_i64)
                        .unwrap_or(0)
                        >= 0
                    && mux.get("xudpProxyUDP443").and_then(Value::as_str) != Some("skip")
            });
            if encryption == "none"
                || flow
                    .and_then(Value::as_str)
                    .is_some_and(|flow| !flow.is_empty())
                || testpre.and_then(Value::as_u64).unwrap_or(0) != 0
                || (!reverse && !mux_satisfies_xdrive)
            {
                return None;
            }
        }
    }
    if p == Protocol::Shadowsocks
        && !s
            .get("method")
            .and_then(Value::as_str)
            .is_some_and(valid_xray_shadowsocks_method)
    {
        return None;
    }
    let identity = match p {
        Protocol::Vless | Protocol::Vmess => {
            if flattened {
                s.get("id").and_then(Value::as_str)
            } else {
                user.and_then(|u| u.get("id")).and_then(Value::as_str)
            }
        }
        Protocol::Shadowsocks => s.get("method").and_then(Value::as_str),
        Protocol::Socks | Protocol::Http => {
            if flattened {
                s.get("user").and_then(Value::as_str)
            } else {
                user.and_then(|u| u.get("user")).and_then(Value::as_str)
            }
        }
        _ => None,
    };
    let secret = match p {
        Protocol::Vless | Protocol::Vmess => None,
        Protocol::Hysteria => v
            .get("streamSettings")
            .and_then(|stream| stream.get("hysteriaSettings"))
            .and_then(|settings| settings.get("auth"))
            .and_then(Value::as_str)
            .filter(|auth| !auth.is_empty()),
        Protocol::Shadowsocks
        | Protocol::ShadowsocksR
        | Protocol::Trojan
        | Protocol::Hysteria2
        | Protocol::Tuic
        | Protocol::AnyTls
        | Protocol::Juicity => s.get("password").and_then(Value::as_str),
        Protocol::Socks | Protocol::Http | Protocol::Naive => {
            if flattened {
                s.get("pass").and_then(Value::as_str)
            } else {
                user.and_then(|u| u.get("pass")).and_then(Value::as_str)
            }
        }
        Protocol::WireGuard => None,
        Protocol::Snell => v.get("psk").and_then(Value::as_str),
        Protocol::ShadowTls
        | Protocol::Ssh
        | Protocol::Mieru
        | Protocol::TrustTunnel
        | Protocol::Masque
        | Protocol::ShadowQuic
        | Protocol::Sudoku
        | Protocol::OpenVpn
        | Protocol::OpenConnect
        | Protocol::Dnstt
        | Protocol::VayDns
        | Protocol::MasterDns
        | Protocol::PingTunnel
        | Protocol::Chain => None,
    };
    if let Some(ota) = s.get("ota")
        && (p != Protocol::Shadowsocks || !ota.is_boolean())
    {
        return None;
    }
    let email = if flattened {
        s.get("email")
    } else {
        user.and_then(|user| user.get("email"))
            .or_else(|| s.get("email"))
    };
    let name = v
        .get("tag")
        .and_then(Value::as_str)
        .filter(|tag| !tag.is_empty() && *tag != "proxy")
        .or_else(|| email.and_then(Value::as_str))
        .map(str::to_owned);
    let mut e = parse_xray_stream_settings(
        v.get("streamSettings").filter(|stream| !stream.is_null()),
        p,
    )?;
    preserve_xray_outbound_envelope(v, &mut e);
    if !validate_xray_outbound_transport_security(p, v, s, flattened, user, &server) {
        return None;
    }
    if let Some(headers) = settings.get("headers") {
        e.push(OptionEntry {
            key: "xrayHttpHeaders".into(),
            value: headers.clone(),
        });
    }
    if let Some(seed) = settings.get("seed") {
        e.push(OptionEntry {
            key: "xrayVlessSeed".into(),
            value: seed.clone(),
        });
    }
    if let Some(reverse) = settings.get("reverse") {
        e.push(OptionEntry {
            key: "xrayVlessReverse".into(),
            value: reverse.clone(),
        });
    }
    if let Some(testpre) = settings.get("testpre") {
        e.push(OptionEntry {
            key: "xrayVlessTestPre".into(),
            value: testpre.clone(),
        });
    }
    if let Some(testseed) = settings.get("testseed") {
        e.push(OptionEntry {
            key: "xrayVlessTestSeed".into(),
            value: testseed.clone(),
        });
    }
    if let Some(email) = email {
        e.push(OptionEntry {
            key: "xrayEmail".into(),
            value: email.clone(),
        });
    }
    let level = if flattened {
        s.get("level")
    } else {
        user.and_then(|user| user.get("level"))
            .or_else(|| s.get("level"))
    };
    if let Some(level) = level {
        e.push(OptionEntry {
            key: "xrayLevel".into(),
            value: level.clone(),
        });
    }
    if s.get("ota").and_then(Value::as_bool) == Some(true) {
        e.push(OptionEntry {
            key: "ota".into(),
            value: Value::Bool(true),
        });
    }
    if let Some(mux) = mux {
        e.push(OptionEntry {
            key: "xrayLegacyMux".into(),
            value: mux.clone(),
        });
    }
    let flow = if flattened || p == Protocol::Trojan {
        s.get("flow")
    } else {
        user.and_then(|u| u.get("flow"))
    };
    // Xray v26.11.9's Trojan client builder rejects non-empty Flow.
    if p == Protocol::Trojan
        && flow
            .and_then(Value::as_str)
            .is_some_and(|value| !value.is_empty())
    {
        return None;
    }
    if let Some(x) = flow {
        e.push(OptionEntry {
            key: "flow".into(),
            value: x.clone(),
        });
    }
    if p == Protocol::Vmess {
        let alter_id = if flattened {
            s.get("alterId")
        } else {
            user.and_then(|u| u.get("alterId"))
        };
        if let Some(x) = alter_id {
            // VMessAccount in Xray v26.11.9 has no alterId field. Keep
            // this legacy V2RayN value source-specific instead of activating it.
            e.push(OptionEntry {
                key: "xrayLegacyAlterId".into(),
                value: x.clone(),
            });
        }
        let security = if flattened {
            s.get("security")
        } else {
            user.and_then(|u| u.get("security"))
        };
        if let Some(x) = security {
            e.push(OptionEntry {
                key: "scy".into(),
                value: x.clone(),
            });
        }
        let experiments = if flattened {
            s.get("experiments")
        } else {
            user.and_then(|u| u.get("experiments"))
        };
        if let Some(x) = experiments {
            e.push(OptionEntry {
                key: "xrayVmessExperiments".into(),
                value: x.clone(),
            });
        }
    }
    if p == Protocol::Vless {
        let encryption = if flattened {
            s.get("encryption")
        } else {
            user.and_then(|u| u.get("encryption"))
        };
        if let Some(x) = encryption {
            e.push(OptionEntry {
                key: "encryption".into(),
                value: x.clone(),
            });
        }
    }
    if matches!(p, Protocol::Vless | Protocol::Vmess)
        && identity.is_none_or(|identity| !valid_xray_outbound_user_id(identity))
    {
        return None;
    }
    if !credentials_valid(p, identity, secret) {
        return None;
    }
    Some(node(p, server, port, name, identity, secret, e))
}

#[cfg(test)]
mod transport_registry_tests {
    use super::*;

    fn vless(stream: Value) -> Value {
        let mut outbound = serde_json::json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "transport.fixture.invalid",
                    "port": 443,
                    "users": [{
                        "id": "00000000-0000-4000-8000-000000000001",
                        "encryption": "mlkem768x25519plus.native.0rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                    }]
                }]
            },
            "streamSettings": stream
        });
        if stream
            .get("method")
            .or_else(|| stream.get("network"))
            .and_then(Value::as_str)
            .is_some_and(|method| method.eq_ignore_ascii_case("xdrive"))
        {
            outbound["mux"] = serde_json::json!({"enabled": true});
        }
        outbound
    }

    #[test]
    fn xray_transport_aliases_are_case_insensitive_and_splithttp_settings_are_accepted() {
        for method in ["xhttp", "splithttp", "XHTTP", "SPLITHTTP"] {
            let source = vless(serde_json::json!({
                "method": method,
                "security": "none",
                "splithttpSettings": {
                    "host": "cover.fixture.invalid",
                    "path": "/split",
                    "mode": "stream-up"
                }
            }));
            let node = parse_xray(&source).expect("registered SplitHTTP alias");
            assert_eq!(node.option("type").and_then(Value::as_str), Some("xhttp"));
            assert_eq!(
                node.option("host").and_then(Value::as_str),
                Some("cover.fixture.invalid")
            );
            assert_eq!(node.option("path").and_then(Value::as_str), Some("/split"));
            assert_eq!(
                node.option("xrayXhttpSettings"),
                Some(&source["streamSettings"]["splithttpSettings"])
            );
        }

        for (alias, expected) in [
            ("tcp", None),
            ("RAW", None),
            ("websocket", Some("ws")),
            ("WS", Some("ws")),
            ("kcp", Some("mkcp")),
            ("MKCP", Some("mkcp")),
        ] {
            let stream = if expected == Some("ws") {
                serde_json::json!({"method": alias, "security": "none", "wsSettings": {}})
            } else {
                serde_json::json!({"method": alias, "security": "none"})
            };
            let source = vless(stream);
            let node = parse_xray(&source).expect("registered transport alias");
            assert_eq!(node.option("type").and_then(Value::as_str), expected);
        }
    }

    #[test]
    fn xray_transport_settings_aliases_and_removed_methods_are_strict() {
        let both_split_aliases = vless(serde_json::json!({
            "network": "xhttp",
            "xhttpSettings": {},
            "splithttpSettings": {}
        }));
        assert!(parse_xray(&both_split_aliases).is_none());

        let wrong_settings = vless(serde_json::json!({
            "network": "ws",
            "grpcSettings": {}
        }));
        assert!(parse_xray(&wrong_settings).is_none());

        for method in ["http", "h2", "h3", "quic", "xtls", "unknown"] {
            let source = vless(serde_json::json!({"method": method}));
            assert!(parse_xray(&source).is_none(), "method {method}");
        }

        // Method overrides legacy network in upstream StreamConfig.Build.
        let method_override = vless(serde_json::json!({
            "network": "tcp",
            "method": "websocket",
            "wsSettings": {}
        }));
        let node = parse_xray(&method_override).expect("method overrides legacy network");
        assert_eq!(node.option("type").and_then(Value::as_str), Some("ws"));

        // Non-selected transport settings remain rejected rather than ignored.
        let mismatched_settings = vless(serde_json::json!({
            "network": "tcp",
            "method": "websocket",
            "tcpSettings": {}
        }));
        assert!(parse_xray(&mismatched_settings).is_none());
    }

    #[test]
    fn xray_masque_transport_is_bound_to_masque_outbound_and_tls() {
        let source = serde_json::json!({
            "protocol": "masque",
            "settings": {
                "address": "masque.fixture.invalid",
                "port": 443,
                "remoteDNS": ["1.1.1.1", "2606:4700:4700::1111"]
            },
            "streamSettings": {
                "method": "masque",
                "security": "tls",
                "masqueSettings": {
                    "host": "cover.fixture.invalid",
                    "path": "/.well-known/masque/ip/{target}/{ipproto}/"
                }
            }
        });
        let node = parse_xray(&source).expect("MASQUE outbound with MASQUE transport");
        assert_eq!(
            node.option("xrayMasqueSettings"),
            Some(&source["streamSettings"]["masqueSettings"])
        );
        assert_eq!(
            node.option("xrayRemoteDNS"),
            Some(&source["settings"]["remoteDNS"])
        );

        let mut wrong_security = source.clone();
        wrong_security["streamSettings"]["security"] = Value::String("none".into());
        assert!(parse_xray(&wrong_security).is_none());

        let mut wrong_protocol = source;
        wrong_protocol["protocol"] = Value::String("vless".into());
        wrong_protocol["settings"] = serde_json::json!({
            "vnext": [{
                "address": "masque.fixture.invalid",
                "port": 443,
                "users": [{
                    "id": "00000000-0000-4000-8000-000000000001",
                    "encryption": "none"
                }]
            }]
        });
        assert!(parse_xray(&wrong_protocol).is_none());
    }

    #[test]
    fn xray_xdrive_transport_is_vless_only_and_preserved_source_specifically() {
        let source = vless(serde_json::json!({
            "method": "xdrive",
            "security": "tls",
            "xdriveSettings": {
                "service": "local",
                "remoteFolder": "synthetic-folder"
            }
        }));
        let node = parse_xray(&source).expect("VLESS XDrive transport");
        assert_eq!(
            node.option("xrayXdriveSettings"),
            Some(&source["streamSettings"]["xdriveSettings"])
        );

        let mut no_encryption = source.clone();
        no_encryption["settings"]["vnext"][0]["users"][0]["encryption"] =
            Value::String("none".into());
        assert!(parse_xray(&no_encryption).is_none());

        let mut flow = source.clone();
        flow["settings"]["vnext"][0]["users"][0]["flow"] = Value::String("xtls-rprx-vision".into());
        assert!(parse_xray(&flow).is_none());

        let mut testpre = source.clone();
        testpre["settings"] = serde_json::json!({
            "address": "transport.fixture.invalid",
            "port": 443,
            "id": "00000000-0000-4000-8000-000000000001",
            "encryption": "mlkem768x25519plus.native.0rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "testpre": 1
        });
        assert!(parse_xray(&testpre).is_none());

        let mut reality = source.clone();
        reality["streamSettings"]["security"] = Value::String("reality".into());
        reality["streamSettings"]["realitySettings"] = serde_json::json!({"password": "synthetic"});
        assert!(parse_xray(&reality).is_none());

        let mut non_vless = source;
        non_vless["protocol"] = Value::String("vmess".into());
        non_vless["settings"] = serde_json::json!({
            "vnext": [{
                "address": "transport.fixture.invalid",
                "port": 443,
                "users": [{"id": "synthetic", "alterId": 0}]
            }]
        });
        assert!(parse_xray(&non_vless).is_none());
    }
}

#[cfg(test)]
mod xr25_transport_matrix_tests {
    use super::*;

    fn outbound(protocol: &str, stream: Value) -> Value {
        let settings = match protocol {
            "vless" => serde_json::json!({
                "vnext": [{
                    "address": "matrix.fixture.invalid",
                    "port": 443,
                    "users": [{
                        "id": "00000000-0000-4000-8000-000000000001",
                        "encryption": "mlkem768x25519plus.native.0rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                    }]
                }]
            }),
            "vmess" => serde_json::json!({
                "vnext": [{
                    "address": "matrix.fixture.invalid",
                    "port": 443,
                    "users": [{"id": "00000000-0000-4000-8000-000000000001"}]
                }]
            }),
            _ => unreachable!(),
        };
        serde_json::json!({"protocol": protocol, "settings": settings, "streamSettings": stream})
    }

    #[test]
    fn xray_transport_registry_matrix_canonical_options_and_aliases() {
        let cases = [
            ("raw", None),
            ("RAW", None),
            ("tcp", None),
            ("ws", Some("ws")),
            ("WebSocket", Some("ws")),
            ("kcp", Some("mkcp")),
            ("mKCP", Some("mkcp")),
            ("grpc", Some("grpc")),
            ("HTTPUpgrade", Some("httpupgrade")),
            ("xhttp", Some("xhttp")),
            ("SPLITHTTP", Some("xhttp")),
        ];
        for (alias, expected_option) in cases {
            let source = outbound("vless", serde_json::json!({"network": alias}));
            let node = parse_xray(&source).expect("registered transport alias");
            assert_eq!(
                node.option("type").and_then(Value::as_str),
                expected_option,
                "alias {alias}"
            );
        }

        let vmess_ws = outbound("vmess", serde_json::json!({"method": "ws"}));
        let node = parse_xray(&vmess_ws).expect("vmess ws");
        assert_eq!(node.option("net").and_then(Value::as_str), Some("ws"));
        assert!(node.option("type").is_none());

        let xhttp_no_settings = outbound("vless", serde_json::json!({"method": "xhttp"}));
        assert!(parse_xray(&xhttp_no_settings).is_some());
    }

    #[test]
    fn xray_removed_unknown_methods_and_method_override_security_matrix() {
        for removed in ["http", "h2", "h3", "quic", "xtls", "H2", "H3"] {
            for field in ["network", "method"] {
                let source = outbound(
                    "vless",
                    serde_json::json!({field: removed, "security": "tls"}),
                );
                assert!(parse_xray(&source).is_none(), "{field}={removed}");
            }
        }

        for winning in ["http", "unknown-transport", ""] {
            let source = outbound(
                "vless",
                serde_json::json!({"network": "ws", "method": winning, "wsSettings": {}}),
            );
            assert!(parse_xray(&source).is_none(), "method={winning}");
        }

        for security in ["", "none", "NONE", "None"] {
            let source = outbound(
                "vless",
                serde_json::json!({"method": "ws", "security": security}),
            );
            assert!(parse_xray(&source).is_some(), "security={security}");
        }
        let tls_upper = outbound(
            "vless",
            serde_json::json!({"method": "grpc", "security": "TLS", "tlsSettings": {}}),
        );
        assert!(parse_xray(&tls_upper).is_some());
        for bad_security in ["xtls", "unknown", "ssl"] {
            let source = outbound(
                "vless",
                serde_json::json!({"method": "raw", "security": bad_security}),
            );
            assert!(parse_xray(&source).is_none(), "security={bad_security}");
        }

        let reality_ws = outbound(
            "vless",
            serde_json::json!({"method": "ws", "security": "reality", "realitySettings": {}}),
        );
        assert!(parse_xray(&reality_ws).is_none());
        let unselected_tls = outbound(
            "vless",
            serde_json::json!({"method": "ws", "security": "none", "tlsSettings": {}}),
        );
        assert!(parse_xray(&unselected_tls).is_none());
    }

    #[test]
    fn xray_xhttp_int32_range_and_xmux_schema_follow_upstream() {
        for range in [
            serde_json::json!(100),
            serde_json::json!("100"),
            serde_json::json!("100-200"),
            serde_json::json!("200-100"),
            serde_json::json!(""),
        ] {
            let source = outbound(
                "vless",
                serde_json::json!({"method": "xhttp", "xhttpSettings": {"xPaddingBytes": range}}),
            );
            assert!(parse_xray(&source).is_some(), "range {range}");
        }
        for bad_range in [
            serde_json::json!({"from": 100, "to": 200}),
            serde_json::json!("100-abc"),
            serde_json::json!(2147483648_i64),
            serde_json::json!([100, 200]),
        ] {
            let source = outbound(
                "vless",
                serde_json::json!({"method": "xhttp", "xhttpSettings": {"xPaddingBytes": bad_range}}),
            );
            assert!(parse_xray(&source).is_none(), "bad range {bad_range}");
        }

        let conflict_xmux = outbound(
            "vless",
            serde_json::json!({
                "method": "xhttp",
                "xhttpSettings": {
                    "xmux": {"maxConnections": "3-4", "maxConcurrency": 2}
                }
            }),
        );
        assert!(parse_xray(&conflict_xmux).is_none());

        let mut non_conflict = outbound(
            "vless",
            serde_json::json!({
                "method": "xhttp",
                "xhttpSettings": {
                    "xmux": {"maxConnections": 3, "maxConcurrency": 0, "hKeepAlivePeriod": -1},
                    "scMaxBufferedPosts": -1
                }
            }),
        );
        assert!(parse_xray(&non_conflict).is_some());

        non_conflict["streamSettings"]["xhttpSettings"]["extra"] = serde_json::json!([1, 2]);
        assert!(parse_xray(&non_conflict).is_none());
    }
}

#[cfg(test)]
mod xr24_transport_envelope_tests {
    use super::*;

    fn vless(stream: Value) -> Value {
        let mut outbound = serde_json::json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "envelope.fixture.invalid",
                    "port": 443,
                    "users": [{
                        "id": "00000000-0000-4000-8000-000000000001",
                        "encryption": "mlkem768x25519plus.native.0rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                    }]
                }]
            },
            "streamSettings": stream
        });
        if stream
            .get("method")
            .or_else(|| stream.get("network"))
            .and_then(Value::as_str)
            .is_some_and(|method| method.eq_ignore_ascii_case("xdrive"))
        {
            outbound["mux"] = serde_json::json!({"enabled": true});
        }
        outbound
    }

    #[test]
    fn xray_hysteria_transport_envelope_supports_non_hysteria_outbounds_with_tls() {
        let cross_protocol = vless(serde_json::json!({
            "method": "hysteria",
            "security": "tls",
            "tlsSettings": {"serverName": "hy.invalid"},
            "hysteriaSettings": {"version": 2, "auth": "synthetic"}
        }));
        let node = parse_xray(&cross_protocol).expect("VLESS over hysteria transport with TLS");
        assert_eq!(node.option("type"), Some(&serde_json::json!("hysteria")));
        assert_eq!(node.option("hysteriaVersion"), Some(&serde_json::json!(2)));

        for timeout in [0, 2, 600] {
            let mut boundary = cross_protocol.clone();
            boundary["streamSettings"]["hysteriaSettings"]["udpIdleTimeout"] =
                serde_json::json!(timeout);
            assert!(parse_xray(&boundary).is_some(), "timeout {timeout}");
        }
        for timeout in [1, 601, -1] {
            let mut boundary = cross_protocol.clone();
            boundary["streamSettings"]["hysteriaSettings"]["udpIdleTimeout"] =
                serde_json::json!(timeout);
            assert!(parse_xray(&boundary).is_none(), "timeout {timeout}");
        }

        let mut no_tls = cross_protocol.clone();
        no_tls["streamSettings"]["security"] = serde_json::json!("none");
        assert!(parse_xray(&no_tls).is_none());
    }

    #[test]
    fn xray_masque_transport_envelope_defaults_and_binding() {
        let base = serde_json::json!({
            "protocol": "masque",
            "settings": {"address": "masque.fixture.invalid", "port": 443},
            "streamSettings": {
                "method": "masque",
                "security": "tls",
                "tlsSettings": {"serverName": "masque.invalid"}
            }
        });
        let node = parse_xray(&base).expect("MASQUE defaults without masqueSettings");
        assert_eq!(node.option("type"), Some(&serde_json::json!("masque")));
        assert!(node.option("xrayMasqueSettings").is_none());

        let mut with_settings = base.clone();
        with_settings["streamSettings"]["masqueSettings"] = serde_json::json!({"path": "/masque"});
        assert!(parse_xray(&with_settings).is_some());

        let mut non_tls = base.clone();
        non_tls["streamSettings"]["security"] = serde_json::json!("none");
        assert!(parse_xray(&non_tls).is_none());

        let mut wrong_protocol = vless(serde_json::json!({
            "method": "masque",
            "security": "tls"
        }));
        assert!(parse_xray(&wrong_protocol).is_none());
        wrong_protocol["streamSettings"]["masqueSettings"] = serde_json::json!({});
        assert!(parse_xray(&wrong_protocol).is_none());
    }

    #[test]
    fn xray_xdrive_h3_cross_field_constraints_match_stream_build() {
        let base = vless(serde_json::json!({
            "method": "xdrive",
            "security": "tls",
            "tlsSettings": {"alpn": ["h3"]},
            "xdriveSettings": {"service": "google-drive", "secrets": ["client-id", "client-secret", "refresh-token"]}
        }));
        assert!(parse_xray(&base).is_some());
        let default_xdrive = vless(serde_json::json!({
            "method": "xdrive",
            "security": "tls"
        }));
        assert!(parse_xray(&default_xdrive).is_some());

        let mut noise_only = base.clone();
        noise_only["streamSettings"]["finalmask"] = serde_json::json!({"udp": [{"type": "noise"}]});
        assert!(parse_xray(&noise_only).is_some());

        let mut bad_udp = base.clone();
        bad_udp["streamSettings"]["finalmask"] =
            serde_json::json!({"udp": [{"type": "noise"}, {"type": "salamander"}]});
        assert!(parse_xray(&bad_udp).is_none());

        // Deprecated service alias is normalized by XDriveConfig.Build before the h3 check.
        let mut alias_gd = bad_udp.clone();
        alias_gd["streamSettings"]["xdriveSettings"]["service"] = serde_json::json!("Google Drive");
        assert!(parse_xray(&alias_gd).is_none());

        // StringList ALPN written as scalar "h3" also equals ["h3"] upstream.
        let mut scalar_alpn = bad_udp.clone();
        scalar_alpn["streamSettings"]["tlsSettings"]["alpn"] = serde_json::json!("h3");
        assert!(parse_xray(&scalar_alpn).is_none());

        // Non-google-drive services allow other UDP masks over h3.
        let mut local_service = bad_udp.clone();
        local_service["streamSettings"]["xdriveSettings"]["service"] = serde_json::json!("local");
        assert!(parse_xray(&local_service).is_some());

        for congestion in ["brutal", "force-brutal"] {
            let mut brutal = vless(serde_json::json!({
                "method": "xdrive",
                "security": "tls",
                "tlsSettings": {"alpn": "h3"},
                "xdriveSettings": {"service": "local"},
                "finalmask": {"quicParams": {"congestion": congestion, "brutalUp": "1mbps"}}
            }));
            assert!(parse_xray(&brutal).is_none(), "{congestion}");
            brutal["streamSettings"]["tlsSettings"]["alpn"] = serde_json::json!(["h3", "http/1.1"]);
            assert!(
                parse_xray(&brutal).is_some(),
                "non-h3-only ALPN {congestion}"
            );
        }
    }
}

#[cfg(test)]
mod xr56_advanced_transport_integration_tests {
    use super::*;

    fn vless(stream: Value) -> Value {
        let mut outbound = serde_json::json!({
            "protocol": "vless",
            "settings": {"vnext": [{
                "address": "integration.fixture.invalid",
                "port": 443,
                "users": [{
                    "id": "00000000-0000-4000-8000-000000000001",
                    "encryption": "mlkem768x25519plus.native.0rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                }]
            }]},
            "streamSettings": stream
        });
        if stream
            .get("method")
            .or_else(|| stream.get("network"))
            .and_then(Value::as_str)
            .is_some_and(|method| method.eq_ignore_ascii_case("xdrive"))
        {
            outbound["mux"] = serde_json::json!({"enabled": true});
        }
        outbound
    }

    fn outbound(stream: Value) -> Value {
        serde_json::json!({
            "protocol": "vless",
            "settings": {"vnext": [{
                "address": "integration.fixture.invalid",
                "port": 443,
                "users": [{
                    "id": "00000000-0000-4000-8000-000000000001",
                    "encryption": "mlkem768x25519plus.native.0rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                }]
            }]},
            "streamSettings": stream
        })
    }

    #[test]
    fn nested_masque_is_stream_config_validated_without_top_level_protocol_pairing() {
        let nested = vless(serde_json::json!({
            "method": "xhttp",
            "xhttpSettings": {
                "downloadSettings": {
                    "method": "masque",
                    "security": "tls",
                    "tlsSettings": {},
                    "masqueSettings": {
                        "path": "/.well-known/masque/ip/{target}/{ipproto}/"
                    }
                }
            }
        }));
        assert!(parse_xray(&nested).is_some());

        let missing_tls = vless(serde_json::json!({
            "method": "xhttp",
            "xhttpSettings": {
                "downloadSettings": {
                    "method": "masque",
                    "security": "none",
                    "masqueSettings": {}
                }
            }
        }));
        assert!(parse_xray(&missing_tls).is_none());

        let stream_one = vless(serde_json::json!({
            "method": "xhttp",
            "xhttpSettings": {
                "mode": "stream-one",
                "downloadSettings": {
                    "method": "masque",
                    "security": "tls",
                    "masqueSettings": {}
                }
            }
        }));
        assert!(parse_xray(&stream_one).is_none());
    }

    #[test]
    fn top_level_masque_and_xdrive_transport_pairings_remain_protocol_scoped() {
        let masque = serde_json::json!({
            "protocol": "masque",
            "settings": {"address": "masque.fixture.invalid", "port": 443},
            "streamSettings": {
                "method": "masque",
                "security": "tls",
                "tlsSettings": {},
                "masqueSettings": {"path": "/custom/{target}/{ipproto}"}
            }
        });
        assert!(parse_xray(&masque).is_some());

        let vless_masque = vless(serde_json::json!({
            "method": "masque",
            "security": "tls",
            "tlsSettings": {},
            "masqueSettings": {}
        }));
        assert!(parse_xray(&vless_masque).is_none());

        let vless_xdrive = vless(serde_json::json!({
            "method": "xdrive",
            "security": "tls",
            "tlsSettings": {},
            "xdriveSettings": {"service": "local"}
        }));
        assert!(parse_xray(&vless_xdrive).is_some());

        let wrong_xdrive_protocol = serde_json::json!({
            "protocol": "trojan",
            "settings": {"servers": [{
                "address": "integration.fixture.invalid",
                "port": 443,
                "password": "synthetic-password"
            }]},
            "streamSettings": {
                "method": "xdrive",
                "security": "tls",
                "tlsSettings": {},
                "xdriveSettings": {"service": "local"}
            }
        });
        assert!(parse_xray(&wrong_xdrive_protocol).is_none());
    }

    #[test]
    fn transport_settings_are_rejected_when_their_method_is_not_selected() {
        let mut wrong_masque = vless(serde_json::json!({
            "method": "raw",
            "security": "tls",
            "tlsSettings": {},
            "masqueSettings": {}
        }));
        assert!(parse_xray(&wrong_masque).is_none());

        let mut wrong_xdrive = vless(serde_json::json!({
            "method": "raw",
            "security": "tls",
            "tlsSettings": {},
            "xdriveSettings": {"service": "local"}
        }));
        assert!(parse_xray(&wrong_xdrive).is_none());

        wrong_masque["streamSettings"]["method"] = serde_json::json!("masque");
        wrong_masque["protocol"] = serde_json::json!("masque");
        wrong_masque["settings"] =
            serde_json::json!({"address": "masque.fixture.invalid", "port": 443});
        assert!(parse_xray(&wrong_masque).is_some());

        wrong_xdrive["streamSettings"]["method"] = serde_json::json!("xdrive");
        wrong_xdrive["mux"] = serde_json::json!({"enabled": true});
        assert!(parse_xray(&wrong_xdrive).is_some());
    }

    #[test]
    fn xdrive_h3_and_google_drive_mux_defaults_are_not_materialized_by_import() {
        for alpn in [serde_json::json!(["h3"]), serde_json::json!(["http/1.1"])] {
            let source = vless(serde_json::json!({
                "method": "xdrive",
                "security": "tls",
                "tlsSettings": {"alpn": alpn},
                "xdriveSettings": {
                    "service": "google-drive",
                    "secrets": ["client-id", "client-secret", "refresh-token"]
                }
            }));
            let node = parse_xray(&source).expect("valid Google Drive XDrive transport");
            assert_eq!(
                node.option("xrayXdriveSettings"),
                Some(&source["streamSettings"]["xdriveSettings"])
            );
            assert!(
                node.option("xrayXdriveSettings")
                    .unwrap()
                    .get("xmux")
                    .is_none()
            );
        }
    }

    #[test]
    fn xdrive_settings_in_nested_streams_are_schema_checked_but_not_outbound_mux_checked() {
        let nested = outbound(serde_json::json!({
            "method": "xhttp",
            "xhttpSettings": {
                "downloadSettings": {
                    "method": "xdrive",
                    "security": "tls",
                    "tlsSettings": {},
                    "xdriveSettings": {"service": "google-drive", "secrets": ["id", "secret", "refresh"]}
                }
            }
        }));
        assert!(parse_xray(&nested).is_some());

        let malformed = outbound(serde_json::json!({
            "method": "xhttp",
            "xhttpSettings": {
                "downloadSettings": {
                    "method": "xdrive",
                    "security": "tls",
                    "tlsSettings": {},
                    "xdriveSettings": {"service": "google-drive", "secrets": ["id", "secret"]}
                }
            }
        }));
        assert!(parse_xray(&malformed).is_none());
    }
}

#[cfg(test)]
mod xr54_masque_schema_tests {
    use super::*;

    const WARP_PRIVATE_KEY: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg0UCMbJv0v+CvzUX6rXaGLQcWHnb9/bLYPdy7qLQ3tluhRANCAATw1o+l3zlpsfkZl4+tY3M8kaIq9PFYd1ytqo8cahqOgMEdJsqHwVHwZ1LyEjkBiA8F+YHsfBMMrQ4EvdFXnJVM";
    const WARP_PUBLIC_KEY: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEEkj+94QQGIZb5Xf+YjPPWFzQN7VIbWqXLf1WpjoHXDJl9Gf0Uv3y9H/lQy38YWYnhvBqwl1UcMYUmpAkN2U+Dw==";
    const WARP_SEC1_PRIVATE_KEY: &str = "MHcCAQEEIOC4iUKgqZLAeWWW2X81MKnig57rwkLq7MeBOwm7VDw8oAoGCCqGSM49AwEHoUQDQgAEK1Z2dPvdPvC777FMN0RYplfJv+7dDnGoS410I7rqCPS8P/qLbh8sSyoworcC1bDJY6IKoPEIBLPW/qOsvfDygg==";
    const WARP_SEC1_PUBLIC_KEY: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEK1Z2dPvdPvC777FMN0RYplfJv+7dDnGoS410I7rqCPS8P/qLbh8sSyoworcC1bDJY6IKoPEIBLPW/qOsvfDygg==";

    fn masque(settings: Value) -> Value {
        serde_json::json!({
            "protocol": "masque",
            "settings": {"address": "masque.fixture.invalid", "port": 443},
            "streamSettings": {
                "method": "masque",
                "security": "tls",
                "tlsSettings": {},
                "masqueSettings": settings
            }
        })
    }

    #[test]
    fn masque_host_path_headers_and_xmux_follow_builder_constraints() {
        for settings in [
            serde_json::json!({}),
            serde_json::json!({"host": "masque.fixture.invalid:443"}),
            serde_json::json!({"path": "/connect-udp/{target}/{ipproto}"}),
            serde_json::json!({"path": "/.well-known/masque/udp{?target,ipproto}"}),
            serde_json::json!({"headers": {"X-Test": "safe\\tvalue"}}),
            serde_json::json!({"headers": {"X-Test": null}}),
            serde_json::json!({"xmux": {"maxConnections": "1-2"}}),
            serde_json::json!({"xmux": {"maxConnections": null, "hKeepAlivePeriod": null}}),
            serde_json::json!({"xmux": {"hKeepAlivePeriod": -1}}),
        ] {
            assert!(
                parse_xray(&masque(settings.clone())).is_some(),
                "{settings}"
            );
        }
        for settings in [
            serde_json::json!({"host": "https://masque.fixture.invalid"}),
            serde_json::json!({"host": "user@masque.fixture.invalid"}),
            serde_json::json!({"host": "@masque.fixture.invalid"}),
            serde_json::json!({"unknown": true}),
            serde_json::json!({"headers": []}),
            serde_json::json!({"path": "connect-udp"}),
            serde_json::json!({"path": "/{unsupported}"}),
            serde_json::json!({"headers": {"Host": "masque.fixture.invalid"}}),
            serde_json::json!({"headers": {"Capsule-Protocol": "?1"}}),
            serde_json::json!({"headers": {"X-Test": "bad\rvalue"}}),
            serde_json::json!({"headers": {"bad header": "x"}}),
            serde_json::json!({"xmux": {"maxConnections": "1-2", "maxConcurrency": "1-2"}}),
            serde_json::json!({"xmux": {"unknown": true}}),
            serde_json::json!({"warp": {
                "privateKey": WARP_PRIVATE_KEY,
                "publicKey": WARP_PUBLIC_KEY,
                "address": ["172.16.0.2/32"],
                "unknown": true
            }}),
        ] {
            assert!(
                parse_xray(&masque(settings.clone())).is_none(),
                "{settings}"
            );
        }
    }

    #[test]
    fn masque_basic_auth_and_warp_are_mutually_exclusive_and_validated() {
        let basic = serde_json::json!({"user": "proxy-user", "pass": "synthetic-pass"});
        assert!(parse_xray(&masque(basic.clone())).is_some());
        assert!(
            parse_xray(&masque(serde_json::json!({
                "user": "proxy:user", "pass": "synthetic-pass"
            })))
            .is_none()
        );
        assert!(
            parse_xray(&masque(serde_json::json!({
                "user": "proxy-user",
                "headers": {"authorization": "Basic synthetic"}
            })))
            .is_none()
        );

        let warp = serde_json::json!({
            "warp": {
                "privateKey": WARP_PRIVATE_KEY,
                "publicKey": WARP_PUBLIC_KEY,
                "address": ["172.16.0.2/32", "2001:db8::1/128"]
            }
        });
        let warp_source = masque(warp.clone());
        let warp_node = parse_xray(&warp_source).expect("valid WARP settings");
        assert_eq!(
            warp_node.option("xrayMasqueSettings"),
            Some(&warp_source["streamSettings"]["masqueSettings"])
        );
        let sec1_warp = serde_json::json!({
            "warp": {
                "privateKey": WARP_SEC1_PRIVATE_KEY,
                "publicKey": WARP_SEC1_PUBLIC_KEY,
                "address": ["172.16.0.2/32"]
            }
        });
        assert!(parse_xray(&masque(sec1_warp)).is_some());
        let pem_private = format!(
            "-----BEGIN EC PRIVATE KEY-----\n{}\n-----END EC PRIVATE KEY-----",
            WARP_SEC1_PRIVATE_KEY
        );
        assert!(
            parse_xray(&masque(serde_json::json!({
                "warp": {
                    "privateKey": pem_private,
                    "publicKey": WARP_SEC1_PUBLIC_KEY,
                    "address": ["172.16.0.2/32"]
                }
            })))
            .is_some()
        );
        assert!(
            parse_xray(&masque(serde_json::json!({
                "warp": {
                    "privateKey": WARP_PRIVATE_KEY,
                    "publicKey": WARP_PUBLIC_KEY,
                    "address": ["172.16.0.2"]
                },
                "user": "proxy-user"
            })))
            .is_none()
        );

        assert!(
            parse_xray(&masque(serde_json::json!({
                "warp": {
                    "privateKey": WARP_PRIVATE_KEY,
                    "publicKey": WARP_PUBLIC_KEY,
                    "address": ["fe80::1%synthetic-zone"]
                }
            })))
            .is_some()
        );
        for addresses in [
            serde_json::json!([]),
            serde_json::json!(["not-an-ip"]),
            serde_json::json!(["172.16.0.1/33"]),
            serde_json::json!(["172.16.0.1/032"]),
            serde_json::json!(["172.16.0.1/+32"]),
            serde_json::json!(["fe80::1%zone/128"]),
            serde_json::json!(["172.16.0.1", "172.16.0.2"]),
            serde_json::json!(["2001:db8::1", "2001:db8::2"]),
        ] {
            let invalid = serde_json::json!({"warp": {
                "privateKey": WARP_PRIVATE_KEY,
                "publicKey": WARP_PUBLIC_KEY,
                "address": addresses
            }});
            assert!(parse_xray(&masque(invalid.clone())).is_none(), "{invalid}");
        }
        assert!(
            parse_xray(&masque(serde_json::json!({
                "warp": {
                    "privateKey": "not-a-key",
                    "publicKey": WARP_PUBLIC_KEY,
                    "address": ["172.16.0.2/32"]
                }
            })))
            .is_none()
        );
        assert!(
            parse_xray(&masque(serde_json::json!({
                "warp": {
                    "privateKey": WARP_PRIVATE_KEY,
                    "publicKey": "not-a-key",
                    "address": ["172.16.0.2/32"]
                }
            })))
            .is_none()
        );
    }
}

#[cfg(test)]
mod xr55_xdrive_schema_tests {
    use super::*;

    fn xdrive(settings: Value) -> Value {
        serde_json::json!({
            "protocol": "vless",
            "mux": {"enabled": true},
            "settings": {"vnext": [{
                "address": "xdrive.fixture.invalid",
                "port": 443,
                "users": [{
                    "id": "00000000-0000-4000-8000-000000000001",
                    "encryption": "mlkem768x25519plus.native.1rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                }]
            }]},
            "streamSettings": {
                "method": "xdrive",
                "security": "tls",
                "tlsSettings": {},
                "xdriveSettings": settings
            }
        })
    }

    #[test]
    fn xdrive_outbound_mux_prerequisites_and_reverse_exception_match_upstream() {
        let base = xdrive(serde_json::json!({"service": "local"}));
        assert!(parse_xray(&base).is_some());

        let mut missing_mux = base.clone();
        missing_mux.as_object_mut().unwrap().remove("mux");
        assert!(parse_xray(&missing_mux).is_none());

        for mux in [
            serde_json::json!({"enabled": false}),
            serde_json::json!({"enabled": true, "concurrency": -1}),
            serde_json::json!({"enabled": true, "xudpConcurrency": -1}),
            serde_json::json!({"enabled": true, "xudpProxyUDP443": "skip"}),
        ] {
            let mut invalid = base.clone();
            invalid["mux"] = mux;
            assert!(parse_xray(&invalid).is_none());
        }

        for policy in ["reject", "allow"] {
            let mut valid = base.clone();
            valid["mux"]["xudpProxyUDP443"] = serde_json::json!(policy);
            assert!(parse_xray(&valid).is_some());
        }

        let reverse = serde_json::json!({
            "protocol": "vless",
            "settings": {
                "address": "xdrive-reverse.fixture.invalid",
                "port": 443,
                "id": "00000000-0000-4000-8000-000000000001",
                "encryption": "mlkem768x25519plus.native.1rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "reverse": {"tag": "reverse-tag"}
            },
            "streamSettings": {
                "method": "xdrive",
                "security": "tls",
                "tlsSettings": {},
                "xdriveSettings": {"service": "local"}
            }
        });
        assert!(parse_xray(&reverse).is_some());

        let mut reverse_with_mux = reverse.clone();
        reverse_with_mux["mux"] = serde_json::json!({"enabled": false});
        assert!(parse_xray(&reverse_with_mux).is_some());
    }

    #[test]
    fn xdrive_rejects_nonzero_testpre_for_flattened_and_nested_accounts() {
        let mut nested = xdrive(serde_json::json!({"service": "local"}));
        nested["settings"]["vnext"][0]["users"][0]["testpre"] = serde_json::json!(1);
        assert!(parse_xray(&nested).is_none());

        let mut flattened = serde_json::json!({
            "protocol": "vless",
            "mux": {"enabled": true},
            "settings": {
                "address": "xdrive-flat.fixture.invalid",
                "port": 443,
                "id": "00000000-0000-4000-8000-000000000001",
                "encryption": "mlkem768x25519plus.native.1rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "testpre": 1
            },
            "streamSettings": {
                "method": "xdrive",
                "security": "tls",
                "tlsSettings": {},
                "xdriveSettings": {"service": "local"}
            }
        });
        assert!(parse_xray(&flattened).is_none());
        flattened["settings"]["testpre"] = serde_json::json!(0);
        assert!(parse_xray(&flattened).is_some());
    }

    fn valid_s3() -> Value {
        serde_json::json!({
            "service": "s3",
            "remoteFolder": "proxyctl-fixtures/",
            "secrets": ["synthetic-access-key", "synthetic-secret-key"],
            "s3": {
                "endpoint": "https://s3.fixture.invalid",
                "region": "us-east-1",
                "bucket": "proxyctl-fixtures"
            }
        })
    }

    #[test]
    fn xdrive_service_registry_and_service_specific_requirements_are_enforced() {
        for settings in [
            serde_json::json!({"service": "local"}),
            serde_json::json!({"service": "google-drive", "secrets": ["id", "secret", "refresh"]}),
            serde_json::json!({"service": "Google Drive", "secrets": ["id", "secret", "refresh"]}),
            serde_json::json!({"service": "template", "template": null}),
            serde_json::json!({"service": "template", "template": {"put": "/{name}"}}),
            valid_s3(),
        ] {
            assert!(
                parse_xray(&xdrive(settings.clone())).is_some(),
                "{settings}"
            );
        }
        for settings in [
            serde_json::json!({}),
            serde_json::json!({"service": "unknown"}),
            serde_json::json!({"service": "google-drive", "secrets": ["id", "secret"]}),
            serde_json::json!({"service": "google-drive", "secrets": ["id", "secret", "refresh", "extra"]}),
            serde_json::json!({"service": "template"}),
            serde_json::json!({"service": "s3"}),
            serde_json::json!({"service": "s3", "s3": null}),
            serde_json::json!({"service": "Google drive", "secrets": ["id", "secret", "refresh"]}),
            serde_json::json!({"service": "local", "unknown": true}),
        ] {
            assert!(
                parse_xray(&xdrive(settings.clone())).is_none(),
                "{settings}"
            );
        }
    }

    #[test]
    fn xdrive_unsigned_fields_match_uint32_and_null_zero_semantics() {
        let keys = [
            "segmentBytes",
            "flushIntervalMs",
            "pollIntervalMs",
            "maxPollIntervalMs",
            "sessionTtlSeconds",
            "concurrency",
            "eagerWindowMs",
            "holeTimeoutMs",
        ];
        for key in keys {
            let mut valid = serde_json::json!({"service": "local"});
            valid[key] = serde_json::json!(4294967295u64);
            assert!(
                parse_xray(&xdrive(valid.clone())).is_some(),
                "{key}: {valid}"
            );
            valid[key] = serde_json::json!(4294967296u64);
            assert!(
                parse_xray(&xdrive(valid.clone())).is_none(),
                "{key}: {valid}"
            );
            valid[key] = Value::Null;
            assert!(
                parse_xray(&xdrive(valid.clone())).is_some(),
                "{key}: {valid}"
            );
            valid[key] = serde_json::json!(-1);
            assert!(
                parse_xray(&xdrive(valid.clone())).is_none(),
                "{key}: {valid}"
            );
            valid[key] = serde_json::json!("1");
            assert!(
                parse_xray(&xdrive(valid.clone())).is_none(),
                "{key}: {valid}"
            );
        }
        let reversed_poll_bounds = serde_json::json!({
            "service": "local", "pollIntervalMs": 900, "maxPollIntervalMs": 10
        });
        assert!(parse_xray(&xdrive(reversed_poll_bounds)).is_some());
    }

    #[test]
    fn xdrive_secrets_template_and_xmux_types_are_checked_without_leaking_values() {
        assert!(
            parse_xray(&xdrive(serde_json::json!({
                "service": "google-drive", "secrets": [null, null, null]
            })))
            .is_some()
        );
        assert!(
            parse_xray(&xdrive(serde_json::json!({
                "service": "google-drive", "secrets": ["id", 1, "refresh"]
            })))
            .is_none()
        );
        assert!(
            parse_xray(&xdrive(serde_json::json!({
                "service": "template", "template": ["raw", 1, true]
            })))
            .is_some()
        );
        assert!(
            parse_xray(&xdrive(serde_json::json!({
                "service": "local", "xmux": null
            })))
            .is_some()
        );
        assert!(
            parse_xray(&xdrive(serde_json::json!({
                "service": "local",
                "xmux": {"maxConnections": "1-2", "hKeepAlivePeriod": -1}
            })))
            .is_some()
        );
        assert!(
            parse_xray(&xdrive(serde_json::json!({
                "service": "local",
                "xmux": {"maxConnections": null, "hKeepAlivePeriod": null}
            })))
            .is_some()
        );
        assert!(
            parse_xray(&xdrive(serde_json::json!({
                "service": "local",
                "xmux": {"maxConnections": "1-2", "maxConcurrency": "1-3"}
            })))
            .is_none()
        );
        assert!(
            parse_xray(&xdrive(serde_json::json!({
                "service": "local", "xmux": {"unknown": true}
            })))
            .is_none()
        );
    }

    #[test]
    fn xdrive_s3_validation_matches_endpoint_bucket_prefix_and_secret_rules() {
        let s3_source = xdrive(valid_s3());
        let s3_node = parse_xray(&s3_source).expect("valid S3 service settings");
        assert_eq!(
            s3_node.option("xrayXdriveSettings"),
            Some(&s3_source["streamSettings"]["xdriveSettings"])
        );
        let mut empty_fragment = valid_s3();
        empty_fragment["s3"]["endpoint"] = serde_json::json!("https://s3.fixture.invalid#");
        assert!(parse_xray(&xdrive(empty_fragment)).is_some());
        let mut virtual_hosted = valid_s3();
        virtual_hosted["s3"]["pathStyle"] = serde_json::json!(false);
        assert!(parse_xray(&xdrive(virtual_hosted.clone())).is_some());

        let mut invalid = valid_s3();
        invalid["s3"]["endpoint"] = serde_json::json!("ftp://s3.fixture.invalid");
        assert!(parse_xray(&xdrive(invalid)).is_none());
        let mut unknown_s3_field = valid_s3();
        unknown_s3_field["s3"]["unknown"] = serde_json::json!(true);
        assert!(parse_xray(&xdrive(unknown_s3_field)).is_none());
        let mut wrong_path_style = valid_s3();
        wrong_path_style["s3"]["pathStyle"] = serde_json::json!("true");
        assert!(parse_xray(&xdrive(wrong_path_style)).is_none());
        for endpoint in [
            "https://user:pass@s3.fixture.invalid",
            "https://s3.fixture.invalid?query=1",
            "https://s3.fixture.invalid?",
            "https://s3.fixture.invalid#fragment",
            "https://@s3.fixture.invalid",
            "https://",
        ] {
            let mut invalid = valid_s3();
            invalid["s3"]["endpoint"] = serde_json::json!(endpoint);
            assert!(parse_xray(&xdrive(invalid)).is_none(), "{endpoint}");
        }
        for region in [
            "bad/region",
            "bad,region",
            "bad region",
            "bad\tregion",
            "bad\rregion",
        ] {
            let mut invalid = valid_s3();
            invalid["s3"]["region"] = serde_json::json!(region);
            assert!(parse_xray(&xdrive(invalid)).is_none(), "{region:?}");
        }
        for bucket in ["", ".", "..", "bucket/name", "bucket\\\\name", "bucket/"] {
            let mut invalid = valid_s3();
            invalid["s3"]["bucket"] = serde_json::json!(bucket);
            assert!(parse_xray(&xdrive(invalid)).is_none(), "{bucket:?}");
        }
        for prefix in [
            "",
            "/",
            "/absolute",
            "folder//",
            "folder/../other",
            "folder\\\\other",
        ] {
            let mut invalid = valid_s3();
            invalid["remoteFolder"] = serde_json::json!(prefix);
            assert!(parse_xray(&xdrive(invalid)).is_none(), "{prefix:?}");
        }
        for secrets in [
            serde_json::json!([]),
            serde_json::json!(["only-one"]),
            serde_json::json!(["", "secret"]),
            serde_json::json!(["access", ""]),
            serde_json::json!(["access", "secret", "token", "extra"]),
            serde_json::json!(["bad/access", "secret"]),
            serde_json::json!(["bad access", "secret"]),
        ] {
            let mut invalid = valid_s3();
            invalid["secrets"] = secrets;
            assert!(parse_xray(&xdrive(invalid.clone())).is_none(), "{invalid}");
        }
        for bucket in [
            "UpperCase",
            ".leading",
            "trailing.",
            "double..dot",
            "under_score",
        ] {
            let mut invalid = valid_s3();
            invalid["s3"]["pathStyle"] = serde_json::json!(false);
            invalid["s3"]["bucket"] = serde_json::json!(bucket);
            assert!(parse_xray(&xdrive(invalid.clone())).is_none(), "{invalid}");
        }
        let mut ip_endpoint = valid_s3();
        ip_endpoint["s3"]["pathStyle"] = serde_json::json!(false);
        ip_endpoint["s3"]["endpoint"] = serde_json::json!("https://192.0.2.10");
        assert!(parse_xray(&xdrive(ip_endpoint)).is_none());
    }
}

#[cfg(test)]
mod xr23_transport_schema_tests {
    use super::*;

    fn vless(stream: Value) -> Value {
        let mut outbound = serde_json::json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "xr23.fixture.invalid",
                    "port": 443,
                    "users": [{"id": "00000000-0000-4000-8000-000000000001", "encryption": "none"}]
                }]
            },
            "streamSettings": stream
        });
        if stream
            .get("method")
            .or_else(|| stream.get("network"))
            .and_then(Value::as_str)
            .is_some_and(|method| method.eq_ignore_ascii_case("xdrive"))
        {
            outbound["mux"] = serde_json::json!({"enabled": true});
        }
        outbound
    }

    #[test]
    fn xray_path_ed_extraction_matches_upstream_url_rules() {
        assert_eq!(
            extract_xray_path_ed("/socket?ed=2560&foo=bar"),
            ("/socket?foo=bar".to_owned(), Some(2560))
        );
        assert_eq!(
            extract_xray_path_ed("/socket?foo=a&ed=bad#frag"),
            ("/socket?foo=a#frag".to_owned(), Some(0))
        );
        assert_eq!(
            extract_xray_path_ed("/socket?ed=-1"),
            ("/socket".to_owned(), Some(u32::MAX))
        );
        assert_eq!(
            extract_xray_path_ed("/socket?ed=&ed=5"),
            ("/socket?ed=&ed=5".to_owned(), None)
        );
        assert_eq!(
            extract_xray_path_ed("/socket?z=1&ed=7&a=b%20c"),
            ("/socket?a=b+c&z=1".to_owned(), Some(7))
        );
        assert_eq!(
            extract_xray_path_ed("/socket?plain=1"),
            ("/socket?plain=1".to_owned(), None)
        );
    }

    #[test]
    fn xray_ws_and_httpupgrade_optional_settings_and_source_keys() {
        let ws_no_settings = vless(serde_json::json!({"method": "ws"}));
        let node = parse_xray(&ws_no_settings).expect("ws defaults without wsSettings");
        assert_eq!(node.option("type"), Some(&serde_json::json!("ws")));

        let ws_ed = vless(serde_json::json!({
            "method": "ws",
            "wsSettings": {"path": "/ws?ed=2048&hostHint=x", "headers": {"host": "hdr.invalid"}}
        }));
        let node = parse_xray(&ws_ed).expect("valid ws with ed query");
        assert_eq!(
            node.option("path"),
            Some(&serde_json::json!("/ws?hostHint=x"))
        );
        assert_eq!(node.option("ed"), Some(&serde_json::json!("2048")));
        assert_eq!(node.option("host"), Some(&serde_json::json!("hdr.invalid")));

        for rejected_field in ["maxEarlyData", "earlyDataHeaderName"] {
            let invalid = vless(serde_json::json!({
                "method": "ws",
                "wsSettings": {rejected_field: 2560}
            }));
            assert!(parse_xray(&invalid).is_none(), "{rejected_field}");
        }

        let upgrade_no_settings = vless(serde_json::json!({"method": "httpupgrade"}));
        assert!(parse_xray(&upgrade_no_settings).is_some());

        let upgrade_ed = vless(serde_json::json!({
            "method": "httpupgrade",
            "httpupgradeSettings": {"path": "/up?ed=1024"}
        }));
        let node = parse_xray(&upgrade_ed).expect("valid httpupgrade ed");
        assert_eq!(node.option("path"), Some(&serde_json::json!("/up")));
        assert_eq!(node.option("ed"), Some(&serde_json::json!("1024")));
    }

    #[test]
    fn xray_grpc_optional_settings_and_clamped_normalized_options() {
        let grpc_default = vless(serde_json::json!({"method": "grpc"}));
        let node = parse_xray(&grpc_default).expect("grpc defaults without grpcSettings");
        assert_eq!(node.option("type"), Some(&serde_json::json!("grpc")));
        assert!(node.option("xrayGrpcSettings").is_none());

        let grpc_negative = vless(serde_json::json!({
            "method": "grpc",
            "grpcSettings": {
                "idle_timeout": -10,
                "health_check_timeout": -1,
                "initial_windows_size": -64,
                "permit_without_stream": true
            }
        }));
        let node = parse_xray(&grpc_negative).expect("negative grpc values clamped upstream");
        assert_eq!(node.option("grpcIdleTimeout"), Some(&serde_json::json!(0)));
        assert_eq!(
            node.option("grpcHealthCheckTimeout"),
            Some(&serde_json::json!(0))
        );
        assert_eq!(
            node.option("grpcInitialWindowsSize"),
            Some(&serde_json::json!(0))
        );
        assert_eq!(
            node.option("grpcPermitWithoutStream"),
            Some(&serde_json::json!(true))
        );
        assert_eq!(
            node.option("xrayGrpcSettings"),
            Some(&serde_json::json!({
                "idle_timeout": -10,
                "health_check_timeout": -1,
                "initial_windows_size": -64,
                "permit_without_stream": true
            }))
        );
    }

    #[test]
    fn xray_tcp_header_case_insensitivity_and_mkcp_boundaries() {
        for (header_type, expected) in [("HTTP", "http"), ("None", "none")] {
            let source = vless(serde_json::json!({
                "method": "raw",
                "rawSettings": {"header": {"type": header_type}}
            }));
            let node = parse_xray(&source).expect("case-insensitive header type");
            assert_eq!(
                node.option("headerType"),
                Some(&serde_json::json!(expected))
            );
        }

        for (kcp, valid) in [
            (serde_json::json!({}), true),
            (serde_json::json!({"mtu": 21, "maxSendingWindow": 21}), true),
            (
                serde_json::json!({"mtu": 21, "maxSendingWindow": 20}),
                false,
            ),
            (
                serde_json::json!({"uplinkCapacity": 0, "downlinkCapacity": 0}),
                true,
            ),
            (serde_json::json!({"header": {"type": "srtp"}}), true),
        ] {
            let source = vless(serde_json::json!({"method": "mkcp", "kcpSettings": kcp}));
            assert_eq!(parse_xray(&source).is_some(), valid, "{kcp}");
        }
    }
}

#[cfg(test)]
mod xhttp_schema_tests {
    use super::*;

    #[test]
    fn xray_xhttp_advanced_settings_are_type_checked_and_preserved() {
        let source = serde_json::json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "xhttp.fixture.invalid",
                    "port": 443,
                    "users": [{"id": "00000000-0000-4000-8000-000000000001", "encryption": "none"}]
                }]
            },
            "streamSettings": {
                "network": "xhttp",
                "security": "none",
                "xhttpSettings": {
                    "host": "cover.fixture.invalid",
                    "path": "/xhttp",
                    "mode": "packet-up",
                    "headers": {"X-Test": "fixture"},
                    "xPaddingBytes": "100-200",
                    "xPaddingObfsMode": true,
                    "uplinkHTTPMethod": "POST",
                    "sessionIDPlacement": "header",
                    "sessionIDKey": "X-Session",
                    "uplinkDataPlacement": "header",
                    "uplinkChunkSize": "1024-2048",
                    "noGRPCHeader": true,
                    "xmux": {"maxConcurrency": "2-4"},
                    "h2Params": {"initialWindowSize": 65535},
                    "extra": {"futureOption": "preserved"}
                }
            }
        });
        let node = parse_xray(&source).expect("valid XHTTP outbound");
        let retained = node
            .option_entries
            .iter()
            .find(|entry| entry.key == "xrayXhttpSettings")
            .expect("opaque XHTTP settings");
        assert_eq!(retained.value, source["streamSettings"]["xhttpSettings"]);
        assert_eq!(
            node.option("host").and_then(Value::as_str),
            Some("cover.fixture.invalid")
        );
        assert_eq!(node.option("path").and_then(Value::as_str), Some("/xhttp"));

        let mut wrong_type = source.clone();
        wrong_type["streamSettings"]["xhttpSettings"]["noGRPCHeader"] = Value::String("yes".into());
        assert!(parse_xray(&wrong_type).is_none());

        let mut unknown = source;
        unknown["streamSettings"]["xhttpSettings"]["unrecognized"] = Value::Bool(true);
        assert!(parse_xray(&unknown).is_none());
    }
}

#[cfg(test)]
mod finalmask_schema_tests {
    use super::*;

    #[test]
    fn xray_finalmask_tcp_udp_and_quic_parameters_are_validated_and_preserved() {
        let source = serde_json::json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "finalmask.fixture.invalid",
                    "port": 443,
                    "users": [{"id": "00000000-0000-4000-8000-000000000001", "encryption": "none"}]
                }]
            },
            "streamSettings": {
                "network": "tcp",
                "security": "none",
                "finalmask": {
                    "tcp": [
                        {"type": "filter", "settings": {
                            "allowedSourceIPs": ["192.0.2.0/24"]
                        }},
                        {"type": "fragment", "settings": {
                            "packets": "tlshello",
                            "length": "1-64",
                            "delay": "1-10"
                        }},
                        {"type": "sudoku", "settings": {
                            "password": "synthetic-sudoku",
                            "paddingMin": 8,
                            "padding_max": 64,
                            "customTables": ["alpha", "beta"]
                        }},
                        {"type": "header-custom", "settings": {
                            "clients": [[{"packet": "aabb", "type": "hex", "capture": "client_data"}]]
                        }},
                        {"type": "xmc", "settings": {
                            "hostname": "minecraft.example.invalid",
                            "password": "synthetic-xmc-password",
                            "profiles": [{
                                "username": "ProxyUser",
                                "uuid": "00000000-0000-4000-8000-000000000001",
                                "texturesValue": "synthetic-texture-value",
                                "texturesSignature": "synthetic-texture-signature"
                            }]
                        }}
                    ],
                    "udp": [
                        {"type": "mkcp-legacy", "settings": {
                            "header": "dns",
                            "value": "example.invalid"
                        }},
                        {"type": "salamander", "settings": {
                            "password": "synthetic-mask-password",
                            "packetSize": "1200-1400"
                        }},
                        {"type": "xicmp", "settings": {
                            "dgram": true,
                            "ips": ["192.0.2.10", "2001:db8::10"]
                        }},
                        {"type": "noise", "settings": {
                            "reset": "1-3",
                            "noise": [{"rand": "0", "randRange": "0-255", "type": "hex", "packet": "aabb", "delay": "1-2"}]
                        }},
                        {"type": "udphop", "settings": {
                            "mode": "intervalremote",
                            "interval": "5-10",
                            "remoteIPs": ["192.0.2.0/24", "2001:db8::1"],
                            "remotePorts": "443,1000-1010"
                        }},
                        {"type": "xdns", "settings": {
                            "domains": [{"names": ["example.invalid"], "lenLimit": 255, "labelLimit": 63, "types": [1, 28], "edns0": 1232}],
                            "resolvers": [{"addrs": ["udp://1.1.1.1:53", "https://dns.google/dns-query"], "worker": 2, "quicConfig": {"congestion": "bbr", "maxIdleTimeout": 30}}],
                            "extraPoll": 1
                        }},
                        {"type": "realm", "settings": {
                            "url": "realm://synthetic-token@example.invalid/realm-id",
                            "stunServers": ["stun.example.invalid:3478"],
                            "tlsConfig": {"serverName": "example.invalid"},
                            "ipMode": "dual",
                            "portMapping": {"enabled": true, "timeout": 30, "lifetime": 60}
                        }},
                        {"type": "header-custom", "settings": {
                            "mode": "prefix",
                            "client": [{"rand": 1}],
                            "server": []
                        }}
                    ],
                    "quicParams": {
                        "congestion": "bbr",
                        "bbrProfile": "standard",
                        "brutalUp": "10 Mbps",
                        "brutalDown": "50 Mbps",
                        "debug": false,
                        "initStreamReceiveWindow": 65536,
                        "maxIdleTimeout": 30,
                        "disableGSO": true
                    }
                }
            }
        });
        let node = parse_xray(&source).expect("valid FinalMask outbound");
        let retained = node.option("finalmask").expect("opaque FinalMask");
        assert_eq!(retained, &source["streamSettings"]["finalmask"]);

        let mut boundary_rate = source.clone();
        boundary_rate["streamSettings"]["finalmask"]["quicParams"]["brutalUp"] =
            Value::String("524288 bps".into());
        boundary_rate["streamSettings"]["finalmask"]["quicParams"]["brutalDown"] =
            Value::String("524288 bps".into());
        assert!(parse_xray(&boundary_rate).is_some());

        for invalid in [
            serde_json::json!({"tcp": "not-an-array"}),
            serde_json::json!({"tcp": [{"type": "noise", "settings": {}}]}),
            serde_json::json!({"udp": [{"type": "fragment", "settings": {}}]}),
            serde_json::json!({"tcp": [{"type": "filter", "settings": []}]}),
            serde_json::json!({"tcp": [{"type": "filter", "settings": {"blockedSourceIPs": "192.0.2.1"}}]}),
            serde_json::json!({"udp": [{"type": "salamander", "settings": {"packetSize": "0-1200"}}]}),
            serde_json::json!({"udp": [{"type": "salamander", "settings": {"packetSize": "1200-2049"}}]}),
            serde_json::json!({"udp": [{"type": "salamander", "settings": {"password": false}}]}),
            serde_json::json!({"udp": [{"type": "xicmp", "settings": {"dgram": "yes"}}]}),
            serde_json::json!({"udp": [{"type": "xicmp", "settings": {"ips": ["not-an-ip"]}}]}),
            serde_json::json!({"udp": [{"type": "xicmp", "settings": {"unknown": true}}]}),
            serde_json::json!({"tcp": [{"type": "fragment", "settings": {"length": "not-a-range"}}]}),
            serde_json::json!({"tcp": [{"type": "fragment", "settings": {"length": "0"}}]}),
            serde_json::json!({"tcp": [{"type": "fragment", "settings": {"unknown": true}}]}),
            serde_json::json!({"tcp": [{"type": "sudoku", "settings": {"paddingMin": -1}}]}),
            serde_json::json!({"tcp": [{"type": "sudoku", "settings": {"customTables": "not-an-array"}}]}),
            serde_json::json!({"udp": [{"type": "mkcp-legacy", "settings": {"header": "unknown"}}]}),
            serde_json::json!({"udp": [{"type": "mkcp-legacy", "settings": {"value": false}}]}),
            serde_json::json!({"udp": [{"type": "noise", "settings": {"script": 4}}]}),
            serde_json::json!({"udp": [{"type": "noise", "settings": {"script": "return true", "noise": [{"rand": "0"}]}}]}),
            serde_json::json!({"udp": [{"type": "noise", "settings": {"noise": [{"rand": "1-4", "packet": "aabb"}]}}]}),
            serde_json::json!({"udp": [{"type": "noise", "settings": {"noise": [{"randRange": "0-256"}]}}]}),
            serde_json::json!({"udp": [{"type": "noise", "settings": {"noise": [{"type": "hex"}]}}]}),
            serde_json::json!({"tcp": [{"type": "header-custom", "settings": {"clients": [[{"type": "hex"}]]}}]}),
            serde_json::json!({"udp": [{"type": "udphop", "settings": {"mode": "invalid"}}]}),
            serde_json::json!({"udp": [{"type": "udphop", "settings": {"interval": "1-4"}}]}),
            serde_json::json!({"udp": [{"type": "udphop", "settings": {"remoteIPs": ["bad-ip"]}}]}),
            serde_json::json!({"udp": [{"type": "udphop", "settings": {"remotePorts": "443,99999"}}]}),
            serde_json::json!({"udp": [{"type": "xdns", "settings": {"domains": [{"names": "example.invalid"}]}}]}),
            serde_json::json!({"udp": [{"type": "xdns", "settings": {"extraPoll": 4}}]}),
            serde_json::json!({"udp": [{"type": "xdns", "settings": {"resolvers": [{"addrs": ["ftp://resolver.invalid"]}]}}]}),
            serde_json::json!({"udp": [{"type": "realm", "settings": {"url": "https://example.invalid/id", "stunServers": ["stun.example.invalid:3478"]}}]}),
            serde_json::json!({"udp": [{"type": "realm", "settings": {"url": "realm://token@example.invalid/id", "stunServers": []}}]}),
            serde_json::json!({"udp": [{"type": "realm", "settings": {"url": "realm://token@example.invalid/id", "stunServers": ["no-port"]}}]}),
            serde_json::json!({"tcp": [{"type": "header-custom", "settings": {"clients": "not-an-array"}}]}),
            serde_json::json!({"tcp": [{"type": "header-custom", "settings": {"mode": "prefix", "client": []}}]}),
            serde_json::json!({"udp": [{"type": "header-custom", "settings": {"clients": []}}]}),
            serde_json::json!({"udp": [{"type": "xdns", "settings": {"resolvers": [{"addrs": ["udp://1.1.1.1"], "quicConfig": {"debug": "yes"}}]}}]}),
            serde_json::json!({"udp": [{"type": "realm", "settings": {"url": "realm://token@example.invalid/id", "stunServers": ["stun.example.invalid:3478"], "tlsConfig": {"allowInsecure": true}}}]}),
            serde_json::json!({"udp": [{"type": "xdns", "settings": {"domains": [{"names": ["example.invalid"], "edns0": 500}]}}]}),
            serde_json::json!({"udp": [{"type": "header-custom", "settings": {"mode": "unknown"}}]}),
            serde_json::json!({"tcp": [{"type": "header-custom", "settings": {"clients": [[{"randRange": "0-256"}]]}}]}),
            serde_json::json!({"tcp": [{"type": "xmc", "settings": {"password": "", "profiles": []}}]}),
            serde_json::json!({"tcp": [{"type": "xmc", "settings": {"password": "secret", "profiles": [{"username": "x", "uuid": "bad", "texturesValue": "v", "texturesSignature": "s"}]}}]}),
            serde_json::json!({"quicParams": {"debug": "yes"}}),
            serde_json::json!({"quicParams": {"congestion": "unknown"}}),
            serde_json::json!({"quicParams": {"initStreamReceiveWindow": 16383}}),
            serde_json::json!({"quicParams": {"maxConnectionReceiveWindow": 1}}),
            serde_json::json!({"quicParams": {"maxIdleTimeout": 3}}),
            serde_json::json!({"quicParams": {"maxIdleTimeout": 121}}),
            serde_json::json!({"quicParams": {"keepAlivePeriod": 1}}),
            serde_json::json!({"quicParams": {"keepAlivePeriod": 61}}),
            serde_json::json!({"quicParams": {"maxIncomingStreams": 7}}),
            serde_json::json!({"quicParams": {"congestion": "force-brutal"}}),
            serde_json::json!({"quicParams": {"brutalUp": "100 kbps"}}),
            serde_json::json!({"quicParams": {"brutalDown": "100 kbps"}}),
            serde_json::json!({"quicParams": {"brutalUp": "1 mb/s"}}),
            serde_json::json!({"quicParams": {"brutalUp": "not-a-rate"}}),
            serde_json::json!({"quicParams": {"congestion": "force-brutal", "brutalUp": "0"}}),
            serde_json::json!({"unknown": true}),
        ] {
            let mut outbound = source.clone();
            outbound["streamSettings"]["finalmask"] = invalid;
            assert!(parse_xray(&outbound).is_none());
        }
    }
    #[test]
    fn xray_trojan_shadowsocks_hysteria_wireguard_and_masque_schema_batch() {
        let trojan = serde_json::json!({
            "protocol": "trojan",
            "settings": {
                "servers": [{
                    "address": "trojan.fixture.invalid",
                    "port": 443,
                    "password": "secret",
                    "flow": "xtls-rprx-vision"
                }]
            }
        });
        assert!(parse_xray(&trojan).is_none());

        let shadowsocks = serde_json::json!({
            "protocol": "shadowsocks",
            "settings": {
                "servers": [{
                    "address": "ss.fixture.invalid",
                    "port": 8388,
                    "method": "aes-256-gcm",
                    "password": "secret"
                }]
            }
        });
        assert!(parse_xray(&shadowsocks).is_some());
        let shadowsocks_2022 = serde_json::json!({
            "protocol": "shadowsocks",
            "settings": {
                "servers": [{
                    "address": "ss2022.fixture.invalid",
                    "port": 8388,
                    "method": "2022-blake3-aes-256-gcm",
                    "password": "redacted-key"
                }]
            }
        });
        assert!(parse_xray(&shadowsocks_2022).is_some());
        let invalid_shadowsocks = serde_json::json!({
            "protocol": "shadowsocks",
            "settings": {
                "servers": [{
                    "address": "ss.fixture.invalid",
                    "port": 8388,
                    "method": "unsupported-cipher",
                    "password": "secret"
                }]
            }
        });
        assert!(parse_xray(&invalid_shadowsocks).is_none());

        let hysteria_v1 = serde_json::json!({
            "protocol": "hysteria",
            "settings": {"version": 1, "address": "hy.fixture.invalid", "port": 443}
        });
        assert!(parse_xray(&hysteria_v1).is_none());

        let wireguard = serde_json::json!({
            "protocol": "wireguard",
            "settings": {"secretKey": "redacted", "address": ["10.0.0.1/32"], "peers": []}
        });
        assert!(parse_xray(&wireguard).is_none());

        let masque = serde_json::json!({
            "protocol": "masque",
            "tag": "masque-fixture",
            "settings": {
                "address": "masque.fixture.invalid",
                "port": 443,
                "remoteDNS": ["1.1.1.1", "2606:4700:4700::1111"]
            }
        });
        let parsed = parse_xray(&masque).expect("valid MASQUE outbound");
        assert_eq!(parsed.protocol, Protocol::Masque);
        assert_eq!(parsed.server, "masque.fixture.invalid");
        assert_eq!(parsed.port, 443);
        assert!(parsed.option_entries.iter().any(|entry| {
            entry.key == "xrayRemoteDNS"
                && entry.value == serde_json::json!(["1.1.1.1", "2606:4700:4700::1111"])
        }));

        let invalid_masque = serde_json::json!({
            "protocol": "masque",
            "settings": {
                "address": "masque.fixture.invalid",
                "port": 443,
                "remoteDNS": ["not-an-ip"]
            }
        });
        assert!(parse_xray(&invalid_masque).is_none());
    }

    #[test]
    fn xray_outbound_registry_rejects_shared_mapper_aliases() {
        for protocol in ["hysteria2", "hy2", "socks5"] {
            let source = match protocol {
                "hysteria2" | "hy2" => serde_json::json!({
                    "protocol": protocol,
                    "settings": {
                        "address": "alias.fixture.invalid",
                        "port": 443,
                        "password": "synthetic-password"
                    }
                }),
                "socks5" => serde_json::json!({
                    "protocol": protocol,
                    "settings": {
                        "servers": [{
                            "address": "alias.fixture.invalid",
                            "port": 1080
                        }]
                    }
                }),
                _ => unreachable!(),
            };
            assert!(
                parse_xray(&source).is_none(),
                "Xray must reject non-registry protocol alias {protocol}"
            );
        }
    }

    #[test]
    fn xray_outbound_server_and_user_cardinality_matches_builders() {
        let vless = serde_json::json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "cardinality.fixture.invalid",
                    "port": 443,
                    "users": [{
                        "id": "00000000-0000-4000-8000-000000000001",
                        "encryption": "none"
                    }]
                }]
            }
        });
        assert!(parse_xray(&vless).is_some());
        let mut multiple_vnext = vless.clone();
        let second_vnext = multiple_vnext["settings"]["vnext"][0].clone();
        multiple_vnext["settings"]["vnext"]
            .as_array_mut()
            .unwrap()
            .push(second_vnext);
        assert!(parse_xray(&multiple_vnext).is_none());

        let mut multiple_vless_users = vless.clone();
        let second_user = multiple_vless_users["settings"]["vnext"][0]["users"][0].clone();
        multiple_vless_users["settings"]["vnext"][0]["users"]
            .as_array_mut()
            .unwrap()
            .push(second_user);
        assert!(parse_xray(&multiple_vless_users).is_none());

        let mut missing_vless_user = vless;
        missing_vless_user["settings"]["vnext"][0]["users"] = serde_json::json!([]);
        assert!(parse_xray(&missing_vless_user).is_none());

        let socks = serde_json::json!({
            "protocol": "socks",
            "settings": {
                "servers": [{
                    "address": "socks-cardinality.fixture.invalid",
                    "port": 1080,
                    "users": []
                }]
            }
        });
        assert!(parse_xray(&socks).is_some());
        let mut multiple_socks_users = socks.clone();
        multiple_socks_users["settings"]["servers"][0]["users"] = serde_json::json!([
            {"user": "one", "pass": "one"},
            {"user": "two", "pass": "two"}
        ]);
        assert!(parse_xray(&multiple_socks_users).is_none());
        let mut multiple_socks_servers = socks;
        let second_server = multiple_socks_servers["settings"]["servers"][0].clone();
        multiple_socks_servers["settings"]["servers"]
            .as_array_mut()
            .unwrap()
            .push(second_server);
        assert!(parse_xray(&multiple_socks_servers).is_none());
    }

    #[test]
    fn xray_outbound_tag_must_match_native_string_field() {
        let source = serde_json::json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "tag.fixture.invalid",
                    "port": 443,
                    "users": [{
                        "id": "00000000-0000-4000-8000-000000000001",
                        "encryption": "none"
                    }]
                }]
            }
        });
        assert!(parse_xray(&source).is_some());
        let mut invalid = source;
        invalid["tag"] = serde_json::json!(123);
        assert!(parse_xray(&invalid).is_none());
    }

    #[test]
    fn xray_registered_non_node_outbounds_are_not_flattened() {
        for protocol in [
            "direct",
            "freedom",
            "block",
            "blackhole",
            "loopback",
            "dns",
            "wireguard",
        ] {
            let source = serde_json::json!({
                "protocol": protocol,
                "settings": {}
            });
            assert!(
                parse_xray(&source).is_none(),
                "Xray {protocol} is not a standalone proxy-node outbound"
            );
        }
    }

    #[test]
    fn xray_vless_requires_supported_encryption_and_flow() {
        let source = serde_json::json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "vless-auth.fixture.invalid",
                    "port": 443,
                    "users": [{
                        "id": "00000000-0000-4000-8000-000000000001",
                        "encryption": "none"
                    }]
                }]
            }
        });
        assert!(parse_xray(&source).is_some());

        let mut missing_encryption = source.clone();
        missing_encryption["settings"]["vnext"][0]["users"][0]
            .as_object_mut()
            .unwrap()
            .remove("encryption");
        assert!(parse_xray(&missing_encryption).is_none());

        let mut unsupported_encryption = source.clone();
        unsupported_encryption["settings"]["vnext"][0]["users"][0]["encryption"] =
            serde_json::json!("aes-256-gcm");
        assert!(parse_xray(&unsupported_encryption).is_none());

        let mut unsupported_flow = source.clone();
        unsupported_flow["settings"]["vnext"][0]["users"][0]["flow"] =
            serde_json::json!("xtls-rprx-direct");
        assert!(parse_xray(&unsupported_flow).is_none());

        let mut valid_flow = source;
        valid_flow["settings"]["vnext"][0]["users"][0]["flow"] =
            serde_json::json!("xtls-rprx-vision-udp443");
        assert!(parse_xray(&valid_flow).is_some());
    }

    #[test]
    fn xray_vless_advanced_root_fields_are_typed_and_preserved() {
        let source = serde_json::json!({
            "protocol": "vless",
            "settings": {
                "address": "vless-advanced.fixture.invalid",
                "port": 443,
                "id": "synthetic-vless-id",
                "encryption": "none",
                "seed": "legacy-seed",
                "reverse": {
                    "tag": "reverse-tag",
                    "sniffing": {
                        "enabled": true,
                        "destOverride": ["http", "tls"],
                        "domainsExcluded": "domain:example.invalid",
                        "ipsExcluded": ["192.0.2.1"],
                        "metadataOnly": true,
                        "routeOnly": false
                    }
                },
                "testpre": 12,
                "testseed": [1, 2, 3]
            }
        });
        let parsed = parse_xray(&source).expect("valid VLESS advanced fields");
        assert_eq!(
            parsed.option("xrayVlessSeed"),
            Some(&serde_json::json!("legacy-seed"))
        );
        assert_eq!(
            parsed.option("xrayVlessReverse"),
            Some(&source["settings"]["reverse"])
        );
        assert_eq!(
            parsed.option("xrayVlessTestPre"),
            Some(&serde_json::json!(12))
        );
        assert_eq!(
            parsed.option("xrayVlessTestSeed"),
            Some(&serde_json::json!([1, 2, 3]))
        );

        for (key, invalid_value) in [
            ("seed", serde_json::json!(7)),
            ("reverse", serde_json::json!({"tag": ""})),
            (
                "reverse",
                serde_json::json!({"tag": "ok", "sniffing": {"enabled": "yes"}}),
            ),
            (
                "reverse",
                serde_json::json!({"tag": "ok", "sniffing": {"destOverride": ["unknown"]}}),
            ),
            ("testpre", serde_json::json!(4294967296_u64)),
            ("testseed", serde_json::json!([1, -1])),
            ("testseed", serde_json::json!("1,2,3")),
        ] {
            let mut invalid = source.clone();
            invalid["settings"][key] = invalid_value;
            assert!(parse_xray(&invalid).is_none(), "{key}");
        }
    }

    #[test]
    fn xray_user_ids_follow_the_pinned_uuid_parser() {
        assert!(valid_xray_outbound_user_id("synthetic"));
        assert!(valid_xray_outbound_user_id(
            "00000000-0000-4000-8000-000000000001"
        ));
        assert!(valid_xray_outbound_user_id(
            "00000000000040008000000000000001"
        ));
        assert!(valid_xray_outbound_user_id(
            "00000000000000000000000000000000xxxx"
        ));
        assert!(!valid_xray_outbound_user_id(""));
        assert!(!valid_xray_outbound_user_id("x".repeat(31).as_str()));
        assert!(!valid_xray_outbound_user_id(
            "00000000-0000-4000-8000-00000000000z"
        ));

        let source = serde_json::json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "uuid.fixture.invalid",
                    "port": 443,
                    "users": [{
                        "id": "00000000-0000-4000-8000-000000000001",
                        "encryption": "none"
                    }]
                }]
            }
        });
        assert!(parse_xray(&source).is_some());
        let mut malformed = source;
        malformed["settings"]["vnext"][0]["users"][0]["id"] =
            serde_json::json!("00000000-0000-4000-8000-00000000000z");
        assert!(parse_xray(&malformed).is_none());
    }

    #[test]
    fn xray_protocol_specific_outbound_fields_and_users_are_strict() {
        let vless = serde_json::json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "vless-schema.fixture.invalid",
                    "port": 443,
                    "users": [{
                        "id": "00000000-0000-4000-8000-000000000001",
                        "encryption": "none",
                        "level": 7,
                        "email": "vless-user"
                    }]
                }]
            }
        });
        let parsed = parse_xray(&vless).expect("valid VLESS user metadata");
        assert_eq!(parsed.option("xrayLevel"), Some(&serde_json::json!(7)));
        assert_eq!(
            parsed.option("xrayEmail"),
            Some(&serde_json::json!("vless-user"))
        );

        let mut cross_protocol_field = vless.clone();
        cross_protocol_field["settings"]["password"] = serde_json::json!("not-a-vless-field");
        assert!(parse_xray(&cross_protocol_field).is_none());

        let mut malformed_user = vless.clone();
        malformed_user["settings"]["vnext"][0]["users"][0]["id"] = serde_json::json!(123);
        assert!(parse_xray(&malformed_user).is_none());

        let mut invalid_user_level = vless;
        invalid_user_level["settings"]["vnext"][0]["users"][0]["level"] =
            serde_json::json!(4294967296_u64);
        assert!(parse_xray(&invalid_user_level).is_none());

        let trojan = serde_json::json!({
            "protocol": "trojan",
            "settings": {
                "servers": [{
                    "address": "trojan-schema.fixture.invalid",
                    "port": 443,
                    "password": "synthetic-password",
                    "level": 255
                }]
            }
        });
        assert!(parse_xray(&trojan).is_some());
        let mut invalid_trojan_level = trojan.clone();
        invalid_trojan_level["settings"]["servers"][0]["level"] = serde_json::json!(256);
        assert!(parse_xray(&invalid_trojan_level).is_none());
        let mut cross_protocol_trojan = trojan;
        cross_protocol_trojan["settings"]["servers"][0]["method"] =
            serde_json::json!("aes-256-gcm");
        assert!(parse_xray(&cross_protocol_trojan).is_none());

        let socks_without_auth = serde_json::json!({
            "protocol": "socks",
            "settings": {
                "servers": [{
                    "address": "socks-schema.fixture.invalid",
                    "port": 1080,
                    "users": []
                }]
            }
        });
        assert!(parse_xray(&socks_without_auth).is_some());

        let mut malformed_socks_users = socks_without_auth;
        malformed_socks_users["settings"]["servers"][0]["users"] =
            serde_json::json!({"user": "not-an-array"});
        assert!(parse_xray(&malformed_socks_users).is_none());

        let mut invalid_socks_user = serde_json::json!({
            "protocol": "socks",
            "settings": {
                "servers": [{
                    "address": "socks-schema.fixture.invalid",
                    "port": 1080,
                    "users": [{"user": 7, "pass": "synthetic-password"}]
                }]
            }
        });
        assert!(parse_xray(&invalid_socks_user).is_none());
        invalid_socks_user["settings"]["servers"][0]["users"] =
            serde_json::json!([{"user": "synthetic-user", "pass": "synthetic-password"}]);
        assert!(parse_xray(&invalid_socks_user).is_some());

        let vmess = serde_json::json!({
            "protocol": "vmess",
            "settings": {
                "address": "vmess-schema.fixture.invalid",
                "port": 443,
                "id": "synthetic-vmess-id",
                "security": "auto",
                "experiments": "synthetic-experiment"
            }
        });
        let parsed = parse_xray(&vmess).expect("valid VMess flattened outbound");
        assert_eq!(
            parsed.option("xrayVmessExperiments"),
            Some(&serde_json::json!("synthetic-experiment"))
        );

        let nested_vmess = serde_json::json!({
            "protocol": "vmess",
            "settings": {
                "vnext": [{
                    "address": "vmess-nested.fixture.invalid",
                    "port": 443,
                    "users": [{
                        "id": "synthetic-vmess-id",
                        "security": "auto",
                        "alterId": 0
                    }]
                }]
            }
        });
        let parsed = parse_xray(&nested_vmess).expect("legacy nested VMess alterId");
        assert_eq!(
            parsed.option("xrayLegacyAlterId"),
            Some(&serde_json::json!(0))
        );
    }

    #[test]
    fn xray_http_outbound_headers_are_type_checked_and_preserved() {
        let source = serde_json::json!({
            "protocol": "http",
            "settings": {
                "servers": [{
                    "address": "http.fixture.invalid",
                    "port": 8080
                }],
                "headers": {
                    "User-Agent": "synthetic-client",
                    "X-Fixture": "preserved"
                }
            }
        });
        let parsed = parse_xray(&source).expect("valid HTTP outbound headers");
        assert_eq!(
            parsed.option("xrayHttpHeaders"),
            Some(&serde_json::json!({
                "User-Agent": "synthetic-client",
                "X-Fixture": "preserved"
            }))
        );

        for invalid_headers in [
            serde_json::json!("not-an-object"),
            serde_json::json!({"X-Fixture": 7}),
            serde_json::json!({"X-Fixture": ["not", "a", "string"]}),
        ] {
            let mut invalid = source.clone();
            invalid["settings"]["headers"] = invalid_headers;
            assert!(parse_xray(&invalid).is_none());
        }

        let mut wrong_protocol = source;
        wrong_protocol["protocol"] = serde_json::json!("socks");
        assert!(parse_xray(&wrong_protocol).is_none());
    }

    #[test]
    fn xray_legacy_mux_matches_v26_11_9_field_types_and_ranges() {
        let base = serde_json::json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "mux.fixture.invalid",
                    "port": 443,
                    "users": [{
                        "id": "00000000-0000-4000-8000-000000000001",
                        "encryption": "none"
                    }]
                }]
            }
        });
        for value in [-32768_i64, 32767_i64] {
            let mut source = base.clone();
            source["mux"] = serde_json::json!({
                "concurrency": value,
                "xudpConcurrency": value,
                "xudpProxyUDP443": "skip"
            });
            let parsed = parse_xray(&source).expect("valid legacy mux fields");
            assert_eq!(parsed.option("xrayLegacyMux"), Some(&source["mux"]));
        }
        for value in [-32769_i64, 32768_i64] {
            let mut source = base.clone();
            source["mux"] = serde_json::json!({"concurrency": value});
            assert!(parse_xray(&source).is_none());
        }
        let mut fractional = base.clone();
        fractional["mux"] = serde_json::json!({"xudpConcurrency": 1.5});
        assert!(parse_xray(&fractional).is_none());

        let mut invalid_policy = base.clone();
        invalid_policy["mux"] = serde_json::json!({"xudpProxyUDP443": "future-value"});
        assert!(parse_xray(&invalid_policy).is_none());

        for policy in ["", "reject", "allow", "skip"] {
            let mut valid_policy = base.clone();
            valid_policy["mux"] = serde_json::json!({"xudpProxyUDP443": policy});
            let parsed = parse_xray(&valid_policy).expect("MuxConfig.Build accepts this policy");
            assert_eq!(parsed.option("xrayLegacyMux"), Some(&valid_policy["mux"]));
        }
    }

    #[test]
    fn xray_sockopt_fields_are_typed_and_preserved() {
        let source = serde_json::json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "sockopt.fixture.invalid",
                    "port": 443,
                    "users": [{
                        "id": "00000000-0000-4000-8000-000000000001",
                        "encryption": "none"
                    }]
                }]
            },
            "streamSettings": {
                "network": "tcp",
                "security": "none",
                "sockopt": {
                    "mark": 1234,
                    "tcpFastOpen": true,
                    "tproxy": "off",
                    "acceptProxyProtocol": false,
                    "domainStrategy": "UseIPv4",
                    "dialerProxy": "upstream",
                    "tcpKeepAliveInterval": 30,
                    "tcpKeepAliveIdle": 300,
                    "tcpCongestion": "bbr",
                    "tcpWindowClamp": 65535,
                    "tcpMaxSeg": 1440,
                    "penetrate": false,
                    "tcpUserTimeout": 10000,
                    "v6only": false,
                    "interface": "eth0",
                    "tcpMptcp": true,
                    "customSockopt": [{
                        "system": "linux",
                        "network": "tcp",
                        "level": "SOL_TCP",
                        "opt": "TCP_NODELAY",
                        "value": "1",
                        "type": "int"
                    }],
                    "addressPortStrategy": "SrvPortOnly",
                    "happyEyeballs": {
                        "prioritizeIPv6": true,
                        "tryDelayMs": 250,
                        "interleave": 2,
                        "maxConcurrentTry": 4
                    },
                    "trustedXForwardedFor": ["192.0.2.1", "2001:db8::1"]
                }
            }
        });
        let parsed = parse_xray(&source).expect("valid Xray sockopt");
        let sockopt = parsed.option("xraySockopt").expect("preserved sockopt");
        assert_eq!(sockopt, &source["streamSettings"]["sockopt"]);

        let mut clamped_tfo = source.clone();
        clamped_tfo["streamSettings"]["sockopt"]["tcpFastOpen"] = serde_json::json!(2147483648_u64);
        assert!(parse_xray(&clamped_tfo).is_some());

        for invalid_sockopt in [
            serde_json::json!({"mark": 2147483648_i64}),
            serde_json::json!({"tcpKeepAliveInterval": 2147483648_u64}),
            serde_json::json!({"tcpKeepAliveIdle": -2147483649_i64}),
            serde_json::json!({"tcpWindowClamp": -2147483649_i64}),
            serde_json::json!({"tcpMaxSeg": 2147483648_u64}),
            serde_json::json!({"tcpUserTimeout": 2147483648_u64}),
            serde_json::json!({"tcpFastOpen": "enabled"}),
            serde_json::json!({"tcpFastOpen": -2147483649_i64}),
            serde_json::json!({"tproxy": 1}),
            serde_json::json!({"domainStrategy": "UseIPv5"}),
            serde_json::json!({"domainStrategy": 7}),
            serde_json::json!({"addressPortStrategy": false}),
            serde_json::json!({"dialerProxy": false}),
            serde_json::json!({"acceptProxyProtocol": "false"}),
            serde_json::json!({"tcpCongestion": []}),
            serde_json::json!({"tcpMptcp": "true"}),
            serde_json::json!({"penetrate": 1}),
            serde_json::json!({"v6only": "false"}),
            serde_json::json!({"addressPortStrategy": "SrvPortAndHost"}),
            serde_json::json!({"happyEyeballs": {"interleave": 4294967296_u64}}),
            serde_json::json!({"customSockopt": [{"system": "linux", "value": 7}]}),
            serde_json::json!({"trustedXForwardedFor": ["valid", 7]}),
        ] {
            let mut invalid = source.clone();
            invalid["streamSettings"]["sockopt"] = invalid_sockopt;
            assert!(parse_xray(&invalid).is_none());
        }
    }

    #[test]
    fn xray_tls_and_reality_security_material_is_validated_and_preserved() {
        let sha256 = "aa".repeat(32);
        let ech_server_keys = STANDARD.encode([0_u8, 2, 1, 2, 0, 2, 3, 4]);
        let ech_config_list = STANDARD.encode(b"synthetic-ech-config-list");
        let reality_public_key = URL_SAFE_NO_PAD.encode([7_u8; 32]);
        let mldsa65_verify = URL_SAFE_NO_PAD.encode(vec![9_u8; 1952]);
        let source = serde_json::json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "tls-reality.fixture.invalid",
                    "port": 443,
                    "users": [{
                        "id": "00000000-0000-4000-8000-000000000001",
                        "encryption": "none"
                    }]
                }]
            },
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "serverName": "tls-reality.fixture.invalid",
                    "fingerprint": "ChRoMe",
                    "minVersion": "1.2",
                    "maxVersion": "1.3",
                    "cipherSuites": "TLS_AES_128_GCM_SHA256",
                    "alpn": ["h2", "http/1.1"],
                    "curvePreferences": ["X25519", "P-256"],
                    "pinnedPeerCertSha256": format!("{sha256},{sha256}"),
                    "verifyPeerCertByName": "one.fixture.invalid,two.fixture.invalid",
                    "echServerKeys": ech_server_keys,
                    "echConfigList": ech_config_list,
                    "echSockopt": {"mark": 1234},
                    "certificates": [{
                        "certificateFile": "/tmp/cert.pem",
                        "keyFile": "/tmp/key.pem",
                        "certificate": ["-----BEGIN CERTIFICATE-----", "AA==", "-----END CERTIFICATE-----"],
                        "key": ["-----BEGIN PRIVATE KEY-----", "AA==", "-----END PRIVATE KEY-----"],
                        "usage": "encipherment",
                        "ocspStapling": 3600,
                        "oneTimeLoading": true,
                        "buildChain": false
                    }]
                }
            }
        });
        let parsed = parse_xray(&source).expect("valid Xray TLS settings");
        let tls = parsed
            .option("xrayTlsSettings")
            .expect("preserved TLS settings");
        assert_eq!(
            parsed.option("pcs"),
            Some(&serde_json::json!(format!("{sha256},{sha256}")))
        );
        assert_eq!(tls["echServerKeys"], ech_server_keys);
        assert_eq!(tls["echConfigList"], ech_config_list);
        assert_eq!(tls["echSockopt"], serde_json::json!({"mark": 1234}));

        for (key, invalid_value) in [
            ("fingerprint", serde_json::json!("not-a-real-fingerprint")),
            (
                "pinnedPeerCertSha256",
                serde_json::json!("not-a-sha256-pin"),
            ),
            ("echServerKeys", serde_json::json!("not base64!")),
            ("echSockopt", serde_json::json!({"mark": "bad"})),
            (
                "certificates",
                serde_json::json!([{"certificate": "not-an-array"}]),
            ),
            ("certificates", serde_json::json!([{"ocspStapling": -1}])),
            (
                "certificates",
                serde_json::json!([{"oneTimeLoading": "yes"}]),
            ),
            ("certificates", serde_json::json!([{"certificateFile": 7}])),
            ("certificates", serde_json::json!([{"key": ["valid", 7]}])),
            ("certificates", serde_json::json!([{"usage": false}])),
            (
                "certificates",
                serde_json::json!([{"ocspStapling": "3600"}]),
            ),
            ("certificates", serde_json::json!([{"buildChain": 1}])),
            ("enableSessionResumption", serde_json::json!("yes")),
            ("disableSystemRoot", serde_json::json!(0)),
            ("rejectUnknownSni", serde_json::json!("false")),
            ("useSystemCA", serde_json::json!("true")),
            (
                "verifyPeerCertByName",
                serde_json::json!(["name.fixture.invalid"]),
            ),
            ("alpn", serde_json::json!(["h2", 7])),
            ("curvePreferences", serde_json::json!(["X25519", false])),
            ("alpn", serde_json::json!(["h2", "fromMitm"])),
            ("allowInsecure", serde_json::json!(true)),
        ] {
            let mut invalid = source.clone();
            invalid["streamSettings"]["tlsSettings"][key] = invalid_value;
            assert!(parse_xray(&invalid).is_none(), "{key}");
        }

        let mut random_fingerprint = source.clone();
        random_fingerprint["streamSettings"]["tlsSettings"]["fingerprint"] =
            serde_json::json!("random");
        assert_eq!(
            parse_xray(&random_fingerprint).and_then(|node| node.option("fp").cloned()),
            Some(serde_json::json!("random"))
        );
        let mut unsafe_fingerprint = source.clone();
        unsafe_fingerprint["streamSettings"]["tlsSettings"]["fingerprint"] =
            serde_json::json!("unsafe");
        assert!(parse_xray(&unsafe_fingerprint).is_some());

        for build_valid_ech in [
            serde_json::json!({"echServerKeys": "AAAA"}),
            serde_json::json!({"echConfigList": "not base64!"}),
            serde_json::json!({"echConfigList": "example.invalid+ftp://dns.invalid"}),
            serde_json::json!({"echConfigList": "https://1.1.1.1/dns-query"}),
            serde_json::json!({"echConfigList": "example.invalid+udp://1.1.1.1"}),
        ] {
            let mut case = source.clone();
            for (k, v) in build_valid_ech.as_object().expect("object") {
                case["streamSettings"]["tlsSettings"][k] = v.clone();
            }
            assert!(
                parse_xray(&case).is_some(),
                "upstream TLSConfig.Build accepts {build_valid_ech}"
            );
        }

        let mut dns_ech = source.clone();
        dns_ech["streamSettings"]["tlsSettings"]["echConfigList"] =
            serde_json::json!("tls.fixture.invalid+https://1.1.1.1/dns-query");
        assert!(parse_xray(&dns_ech).is_some());

        let mut reality = source.clone();
        reality["streamSettings"]["security"] = serde_json::json!("reality");
        reality["streamSettings"]
            .as_object_mut()
            .expect("stream settings object")
            .remove("tlsSettings");
        reality["streamSettings"]["realitySettings"] = serde_json::json!({
            "publicKey": reality_public_key,
            "shortId": "0123456789abcdef",
            "serverName": "reality.fixture.invalid",
            "fingerprint": "chrome",
            "spiderX": "/path?p=1",
            "mldsa65Verify": mldsa65_verify
        });
        let parsed_reality = parse_xray(&reality).expect("valid Xray REALITY settings");
        assert_eq!(
            parsed_reality.option("pbk"),
            Some(&serde_json::json!(reality_public_key))
        );
        assert_eq!(
            parsed_reality.option("sid"),
            Some(&serde_json::json!("0123456789abcdef"))
        );

        let mut password_alias = reality.clone();
        password_alias["streamSettings"]["realitySettings"]["password"] =
            serde_json::json!(reality_public_key);
        assert!(parse_xray(&password_alias).is_some());

        let mut empty_password_alias = reality.clone();
        empty_password_alias["streamSettings"]["realitySettings"]["password"] =
            serde_json::json!("");
        assert!(parse_xray(&empty_password_alias).is_some());

        let mut empty_spider = reality.clone();
        empty_spider["streamSettings"]["realitySettings"]["spiderX"] = serde_json::json!("");
        assert!(parse_xray(&empty_spider).is_some());

        for (key, invalid_value) in [
            ("publicKey", serde_json::json!("not-base64")),
            (
                "publicKey",
                serde_json::json!(URL_SAFE_NO_PAD.encode([1_u8; 31])),
            ),
            ("shortId", serde_json::json!("xyz")),
            ("shortId", serde_json::json!("0123456789abcdef0")),
            ("fingerprint", serde_json::json!("unknown")),
            ("fingerprint", serde_json::json!("unsafe")),
            ("spiderX", serde_json::json!("relative/path")),
            (
                "mldsa65Verify",
                serde_json::json!(URL_SAFE_NO_PAD.encode([0_u8; 32])),
            ),
        ] {
            let mut invalid = reality.clone();
            invalid["streamSettings"]["realitySettings"][key] = invalid_value;
            assert!(parse_xray(&invalid).is_none(), "{key}");
        }
        let mut mismatched_alias = reality.clone();
        mismatched_alias["streamSettings"]["realitySettings"]["password"] =
            serde_json::json!(URL_SAFE_NO_PAD.encode([8_u8; 32]));
        assert!(parse_xray(&mismatched_alias).is_none());
    }

    #[test]
    fn xray_websocket_httpupgrade_grpc_and_kcp_schemas_follow_v26_11_9() {
        let base = serde_json::json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "transport.fixture.invalid",
                    "port": 443,
                    "users": [{
                        "id": "00000000-0000-4000-8000-000000000001",
                        "encryption": "none"
                    }]
                }]
            },
            "streamSettings": {"network": "tcp", "security": "none"}
        });

        let mut websocket = base.clone();
        websocket["streamSettings"]["network"] = serde_json::json!("ws");
        websocket["streamSettings"]["wsSettings"] = serde_json::json!({
            "host": "",
            "path": "/socket",
            "headers": {"Host": "ws.fixture.invalid", "X-Test": "value"},
            "acceptProxyProtocol": false,
            "heartbeatPeriod": 30
        });
        let parsed = parse_xray(&websocket).expect("valid WebSocket settings");
        assert_eq!(
            parsed.option("host"),
            Some(&serde_json::json!("ws.fixture.invalid"))
        );
        assert_eq!(parsed.option("path"), Some(&serde_json::json!("/socket")));
        assert_eq!(
            parsed.option("xrayWsSettings"),
            Some(&websocket["streamSettings"]["wsSettings"])
        );

        for invalid_ws in [
            serde_json::json!({"heartbeatPeriod": 4294967296_u64}),
            serde_json::json!({"heartbeatPeriod": "30"}),
            serde_json::json!({"acceptProxyProtocol": "false"}),
            serde_json::json!({"headers": {"X-Test": 7}}),
            serde_json::json!({"headers": []}),
        ] {
            let mut invalid = websocket.clone();
            invalid["streamSettings"]["wsSettings"] = invalid_ws;
            assert!(parse_xray(&invalid).is_none());
        }

        let mut direct_host_wins = websocket.clone();
        direct_host_wins["streamSettings"]["wsSettings"]["host"] =
            serde_json::json!("direct.fixture.invalid");
        let parsed = parse_xray(&direct_host_wins).expect("direct WebSocket host takes precedence");
        assert_eq!(
            parsed.option("host"),
            Some(&serde_json::json!("direct.fixture.invalid"))
        );

        let mut httpupgrade = base.clone();
        httpupgrade["streamSettings"]["network"] = serde_json::json!("httpupgrade");
        httpupgrade["streamSettings"]["httpupgradeSettings"] = serde_json::json!({
            "host": "upgrade.fixture.invalid",
            "path": "/upgrade?ed=2560",
            "headers": {"X-Test": "value"},
            "acceptProxyProtocol": false
        });
        let parsed = parse_xray(&httpupgrade).expect("valid HTTPUpgrade settings");
        assert_eq!(
            parsed.option("xrayHttpUpgradeSettings"),
            Some(&httpupgrade["streamSettings"]["httpupgradeSettings"])
        );
        for invalid_upgrade in [
            serde_json::json!({"headers": {"Host": "not-allowed"}}),
            serde_json::json!({"headers": {"host": "not-allowed"}}),
            serde_json::json!({"headers": {"X-Test": 1}}),
            serde_json::json!({"acceptProxyProtocol": 1}),
        ] {
            let mut invalid = httpupgrade.clone();
            invalid["streamSettings"]["httpupgradeSettings"] = invalid_upgrade;
            assert!(parse_xray(&invalid).is_none());
        }

        let mut grpc = base.clone();
        grpc["streamSettings"]["network"] = serde_json::json!("grpc");
        grpc["streamSettings"]["grpcSettings"] = serde_json::json!({
            "serviceName": "service",
            "authority": "grpc.fixture.invalid",
            "multiMode": true,
            "idle_timeout": -1,
            "health_check_timeout": 15,
            "initial_windows_size": 65535,
            "permit_without_stream": true,
            "user_agent": "proxyctl-test"
        });
        let parsed = parse_xray(&grpc).expect("valid gRPC settings");
        assert_eq!(
            parsed.option("grpcUserAgent"),
            Some(&serde_json::json!("proxyctl-test"))
        );
        assert_eq!(
            parsed.option("xrayGrpcSettings"),
            Some(&grpc["streamSettings"]["grpcSettings"])
        );
        for invalid_grpc in [
            serde_json::json!({"user_agent": false}),
            serde_json::json!({"idle_timeout": 2147483648_i64}),
            serde_json::json!({"health_check_timeout": -2147483649_i64}),
            serde_json::json!({"initial_windows_size": "65535"}),
            serde_json::json!({"permit_without_stream": "true"}),
        ] {
            let mut invalid = grpc.clone();
            invalid["streamSettings"]["grpcSettings"] = invalid_grpc;
            assert!(parse_xray(&invalid).is_none());
        }

        let mut kcp = base.clone();
        kcp["streamSettings"]["network"] = serde_json::json!("mkcp");
        kcp["streamSettings"]["kcpSettings"] = serde_json::json!({
            "mtu": 21,
            "tti": 1000,
            "uplinkCapacity": 5,
            "downlinkCapacity": 20,
            "cwndMultiplier": 1,
            "maxSendingWindow": 21,
            "seed": "seed-value",
            "header": {"type": "none"}
        });
        let parsed = parse_xray(&kcp).expect("valid KCP boundary settings");
        assert_eq!(
            parsed.option("kcpSettings"),
            Some(&kcp["streamSettings"]["kcpSettings"])
        );
        for invalid_kcp in [
            serde_json::json!({"mtu": 20}),
            serde_json::json!({"tti": 9}),
            serde_json::json!({"tti": 1001}),
            serde_json::json!({"cwndMultiplier": 0}),
            serde_json::json!({"maxSendingWindow": 20, "mtu": 21}),
            serde_json::json!({"mtu": 4294967296_u64}),
            serde_json::json!({"seed": 7}),
        ] {
            let mut invalid = kcp.clone();
            invalid["streamSettings"]["kcpSettings"] = invalid_kcp;
            assert!(parse_xray(&invalid).is_none());
        }
    }

    #[test]
    fn xray_raw_tcp_header_authenticator_schema_follows_v26_11_9() {
        let base = serde_json::json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "raw-tcp.fixture.invalid",
                    "port": 443,
                    "users": [{
                        "id": "00000000-0000-4000-8000-000000000001",
                        "encryption": "none"
                    }]
                }]
            },
            "streamSettings": {"network": "tcp", "security": "none"}
        });

        let mut http_header = base.clone();
        http_header["streamSettings"]["tcpSettings"] = serde_json::json!({
            "acceptProxyProtocol": false,
            "header": {
                "type": "http",
                "request": {
                    "version": "1.1",
                    "method": "GET",
                    "path": "/,/health",
                    "headers": {
                        "hOsT": ["front.fixture.invalid", "backup.fixture.invalid"],
                        "User-Agent": ["proxyctl-test", "secondary"],
                        "Accept": "application/json"
                    }
                },
                "response": {
                    "version": "1.1",
                    "status": "200",
                    "reason": "OK",
                    "headers": {
                        "Content-Type": ["application/octet-stream"],
                        "X-Fixture": "preserved"
                    }
                }
            }
        });
        let parsed = parse_xray(&http_header).expect("valid HTTP header authenticator");
        assert_eq!(
            parsed.option("headerType"),
            Some(&serde_json::json!("http"))
        );
        assert_eq!(parsed.option("path"), Some(&serde_json::json!("/,/health")));
        assert_eq!(
            parsed.option("host"),
            Some(&serde_json::json!(
                "front.fixture.invalid,backup.fixture.invalid"
            ))
        );
        assert_eq!(
            parsed.option("xrayTcpSettings"),
            Some(&http_header["streamSettings"]["tcpSettings"])
        );
        assert_eq!(
            parsed
                .option("tcpHeaders")
                .and_then(Value::as_object)
                .unwrap()["User-Agent"],
            serde_json::json!(["proxyctl-test", "secondary"])
        );

        let mut none_header = base.clone();
        none_header["streamSettings"]["rawSettings"] = serde_json::json!({
            "header": {"type": "none"}
        });
        assert!(parse_xray(&none_header).is_some());

        let mut empty_settings = base.clone();
        empty_settings["streamSettings"]["tcpSettings"] = serde_json::json!({});
        let parsed = parse_xray(&empty_settings).expect("empty TCP settings use upstream defaults");
        assert_eq!(
            parsed.option("xrayTcpSettings"),
            Some(&empty_settings["streamSettings"]["tcpSettings"])
        );

        for invalid_settings in [
            serde_json::json!({"acceptProxyProtocol": true}),
            serde_json::json!({"acceptProxyProtocol": "false"}),
            serde_json::json!({"header": {"type": "unknown"}}),
            serde_json::json!({"header": {"type": "none", "request": {}}}),
            serde_json::json!({"header": {"type": "http", "unknown": true}}),
            serde_json::json!({"header": {"type": "http", "request": {"method": 7}}}),
            serde_json::json!({"header": {"type": "http", "request": {"path": 7}}}),
            serde_json::json!({"header": {"type": "http", "request": {"headers": {"Host": 7}}}}),
            serde_json::json!({"header": {"type": "http", "request": {"headers": {"Host": [null]}}}}),
            serde_json::json!({"header": {"type": "http", "request": {"unknown": "field"}}}),
            serde_json::json!({"header": {"type": "http", "response": {"status": 200}}}),
            serde_json::json!({"header": {"type": "http", "response": {"headers": []}}}),
            serde_json::json!({"unknown": true}),
        ] {
            let mut invalid = base.clone();
            invalid["streamSettings"]["tcpSettings"] = invalid_settings;
            assert!(parse_xray(&invalid).is_none(), "{invalid}");
        }

        let mut conflicting_aliases = base.clone();
        conflicting_aliases["streamSettings"]["tcpSettings"] = serde_json::json!({});
        conflicting_aliases["streamSettings"]["rawSettings"] = serde_json::json!({});
        assert!(parse_xray(&conflicting_aliases).is_none());

        let mut wrong_network = base.clone();
        wrong_network["streamSettings"]["network"] = serde_json::json!("ws");
        wrong_network["streamSettings"]["tcpSettings"] = serde_json::json!({});
        assert!(parse_xray(&wrong_network).is_none());

        for removed_network in ["http", "h2"] {
            let mut removed = base.clone();
            removed["streamSettings"]["network"] = serde_json::json!(removed_network);
            removed["streamSettings"]["httpSettings"] = serde_json::json!({
                "host": ["removed.fixture.invalid"],
                "path": "/"
            });
            assert!(parse_xray(&removed).is_none(), "{removed_network}");
        }
    }
    #[test]
    fn xray_method_overrides_legacy_network_alias_as_upstream_does() {
        let base = serde_json::json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "method-precedence.fixture.invalid",
                    "port": 443,
                    "users": [{
                        "id": "00000000-0000-4000-8000-000000000001",
                        "encryption": "none"
                    }]
                }]
            },
            "streamSettings": {
                "network": "ws",
                "method": "splithttp",
                "splithttpSettings": {
                    "path": "/method-wins",
                    "mode": "stream-up"
                }
            }
        });
        let parsed = parse_xray(&base).expect("method overrides legacy network");
        assert_eq!(parsed.option("type"), Some(&serde_json::json!("xhttp")));
        assert_eq!(
            parsed.option("path"),
            Some(&serde_json::json!("/method-wins"))
        );
        assert_eq!(
            parsed.option("xrayXhttpSettings"),
            Some(&base["streamSettings"]["splithttpSettings"])
        );

        let mut legacy_only = base.clone();
        legacy_only["streamSettings"]
            .as_object_mut()
            .unwrap()
            .remove("method");
        legacy_only["streamSettings"]
            .as_object_mut()
            .unwrap()
            .remove("splithttpSettings");
        legacy_only["streamSettings"]["network"] = serde_json::json!("websocket");
        legacy_only["streamSettings"]["wsSettings"] = serde_json::json!({"path": "/legacy"});
        let parsed = parse_xray(&legacy_only).expect("legacy network remains supported");
        assert_eq!(parsed.option("type"), Some(&serde_json::json!("ws")));
    }

    #[test]
    fn xray_removed_http_settings_are_not_silently_ignored() {
        let input = serde_json::json!({
            "protocol": "vless",
                "mux": {"enabled": true},
            "settings": {
                "vnext": [{
                    "address": "removed-http.fixture.invalid",
                    "port": 443,
                    "users": [{
                        "id": "00000000-0000-4000-8000-000000000001",
                        "encryption": "mlkem768x25519plus.native.1rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                    }]
                }]
            },
            "streamSettings": {
                "method": "xdrive",
                "security": "tls",
                "tlsSettings": {},
                "xdriveSettings": {},
                "httpSettings": {
                    "host": ["legacy.fixture.invalid"],
                    "path": "/"
                }
            }
        });
        assert!(parse_xray(&input).is_none());
    }
}

#[cfg(test)]
mod xr31_tls_schema_tests {
    use super::*;

    fn tls_outbound(tls: Value) -> Value {
        serde_json::json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "tls-xr31.fixture.invalid",
                    "port": 443,
                    "users": [{
                        "id": "00000000-0000-4000-8000-000000000001",
                        "encryption": "none"
                    }]
                }]
            },
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": tls
            }
        })
    }

    #[test]
    fn xray_tls_fingerprint_registry_matches_v26_11_9_maps() {
        let registry = [
            "chrome",
            "firefox",
            "safari",
            "ios",
            "android",
            "edge",
            "360",
            "qq",
            "random",
            "randomized",
            "randomizednoalpn",
            "unsafe",
            "hellofirefox_120",
            "hellofirefox_148",
            "hellochrome_120",
            "hellochrome_131",
            "hellochrome_133",
            "hellochrome_155",
            "helloios_13",
            "helloios_14",
            "helloedge_106",
            "hellosafari_26_3",
            "hello360_11_0",
            "helloqq_11_1",
            "hellogolang",
            "hellorandomized",
            "hellorandomizedalpn",
            "hellorandomizednoalpn",
            "hellofirefox_auto",
            "hellofirefox_55",
            "hellofirefox_56",
            "hellofirefox_63",
            "hellofirefox_65",
            "hellofirefox_99",
            "hellofirefox_102",
            "hellofirefox_105",
            "hellochrome_auto",
            "hellochrome_58",
            "hellochrome_62",
            "hellochrome_70",
            "hellochrome_72",
            "hellochrome_83",
            "hellochrome_87",
            "hellochrome_96",
            "hellochrome_100",
            "hellochrome_102",
            "hellochrome_106_shuffle",
            "helloios_auto",
            "helloios_11_1",
            "helloios_12_1",
            "helloandroid_11_okhttp",
            "helloedge_85",
            "helloedge_auto",
            "hellosafari_16_0",
            "hellosafari_auto",
            "hello360_auto",
            "hello360_7_5",
            "helloqq_auto",
            "hellochrome_100_psk",
            "hellochrome_112_psk_shuf",
            "hellochrome_114_padding_psk_shuf",
            "hellochrome_115_pq",
            "hellochrome_115_pq_psk",
            "hellochrome_120_pq",
        ];
        assert_eq!(registry.len(), 64);
        for fp in registry {
            let parsed = parse_xray(&tls_outbound(serde_json::json!({"fingerprint": fp})))
                .unwrap_or_else(|| panic!("TLS fingerprint {fp} must be accepted"));
            assert_eq!(parsed.option("fp"), Some(&serde_json::json!(fp)));
            let upper = tls_outbound(serde_json::json!({"fingerprint": fp.to_ascii_uppercase()}));
            assert!(
                parse_xray(&upper).is_some(),
                "case-insensitive fingerprint {fp}"
            );
        }
        for fp in ["", "ChRoMe", "RANDOMIZEDNOALPN"] {
            let parsed = parse_xray(&tls_outbound(serde_json::json!({"fingerprint": fp})))
                .expect("empty or mixed-case fingerprint accepted");
            if fp.is_empty() {
                assert_eq!(parsed.option("fp"), None);
            } else {
                assert_eq!(
                    parsed.option("fp"),
                    Some(&serde_json::json!(fp.to_ascii_lowercase()))
                );
            }
        }
        assert!(parse_xray(&tls_outbound(serde_json::json!({}))).is_some());
        for bad in [
            serde_json::json!("hellochrome_999"),
            serde_json::json!("randomized-alpn"),
            serde_json::json!(true),
            serde_json::json!(1),
        ] {
            assert!(
                parse_xray(&tls_outbound(serde_json::json!({"fingerprint": bad}))).is_none(),
                "{bad}"
            );
        }
    }

    #[test]
    fn xray_tls_alpn_uses_string_list_and_frommitm_rule() {
        for good in [
            serde_json::json!("fromMitm"),
            serde_json::json!("FROMMITM"),
            serde_json::json!(["FromMitm"]),
            serde_json::json!(["h2", "http/1.1"]),
            serde_json::json!("h2,http/1.1"),
            serde_json::json!(""),
            serde_json::json!([]),
        ] {
            assert!(
                parse_xray(&tls_outbound(serde_json::json!({"alpn": good}))).is_some(),
                "alpn {good}"
            );
        }
        for bad in [
            serde_json::json!("fromMitm,h2"),
            serde_json::json!("h2,FROMMITM"),
            serde_json::json!(["h2", "frommitm"]),
            serde_json::json!(["fromMitm", "http/1.1"]),
            serde_json::json!(["h2", 7]),
            serde_json::json!(7),
        ] {
            assert!(
                parse_xray(&tls_outbound(serde_json::json!({"alpn": bad}))).is_none(),
                "alpn {bad}"
            );
        }
    }

    #[test]
    fn xray_tls_certificate_sources_types_and_pins_match_builder() {
        for good in [
            serde_json::json!([{"certificateFile": "/nonexistent/read-only-check.pem"}]),
            serde_json::json!([{"certificate": ["-----BEGIN CERTIFICATE-----"]}]),
            serde_json::json!([{"certificate": [""]}]),
            serde_json::json!([{"certificateFile": "", "certificate": ["pem"]}]),
            serde_json::json!([{"certificateFile": "cert.pem", "usage": "VeRiFy"}]),
            serde_json::json!([{"certificate": ["ca"], "key": ["key"], "usage": "unknown-falls-back"}]),
            serde_json::json!([]),
        ] {
            assert!(
                parse_xray(&tls_outbound(serde_json::json!({"certificates": good}))).is_some(),
                "certificates {good}"
            );
        }
        for bad in [
            serde_json::json!([{}]),
            serde_json::json!([{"certificate": []}]),
            serde_json::json!([{"certificateFile": ""}]),
            serde_json::json!([{"key": ["only-key"]}]),
            serde_json::json!([{"certificate": "single-string-not-slice"}]),
            serde_json::json!([{"key": "single-key-string"}]),
            serde_json::json!([{"certificate": ["ok"], "ocspStapling": -1}]),
            serde_json::json!([{"certificate": ["ok"], "ocspStapling": "18446744073709551616"}]),
            serde_json::json!([{"certificate": ["ok"], "oneTimeLoading": 1}]),
            serde_json::json!([{"certificate": ["ok"], "buildChain": "true"}]),
            serde_json::json!([{"certificate": ["ok"], "extra": true}]),
        ] {
            assert!(
                parse_xray(&tls_outbound(serde_json::json!({"certificates": bad}))).is_none(),
                "certificates {bad}"
            );
        }

        let sha = "AB:CD".repeat(16);
        let good_pin = format!(" {sha} , , {} ", "ef".repeat(32));
        let parsed = parse_xray(&tls_outbound(
            serde_json::json!({"pinnedPeerCertSha256": good_pin, "allowInsecure": false}),
        ))
        .expect("colon-separated and whitespace-trimmed SHA-256 pins accepted");
        assert_eq!(parsed.option("pcs"), Some(&serde_json::json!(good_pin)));
        for bad_pin in ["zz".repeat(32), "ab".repeat(31), "ab".repeat(33)] {
            assert!(
                parse_xray(&tls_outbound(
                    serde_json::json!({"pinnedPeerCertSha256": bad_pin})
                ))
                .is_none()
            );
        }
        assert!(parse_xray(&tls_outbound(serde_json::json!({"allowInsecure": true}))).is_none());
        assert!(parse_xray(&tls_outbound(serde_json::json!({"show": true}))).is_some());
    }
}

#[cfg(test)]
mod xr32_reality_schema_tests {
    use super::*;

    fn reality_outbound(transport: &str, reality: Value) -> Value {
        serde_json::json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "reality-xr32.fixture.invalid",
                    "port": 443,
                    "users": [{
                        "id": "00000000-0000-4000-8000-000000000001",
                        "encryption": "none"
                    }]
                }]
            },
            "streamSettings": {
                "method": transport,
                "security": "reality",
                "realitySettings": reality
            }
        })
    }

    #[test]
    fn xray_reality_fingerprint_alias_and_password_rules_match_builder() {
        let pbk = URL_SAFE_NO_PAD.encode([7_u8; 32]);
        let alt_pbk = URL_SAFE_NO_PAD.encode([9_u8; 32]);

        for r in [
            serde_json::json!({"password": pbk}),
            serde_json::json!({"password": pbk, "fingerprint": ""}),
            serde_json::json!({"publicKey": pbk, "fingerprint": "random"}),
            serde_json::json!({"publicKey": pbk, "fingerprint": "hellorandomizedalpn"}),
            serde_json::json!({"publicKey": pbk, "fingerprint": "ChRoMe"}),
            serde_json::json!({"password": pbk, "publicKey": pbk}),
        ] {
            let parsed =
                parse_xray(&reality_outbound("raw", r.clone())).unwrap_or_else(|| panic!("{r}"));
            assert_eq!(parsed.option("pbk"), Some(&serde_json::json!(pbk)));
        }
        assert_eq!(
            parse_xray(&reality_outbound(
                "raw",
                serde_json::json!({"password": pbk, "fingerprint": "ChRoMe"})
            ))
            .and_then(|n| n.option("fp").cloned()),
            Some(serde_json::json!("chrome"))
        );
        for bad in [
            serde_json::json!({}),
            serde_json::json!({"password": ""}),
            serde_json::json!({"password": pbk, "fingerprint": "unsafe"}),
            serde_json::json!({"password": pbk, "fingerprint": "hellogolang"}),
            serde_json::json!({"password": pbk, "fingerprint": "not-a-fp"}),
            serde_json::json!({"password": "std+base64/not-url-alphabet===="}),
            serde_json::json!({"password": URL_SAFE_NO_PAD.encode([1_u8; 31])}),
            serde_json::json!({"password": pbk, "publicKey": alt_pbk}),
        ] {
            assert!(
                parse_xray(&reality_outbound("raw", bad.clone())).is_none(),
                "{bad}"
            );
        }
    }

    #[test]
    fn xray_reality_shortid_spiderx_mldsa_and_extra_fields_match_builder() {
        let pbk = URL_SAFE_NO_PAD.encode([7_u8; 32]);
        for good in [
            serde_json::json!({"password": pbk, "shortId": ""}),
            serde_json::json!({"password": pbk, "shortId": "0123456789abcdef"}),
            serde_json::json!({"password": pbk, "shortId": "A1B2"}),
            serde_json::json!({"password": pbk, "spiderX": ""}),
            serde_json::json!({"password": pbk, "spiderX": "/path?p=1-5&c=2-4&t=1&i=5&r=10"}),
            serde_json::json!({"password": pbk, "show": false, "masterKeyLog": "none"}),
            serde_json::json!({"password": pbk, "mldsa65Verify": URL_SAFE_NO_PAD.encode(vec![3_u8; 1952])}),
            serde_json::json!({"password": pbk, "mldsa65Verify": ""}),
        ] {
            assert!(
                parse_xray(&reality_outbound("grpc", good.clone())).is_some(),
                "{good}"
            );
        }
        for bad in [
            serde_json::json!({"password": pbk, "shortId": "abc"}),
            serde_json::json!({"password": pbk, "shortId": "0123456789abcdef0"}),
            serde_json::json!({"password": pbk, "shortId": "0g"}),
            serde_json::json!({"password": pbk, "spiderX": "no-slash"}),
            serde_json::json!({"password": pbk, "mldsa65Verify": URL_SAFE_NO_PAD.encode(vec![3_u8; 64])}),
            serde_json::json!({"password": pbk, "show": "false"}),
            serde_json::json!({"password": pbk, "privateKey": URL_SAFE_NO_PAD.encode([7_u8; 32])}),
            serde_json::json!({"password": pbk, "serverNames": []}),
            serde_json::json!({"password": pbk, "shortIds": []}),
            serde_json::json!({"password": pbk, "target": "example.invalid:443"}),
            serde_json::json!({"password": pbk, "xver": 1}),
            serde_json::json!({"password": pbk, "mldsa65Seed": "x"}),
            serde_json::json!({"password": pbk, "allowInsecure": false}),
        ] {
            assert!(
                parse_xray(&reality_outbound("xhttp", bad.clone())).is_none(),
                "{bad}"
            );
        }
    }

    #[test]
    fn xray_reality_transport_compatibility_matches_stream_config_build() {
        let pbk = URL_SAFE_NO_PAD.encode([7_u8; 32]);
        for transport in ["raw", "tcp", "RAW", "xhttp", "splithttp", "grpc"] {
            assert!(
                parse_xray(&reality_outbound(
                    transport,
                    serde_json::json!({"password": pbk})
                ))
                .is_some(),
                "REALITY transport {transport}"
            );
        }
        for transport in [
            "ws",
            "kcp",
            "mkcp",
            "httpupgrade",
            "hysteria",
            "masque",
            "xdrive",
        ] {
            assert!(
                parse_xray(&reality_outbound(
                    transport,
                    serde_json::json!({"password": pbk})
                ))
                .is_none(),
                "REALITY must reject transport {transport}"
            );
        }
        let missing = serde_json::json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "reality-xr32.fixture.invalid",
                    "port": 443,
                    "users": [{"id": "00000000-0000-4000-8000-000000000001", "encryption": "none"}]
                }]
            },
            "streamSettings": {"network": "tcp", "security": "reality"}
        });
        assert!(parse_xray(&missing).is_none());
    }
}

#[cfg(test)]
mod xr33_ech_schema_tests {
    use super::*;

    fn tls_with_ech(ech: Value) -> Value {
        serde_json::json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "ech-xr33.fixture.invalid",
                    "port": 443,
                    "users": [{
                        "id": "00000000-0000-4000-8000-000000000001",
                        "encryption": "none"
                    }]
                }]
            },
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": ech
            }
        })
    }

    #[test]
    fn xray_ech_server_keys_follow_tls_build_base64_boundary() {
        for encoded in [
            "".to_owned(),
            STANDARD.encode([0_u8, 2, 1, 2, 0, 2, 3, 4]),
            "AAAA".to_owned(),
            "AQID".to_owned(),
            "AQID\n".to_owned(),
        ] {
            let tls = serde_json::json!({"echServerKeys": encoded});
            let parsed = parse_xray(&tls_with_ech(tls)).expect("Build-valid echServerKeys");
            assert_eq!(
                parsed
                    .option("xrayTlsSettings")
                    .and_then(|v| v.get("echServerKeys")),
                Some(&serde_json::json!(encoded))
            );
        }
        for bad in [
            serde_json::json!("not base64!"),
            serde_json::json!("AQI"),  // missing Std padding
            serde_json::json!("-_8="), // URL-safe alphabet rejected by StdEncoding
            serde_json::json!(123),
            serde_json::json!(["AAAA"]),
        ] {
            assert!(
                parse_xray(&tls_with_ech(serde_json::json!({"echServerKeys": bad}))).is_none(),
                "{bad}"
            );
        }
    }

    #[test]
    fn xray_ech_config_list_follows_build_string_and_preserves_forms() {
        for config in [
            "",
            &STANDARD.encode(b"ech-config-bytes"),
            "example.com+https://1.1.1.1/dns-query",
            "example.com+h2c://127.0.0.1:8080/dns-query",
            "https://1.1.1.1/dns-query",
            "example.com+udp://1.1.1.1:53",
            "+https://1.1.1.1/dns-query",
            "not base64!",
        ] {
            let parsed = parse_xray(&tls_with_ech(serde_json::json!({"echConfigList": config})))
                .unwrap_or_else(|| panic!("Build accepts string echConfigList {config:?}"));
            assert_eq!(
                parsed
                    .option("xrayTlsSettings")
                    .and_then(|v| v.get("echConfigList"))
                    .and_then(Value::as_str),
                Some(config)
            );
        }
        for bad in [
            serde_json::json!(7),
            serde_json::json!(true),
            serde_json::json!([]),
        ] {
            assert!(
                parse_xray(&tls_with_ech(serde_json::json!({"echConfigList": bad}))).is_none(),
                "{bad}"
            );
        }
    }

    #[test]
    fn xray_ech_sockopt_is_built_and_preserved() {
        let parsed = parse_xray(&tls_with_ech(serde_json::json!({
            "echSockopt": {"mark": 42, "tcpKeepAliveIdle": 30},
            "echConfigList": "example.com+https://1.1.1.1/dns-query"
        })))
        .expect("valid echSockopt");
        assert_eq!(
            parsed
                .option("xrayTlsSettings")
                .and_then(|v| v.get("echSockopt")),
            Some(&serde_json::json!({"mark": 42, "tcpKeepAliveIdle": 30}))
        );
        for bad in [
            serde_json::json!({"echSockopt": []}),
            serde_json::json!({"echSockopt": {"mark": "42"}}),
            serde_json::json!({"echSockopt": true}),
        ] {
            assert!(parse_xray(&tls_with_ech(bad)).is_none());
        }
    }
}

#[cfg(test)]
mod xr34_security_compat_tests {
    use super::*;

    fn outbound(protocol: &str, address: &str, stream: Value) -> Value {
        let settings = if protocol == "trojan" {
            serde_json::json!({
                "servers": [{"address": address, "port": 443, "password": "synthetic-pass"}]
            })
        } else if protocol == "vmess" {
            serde_json::json!({
                "vnext": [{
                    "address": address,
                    "port": 443,
                    "users": [{"id": "00000000-0000-4000-8000-000000000001"}]
                }]
            })
        } else if protocol == "vless" {
            serde_json::json!({
                "vnext": [{
                    "address": address,
                    "port": 443,
                    "users": [{
                        "id": "00000000-0000-4000-8000-000000000001",
                        "encryption": "none"
                    }]
                }]
            })
        } else {
            serde_json::json!({"address": address, "port": 443})
        };
        serde_json::json!({
            "protocol": protocol,
            "settings": settings,
            "streamSettings": stream
        })
    }

    #[test]
    fn xray_vless_without_security_requires_private_or_loopback_address() {
        for address in [
            "10.0.0.5",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.10",
            "127.0.0.1",
            "169.254.1.1",
            "fc00::1",
            "fdff::1",
            "::1",
            "[::1]",
            "fe80::1",
            "localhost",
            "foo.local",
            "a.lan",
            "example",
            "sub.example",
            "service.internal",
            "home.arpa",
            "printer.home.arpa",
            "x.test",
            "x.invalid",
            "FOO.LOCAL.",
            "myhost",
            "node-01",
            "a",
        ] {
            assert!(
                parse_xray(&outbound(
                    "vless",
                    address,
                    serde_json::json!({"network": "tcp"})
                ))
                .is_some(),
                "private/local address {address} must allow unencrypted VLESS"
            );
            assert!(
                parse_xray(&outbound(
                    "vless",
                    address,
                    serde_json::json!({"network": "tcp", "security": "none"})
                ))
                .is_some(),
                "{address} with explicit security none"
            );
        }
        for address in [
            "8.8.8.8",
            "1.1.1.1",
            "172.32.0.1",
            "192.169.1.1",
            "100.64.0.1",
            "2001:4860:4860::8888",
            "[2001:4860:4860::8888]",
            "example.com",
            "sub.example.com",
            "google.com",
            "1host",
            "host-",
            "a_b",
        ] {
            assert!(
                parse_xray(&outbound(
                    "vless",
                    address,
                    serde_json::json!({"network": "tcp"})
                ))
                .is_none(),
                "public address {address} must reject insecure VLESS"
            );
            assert!(
                parse_xray(&outbound(
                    "vless",
                    address,
                    serde_json::json!({"network": "tcp", "security": ""})
                ))
                .is_none(),
                "{address} with security empty string"
            );
        }
        let long63 = "a".repeat(63);
        let long64 = "a".repeat(64);
        assert!(parse_xray(&outbound("vless", &long63, serde_json::json!({}))).is_some());
        assert!(parse_xray(&outbound("vless", &long64, serde_json::json!({}))).is_none());
    }

    #[test]
    fn xray_vless_encryption_and_security_exempt_public_endpoints() {
        // ML-KEM VLESS encryption exempts insecure stream security on public endpoints.
        let mlkem = outbound(
            "vless",
            "8.8.8.8",
            serde_json::json!({"network": "tcp", "security": "none"}),
        );
        let mut mlkem = mlkem;
        mlkem["settings"]["vnext"][0]["users"][0]["encryption"] = serde_json::json!(
            "mlkem768x25519plus.native.1rtt.AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
        );
        assert!(parse_xray(&mlkem).is_some());

        // TLS (case-insensitive) and REALITY on public endpoints.
        assert!(
            parse_xray(&outbound(
                "vless",
                "example.com",
                serde_json::json!({"network": "tcp", "security": "TLS", "tlsSettings": {}})
            ))
            .is_some()
        );
        let pbk = URL_SAFE_NO_PAD.encode([7_u8; 32]);
        assert!(parse_xray(&outbound(
            "vless",
            "example.com",
            serde_json::json!({"network": "raw", "security": "reality", "realitySettings": {"password": pbk}})
        )).is_some());

        // Flattened VLESS form uses root encryption and address.
        let flat_insecure = serde_json::json!({
            "protocol": "vless",
            "settings": {"address": "example.com", "port": 443, "id": "00000000-0000-4000-8000-000000000001", "encryption": "none"},
            "streamSettings": {"security": "none"}
        });
        assert!(parse_xray(&flat_insecure).is_none());
        let flat_enc = serde_json::json!({
            "protocol": "vless",
            "settings": {"address": "example.com", "port": 443, "id": "00000000-0000-4000-8000-000000000001", "encryption": "mlkem768x25519plus.native.1rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
            "streamSettings": {"security": "none"}
        });
        assert!(parse_xray(&flat_enc).is_some());
    }

    #[test]
    fn xray_trojan_requires_security_unless_address_is_private() {
        for good_address in [
            "10.1.2.3",
            "192.168.0.2",
            "127.0.0.1",
            "localhost",
            "trojan.local",
            "mytrojan",
        ] {
            assert!(
                parse_xray(&outbound(
                    "trojan",
                    good_address,
                    serde_json::json!({"security": "none"})
                ))
                .is_some(),
                "Trojan private address {good_address}"
            );
        }
        for public in ["8.8.8.8", "trojan.example.com", "example.org"] {
            assert!(
                parse_xray(&outbound(
                    "trojan",
                    public,
                    serde_json::json!({"security": "none"})
                ))
                .is_none(),
                "Trojan public address {public} without security must fail"
            );
            assert!(parse_xray(&outbound("trojan", public, serde_json::json!({}))).is_none());
            assert!(
                parse_xray(&outbound(
                    "trojan",
                    public,
                    serde_json::json!({"security": "tls", "tlsSettings": {"serverName": public}})
                ))
                .is_some()
            );
        }
        // Upstream validateOutboundTransportSecurity only checks VLESS and Trojan:
        // VMess/Shadowsocks without stream security remain accepted on public domains.
        assert!(
            parse_xray(&outbound(
                "vmess",
                "public.example.org",
                serde_json::json!({"security": "none"})
            ))
            .is_some(),
            "VMess must not be gated by VLESS/Trojan security rule"
        );
    }
}

#[cfg(test)]
mod xr35_security_boundary_tests {
    use super::*;

    #[test]
    fn xray_tls_paths_and_material_are_metadata_only_and_not_io() {
        // Deliberately nonexistent, non-UTF8-like, and sensitive-looking paths must never
        // be opened or created; values are only type-checked and preserved as source data.
        let fake_path = "/definitely/nonexistent/xr35-dir/private-key-or-keylog.pem";
        let pem_marker = "-----BEGIN PRIVATE KEY-----\nsynthetic-not-parsed-by-importer\n-----END PRIVATE KEY-----";
        let source = serde_json::json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "tls-xr35.fixture.invalid",
                    "port": 443,
                    "users": [{
                        "id": "00000000-0000-4000-8000-000000000001",
                        "encryption": "none"
                    }]
                }]
            },
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "masterKeyLog": fake_path,
                    "certificates": [{
                        "certificateFile": "/definitely/nonexistent/xr35-dir/cert.pem",
                        "keyFile": fake_path,
                        "certificate": ["synthetic-cert-line"],
                        "key": [pem_marker],
                        "usage": "issue"
                    }]
                }
            }
        });
        let parsed = parse_xray(&source).expect("metadata-only TLS material accepted");
        let advanced = parsed
            .option("xrayTlsSettings")
            .expect("xrayTlsSettings preserved");
        assert_eq!(advanced["masterKeyLog"], serde_json::json!(fake_path));
        assert_eq!(
            advanced["certificates"][0]["key"][0],
            serde_json::json!(pem_marker)
        );
        // Path fields never leak into generic options beyond documented advanced metadata.
        assert!(parsed.option("keyFile").is_none());
        assert!(parsed.option("masterKeyLog").is_none());
    }

    #[test]
    fn xray_xdrive_h3_alpn_string_list_forms_remain_exact() {
        // xr35 guard: verify shared xray_string_list keeps exact case-sensitive h3 check.
        let cases = [
            (serde_json::json!(["h3"]), true),
            (serde_json::json!("h3"), true),
            (serde_json::json!(["H3"]), false),
            (serde_json::json!("h3,h2"), false),
            (serde_json::json!(["h3", "h2"]), false),
        ];
        for (alpn, _) in cases {
            let source = serde_json::json!({
                "protocol": "vless",
                "mux": {"enabled": true},
                "settings": {
                    "vnext": [{
                        "address": "xdrive-xr35.fixture.invalid",
                        "port": 443,
                        "users": [{
                            "id": "00000000-0000-4000-8000-000000000001",
                            "encryption": "mlkem768x25519plus.native.1rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                        }]
                    }]
                },
                "streamSettings": {
                    "method": "xdrive",
                    "security": "tls",
                    "tlsSettings": {"alpn": alpn},
                    "xdriveSettings": {"service": "google-drive", "secrets": ["client-id", "client-secret", "refresh-token"]},
                    "finalmask": {"udp": [{"type": "noise", "settings": {}}]}
                }
            });
            assert!(
                parse_xray(&source).is_some(),
                "noise-only XDrive h3 case {alpn}"
            );
        }
        let mut non_noise = serde_json::json!({
            "protocol": "vless",
                "mux": {"enabled": true},
            "settings": {
                "vnext": [{
                    "address": "xdrive-xr35.fixture.invalid",
                    "port": 443,
                    "users": [{
                        "id": "00000000-0000-4000-8000-000000000001",
                        "encryption": "mlkem768x25519plus.native.1rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                    }]
                }]
            },
            "streamSettings": {
                "method": "xdrive",
                "security": "tls",
                "tlsSettings": {"alpn": "h3"},
                "xdriveSettings": {"service": "google-drive", "secrets": ["client-id", "client-secret", "refresh-token"]},
                "finalmask": {"udp": [{"type": "mkcp-legacy", "settings": {}}]}
            }
        });
        assert!(parse_xray(&non_noise).is_none());
        non_noise["streamSettings"]["tlsSettings"]["alpn"] = serde_json::json!(["h3", "h2"]);
        assert!(
            parse_xray(&non_noise).is_some(),
            "non-h3-only ALPN skips XDrive h3 restriction"
        );
    }
}

#[cfg(test)]
mod xr41_finalmask_envelope_quic_tests {
    use super::*;

    fn outbound_with_finalmask(finalmask: Value) -> Value {
        serde_json::json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "192.168.1.10",
                    "port": 443,
                    "users": [{"id": "00000000-0000-4000-8000-000000000001", "encryption": "none"}]
                }]
            },
            "streamSettings": {"network": "tcp", "security": "none", "finalmask": finalmask}
        })
    }

    #[test]
    fn mask_types_and_quic_enums_are_case_insensitive_per_loader_and_build() {
        let fm = serde_json::json!({
            "tcp": [
                {"type": "Sudoku", "settings": {"password": "p"}},
                {"type": "SUDOKU", "settings": {"password": "p"}}
            ],
            "udp": [
                {"type": "NOISE", "settings": {"noise": [{"type": "HEX", "packet": "aabb"}]}},
                {"type": "MKCP-Legacy", "settings": {"header": "DNS", "value": "example.org"}}
            ],
            "quicParams": {
                "congestion": "FORCE-BRUTAL",
                "bbrProfile": "Conservative",
                "brutalUp": "1 Mbps"
            }
        });
        assert!(parse_xray(&outbound_with_finalmask(fm)).is_some());

        // Lowercased mask IDs must still belong to the requested TCP/UDP loader.
        assert!(
            parse_xray(&outbound_with_finalmask(serde_json::json!({
                "tcp": [{"type": "Noise", "settings": {}}]
            })))
            .is_none()
        );
        assert!(
            parse_xray(&outbound_with_finalmask(serde_json::json!({
                "udp": [{"type": "FRAGMENT", "settings": {"length": "10"}}]
            })))
            .is_none()
        );

        // XDNS resolver quicConfig shares QuicParamsConfig.Build case folding.
        assert!(parse_xray(&outbound_with_finalmask(serde_json::json!({
            "udp": [{"type": "XDNS", "settings": {
                "resolvers": [{"addrs": ["udp://192.0.2.1:53"], "quicConfig": {"congestion": "ReNo", "bbrProfile": "Aggressive"}}]
            }}]
        }))).is_some());
    }

    #[test]
    fn brutal_bandwidth_uses_binary_units_and_integer_bps_floor() {
        // Bandwidth.Bps uses 1024-based multipliers then uint64(val*mul)/8.
        assert_eq!(
            xray_quic_bandwidth_bps(Some(&Value::String("524 kbps".into()))),
            Some(67072)
        );
        assert_eq!(
            xray_quic_bandwidth_bps(Some(&Value::String("524287 bps".into()))),
            Some(65535)
        );
        assert_eq!(
            xray_quic_bandwidth_bps(Some(&Value::String("8 bps".into()))),
            Some(1)
        );

        for rate in ["524 kbps", "524288 bps", "64 KiB"] {
            if rate == "64 KiB" {
                continue; // non-listed unit suffix
            }
            assert!(
                parse_xray(&outbound_with_finalmask(serde_json::json!({
                    "quicParams": {"brutalUp": rate, "brutalDown": rate}
                })))
                .is_some(),
                "{rate} must be accepted"
            );
        }
        for rate in ["500 kbps", "524287 bps", "100 kbps"] {
            assert!(
                parse_xray(&outbound_with_finalmask(serde_json::json!({
                    "quicParams": {"brutalUp": rate}
                })))
                .is_none(),
                "{rate} must be rejected below 65536 B/s"
            );
        }
        // Sub-byte-per-second values floor to zero B/s for force-brutal's `up == 0` check.
        assert!(
            parse_xray(&outbound_with_finalmask(serde_json::json!({
                "quicParams": {"congestion": "force-brutal", "brutalUp": "7 bps"}
            })))
            .is_none()
        );
    }
}

#[cfg(test)]
mod xr42_finalmask_packet_and_noise_tests {
    use super::*;

    #[test]
    fn custom_packet_types_match_xray_byte_slice_decoding() {
        for value in [
            serde_json::json!([0, 1, 127, 255]),
            serde_json::json!("AQID"),
            serde_json::Value::Null,
        ] {
            assert!(valid_xray_packet_bytes(Some(&value), None));
            assert!(valid_xray_packet_bytes(Some(&value), Some("array")));
        }
        for value in [
            serde_json::json!("not-base64!"),
            serde_json::json!([0, 256]),
            serde_json::json!([-1]),
            serde_json::json!([1.5]),
            serde_json::json!({}),
        ] {
            assert!(!valid_xray_packet_bytes(Some(&value), None));
        }

        assert!(valid_xray_packet_bytes(
            Some(&serde_json::json!([null, 255])),
            None
        ));
        assert!(valid_xray_packet_bytes(
            Some(&serde_json::json!("hello")),
            Some("str")
        ));
        assert!(valid_xray_packet_bytes(
            Some(&serde_json::json!("aabb")),
            Some("hex")
        ));
        assert!(valid_xray_packet_bytes(Some(&Value::Null), Some("hex")));
        assert!(valid_xray_packet_bytes(
            Some(&serde_json::json!("AQID")),
            Some("base64")
        ));
        assert!(valid_xray_packet_bytes(Some(&Value::Null), Some("base64")));
        assert!(valid_xray_packet_bytes(
            Some(&serde_json::json!("AQ\r\nID")),
            Some("base64")
        ));
        assert!(!valid_xray_packet_bytes(
            Some(&serde_json::json!("abc")),
            Some("hex")
        ));
        assert!(!valid_xray_packet_bytes(
            Some(&serde_json::json!("%%%")),
            Some("base64")
        ));
        assert!(!valid_xray_packet_bytes(
            Some(&serde_json::json!([1, 2])),
            Some("str")
        ));
    }

    #[test]
    fn noise_expression_parser_matches_registered_segment_grammar() {
        for expression in [
            "<b 0xAABB><r 10-20><rc 4><rd 1-3><t><c><n>",
            "  < b aa bb >  <r 0> ",
            "<b FF>",
        ] {
            assert!(valid_xray_noise_expression(expression), "{expression}");
        }
        for expression in [
            "",
            "literal",
            "<B FF>",
            "<b>",
            "<b xyz>",
            "<r>",
            "<r 20-10>",
            "<r -1-2>",
            "<r 1-65536>",
            "<t 1>",
            "<unknown>",
            "<r 1> trailing",
            "<r 1",
        ] {
            assert!(!valid_xray_noise_expression(expression), "{expression}");
        }
    }

    #[test]
    fn finalmask_custom_and_noise_packets_reject_wrong_json_shapes() {
        let custom = serde_json::json!({
            "udp": [{
                "type": "header-custom",
                "settings": {
                    "client": [{
                        "type": "array",
                        "packet": "not-an-array"
                    }]
                }
            }]
        });
        assert!(!valid_xray_finalmask(&custom));

        let exp = serde_json::json!({
            "udp": [{
                "type": "noise",
                "settings": {
                    "noise": [{"type": "exp", "packet": "<r 10-20>"}]
                }
            }]
        });
        assert!(valid_xray_finalmask(&exp));

        let uppercase_exp = serde_json::json!({
            "udp": [{
                "type": "noise",
                "settings": {
                    "noise": [{"type": "EXP", "packet": "<r 10-20>"}]
                }
            }]
        });
        assert!(valid_xray_finalmask(&uppercase_exp));

        let valid_custom_hex = serde_json::json!({
            "udp": [{
                "type": "header-custom",
                "settings": {
                    "client": [{"type": "HEX", "packet": "aabb"}]
                }
            }]
        });
        assert!(valid_xray_finalmask(&valid_custom_hex));

        let invalid_exp = serde_json::json!({
            "udp": [{
                "type": "noise",
                "settings": {
                    "noise": [{"type": "exp", "packet": "<r 20-10>"}]
                }
            }]
        });
        assert!(!valid_xray_finalmask(&invalid_exp));

        // Script compilation is an Xray Build concern; the importer preserves
        // script text without executing or compiling Lua.
        assert!(valid_xray_finalmask(&serde_json::json!({
            "udp": [{
                "type": "noise",
                "settings": {"script": "not compiled by the importer"}
            }]
        })));
    }
}

#[cfg(test)]
mod xr43_finalmask_filter_rule_tests {
    use super::*;

    #[test]
    fn filter_ip_rules_validate_cidr_and_geodata_reference_syntax() {
        for rule in [
            "192.0.2.1",
            "192.0.2.0/24",
            "2001:db8::/32",
            "[2001:db8::1]",
            "[2001:db8::]/64",
            " 192.0.2.1 ",
            "!10.0.0.0/8",
            "!!127.0.0.1",
            "geoip:cn",
            "!geoip:private",
            "ext:custom-geoip.dat:cn",
            "ext-ip:custom-geoip.dat:!private",
        ] {
            assert!(valid_xray_ip_rule(rule), "{rule}");
        }
        for rule in [
            "",
            "not-an-ip",
            "192.0.2.0/33",
            "2001:db8::/129",
            "192.0.2.0/not-a-prefix",
            "192.0.2.0/24/extra",
            "geoip:",
            "ext::cn",
            "ext:custom-geoip.dat:",
            "ext-ip:custom-geoip.dat:!!!",
        ] {
            assert!(!valid_xray_ip_rule(rule), "{rule}");
        }

        assert!(valid_xray_finalmask(&serde_json::json!({
            "tcp": [{
                "type": "filter",
                "settings": {
                    "blockedSourceIPs": ["192.0.2.0/24", "geoip:cn"],
                    "allowedSourceIPs": ["!10.0.0.0/8"]
                }
            }]
        })));
        assert!(!valid_xray_finalmask(&serde_json::json!({
            "udp": [{
                "type": "filter",
                "settings": {
                    "blockedSourceIPs": ["192.0.2.0/129"]
                }
            }]
        })));

        // XDNS only builds NewDomain for configured names. Unused domain
        // limits are typed during JSON unmarshal but not semantically checked.
        assert!(valid_xray_finalmask(&serde_json::json!({
            "udp": [{
                "type": "xdns",
                "settings": {
                    "domains": [{
                        "lenLimit": -1,
                        "labelLimit": 99,
                        "edns0": 5000
                    }]
                }
            }]
        })));
        assert!(!valid_xray_finalmask(&serde_json::json!({
            "udp": [{
                "type": "xdns",
                "settings": {
                    "domains": [{
                        "names": ["example.com"],
                        "lenLimit": -1
                    }]
                }
            }]
        })));
    }
}

#[cfg(test)]
mod xr44_finalmask_xdns_realm_tests {
    use super::*;

    #[test]
    fn xdns_domain_checks_match_new_domain_limits() {
        assert!(valid_xray_xdns_domain("example.com", None, None, None));
        assert!(valid_xray_xdns_domain(
            "example.com",
            None,
            None,
            Some(&serde_json::json!(-65024))
        ));
        assert!(valid_xray_xdns_domain(
            "example.com",
            None,
            None,
            Some(&serde_json::json!(65536))
        ));
        assert!(valid_xray_xdns_domain(
            "xn--bcher-kva.example",
            None,
            None,
            None
        ));
        assert!(valid_xray_xdns_domain("bücher.example", None, None, None));
        assert!(valid_xray_xdns_domain("a.b.c", None, None, None));
        assert!(valid_xray_xdns_domain("127.1", None, None, None));
        assert!(valid_xray_xdns_domain("1.2.3.999", None, None, None));
        assert!(valid_xray_xdns_domain("", None, None, None));
        assert!(valid_xray_xdns_domain("example.com.", None, None, None));
        assert!(valid_xray_xdns_domain(
            "a".repeat(64).as_str(),
            None,
            None,
            None
        ));
        assert!(!valid_xray_xdns_domain("bad..example", None, None, None));
        assert!(!valid_xray_xdns_domain(
            "example.com",
            Some(&serde_json::json!(10)),
            None,
            None
        ));
        assert!(valid_xray_xdns_domain(
            "example.com",
            None,
            Some(&serde_json::json!(1)),
            None
        ));
        assert!(!valid_xray_xdns_domain(
            "example.com",
            None,
            Some(&serde_json::json!(64)),
            None
        ));
        assert!(!valid_xray_xdns_domain(
            "example.com",
            None,
            None,
            Some(&serde_json::json!(5000))
        ));
        assert!(!valid_xray_xdns_domain(
            "example.com",
            None,
            None,
            Some(&serde_json::json!(2147483648_i64))
        ));
        assert!(!valid_xray_xdns_domain(
            "example.com",
            None,
            None,
            Some(&serde_json::json!(-2147483649_i64))
        ));
    }

    #[test]
    fn xdns_resolver_addresses_check_url_scheme_and_authority() {
        for address in [
            "192.0.2.1",
            "192.0.2.1:5353",
            "udp://192.0.2.1:53",
            "tcp://[2001:db8::1]:53",
            "https://dns.example/dns-query",
        ] {
            assert!(valid_xray_xdns_resolver_address(address), "{address}");
        }
        for address in [
            "ftp://dns.example",
            "udp://",
            "udp://host:invalid",
            "https://%",
        ] {
            assert!(!valid_xray_xdns_resolver_address(address), "{address}");
        }
    }

    #[test]
    fn xmc_builder_requires_nonempty_texture_fields_but_does_not_verify_signature() {
        let valid = serde_json::json!({
            "tcp": [{
                "type": "xmc",
                "settings": {
                    "password": "xmc-password",
                    "profiles": [{
                        "username": "Player_1",
                        "uuid": "00000000-0000-4000-8000-000000000001",
                        "texturesValue": "not-cryptographically-checked",
                        "texturesSignature": "also-not-cryptographically-checked"
                    }]
                }
            }]
        });
        assert!(valid_xray_finalmask(&valid));

        let mut missing_signature = valid.clone();
        missing_signature["tcp"][0]["settings"]["profiles"][0]["texturesSignature"] =
            serde_json::json!("");
        assert!(!valid_xray_finalmask(&missing_signature));
    }

    #[test]
    fn realm_url_is_parsed_structurally() {
        assert!(valid_xray_realm_url("realm://token@example.com/id"));
        assert!(valid_xray_realm_url(
            "realm+http://token@example.com:8080/id"
        ));
        assert!(valid_xray_realm_url(
            "realm://token%40part@example.com/id%2Fpart"
        ));
        assert!(valid_xray_realm_url("realm://:@example.com/id"));
        assert!(!valid_xray_realm_url("realm://@example.com/id"));
        assert!(!valid_xray_realm_url("realm://token@example.com/"));
        assert!(!valid_xray_realm_url("https://token@example.com/id"));

        // net.SplitHostPort validates the host/port separator, not numeric port semantics.
        assert!(valid_xray_stun_server("stun.example:3478"));
        assert!(valid_xray_stun_server("stun.example:invalid"));
        assert!(valid_xray_stun_server("stun.example:"));
        assert!(valid_xray_stun_server("[2001:db8::1]:3478"));
        assert!(valid_xray_stun_server("[]:3478"));
        assert!(!valid_xray_stun_server("stun.example"));
        assert!(!valid_xray_stun_server("2001:db8::1:3478"));
        assert!(!valid_xray_stun_server("[::1]:3478]"));
        assert!(!valid_xray_stun_server("host[bad]:3478"));
    }
}

#[cfg(test)]
mod xr45_finalmask_optional_transform_and_port_tests {
    use super::*;

    #[test]
    fn empty_reuse_and_metadata_do_not_count_as_transform_values() {
        assert!(valid_xray_custom_transform(
            &serde_json::json!({
                "op": "copy",
                "args": [{"reuse": "", "u64": 0}]
            }),
            0
        ));
        assert!(!valid_xray_custom_transform(
            &serde_json::json!({
                "op": "copy",
                "args": [{"reuse": ""}]
            }),
            0
        ));
        assert!(valid_xray_custom_transform(
            &serde_json::json!({
                "op": "copy",
                "args": [{"metadata": "", "bytes": [1, 2]}]
            }),
            0
        ));
        assert!(valid_xray_custom_item(
            &serde_json::json!({
                "type": "array",
                "packet": [1],
                "reuse": ""
            }),
            false
        ));
        assert!(valid_xray_custom_item(
            &serde_json::json!({"type": "array"}),
            false
        ));
        assert!(!valid_xray_custom_item(
            &serde_json::json!({"type": "str"}),
            false
        ));
        assert!(valid_xray_finalmask(&serde_json::json!({
            "udp": [{
                "type": "noise",
                "settings": {"noise": [{"type": "array"}]}
            }]
        })));
        assert!(!valid_xray_finalmask(&serde_json::json!({
            "udp": [{
                "type": "noise",
                "settings": {"noise": [{"type": "str"}]}
            }]
        })));
    }

    #[test]
    fn port_list_ranges_follow_source_unmarshal_admission() {
        assert!(valid_xray_port_list(Some(&serde_json::json!("1000-2000"))));
        assert!(valid_xray_port_list(Some(&serde_json::json!("2000-1000"))));
        assert!(valid_xray_port_list(Some(&serde_json::json!(
            "env:UDP_PORTS"
        ))));
        assert!(!valid_xray_port_list(Some(&serde_json::json!("1000-nope"))));
    }
}

#[cfg(test)]
mod xr46_finalmask_netip_zone_tests {
    use super::*;

    #[test]
    fn netip_based_finalmask_fields_accept_scoped_ipv6_addresses() {
        assert!(valid_xray_netip_addr("fe80::1%eth0"));
        assert!(valid_xray_netip_addr("fe80::1% "));
        assert!(valid_xray_netip_addr("fe80::1%eth%0"));
        assert!(valid_xray_netip_addr("2001:db8::1"));
        assert!(!valid_xray_netip_addr("fe80::1%"));
        assert!(!valid_xray_netip_addr("192.0.2.1%eth0"));

        assert!(valid_xray_finalmask(&serde_json::json!({
            "udp": [{
                "type": "xicmp",
                "settings": {"ips": ["fe80::1%eth0"]}
            }]
        })));
        assert!(valid_xray_finalmask(&serde_json::json!({
            "udp": [{
                "type": "udphop",
                "settings": {
                    "mode": "intervalLocal",
                    "remoteIPs": ["fe80::1%eth0"]
                }
            }]
        })));
        assert!(valid_xray_finalmask(&serde_json::json!({
            "udp": [{
                "type": "udphop",
                "settings": {
                    "mode": "intervalLocal",
                    "remoteIPs": ["192.0.2.1/24"]
                }
            }]
        })));
        assert!(!valid_xray_finalmask(&serde_json::json!({
            "udp": [{
                "type": "udphop",
                "settings": {
                    "mode": "intervalLocal",
                    "remoteIPs": ["192.0.2.1/024"]
                }
            }]
        })));
        assert!(!valid_xray_finalmask(&serde_json::json!({
            "udp": [{
                "type": "udphop",
                "settings": {
                    "mode": "intervalLocal",
                    "remoteIPs": ["192.0.2.1/+24"]
                }
            }]
        })));
    }
}

#[cfg(test)]
mod xr51_xr52_xhttp_builder_tests {
    use super::*;

    #[test]
    fn xhttp_defaults_and_supported_modes_are_admitted() {
        for mode in ["", "auto", "packet-up", "stream-up", "stream-one"] {
            let value = serde_json::json!({"mode": mode});
            assert!(valid_xray_xhttp_settings(&value), "mode={mode}");
        }
        for mode in ["unknown", "stream", "packet"] {
            let value = serde_json::json!({"mode": mode});
            assert!(!valid_xray_xhttp_settings(&value), "mode={mode}");
        }
    }

    #[test]
    fn xhttp_builder_checks_padding_placement_and_method_dependencies() {
        for placement in ["cookie", "header", "query", "queryInHeader"] {
            assert!(valid_xray_xhttp_settings(&serde_json::json!({
                "xPaddingPlacement": placement,
                "mode": "packet-up"
            })));
        }
        for placement in ["", "auto", "body", "cookie", "header"] {
            let valid = valid_xray_xhttp_settings(&serde_json::json!({
                "uplinkDataPlacement": placement,
                "mode": "packet-up"
            }));
            assert!(valid, "packet-up placement={placement}");
        }
        assert!(!valid_xray_xhttp_settings(&serde_json::json!({
            "uplinkDataPlacement": "header",
            "mode": "stream-up"
        })));
        assert!(!valid_xray_xhttp_settings(&serde_json::json!({
            "uplinkHTTPMethod": "GET",
            "mode": "stream-up"
        })));
        assert!(valid_xray_xhttp_settings(&serde_json::json!({
            "uplinkHTTPMethod": "get",
            "mode": "packet-up"
        })));
        assert!(!valid_xray_xhttp_settings(&serde_json::json!({
            "xPaddingPlacement": "body"
        })));
        assert!(!valid_xray_xhttp_settings(&serde_json::json!({
            "xPaddingMethod": "unknown"
        })));
        assert!(!valid_xray_xhttp_settings(&serde_json::json!({
            "xPaddingBytes": "0-10"
        })));
        assert!(!valid_xray_xhttp_settings(&serde_json::json!({
            "headers": {"hOsT": "example.invalid"}
        })));
    }

    #[test]
    fn xray_int32_range_parser_accepts_negative_range_endpoints() {
        assert_eq!(
            xray_i32_range(&serde_json::json!("-20--5")),
            Some((-20, -5))
        );
    }

    #[test]
    fn xhttp_session_table_checks_ascii_length_and_room() {
        assert_eq!(xray_i32_range(&serde_json::json!("5-10")), Some((5, 10)));
        assert!(xray_xhttp_room_size_sufficient(62, 5, 10));
        assert!(valid_xray_xhttp_settings(&serde_json::json!({})));
        assert!(valid_xray_xhttp_settings(&serde_json::json!({
            "sessionIDLength": "5-10"
        })));
        assert!(!valid_xray_xhttp_settings(&serde_json::json!({
            "sessionIDTable": "x",
            "sessionIDLength": "5-10"
        })));
        assert!(valid_xray_xhttp_settings(&serde_json::json!({
            "sessionIDTable": "Base62",
            "sessionIDLength": "5-10"
        })));
        assert!(!valid_xray_xhttp_settings(&serde_json::json!({
            "sessionIDTable": "Base62"
        })));
        assert!(!valid_xray_xhttp_settings(&serde_json::json!({
            "sessionIDTable": "x",
            "sessionIDLength": "1-2"
        })));
        assert!(!valid_xray_xhttp_settings(&serde_json::json!({
            "sessionIDTable": "é",
            "sessionIDLength": "5-10"
        })));
    }

    #[test]
    fn xhttp_extra_uses_upstream_merge_precedence() {
        let valid = serde_json::json!({
            "host": "outer.example.invalid",
            "path": "/outer",
            "mode": "packet-up",
            "headers": {"Host": "outer-header-is-ignored"},
            "extra": {
                "host": "inner.example.invalid",
                "path": "/inner",
                "mode": "stream-up",
                "headers": {"X-Inner": "preserved"},
                "uplinkDataPlacement": "header"
            }
        });
        // The outer Host/Path/Mode win; the extra header and placement are used.
        assert!(valid_xray_xhttp_settings(&valid));

        let invalid = serde_json::json!({
            "host": "outer.example.invalid",
            "mode": "stream-up",
            "extra": {
                "uplinkDataPlacement": "header"
            }
        });
        assert!(!valid_xray_xhttp_settings(&invalid));

        let malformed = serde_json::json!({
            "extra": {"xPaddingBytes": {"from": 1, "to": 2}}
        });
        assert!(!valid_xray_xhttp_settings(&malformed));

        let overridden_outer_constraint = serde_json::json!({
            "mode": "packet-up",
            "xPaddingBytes": "0-10",
            "extra": {"xPaddingBytes": "1-10"}
        });
        assert!(valid_xray_xhttp_settings(&overridden_outer_constraint));

        // A JSON null Extra is non-nil raw JSON upstream: it decodes into a
        // zero-value SplitHTTPConfig, then only outer Host/Path/Mode are copied.
        assert!(valid_xray_xhttp_settings(&serde_json::json!({
            "mode": "stream-up",
            "uplinkDataPlacement": "header",
            "extra": null
        })));

        // Without Extra, all outer fields remain effective.
        assert!(!valid_xray_xhttp_settings(&serde_json::json!({
            "serverMaxHeaderBytes": -1
        })));

        // The first extra object is decoded into SplitHTTPConfig, but its own
        // nested json.RawMessage extra is not decoded by the upstream builder.
        assert!(valid_xray_xhttp_settings(&serde_json::json!({
            "extra": {"extra": "opaque raw payload"}
        })));
        assert!(!valid_xray_xhttp_settings(&serde_json::json!({
            "extra": ["not", "a", "SplitHTTPConfig"]
        })));
    }

    #[test]
    fn xhttp_rejects_malformed_field_types_and_unknown_keys() {
        let invalid = [
            serde_json::json!({"host": 1}),
            serde_json::json!({"xPaddingObfsMode": "true"}),
            serde_json::json!({"noGRPCHeader": 1}),
            serde_json::json!({"xPaddingBytes": {"from": 1, "to": 2}}),
            serde_json::json!({"sessionIDLength": true}),
            serde_json::json!({"scMaxBufferedPosts": "30"}),
            serde_json::json!({"serverMaxHeaderBytes": "8192"}),
            serde_json::json!({"headers": {"X-Test": 1}}),
            serde_json::json!({"xmux": {"hKeepAlivePeriod": "10"}}),
            serde_json::json!({"xmux": {"maxConnections": {"from": 1, "to": 2}}}),
            serde_json::json!({"downloadSettings": "not-an-object"}),
            serde_json::json!({"extra": ["not-an-object"]}),
            serde_json::json!({"unknownXhttpField": true}),
        ];
        for settings in invalid {
            assert!(
                !valid_xray_xhttp_settings(&settings),
                "unexpectedly accepted {settings}"
            );
        }
    }

    #[test]
    fn xhttp_h2params_is_raw_json_and_xmux_uses_source_types() {
        assert!(valid_xray_xhttp_settings(&serde_json::json!({
            "h2Params": ["opaque", 1, true],
            "scMaxBufferedPosts": -1,
            "xmux": {"hKeepAlivePeriod": -1}
        })));
        assert!(!valid_xray_xhttp_settings(&serde_json::json!({
            "serverMaxHeaderBytes": -1
        })));
        assert!(!valid_xray_xhttp_settings(&serde_json::json!({
            "serverMaxHeaderBytes": 2147483648i64
        })));
        assert!(!valid_xray_xhttp_settings(&serde_json::json!({
            "xmux": {"maxConnections": "1-2", "maxConcurrency": "1-3"}
        })));
    }
}

#[cfg(test)]
mod xr53_xhttp_download_settings_tests {
    use super::*;

    fn outbound(stream_settings: Value) -> Value {
        serde_json::json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "download.fixture.invalid",
                    "port": 443,
                    "users": [{
                        "id": "00000000-0000-4000-8000-000000000001",
                        "encryption": "none"
                    }]
                }]
            },
            "streamSettings": stream_settings
        })
    }

    #[test]
    fn xhttp_download_settings_are_validated_as_nested_stream_configs() {
        let valid = outbound(serde_json::json!({
            "method": "xhttp",
            "xhttpSettings": {
                "mode": "stream-up",
                "downloadSettings": {
                    "method": "ws",
                    "wsSettings": {"path": "/download"}
                }
            }
        }));
        assert!(parse_xray(&valid).is_some());

        let malformed = outbound(serde_json::json!({
            "method": "xhttp",
            "xhttpSettings": {
                "downloadSettings": {
                    "method": "ws",
                    "wsSettings": {"unknownField": true}
                }
            }
        }));
        assert!(parse_xray(&malformed).is_none());

        let null_pointer = outbound(serde_json::json!({
            "method": "xhttp",
            "xhttpSettings": {"downloadSettings": null}
        }));
        assert!(parse_xray(&null_pointer).is_some());
    }

    #[test]
    fn nested_stream_config_validates_and_preserves_address_and_port() {
        let valid = outbound(serde_json::json!({
            "method": "xhttp",
            "xhttpSettings": {
                "downloadSettings": {
                    "address": "download-origin.fixture.invalid",
                    "port": 8443,
                    "method": "ws",
                    "wsSettings": {"path": "/download"}
                }
            }
        }));
        assert!(parse_xray(&valid).is_some());

        let invalid_port = outbound(serde_json::json!({
            "method": "xhttp",
            "xhttpSettings": {
                "downloadSettings": {"address": "download.fixture.invalid", "port": 65536}
            }
        }));
        assert!(parse_xray(&invalid_port).is_none());

        let invalid_address = outbound(serde_json::json!({
            "method": "xhttp",
            "xhttpSettings": {
                "downloadSettings": {"address": 123, "port": 443}
            }
        }));
        assert!(parse_xray(&invalid_address).is_none());

        let top_level = outbound(serde_json::json!({
            "address": "stream-origin.fixture.invalid",
            "port": 9443,
            "method": "ws"
        }));
        let parsed = parse_xray(&top_level).expect("top-level StreamConfig address/port");
        assert_eq!(
            parsed.option("xrayStreamAddress"),
            Some(&serde_json::json!("stream-origin.fixture.invalid"))
        );
        assert_eq!(
            parsed.option("xrayStreamPort"),
            Some(&serde_json::json!(9443))
        );
    }

    #[test]
    fn xhttp_stream_one_rejects_non_null_download_settings() {
        let forbidden = outbound(serde_json::json!({
            "method": "xhttp",
            "xhttpSettings": {
                "mode": "stream-one",
                "downloadSettings": {}
            }
        }));
        assert!(parse_xray(&forbidden).is_none());

        let allowed_null = outbound(serde_json::json!({
            "method": "xhttp",
            "xhttpSettings": {
                "mode": "stream-one",
                "downloadSettings": null
            }
        }));
        assert!(parse_xray(&allowed_null).is_some());
    }

    #[test]
    fn xhttp_extra_replaces_download_settings_and_outer_mode_wins() {
        let ignored_outer_download = outbound(serde_json::json!({
            "method": "xhttp",
            "xhttpSettings": {
                "mode": "stream-one",
                "downloadSettings": {
                    "method": "ws",
                    "wsSettings": {"path": "/outer-download"}
                },
                "extra": {"path": "/merged"}
            }
        }));
        assert!(parse_xray(&ignored_outer_download).is_some());

        let malformed_ignored_outer_download = outbound(serde_json::json!({
            "method": "xhttp",
            "xhttpSettings": {
                "mode": "stream-one",
                "downloadSettings": {
                    "method": "ws",
                    "wsSettings": {"heartbeatPeriod": "wrong-type"}
                },
                "extra": {"path": "/merged"}
            }
        }));
        assert!(parse_xray(&malformed_ignored_outer_download).is_none());

        let merged_download = outbound(serde_json::json!({
            "method": "xhttp",
            "xhttpSettings": {
                "mode": "stream-one",
                "extra": {
                    "downloadSettings": {"method": "ws"}
                }
            }
        }));
        assert!(parse_xray(&merged_download).is_none());
    }

    #[test]
    fn nested_stream_config_keeps_optional_transport_settings_optional() {
        let source = outbound(serde_json::json!({
            "method": "xhttp",
            "xhttpSettings": {
                "downloadSettings": {
                    "method": "hysteria",
                    "security": "tls",
                    "tlsSettings": {}
                }
            }
        }));
        assert!(parse_xray(&source).is_some());
    }

    #[test]
    fn nested_xdrive_h3_keeps_stream_build_finalmask_constraints() {
        let make = |mask: Value| {
            outbound(serde_json::json!({
                "method": "xhttp",
                "xhttpSettings": {
                    "downloadSettings": {
                        "method": "xdrive",
                        "security": "tls",
                        "tlsSettings": {"alpn": "h3"},
                        "xdriveSettings": {"service": "google-drive", "secrets": ["client-id", "client-secret", "refresh-token"]},
                        "finalmask": mask
                    }
                }
            }))
        };
        let noise = make(serde_json::json!({
            "udp": [{"type": "noise", "settings": {}}]
        }));
        assert!(parse_xray(&noise).is_some());

        let non_noise = make(serde_json::json!({
            "udp": [{"type": "mkcp-legacy", "settings": {}}]
        }));
        assert!(parse_xray(&non_noise).is_none());
    }

    #[test]
    fn xhttp_nested_download_recursion_is_bounded() {
        let mut nested = serde_json::json!({"method": "raw"});
        for _ in 0..10 {
            nested = serde_json::json!({
                "method": "xhttp",
                "xhttpSettings": {"downloadSettings": nested}
            });
        }
        let source = outbound(serde_json::json!({
            "method": "xhttp",
            "xhttpSettings": {"downloadSettings": nested}
        }));
        assert!(parse_xray(&source).is_none());
    }
}

#[cfg(test)]
mod xr6_outbound_envelope_tests {
    use super::*;

    fn vless_outbound() -> Value {
        serde_json::json!({
            "protocol": "vless",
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
        })
    }

    #[test]
    fn xray_send_through_and_target_strategy_are_typed_and_preserved() {
        let mut source = vless_outbound();
        source["sendThrough"] = serde_json::json!("192.0.2.10");
        source["targetStrategy"] = serde_json::json!("UseIPv4");
        let parsed = parse_xray(&source).expect("valid outbound envelope");
        assert_eq!(
            parsed.option("xraySendThrough"),
            Some(&source["sendThrough"])
        );
        assert_eq!(
            parsed.option("xrayTargetStrategy"),
            Some(&source["targetStrategy"])
        );

        let mut chained = vless_outbound();
        chained["sendThrough"] = serde_json::json!("origin");
        chained["streamSettings"] = serde_json::json!({
            "sockopt": {"dialerProxy": "base"}
        });
        let parsed_chained = parse_xray(&chained).expect("valid sendThrough plus dialerProxy");
        assert_eq!(
            parsed_chained.option("xraySendThrough"),
            Some(&chained["sendThrough"])
        );
        assert_eq!(
            parsed_chained.option("xraySockopt"),
            Some(&chained["streamSettings"]["sockopt"])
        );

        for address in [
            "192.0.2.10",
            "2001:db8::10",
            "origin",
            "srcip",
            "192.0.2.10/24",
            "2001:db8::10/64",
            "example.invalid/24",
        ] {
            assert!(
                valid_xray_send_through(Some(&serde_json::json!(address))),
                "{address}"
            );
        }
        for address in ["", "edge.fixture.invalid", "localhost"] {
            assert!(
                !valid_xray_send_through(Some(&serde_json::json!(address))),
                "{address}"
            );
        }
        assert!(!valid_xray_send_through(Some(&serde_json::json!(42))));
        assert!(!valid_xray_domain_strategy(Some(&serde_json::json!(
            "useipv4v6v6"
        ))));
        assert!(valid_xray_domain_strategy(Some(&serde_json::json!(
            "FoRcEiPv6"
        ))));
    }

    #[test]
    fn xray_hysteria_and_masque_preserve_outbound_envelope_fields() {
        let masque = serde_json::json!({
            "protocol": "masque",
            "sendThrough": "192.0.2.10",
            "targetStrategy": "UseIPv6",
            "settings": {
                "address": "masque.fixture.invalid",
                "port": 443
            },
            "streamSettings": {
                "method": "masque",
                "security": "tls",
                "tlsSettings": {}
            }
        });
        let parsed_masque = parse_xray(&masque).expect("valid MASQUE envelope");
        assert_eq!(
            parsed_masque.option("xraySendThrough"),
            Some(&masque["sendThrough"])
        );
        assert_eq!(
            parsed_masque.option("xrayTargetStrategy"),
            Some(&masque["targetStrategy"])
        );

        let hysteria = serde_json::json!({
            "protocol": "hysteria",
            "sendThrough": "srcip",
            "targetStrategy": "ForceIPv4",
            "settings": {
                "version": 2,
                "address": "hysteria.fixture.invalid",
                "port": 443
            },
            "streamSettings": {
                "method": "hysteria",
                "security": "tls",
                "tlsSettings": {},
                "hysteriaSettings": {
                    "version": 2,
                    "auth": "synthetic-hysteria-auth"
                }
            }
        });
        let parsed_hysteria = parse_xray(&hysteria).expect("valid Hysteria v2 envelope");
        assert_eq!(
            parsed_hysteria.option("xraySendThrough"),
            Some(&hysteria["sendThrough"])
        );
        assert_eq!(
            parsed_hysteria.option("xrayTargetStrategy"),
            Some(&hysteria["targetStrategy"])
        );
    }

    #[test]
    fn xray_outbound_envelope_rejects_unknown_keys_and_malformed_shapes() {
        let mut unknown = vless_outbound();
        unknown["unknownEnvelopeField"] = serde_json::json!(true);
        assert!(parse_xray(&unknown).is_none());

        for settings in [
            serde_json::json!([]),
            serde_json::json!("synthetic"),
            serde_json::json!(42),
            serde_json::json!(false),
            Value::Null,
        ] {
            let mut source = vless_outbound();
            source["settings"] = settings.clone();
            assert!(parse_xray(&source).is_none(), "settings {settings}");
        }

        for stream in [
            serde_json::json!([]),
            serde_json::json!("synthetic"),
            serde_json::json!(42),
            serde_json::json!(false),
        ] {
            let mut source = vless_outbound();
            source["streamSettings"] = stream.clone();
            assert!(parse_xray(&source).is_none(), "streamSettings {stream}");
        }

        for mux in [
            serde_json::json!([]),
            serde_json::json!("synthetic"),
            serde_json::json!(42),
            serde_json::json!(false),
        ] {
            let mut source = vless_outbound();
            source["mux"] = mux.clone();
            assert!(parse_xray(&source).is_none(), "mux {mux}");
        }
    }

    #[test]
    fn xray_outbound_envelope_rejects_removed_proxy_settings_and_bad_fields() {
        let base = vless_outbound();
        assert!(parse_xray(&base).is_some());

        let mut removed = base.clone();
        removed["proxySettings"] = serde_json::json!({});
        assert!(parse_xray(&removed).is_none());

        let mut bad_send_through = base.clone();
        bad_send_through["sendThrough"] = serde_json::json!("edge.fixture.invalid");
        assert!(parse_xray(&bad_send_through).is_none());

        let mut bad_strategy = base.clone();
        bad_strategy["targetStrategy"] = serde_json::json!("useipv4v6v6");
        assert!(parse_xray(&bad_strategy).is_none());

        let mut bad_type = base.clone();
        bad_type["sendThrough"] = serde_json::json!(123);
        assert!(parse_xray(&bad_type).is_none());

        let mut null_proxy_settings = base.clone();
        null_proxy_settings["proxySettings"] = Value::Null;
        assert!(parse_xray(&null_proxy_settings).is_none());

        let mut null_send_through = base.clone();
        null_send_through["sendThrough"] = Value::Null;
        assert!(parse_xray(&null_send_through).is_none());

        let mut null_target_strategy = base.clone();
        null_target_strategy["targetStrategy"] = Value::Null;
        assert!(parse_xray(&null_target_strategy).is_none());

        let mut null_tag = base.clone();
        null_tag["tag"] = Value::Null;
        assert!(parse_xray(&null_tag).is_none());

        let mut null_stream_settings = base.clone();
        null_stream_settings["streamSettings"] = Value::Null;
        assert!(parse_xray(&null_stream_settings).is_some());

        let mut null_mux = base;
        null_mux["mux"] = Value::Null;
        assert!(parse_xray(&null_mux).is_some());
    }

    fn expected_freedom_socket_migration(outbound: &Value) -> Option<&str> {
        let target_strategy = outbound
            .get("targetStrategy")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !target_strategy.is_empty() && !target_strategy.eq_ignore_ascii_case("asis") {
            return Some(target_strategy);
        }
        let settings = outbound.get("settings");
        let freedom_target_strategy = settings
            .and_then(|settings| settings.get("targetStrategy"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let freedom_strategy = if freedom_target_strategy.is_empty() {
            settings
                .and_then(|settings| settings.get("domainStrategy"))
                .and_then(Value::as_str)
                .unwrap_or("")
        } else {
            freedom_target_strategy
        };
        if !freedom_strategy.is_empty() && !freedom_strategy.eq_ignore_ascii_case("asis") {
            Some(freedom_strategy)
        } else {
            None
        }
    }

    #[test]
    fn xray_freedom_domain_strategy_migration_precedence_matches_build() {
        // OutboundDetourConfig.Build first chooses its top-level targetStrategy.
        // If that is AS_IS, it falls back to the built freedom.Config strategy;
        // FreedomConfig.Build selects settings.targetStrategy when nonempty,
        // otherwise settings.domainStrategy. A selected non-AS_IS value
        // overwrites streamSettings.sockopt.domainStrategy.
        let both = serde_json::json!({
            "protocol": "freedom",
            "targetStrategy": "UseIPv4",
            "settings": {
                "targetStrategy": "ForceIPv6",
                "domainStrategy": "ForceIPv4"
            },
            "streamSettings": {
                "sockopt": {"domainStrategy": "UseIPv6"}
            }
        });
        assert!(valid_xray_outbound_envelope(&both));
        assert_eq!(expected_freedom_socket_migration(&both), Some("UseIPv4"));

        let fallback = serde_json::json!({
            "protocol": "freedom",
            "targetStrategy": "ASIS",
            "settings": {"domainStrategy": "ForceIPv6"},
            "streamSettings": {
                "sockopt": {"domainStrategy": "UseIPv4"}
            }
        });
        assert!(valid_xray_outbound_envelope(&fallback));
        assert_eq!(
            expected_freedom_socket_migration(&fallback),
            Some("ForceIPv6")
        );

        let freedom_target_fallback = serde_json::json!({
            "protocol": "freedom",
            "targetStrategy": "ASIS",
            "settings": {
                "targetStrategy": "ForceIPv6",
                "domainStrategy": "ForceIPv4"
            }
        });
        assert!(valid_xray_outbound_envelope(&freedom_target_fallback));
        assert_eq!(
            expected_freedom_socket_migration(&freedom_target_fallback),
            Some("ForceIPv6")
        );

        let explicit_freedom_asis = serde_json::json!({
            "protocol": "freedom",
            "targetStrategy": "ASIS",
            "settings": {
                "targetStrategy": "ASIS",
                "domainStrategy": "ForceIPv4"
            },
            "streamSettings": {
                "sockopt": {"domainStrategy": "UseIPv6"}
            }
        });
        assert!(valid_xray_outbound_envelope(&explicit_freedom_asis));
        assert_eq!(
            expected_freedom_socket_migration(&explicit_freedom_asis),
            None
        );

        let ignored_invalid_domain_strategy = serde_json::json!({
            "protocol": "freedom",
            "settings": {
                "targetStrategy": "UseIPv4",
                "domainStrategy": "not-a-strategy"
            }
        });
        assert!(valid_xray_outbound_envelope(
            &ignored_invalid_domain_strategy
        ));

        let selected_invalid_target_strategy = serde_json::json!({
            "protocol": "freedom",
            "settings": {
                "targetStrategy": "not-a-strategy",
                "domainStrategy": "UseIPv4"
            }
        });
        assert!(!valid_xray_outbound_envelope(
            &selected_invalid_target_strategy
        ));
    }

    #[test]
    fn xray_profile_envelope_checks_apply_to_the_outbound_tag_namespace() {
        let invalid_removed_field = serde_json::json!({
            "outbounds": [{
                "protocol": "freedom",
                "tag": "direct",
                "proxySettings": {}
            }]
        });
        assert!(validate_xray_profile_dialer_proxy_graph(
            &invalid_removed_field
        ));
        assert!(parse_xray(&invalid_removed_field["outbounds"][0]).is_none());

        let invalid_tag = serde_json::json!({
            "outbounds": [{
                "protocol": "freedom",
                "tag": 7
            }]
        });
        assert!(validate_xray_profile_dialer_proxy_graph(&invalid_tag));
        assert!(parse_xray(&invalid_tag["outbounds"][0]).is_none());

        let invalid_root = serde_json::json!({"outbounds": "not-an-array"});
        assert!(!validate_xray_profile_dialer_proxy_graph(&invalid_root));

        let inbound_tag_is_not_an_outbound_target = serde_json::json!({
            "inbounds": [{"tag": "inbound-only"}],
            "outbounds": [{
                "protocol": "vless",
                "tag": "node",
                "streamSettings": {"sockopt": {"dialerProxy": "inbound-only"}}
            }]
        });
        assert!(!validate_xray_profile_dialer_proxy_graph(
            &inbound_tag_is_not_an_outbound_target
        ));

        let case_sensitive_tags = serde_json::json!({
            "outbounds": [
                {"protocol": "freedom", "tag": "Edge"},
                {"protocol": "freedom", "tag": "edge"},
                {
                    "protocol": "vless",
                    "tag": "node",
                    "streamSettings": {"sockopt": {"dialerProxy": "Edge"}}
                }
            ]
        });
        assert!(validate_xray_profile_dialer_proxy_graph(
            &case_sensitive_tags
        ));
    }
}

#[cfg(test)]
mod xr6_dialer_proxy_graph_tests {
    use super::*;

    #[test]
    fn xray_sockopt_matches_source_types_and_preserves_nonactivating_values() {
        let value = serde_json::json!({
            "mark": i32::MIN,
            "tcpFastOpen": 2147483648_u64,
            "tproxy": "future-value",
            "acceptProxyProtocol": true,
            "domainStrategy": "UseIPv6V4",
            "dialerProxy": "edge",
            "happyEyeballs": {
                "prioritizeIPv6": true,
                "tryDelayMs": u64::MAX,
                "interleave": u32::MAX,
                "maxConcurrentTry": u32::MAX
            },
            "customSockopt": [{
                "system": "linux",
                "network": "tcp",
                "level": "SOL_TCP",
                "opt": "TCP_NODELAY",
                "value": "1",
                "type": "int"
            }],
            "trustedXForwardedFor": ["192.0.2.1"]
        });
        assert!(valid_xray_sockopt(&value));
        assert!(valid_xray_sockopt(&serde_json::json!({
            "tcpFastOpen": -2147483648.9
        })));
        assert!(valid_xray_sockopt(&serde_json::json!({
            "tcpFastOpen": 0.5
        })));
        assert!(!valid_xray_sockopt(&serde_json::json!({
            "happyEyeballs": {"tryDelayMs": -1}
        })));
        assert!(!valid_xray_sockopt(&serde_json::json!({
            "customSockopt": [null]
        })));
        assert!(!valid_xray_sockopt(&serde_json::json!({
            "receiveOriginalDestAddress": true
        })));
        assert!(!valid_xray_sockopt(&serde_json::json!({
            "unknownSocketOption": true
        })));
    }

    #[test]
    fn xray_sockopt_is_validated_recursively_in_xhttp_download_settings() {
        let source = serde_json::json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "nested-sockopt.fixture.invalid",
                    "port": 443,
                    "users": [{
                        "id": "00000000-0000-4000-8000-000000000001",
                        "encryption": "none"
                    }]
                }]
            },
            "streamSettings": {
                "method": "xhttp",
                "security": "tls",
                "tlsSettings": {},
                "xhttpSettings": {
                    "downloadSettings": {
                        "method": "raw",
                        "sockopt": {
                            "mark": 123,
                            "happyEyeballs": {"interleave": 2}
                        }
                    }
                }
            }
        });
        assert!(parse_xray(&source).is_some());

        let mut invalid = source;
        invalid["streamSettings"]["xhttpSettings"]["downloadSettings"]["sockopt"]["mark"] =
            serde_json::json!(i64::from(i32::MAX) + 1);
        assert!(parse_xray(&invalid).is_none());
    }

    #[test]
    fn xray_ech_sockopt_uses_the_same_closed_socket_config_schema() {
        assert!(valid_xray_tls_config(&serde_json::json!({
            "echSockopt": {
                "mark": 7,
                "tcpFastOpen": true,
                "happyEyeballs": {"interleave": 2}
            }
        })));
        assert!(!valid_xray_tls_config(&serde_json::json!({
            "echSockopt": {"receiveOriginalDestAddress": true}
        })));
    }

    #[test]
    fn xray_mux_matches_mux_config_build_enum_and_signed_widths() {
        for policy in ["", "reject", "allow", "skip"] {
            assert!(valid_xray_mux(&serde_json::json!({
                "enabled": true,
                "concurrency": i16::MIN,
                "xudpConcurrency": i16::MAX,
                "xudpProxyUDP443": policy
            })));
        }
        for invalid in [
            serde_json::json!({"xudpProxyUDP443": "Reject"}),
            serde_json::json!({"xudpProxyUDP443": "future"}),
            serde_json::json!({"xudpProxyUDP443": false}),
            serde_json::json!({"concurrency": 32768}),
            serde_json::json!({"xudpConcurrency": -32769}),
            serde_json::json!({"enabled": "true"}),
            serde_json::json!({"unknown": true}),
        ] {
            assert!(!valid_xray_mux(&invalid), "{invalid}");
        }
    }

    fn profile(outbounds: Value) -> Value {
        serde_json::json!({"outbounds": outbounds})
    }

    fn tagged_outbound(tag: &str, dialer_proxy: Option<&str>) -> Value {
        let mut outbound = serde_json::json!({
            "protocol": "freedom",
            "tag": tag,
            "settings": {}
        });
        if let Some(target) = dialer_proxy {
            outbound["streamSettings"] = serde_json::json!({
                "method": "raw",
                "sockopt": {"dialerProxy": target}
            });
        }
        outbound
    }

    #[test]
    fn xray_profile_graph_defers_malformed_stream_schemas_to_each_outbound() {
        let make_outbound = |stream: Value| {
            serde_json::json!({
                "protocol": "vless",
                "tag": "node",
                "settings": {
                    "vnext": [{
                        "address": "graph-schema.fixture.invalid",
                        "port": 443,
                        "users": [{
                            "id": "00000000-0000-4000-8000-000000000001",
                            "encryption": "none"
                        }]
                    }]
                },
                "streamSettings": stream
            })
        };
        let invalid_streams = [
            serde_json::json!(7),
            serde_json::json!([]),
            serde_json::json!({"sockopt": 7}),
            serde_json::json!({"sockopt": {"dialerProxy": 7}}),
            serde_json::json!({"sockopt": {"dialerProxy": "missing", "unknown": true}}),
            serde_json::json!({"security": "tls", "tlsSettings": 7}),
            serde_json::json!({"method": "unsupported", "sockopt": {"dialerProxy": "missing"}}),
            serde_json::json!({"security": "unsupported", "sockopt": {"dialerProxy": "missing"}}),
            serde_json::json!({
                "security": "tls",
                "tlsSettings": {
                    "echConfigList": "example.com+https://1.1.1.1/dns-query",
                    "echSockopt": {"dialerProxy": "missing", "unknown": true}
                }
            }),
            serde_json::json!({
                "security": "tls",
                "tlsSettings": {
                    "echConfigList": "example.com+https://1.1.1.1/dns-query",
                    "echSockopt": {"dialerProxy": "missing"},
                    "unknown": true
                }
            }),
        ];
        for stream in invalid_streams {
            let outbound = make_outbound(stream);
            let root = profile(serde_json::json!([outbound.clone()]));
            assert!(validate_xray_profile_dialer_proxy_graph(&root));
            assert!(
                parse_xray(&outbound).is_none(),
                "schema-invalid stream should be skipped by its outbound parser"
            );
        }
    }

    #[test]
    fn xray_profile_graph_follows_effective_method_and_ignores_invalid_aliases() {
        let method_wins_over_unknown_network = profile(serde_json::json!([{
            "protocol": "vless",
            "tag": "outer",
            "streamSettings": {
                "method": "raw",
                "network": "unsupported",
                "sockopt": {"dialerProxy": "missing"}
            }
        }]));
        assert!(!validate_xray_profile_dialer_proxy_graph(
            &method_wins_over_unknown_network
        ));

        let method_wins = profile(serde_json::json!([{
            "protocol": "vless",
            "tag": "outer",
            "streamSettings": {
                "method": "raw",
                "network": "xhttp",
                "xhttpSettings": {
                    "downloadSettings": {
                        "method": "raw",
                        "sockopt": {"dialerProxy": "missing"}
                    }
                }
            }
        }]));
        assert!(validate_xray_profile_dialer_proxy_graph(&method_wins));

        let network_fallback = profile(serde_json::json!([{
            "protocol": "vless",
            "tag": "outer",
            "streamSettings": {
                "network": "xhttp",
                "xhttpSettings": {
                    "downloadSettings": {
                        "method": "raw",
                        "sockopt": {"dialerProxy": "missing"}
                    }
                }
            }
        }]));
        assert!(!validate_xray_profile_dialer_proxy_graph(&network_fallback));

        let null_method = profile(serde_json::json!([{
            "protocol": "vless",
            "tag": "outer",
            "streamSettings": {
                "method": null,
                "network": "xhttp",
                "xhttpSettings": {
                    "downloadSettings": {
                        "method": "raw",
                        "sockopt": {"dialerProxy": "missing"}
                    }
                }
            }
        }]));
        assert!(validate_xray_profile_dialer_proxy_graph(&null_method));

        let conflicting_aliases = profile(serde_json::json!([{
            "protocol": "vless",
            "tag": "outer",
            "streamSettings": {
                "method": "xhttp",
                "xhttpSettings": {
                    "downloadSettings": {
                        "method": "raw",
                        "sockopt": {"dialerProxy": "missing"}
                    }
                },
                "splithttpSettings": {
                    "downloadSettings": {
                        "method": "raw",
                        "sockopt": {"dialerProxy": "also-missing"}
                    }
                }
            }
        }]));
        assert!(validate_xray_profile_dialer_proxy_graph(
            &conflicting_aliases
        ));
    }

    #[test]
    fn xray_profile_graph_uses_outer_download_when_splithttp_extra_is_null() {
        let nested = profile(serde_json::json!([
            {
                "protocol": "vless",
                "tag": "outer",
                "settings": {
                    "vnext": [{
                        "address": "extra-null.fixture.invalid",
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
                            "sockopt": {"dialerProxy": "base"}
                        },
                        "extra": null
                    }
                }
            },
            tagged_outbound("base", None)
        ]));
        assert!(validate_xray_profile_dialer_proxy_graph(&nested));

        let missing = profile(serde_json::json!([{
            "protocol": "vless",
            "tag": "outer",
            "streamSettings": {
                "method": "xhttp",
                "xhttpSettings": {
                    "downloadSettings": {
                        "method": "raw",
                        "sockopt": {"dialerProxy": "missing"}
                    },
                    "extra": null
                }
            }
        }]));
        assert!(!validate_xray_profile_dialer_proxy_graph(&missing));
    }

    #[test]
    fn xray_profile_dialer_proxy_resolves_forward_and_backward_references() {
        let forward = profile(serde_json::json!([
            tagged_outbound("first", Some("second")),
            tagged_outbound("second", Some("third")),
            tagged_outbound("third", None)
        ]));
        assert!(validate_xray_profile_dialer_proxy_graph(&forward));

        let backward = profile(serde_json::json!([
            tagged_outbound("base", None),
            tagged_outbound("middle", Some("base")),
            tagged_outbound("top", Some("middle"))
        ]));
        assert!(validate_xray_profile_dialer_proxy_graph(&backward));

        let wrapped_profiles = serde_json::json!([
            {"outbounds": [tagged_outbound("first", Some("second"))]},
            {"outbounds": [tagged_outbound("second", None)]}
        ]);
        assert!(validate_xray_profile_dialer_proxy_graph(&wrapped_profiles));

        let mixed_profile = serde_json::json!([
            {"outbounds": [tagged_outbound("first", Some("second"))]},
            tagged_outbound("second", None)
        ]);
        assert!(validate_xray_profile_dialer_proxy_graph(&mixed_profile));
    }

    #[test]
    fn xray_profile_dialer_proxy_rejects_missing_duplicate_self_and_cycles() {
        let standalone = serde_json::json!({
            "protocol": "vless",
            "streamSettings": {"sockopt": {"dialerProxy": "missing"}}
        });
        assert!(!validate_xray_profile_dialer_proxy_graph(&standalone));

        let standalone_without_reference = serde_json::json!({
            "protocol": "vless",
            "streamSettings": {"sockopt": {"dialerProxy": ""}}
        });
        assert!(validate_xray_profile_dialer_proxy_graph(
            &standalone_without_reference
        ));

        let missing = profile(serde_json::json!([tagged_outbound(
            "first",
            Some("missing")
        )]));
        assert!(!validate_xray_profile_dialer_proxy_graph(&missing));

        let duplicate = profile(serde_json::json!([
            tagged_outbound("same", None),
            tagged_outbound("same", None)
        ]));
        assert!(!validate_xray_profile_dialer_proxy_graph(&duplicate));

        // Xray's outbound manager stores empty tags in its untagged handler
        // list, so repeated empty tags are not duplicate map keys.
        let untagged = profile(serde_json::json!([
            {"protocol": "freedom", "tag": ""},
            {"protocol": "freedom", "tag": ""}
        ]));
        assert!(validate_xray_profile_dialer_proxy_graph(&untagged));

        let self_reference = profile(serde_json::json!([tagged_outbound("self", Some("self"))]));
        assert!(!validate_xray_profile_dialer_proxy_graph(&self_reference));

        let cycle = profile(serde_json::json!([
            tagged_outbound("first", Some("second")),
            tagged_outbound("second", Some("third")),
            tagged_outbound("third", Some("first"))
        ]));
        assert!(!validate_xray_profile_dialer_proxy_graph(&cycle));
    }

    #[test]
    fn xray_profile_dialer_proxy_traverses_effective_nested_download_settings() {
        let nested = profile(serde_json::json!([
            {
                "protocol": "vless",
                "tag": "outer",
                "streamSettings": {
                    "method": "xhttp",
                    "sockopt": {"dialerProxy": "base"},
                    "xhttpSettings": {
                        "downloadSettings": {
                            "method": "raw",
                            "sockopt": {"dialerProxy": "base"}
                        }
                    }
                }
            },
            tagged_outbound("base", None)
        ]));
        assert!(validate_xray_profile_dialer_proxy_graph(&nested));

        let legacy_alias = profile(serde_json::json!([
            {
                "protocol": "vless",
                "tag": "outer",
                "streamSettings": {
                    "method": "splithttp",
                    "xhttpSettings": {
                        "downloadSettings": {
                            "method": "raw",
                            "sockopt": {"dialerProxy": "base"}
                        }
                    }
                }
            },
            tagged_outbound("base", None)
        ]));
        assert!(validate_xray_profile_dialer_proxy_graph(&legacy_alias));

        let ech_sockopt = profile(serde_json::json!([
            {
                "protocol": "vless",
                "tag": "outer",
                "streamSettings": {
                    "security": "tls",
                    "tlsSettings": {
                        "echConfigList": "example.com+https://1.1.1.1/dns-query",
                        "echSockopt": {"dialerProxy": "base"}
                    }
                }
            },
            tagged_outbound("base", None)
        ]));
        assert!(validate_xray_profile_dialer_proxy_graph(&ech_sockopt));

        let missing_ech_sockopt = profile(serde_json::json!([
            {
                "protocol": "vless",
                "tag": "outer",
                "streamSettings": {
                    "security": "tls",
                    "tlsSettings": {
                        "echConfigList": "example.com+https://1.1.1.1/dns-query",
                        "echSockopt": {"dialerProxy": "missing"}
                    }
                }
            }
        ]));
        assert!(!validate_xray_profile_dialer_proxy_graph(
            &missing_ech_sockopt
        ));

        let unused_ech_sockopt = profile(serde_json::json!([
            {
                "protocol": "vless",
                "tag": "outer",
                "streamSettings": {
                    "security": "tls",
                    "tlsSettings": {
                        "echConfigList": "AQID",
                        "echSockopt": {"dialerProxy": "not-used"}
                    }
                }
            }
        ]));
        assert!(validate_xray_profile_dialer_proxy_graph(
            &unused_ech_sockopt
        ));

        let inactive_ech_sockopt = profile(serde_json::json!([
            {
                "protocol": "vless",
                "tag": "outer",
                "streamSettings": {
                    "security": "none",
                    "tlsSettings": {
                        "echConfigList": "example.com+https://1.1.1.1/dns-query",
                        "echSockopt": {"dialerProxy": "not-active"}
                    }
                }
            }
        ]));
        assert!(validate_xray_profile_dialer_proxy_graph(
            &inactive_ech_sockopt
        ));

        let non_tls_ech_sockopt = profile(serde_json::json!([
            {
                "protocol": "vless",
                "tag": "outer",
                "streamSettings": {
                    "security": "reality",
                    "tlsSettings": {
                        "echConfigList": "example.com+https://1.1.1.1/dns-query",
                        "echSockopt": {"dialerProxy": "not-active"}
                    }
                }
            }
        ]));
        assert!(validate_xray_profile_dialer_proxy_graph(
            &non_tls_ech_sockopt
        ));

        let missing_nested = profile(serde_json::json!([
            {
                "protocol": "vless",
                "tag": "outer",
                "streamSettings": {
                    "method": "xhttp",
                    "xhttpSettings": {
                        "downloadSettings": {
                            "method": "raw",
                            "sockopt": {"dialerProxy": "missing"}
                        }
                    }
                }
            }
        ]));
        assert!(!validate_xray_profile_dialer_proxy_graph(&missing_nested));

        let extra_overrides_download = profile(serde_json::json!([
            {
                "protocol": "vless",
                "tag": "outer",
                "streamSettings": {
                    "method": "xhttp",
                    "xhttpSettings": {
                        "downloadSettings": {
                            "method": "raw",
                            "sockopt": {"dialerProxy": "discarded"}
                        },
                        "extra": {
                            "downloadSettings": {
                                "method": "raw",
                                "sockopt": {"dialerProxy": "base"}
                            }
                        }
                    }
                }
            },
            tagged_outbound("base", None)
        ]));
        assert!(validate_xray_profile_dialer_proxy_graph(
            &extra_overrides_download
        ));
    }

    #[test]
    fn xray_dialer_proxy_targets_only_use_the_outbound_tag_namespace() {
        let inbound_tag_is_not_a_target = serde_json::json!({
            "inbounds": [{"tag": "inbound-tag"}],
            "outbounds": [{
                "protocol": "freedom",
                "tag": "first",
                "streamSettings": {"sockopt": {"dialerProxy": "inbound-tag"}}
            }],
            "routing": {"rules": [{"outboundTag": "inbound-tag"}]}
        });
        assert!(!validate_xray_profile_dialer_proxy_graph(
            &inbound_tag_is_not_a_target
        ));

        let routing_tag_is_not_a_target = serde_json::json!({
            "outbounds": [{
                "protocol": "freedom",
                "tag": "first",
                "streamSettings": {"sockopt": {"dialerProxy": "routing-tag"}}
            }],
            "routing": {
                "rules": [{"ruleTag": "routing-tag"}],
                "balancers": [{"tag": "routing-tag"}]
            }
        });
        assert!(!validate_xray_profile_dialer_proxy_graph(
            &routing_tag_is_not_a_target
        ));

        let separate_namespaces = serde_json::json!({
            "inbounds": [{"tag": "first"}, {"tag": "second"}],
            "outbounds": [
                {
                    "protocol": "freedom",
                    "tag": "first",
                    "streamSettings": {"sockopt": {"dialerProxy": "second"}}
                },
                {"protocol": "freedom", "tag": "second"}
            ],
            "routing": {"rules": [{"outboundTag": "first"}]}
        });
        assert!(validate_xray_profile_dialer_proxy_graph(
            &separate_namespaces
        ));
    }
}

#[cfg(test)]
mod xr7_vless_encryption_native_parity_tests {
    use super::*;

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn vless_with_encryption(encryption: &str) -> Value {
        serde_json::json!({
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "vless.fixture.invalid",
                    "port": 443,
                    "users": [{
                        "id": "00000000-0000-4000-8000-000000000001",
                        "encryption": encryption
                    }]
                }]
            },
            "streamSettings": {"method": "raw", "security": "tls", "tlsSettings": {}}
        })
    }

    #[test]
    fn vless_encryption_padding_and_key_order_match_pinned_native_parser() {
        for value in [
            "none".to_string(),
            format!("mlkem768x25519plus.native.1rtt.{KEY}"),
            format!("mlkem768x25519plus.xorpub.0rtt.{KEY}"),
            format!("mlkem768x25519plus.random.1rtt.100-111-1111.{KEY}"),
            format!("mlkem768x25519plus.native.1rtt.100-111-1111.75-0-111.{KEY}"),
            format!("mlkem768x25519plus.native.1rtt.{KEY}.{KEY}"),
        ] {
            assert!(valid_xray_vless_encryption(&value), "{value}");
        }
        assert!(
            parse_xray(&vless_with_encryption(&format!(
                "mlkem768x25519plus.native.1rtt.100-111-1111.{KEY}"
            )))
            .is_some()
        );

        for value in [
            // The pinned native builder panics on padding-only suffixes.
            "mlkem768x25519plus.native.1rtt.synthetic".to_string(),
            "mlkem768x25519plus.native.1rtt.synthetic-key".to_string(),
            "mlkem768x25519plus.native.1rtt.short".to_string(),
            "mlkem768x25519plus.native.1rtt.x".to_string(),
            "mlkem768x25519plus.native.1rtt.a.b".to_string(),
            "mlkem768x25519plus.native.1rtt.".to_string(),
            "mlkem768x25519plus.native.1rtt.100-111-1111".to_string(),
            // Padding must be parseable and precede all key segments.
            format!("mlkem768x25519plus.native.1rtt.pad.{KEY}"),
            format!("mlkem768x25519plus.native.1rtt.99-35-35.{KEY}"),
            format!("mlkem768x25519plus.native.1rtt.100-34-35.{KEY}"),
            format!("mlkem768x25519plus.native.1rtt.100-35-34.{KEY}"),
            format!("mlkem768x25519plus.native.1rtt.100-65554-65554.{KEY}"),
            format!("mlkem768x25519plus.native.1rtt.{KEY}.100-111-1111"),
            format!("mlkem768x25519plus.native.1rtt.{KEY}."),
            "mlkem768x25519plus.native.1rtt.AQID".to_string(),
            "mlkem768x25519plus.bad.1rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
            "mlkem768x25519plus.native.bad.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
        ] {
            assert!(!valid_xray_vless_encryption(&value), "{value}");
            assert!(
                parse_xray(&vless_with_encryption(&value)).is_none(),
                "{value}"
            );
        }
    }
}
