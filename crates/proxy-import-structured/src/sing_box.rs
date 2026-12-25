//! sing-box outbound and nested TLS/transport conversion.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use proxy_import_model::{OptionEntry, Protocol, ProxyNode};
use serde_json::Value;

use super::SingBoxVersion;

use super::common::{
    credentials_valid, entries, has_only_keys, node, optional_bool, optional_string,
    optional_string_or_array, proto, push_option, push_string_option,
};

fn valid_singbox_sha256_pins(value: Option<&Value>) -> bool {
    value.is_none_or(|value| match value {
        Value::String(pin) => STANDARD.decode(pin).is_ok_and(|bytes| bytes.len() == 32),
        Value::Array(pins) => pins.iter().all(|pin| {
            pin.as_str()
                .is_some_and(|pin| STANDARD.decode(pin).is_ok_and(|bytes| bytes.len() == 32))
        }),
        _ => false,
    })
}

fn valid_singbox_headers(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        value.as_object().is_some_and(|headers| {
            headers.iter().all(|(name, value)| {
                !name.is_empty()
                    && !name.chars().any(char::is_control)
                    && match value {
                        Value::String(text) => !text
                            .chars()
                            .any(|ch| ch == '\r' || ch == '\n' || ch == '\0'),
                        Value::Array(values) => values.iter().all(|value| {
                            value.as_str().is_some_and(|text| {
                                !text
                                    .chars()
                                    .any(|ch| ch == '\r' || ch == '\n' || ch == '\0')
                            })
                        }),
                        _ => false,
                    }
            })
        })
    })
}

fn valid_singbox_server(value: &str) -> bool {
    !value.trim().is_empty()
        && !value
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
}

fn valid_singbox_spoof_name(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        value.as_str().is_some_and(|name| {
            name.is_empty()
                || (name.len() <= 253
                    && !name.chars().any(char::is_whitespace)
                    && !name.chars().any(char::is_control)
                    && name.parse::<std::net::IpAddr>().is_err())
        })
    })
}

fn valid_go_duration_text(value: &str) -> bool {
    if value == "0" {
        return true;
    }
    let value = value
        .strip_prefix('+')
        .or_else(|| value.strip_prefix('-'))
        .unwrap_or(value);
    if value.is_empty() {
        return false;
    }
    let mut rest = value;
    let mut total_nanos = 0.0_f64;
    let mut saw_component = false;
    while !rest.is_empty() {
        let number_end = rest
            .char_indices()
            .find_map(|(index, ch)| (!ch.is_ascii_digit() && ch != '.').then_some(index))
            .unwrap_or(rest.len());
        if number_end == 0 {
            return false;
        }
        let number = &rest[..number_end];
        if number.matches('.').count() > 1 {
            return false;
        }
        let Ok(amount) = number.parse::<f64>() else {
            return false;
        };
        if !amount.is_finite() || amount < 0.0 {
            return false;
        }
        rest = &rest[number_end..];
        let (unit, multiplier) = [
            ("ns", 1.0),
            ("us", 1_000.0),
            ("µs", 1_000.0),
            ("μs", 1_000.0),
            ("ms", 1_000_000.0),
            ("s", 1_000_000_000.0),
            ("m", 60_000_000_000.0),
            ("h", 3_600_000_000_000.0),
        ]
        .into_iter()
        .find(|(unit, _)| rest.starts_with(*unit))
        .unwrap_or(("", 0.0));
        if unit.is_empty() {
            return false;
        }
        total_nanos += amount * multiplier;
        if !total_nanos.is_finite() || total_nanos > i64::MAX as f64 {
            return false;
        }
        rest = &rest[unit.len()..];
        saw_component = true;
    }
    saw_component
}

fn valid_singbox_badoption_duration_value_is_zero(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        value
            .as_str()
            .is_some_and(valid_singbox_badoption_duration_is_zero)
    })
}

fn valid_singbox_badoption_duration_is_zero(value: &str) -> bool {
    if !valid_singbox_badoption_duration_text(value) {
        return false;
    }
    let mut rest = value
        .strip_prefix('+')
        .or_else(|| value.strip_prefix('-'))
        .unwrap_or(value);
    if rest == "0" {
        return true;
    }
    while !rest.is_empty() {
        let number_end = rest
            .char_indices()
            .find_map(|(index, ch)| (!ch.is_ascii_digit() && ch != '.').then_some(index))
            .unwrap_or(rest.len());
        let number = &rest[..number_end];
        let normalized_number = if number.starts_with('.') {
            format!("0{number}")
        } else if number.ends_with('.') {
            format!("{number}0")
        } else {
            number.to_owned()
        };
        let Ok(amount) = normalized_number.parse::<f64>() else {
            return false;
        };
        if amount != 0.0 {
            return false;
        }
        rest = &rest[number_end..];
        let unit = ["ns", "us", "µs", "μs", "ms", "s", "m", "h", "d"]
            .into_iter()
            .find(|unit| rest.starts_with(*unit));
        let Some(unit) = unit else {
            return false;
        };
        rest = &rest[unit.len()..];
    }
    true
}

fn valid_go_duration(value: Option<&Value>) -> bool {
    value.is_none_or(|value| value.as_str().is_some_and(valid_go_duration_text))
}

fn valid_go_duration_is_zero(value: &str) -> bool {
    if !valid_go_duration_text(value) {
        return false;
    }
    let mut rest = value
        .strip_prefix('+')
        .or_else(|| value.strip_prefix('-'))
        .unwrap_or(value);
    if rest == "0" {
        return true;
    }
    while !rest.is_empty() {
        let number_end = rest
            .char_indices()
            .find_map(|(index, ch)| (!ch.is_ascii_digit() && ch != '.').then_some(index))
            .unwrap_or(rest.len());
        let Ok(amount) = rest[..number_end].parse::<f64>() else {
            return false;
        };
        if amount != 0.0 {
            return false;
        }
        rest = &rest[number_end..];
        let Some(unit) = ["ns", "us", "µs", "μs", "ms", "s", "m", "h"]
            .into_iter()
            .find(|unit| rest.starts_with(*unit))
        else {
            return false;
        };
        rest = &rest[unit.len()..];
    }
    true
}

fn valid_singbox_badoption_duration(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        value
            .as_str()
            .is_some_and(valid_singbox_badoption_duration_text)
    })
}

fn valid_singbox_badoption_duration_text(value: &str) -> bool {
    if value == "0" {
        return true;
    }
    let mut rest = value
        .strip_prefix('+')
        .or_else(|| value.strip_prefix('-'))
        .unwrap_or(value);
    if rest.is_empty() {
        return false;
    }
    if rest == "0" {
        return true;
    }

    let mut total_nanos = 0.0_f64;
    let mut saw_component = false;
    while !rest.is_empty() {
        let number_end = rest
            .char_indices()
            .find_map(|(index, ch)| (!ch.is_ascii_digit() && ch != '.').then_some(index))
            .unwrap_or(rest.len());
        if number_end == 0 {
            return false;
        }
        let number = &rest[..number_end];
        if number.matches('.').count() > 1 || !number.chars().any(|ch| ch.is_ascii_digit()) {
            return false;
        }
        let normalized_number = if number.starts_with('.') {
            format!("0{number}")
        } else if number.ends_with('.') {
            format!("{number}0")
        } else {
            number.to_owned()
        };
        let Ok(amount) = normalized_number.parse::<f64>() else {
            return false;
        };
        if !amount.is_finite() || amount < 0.0 {
            return false;
        }
        rest = &rest[number_end..];
        let (unit, multiplier) = [
            ("ns", 1.0),
            ("us", 1_000.0),
            ("µs", 1_000.0),
            ("μs", 1_000.0),
            ("ms", 1_000_000.0),
            ("s", 1_000_000_000.0),
            ("m", 60_000_000_000.0),
            ("h", 3_600_000_000_000.0),
            ("d", 86_400_000_000_000.0),
        ]
        .into_iter()
        .find(|(unit, _)| rest.starts_with(*unit))
        .unwrap_or(("", 0.0));
        if unit.is_empty() {
            return false;
        }
        total_nanos += amount * multiplier;
        if !total_nanos.is_finite() || total_nanos > (1_u64 << 63) as f64 {
            return false;
        }
        rest = &rest[unit.len()..];
        saw_component = true;
    }
    saw_component
}

fn valid_nonnegative_go_duration(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        value.as_str().is_some_and(|duration| {
            valid_go_duration_text(duration)
                && (!duration.starts_with('-')
                    || valid_singbox_badoption_duration_is_zero(duration))
        })
    })
}

fn valid_singbox_tls_enum(value: Option<&Value>, allowed: &[&str]) -> bool {
    value.is_none_or(|value| {
        value
            .as_str()
            .is_some_and(|candidate| allowed.contains(&candidate))
    })
}

fn valid_singbox_utls(value: Option<&Value>) -> bool {
    let Some(value) = value else {
        return true;
    };
    let Some(utls) = value.as_object() else {
        return false;
    };
    optional_bool(utls.get("enabled"))
        && optional_string(utls.get("fingerprint"))
        && !utls
            .get("fingerprint")
            .and_then(Value::as_str)
            .is_some_and(|fingerprint| {
                !matches!(
                    fingerprint,
                    "" | "chrome"
                        | "firefox"
                        | "edge"
                        | "safari"
                        | "360"
                        | "qq"
                        | "ios"
                        | "android"
                        | "random"
                        | "randomized"
                )
            })
        && utls
            .keys()
            .all(|key| ["enabled", "fingerprint"].contains(&key.as_str()))
}

fn valid_singbox_reality(value: Option<&Value>) -> bool {
    let Some(value) = value else {
        return true;
    };
    let Some(reality) = value.as_object() else {
        return false;
    };
    optional_bool(reality.get("enabled"))
        && optional_string(reality.get("public_key"))
        && optional_string(reality.get("short_id"))
        && !reality
            .get("short_id")
            .and_then(Value::as_str)
            .is_some_and(|id| {
                id.len() > 16
                    || id.len() % 2 != 0
                    || !id.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
        && optional_string(reality.get("server_name"))
        && !(reality.get("enabled").and_then(Value::as_bool) == Some(true)
            && reality
                .get("public_key")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty))
        && reality
            .keys()
            .all(|key| ["enabled", "public_key", "short_id", "server_name"].contains(&key.as_str()))
}

fn valid_singbox_tls_system_engine_fields(
    object: &serde_json::Map<String, Value>,
    version: SingBoxVersion,
) -> bool {
    if object.get("enabled").and_then(Value::as_bool) != Some(true) {
        return true;
    }
    let engine = object.get("engine").and_then(Value::as_str).unwrap_or("go");
    if engine.is_empty() || engine == "go" {
        return true;
    }
    let enabled = |key: &str| object.get(key).and_then(Value::as_bool) == Some(true);
    let nested_enabled = |key: &str| {
        object
            .get(key)
            .and_then(Value::as_object)
            .and_then(|nested| nested.get("enabled"))
            .and_then(Value::as_bool)
            == Some(true)
    };
    let list_nonempty = |key: &str| {
        object.get(key).is_some_and(|value| match value {
            Value::String(text) => !text.is_empty(),
            Value::Array(values) => !values.is_empty(),
            _ => false,
        })
    };
    let path_nonempty = |key: &str| {
        object
            .get(key)
            .and_then(Value::as_str)
            .is_some_and(|path| !path.is_empty())
    };
    let fragment_enabled = match version {
        SingBoxVersion::V1_14_10 => enabled("fragment"),
        SingBoxVersion::V1_15_0Beta4 => {
            enabled("fragment")
                || object
                    .get("fragment")
                    .and_then(Value::as_str)
                    .is_some_and(|value| !value.is_empty())
        }
    };
    if enabled("disable_sni")
        || list_nonempty("cipher_suites")
        || list_nonempty("curve_preferences")
        || list_nonempty("client_certificate")
        || path_nonempty("client_certificate_path")
        || list_nonempty("client_key")
        || path_nonempty("client_key_path")
        || fragment_enabled
        || enabled("record_fragment")
        || enabled("kernel_tx")
        || enabled("kernel_rx")
        || nested_enabled("ech")
        || nested_enabled("utls")
        || nested_enabled("reality")
        || path_nonempty("spoof")
        || path_nonempty("spoof_method")
    {
        return false;
    }
    let has_public_key_pins = object
        .get("certificate_public_key_sha256")
        .is_some_and(|value| match value {
            Value::String(text) => !text.is_empty(),
            Value::Array(values) => !values.is_empty(),
            _ => false,
        });
    let has_custom_certificate = list_nonempty("certificate") || path_nonempty("certificate_path");
    !(has_public_key_pins && has_custom_certificate)
}

fn valid_singbox_tls_string_list(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        value.is_null()
            || match value {
                Value::String(_) => true,
                Value::Array(items) => items.iter().all(Value::is_string),
                _ => false,
            }
    })
}

fn valid_singbox_tls_list(value: Option<&Value>, allowed: &[&str]) -> bool {
    value.is_none_or(|value| match value {
        Value::String(candidate) => allowed.contains(&candidate.as_str()),
        Value::Array(items) => items.iter().all(|item| {
            item.as_str()
                .is_some_and(|candidate| allowed.contains(&candidate))
        }),
        _ => false,
    })
}

fn valid_singbox_ech_pem(lines: &[&str]) -> bool {
    if lines.is_empty() {
        return true;
    }
    if lines.len() < 3
        || lines.first() != Some(&"-----BEGIN ECH CONFIGS-----")
        || lines.last() != Some(&"-----END ECH CONFIGS-----")
    {
        return false;
    }
    let body = lines[1..lines.len() - 1].join("");
    !body.is_empty()
        && !body.bytes().any(|byte| byte.is_ascii_whitespace())
        && STANDARD.decode(body).is_ok_and(|bytes| !bytes.is_empty())
}

fn valid_singbox_ech_config(value: Option<&Value>) -> bool {
    value.is_none_or(|value| match value {
        Value::String(config) => {
            if config.is_empty() {
                true
            } else {
                valid_singbox_ech_pem(&config.lines().collect::<Vec<_>>())
            }
        }
        Value::Array(lines) => {
            let Some(lines) = lines.iter().map(Value::as_str).collect::<Option<Vec<_>>>() else {
                return false;
            };
            valid_singbox_ech_pem(&lines)
        }
        _ => false,
    })
}

fn valid_singbox_ech(value: Option<&Value>) -> bool {
    let Some(ech) = value else {
        return true;
    };
    let Some(object) = ech.as_object() else {
        return false;
    };
    let has_inline_config = object.get("config").is_some_and(|config| match config {
        Value::String(value) => !value.is_empty(),
        Value::Array(values) => !values.is_empty(),
        _ => false,
    });
    let has_config_path = object
        .get("config_path")
        .and_then(Value::as_str)
        .is_some_and(|path| !path.is_empty());
    optional_bool(object.get("enabled"))
        && optional_string_or_array(object.get("config"))
        && valid_singbox_ech_config(object.get("config"))
        && optional_string(object.get("config_path"))
        && !(has_inline_config && has_config_path)
        && optional_string(object.get("query_server_name"))
        && object.keys().all(|key| {
            [
                "enabled",
                "config",
                "config_path",
                "query_server_name",
                "pq_signature_schemes_enabled",
                "dynamic_record_sizing_disabled",
            ]
            .contains(&key.as_str())
        })
        && [
            "pq_signature_schemes_enabled",
            "dynamic_record_sizing_disabled",
        ]
        .iter()
        .all(|key| optional_bool(object.get(*key)))
}

fn valid_singbox_domain_resolver(value: Option<&Value>) -> bool {
    value.is_none_or(|value| match value {
        Value::Null | Value::String(_) => true,
        Value::Object(object) => {
            let strategy_valid = optional_string(object.get("strategy"))
                && object
                    .get("strategy")
                    .and_then(Value::as_str)
                    .is_none_or(|strategy| {
                        [
                            "",
                            "as_is",
                            "prefer_ipv4",
                            "prefer_ipv6",
                            "ipv4_only",
                            "ipv6_only",
                        ]
                        .contains(&strategy)
                    });
            let rewrite_ttl_valid = object.get("rewrite_ttl").is_none_or(|ttl| {
                ttl.is_null() || ttl.as_u64().is_some_and(|number| number <= u32::MAX as u64)
            });
            let client_subnet_valid = object
                .get("client_subnet")
                .is_none_or(|subnet| subnet.is_null() || valid_singbox_prefix(subnet));
            object
                .get("server")
                .and_then(Value::as_str)
                .is_some_and(|server| {
                    !server.is_empty()
                        && optional_string(object.get("timeout"))
                        && valid_singbox_badoption_duration(object.get("timeout"))
                        && strategy_valid
                        && optional_bool(object.get("disable_cache"))
                        && optional_bool(object.get("disable_optimistic_cache"))
                        && rewrite_ttl_valid
                        && client_subnet_valid
                        && has_only_keys(
                            value,
                            &[
                                "server",
                                "timeout",
                                "strategy",
                                "disable_cache",
                                "disable_optimistic_cache",
                                "rewrite_ttl",
                                "client_subnet",
                            ],
                        )
                })
        }
        _ => false,
    })
}

fn valid_singbox_network_type(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        if value.is_null() {
            return true;
        }
        let valid = |item: &Value| {
            item.as_str()
                .is_some_and(|kind| ["wifi", "cellular", "ethernet", "other"].contains(&kind))
        };
        match value {
            Value::String(_) => valid(value),
            Value::Array(items) => items.iter().all(valid),
            _ => false,
        }
    })
}

/// Exact endpoint names registered by the pinned sing-box build.
pub(super) fn valid_singbox_endpoint_type(kind: &str, version: SingBoxVersion) -> bool {
    let common = matches!(
        kind,
        "wireguard" | "openconnect" | "openvpn-client" | "openvpn-server" | "tailscale"
    );
    common
        || (version == SingBoxVersion::V1_15_0Beta4
            && matches!(
                kind,
                "ikev2-client"
                    | "ikev2-server"
                    | "sstp-client"
                    | "sstp-server"
                    | "masque-client"
                    | "masque-server"
            ))
}

/// Validate the version-sensitive address representation shared by dialer options.
pub(super) fn valid_singbox_versioned_bind_addresses(
    value: &Value,
    version: SingBoxVersion,
) -> bool {
    fn valid_address(value: &Value, version: SingBoxVersion) -> bool {
        if value.is_null() {
            return true;
        }
        let Some(text) = value.as_str() else {
            return false;
        };
        match version {
            SingBoxVersion::V1_14_10 => text.parse::<std::net::IpAddr>().is_ok(),
            SingBoxVersion::V1_15_0Beta4 => {
                text.parse::<std::net::IpAddr>().is_ok()
                    || valid_singbox_prefix(&Value::String(text.to_owned()))
            }
        }
    }

    match value {
        Value::Object(object) => {
            ["inet4_bind_address", "inet6_bind_address"]
                .iter()
                .all(|key| {
                    object
                        .get(*key)
                        .is_none_or(|address| valid_address(address, version))
                })
                && object
                    .values()
                    .all(|child| valid_singbox_versioned_bind_addresses(child, version))
        }
        Value::Array(items) => items
            .iter()
            .all(|child| valid_singbox_versioned_bind_addresses(child, version)),
        _ => true,
    }
}

fn valid_singbox_dial_fields(value: &Value) -> bool {
    let disable_default_bind = value
        .get("bind_interface")
        .and_then(Value::as_str)
        .is_some_and(|interface| !interface.is_empty())
        || value
            .get("inet4_bind_address")
            .is_some_and(|address| !address.is_null())
        || value
            .get("inet6_bind_address")
            .is_some_and(|address| !address.is_null());
    let network_strategy_present = value
        .get("network_strategy")
        .is_some_and(|strategy| !strategy.is_null());
    let network_type_nonempty =
        value
            .get("network_type")
            .is_some_and(|network_type| match network_type {
                Value::String(network_type) => !network_type.is_empty(),
                Value::Array(network_type) => !network_type.is_empty(),
                _ => false,
            });
    let fallback_network_type_present = value
        .get("fallback_network_type")
        .is_some_and(|network_type| !network_type.is_null());
    let network_strategy_conflict = (disable_default_bind
        || value.get("tcp_fast_open").and_then(Value::as_bool) == Some(true))
        && (network_strategy_present
            || (network_type_nonempty
                && !fallback_network_type_present
                && valid_singbox_badoption_duration_value_is_zero(value.get("fallback_delay"))));
    ["detour", "bind_interface", "protect_path", "netns"]
        .iter()
        .all(|key| optional_string(value.get(*key)))
        && value.get("inet4_bind_address").is_none_or(|address| {
            address.is_null()
                || address
                    .as_str()
                    .is_some_and(|address| valid_singbox_ip_address_family(address, true))
        })
        && value.get("inet6_bind_address").is_none_or(|address| {
            address.is_null()
                || address
                    .as_str()
                    .is_some_and(|address| valid_singbox_ip_address_family(address, false))
        })
        && [
            "bind_address_no_port",
            "reuse_addr",
            "tcp_fast_open",
            "tcp_multi_path",
            "disable_tcp_keep_alive",
            "udp_fragment",
        ]
        .iter()
        .all(|key| optional_bool(value.get(*key)))
        && [
            "connect_timeout",
            "tcp_keep_alive",
            "tcp_keep_alive_interval",
            "fallback_delay",
        ]
        .iter()
        .all(|key| valid_singbox_badoption_duration(value.get(*key)))
        && value.get("routing_mark").is_none_or(|mark| match mark {
            Value::Number(number) => number
                .as_u64()
                .is_some_and(|number| number <= u32::MAX as u64),
            Value::String(text) => {
                let (radix, digits) = if let Some(digits) =
                    text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"))
                {
                    (16, digits)
                } else if let Some(digits) =
                    text.strip_prefix("0b").or_else(|| text.strip_prefix("0B"))
                {
                    (2, digits)
                } else if let Some(digits) =
                    text.strip_prefix("0o").or_else(|| text.strip_prefix("0O"))
                {
                    (8, digits)
                } else if text.len() > 1 && text.starts_with('0') {
                    (8, &text[1..])
                } else {
                    (10, text.as_str())
                };
                !digits.is_empty() && u32::from_str_radix(digits, radix).is_ok()
            }
            _ => false,
        })
        && value.get("domain_resolver").is_none_or(|resolver| {
            resolver.is_null() || valid_singbox_domain_resolver(Some(resolver))
        })
        && value.get("network_strategy").is_none_or(|strategy| {
            strategy.is_null()
                || strategy
                    .as_str()
                    .is_some_and(|strategy| ["default", "fallback", "hybrid"].contains(&strategy))
        })
        && valid_singbox_network_type(value.get("network_type"))
        && valid_singbox_network_type(value.get("fallback_network_type"))
        && optional_string(value.get("domain_strategy"))
        && value
            .get("domain_strategy")
            .and_then(Value::as_str)
            .is_none_or(|strategy| {
                [
                    "",
                    "as_is",
                    "prefer_ipv4",
                    "prefer_ipv6",
                    "ipv4_only",
                    "ipv6_only",
                ]
                .contains(&strategy)
            })
        && !network_strategy_conflict
}

fn valid_singbox_dial_fields_for_version(value: &Value, version: SingBoxVersion) -> bool {
    let detour_valid = match version {
        SingBoxVersion::V1_14_10 => optional_string(value.get("detour")),
        SingBoxVersion::V1_15_0Beta4 => value.get("detour").is_none_or(|detour| {
            detour.is_null()
                || detour.is_string()
                || detour
                    .as_object()
                    .and_then(|object| object.get("tag"))
                    .and_then(Value::as_str)
                    .is_some_and(|tag| !tag.is_empty())
        }),
    };
    if !detour_valid {
        return false;
    }
    let mut value_without_detour = value.clone();
    if let Some(object) = value_without_detour.as_object_mut() {
        object.remove("detour");
    }
    valid_singbox_dial_fields(&value_without_detour)
        && valid_singbox_versioned_bind_addresses(value, version)
}

fn valid_singbox_listable_strings(value: Option<&Value>) -> bool {
    value.is_none_or(|value| match value {
        Value::Null | Value::String(_) => true,
        Value::Array(items) => items.iter().all(|item| item.is_string() || item.is_null()),
        _ => false,
    })
}

fn valid_singbox_prefix(value: &Value) -> bool {
    let Some((address, prefix)) = value.as_str().and_then(|value| value.split_once('/')) else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    match address.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => prefix <= 32,
        Ok(std::net::IpAddr::V6(_)) => prefix <= 128,
        Err(_) => false,
    }
}

fn valid_singbox_listable_prefixes(value: Option<&Value>) -> bool {
    value.is_none_or(|value| match value {
        Value::String(_) => valid_singbox_prefix(value),
        Value::Array(items) => items.iter().all(valid_singbox_prefix),
        _ => false,
    })
}

fn valid_singbox_openvpn_remote(value: &Value) -> bool {
    let Some(server) = value.get("server").and_then(Value::as_str) else {
        return false;
    };
    let port = value.get("server_port").and_then(Value::as_u64);
    valid_singbox_server(server)
        && port.is_some_and(|port| (1..=u16::MAX as u64).contains(&port))
        && optional_string(value.get("network"))
        && value
            .get("network")
            .and_then(Value::as_str)
            .is_none_or(|network| ["udp", "udp4", "udp6", "tcp", "tcp4", "tcp6"].contains(&network))
        && has_only_keys(value, &["server", "server_port", "network"])
}

fn valid_singbox_openvpn_tls(value: &Value) -> bool {
    let allowed = [
        "server_name",
        "server_name_type",
        "certificate",
        "certificate_path",
        "client_certificate",
        "client_certificate_path",
        "client_key",
        "client_key_path",
        "peer_fingerprint",
        "crl_path",
        "remote_certificate_ku",
        "remote_certificate_eku",
        "remote_certificate_tls",
        "certificate_profile",
        "ns_certificate_type",
        "version_min",
        "version_max",
        "cipher",
        "groups",
        "control_wrap",
    ];
    if !has_only_keys(value, &allowed)
        || [
            "server_name",
            "certificate_path",
            "client_certificate_path",
            "client_key_path",
            "crl_path",
            "remote_certificate_eku",
            "cipher",
            "groups",
        ]
        .iter()
        .any(|key| !optional_string(value.get(*key)))
        || [
            "certificate",
            "client_certificate",
            "client_key",
            "peer_fingerprint",
            "remote_certificate_ku",
        ]
        .iter()
        .any(|key| !valid_singbox_listable_strings(value.get(*key)))
        || !valid_singbox_tls_enum(
            value.get("server_name_type"),
            &["", "subject", "name", "name-prefix"],
        )
        || !valid_singbox_tls_enum(
            value.get("remote_certificate_tls"),
            &["", "server", "client", "none"],
        )
        || !valid_singbox_tls_enum(
            value.get("certificate_profile"),
            &["", "legacy", "preferred", "insecure", "suiteb"],
        )
        || !valid_singbox_tls_enum(value.get("ns_certificate_type"), &["", "server", "client"])
        || !valid_singbox_tls_enum(value.get("version_min"), &["", "1.0", "1.1", "1.2", "1.3"])
        || !valid_singbox_tls_enum(value.get("version_max"), &["", "1.0", "1.1", "1.2", "1.3"])
    {
        return false;
    }
    if value
        .get("remote_certificate_eku")
        .and_then(Value::as_str)
        .is_some_and(|eku| !eku.is_empty())
        && value
            .get("remote_certificate_tls")
            .and_then(Value::as_str)
            .is_some_and(|tls| !tls.is_empty())
    {
        return false;
    }
    value.get("control_wrap").is_none_or(|control| {
        let kind = control.get("type").and_then(Value::as_str).unwrap_or("");
        let key_set = control.get("key").is_some_and(|key| match key {
            Value::String(value) => !value.is_empty(),
            Value::Array(values) => {
                !values.is_empty()
                    && values
                        .iter()
                        .all(|value| value.as_str().is_some_and(|value| !value.is_empty()))
            }
            _ => false,
        });
        let path_set = control
            .get("key_path")
            .and_then(Value::as_str)
            .is_some_and(|path| !path.is_empty());
        let direction = control
            .get("direction")
            .and_then(Value::as_str)
            .unwrap_or("");
        let has_options = !kind.is_empty() || key_set || path_set || !direction.is_empty();
        has_only_keys(control, &["type", "key", "key_path", "direction"])
            && optional_string(control.get("type"))
            && optional_string(control.get("key_path"))
            && valid_singbox_listable_strings(control.get("key"))
            && valid_singbox_tls_enum(
                control.get("type"),
                &["", "tls_auth", "tls_crypt", "tls_crypt_v2"],
            )
            && valid_singbox_tls_enum(control.get("direction"), &["", "server", "client"])
            && (!has_options || !kind.is_empty())
            && (kind.is_empty() || key_set || path_set)
            && (control
                .get("direction")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
                || kind == "tls_auth")
    })
}

fn singbox_openvpn_duration_is_active(value: Option<&Value>) -> bool {
    value.and_then(Value::as_str).is_some_and(|value| {
        !matches!(
            value,
            "0" | "0s" | "0ns" | "0us" | "0µs" | "0μs" | "0ms" | "0m" | "0h" | "0d"
        )
    })
}

pub(super) fn valid_singbox_openvpn_client_endpoint(
    value: &Value,
    version: SingBoxVersion,
) -> bool {
    let mut allowed = vec![
        "type",
        "tag",
        "mode",
        "server",
        "server_port",
        "servers",
        "remote_random",
        "network",
        "address",
        "peer_address",
        "peer_address_ipv6",
        "topology",
        "username",
        "password",
        "auth_retry",
        "static_challenge",
        "static_challenge_echo",
        "static_key",
        "static_key_path",
        "key_direction",
        "tls",
        "cipher",
        "data_ciphers",
        "data_ciphers_fallback",
        "auth",
        "mss_fix",
        "mss_fix_disabled",
        "mss_fix_mode",
        "fragment",
        "replay_window",
        "replay_window_time",
        "compression",
        "compression_lzo",
        "allow_compression",
        "route_no_pull",
        "pull_filters",
        "routes",
        "route_gateway",
        "route_metric",
        "redirect_gateway",
        "redirect_gateway_flags",
        "redirect_private",
        "block_ipv6",
        "ping_interval",
        "ping_restart",
        "ping_restart_disabled",
        "renegotiate_interval",
        "renegotiate_disabled",
        "renegotiate_bytes",
        "renegotiate_packets",
        "tls_timeout",
        "handshake_window",
        "explicit_exit_notify",
        "udp_timeout",
        "system",
        "name",
        "mtu",
        "udp_mapping",
        "udp_filtering",
        "udp_nat_max",
        "detour",
        "bind_interface",
        "inet4_bind_address",
        "inet6_bind_address",
        "bind_address_no_port",
        "protect_path",
        "routing_mark",
        "reuse_addr",
        "netns",
        "connect_timeout",
        "tcp_fast_open",
        "tcp_multi_path",
        "disable_tcp_keep_alive",
        "tcp_keep_alive",
        "tcp_keep_alive_interval",
        "udp_fragment",
        "domain_resolver",
        "network_strategy",
        "network_type",
        "fallback_network_type",
        "fallback_delay",
        "domain_strategy",
    ];
    if version == SingBoxVersion::V1_15_0Beta4 {
        allowed.push("on_demand");
    }
    if !has_only_keys(value, &allowed)
        || value.get("type").and_then(Value::as_str) != Some("openvpn-client")
        || value.get("tag").is_some_and(|tag| !tag.is_string())
        || !valid_singbox_dial_fields_for_version(value, version)
        || !optional_bool(value.get("on_demand"))
    {
        return false;
    }
    for key in [
        "server",
        "mode",
        "network",
        "topology",
        "username",
        "password",
        "auth_retry",
        "static_challenge",
        "static_key_path",
        "key_direction",
        "cipher",
        "data_ciphers_fallback",
        "auth",
        "mss_fix_mode",
        "compression",
        "compression_lzo",
        "allow_compression",
        "name",
    ] {
        if !optional_string(value.get(key)) {
            return false;
        }
    }
    for key in [
        "remote_random",
        "static_challenge_echo",
        "mss_fix_disabled",
        "route_no_pull",
        "redirect_gateway",
        "redirect_private",
        "block_ipv6",
        "ping_restart_disabled",
        "renegotiate_disabled",
        "system",
    ] {
        if !optional_bool(value.get(key)) {
            return false;
        }
    }
    for key in ["static_key", "data_ciphers", "redirect_gateway_flags"] {
        if !valid_singbox_listable_strings(value.get(key)) {
            return false;
        }
    }
    for key in ["address", "routes"] {
        if !valid_singbox_listable_prefixes(value.get(key)) {
            return false;
        }
    }
    for key in ["peer_address", "peer_address_ipv6", "route_gateway"] {
        if value.get(key).is_some_and(|address| {
            address
                .as_str()
                .is_none_or(|address| address.parse::<std::net::IpAddr>().is_err())
        }) {
            return false;
        }
    }
    if value
        .get("peer_address")
        .and_then(Value::as_str)
        .is_some_and(|address| {
            !address
                .parse::<std::net::IpAddr>()
                .is_ok_and(|address| address.is_ipv4())
        })
        || value
            .get("peer_address_ipv6")
            .and_then(Value::as_str)
            .is_some_and(|address| {
                !address
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|address| address.is_ipv6())
            })
    {
        return false;
    }
    for key in [
        "mss_fix",
        "fragment",
        "replay_window",
        "explicit_exit_notify",
        "mtu",
        "udp_nat_max",
    ] {
        if value.get(key).is_some_and(|number| {
            number
                .as_u64()
                .is_none_or(|number| number > u32::MAX as u64)
        }) {
            return false;
        }
    }
    for key in ["renegotiate_bytes", "renegotiate_packets"] {
        if value
            .get(key)
            .is_some_and(|number| number.as_u64().is_none())
        {
            return false;
        }
    }
    if value
        .get("route_metric")
        .is_some_and(|number| number.as_i64().is_none())
        || !valid_go_duration(value.get("replay_window_time"))
        || (value
            .get("mss_fix_mode")
            .and_then(Value::as_str)
            .is_some_and(|mode| !mode.is_empty())
            && value.get("mss_fix").and_then(Value::as_u64).unwrap_or(0) == 0)
        || !valid_go_duration(value.get("ping_interval"))
        || !valid_go_duration(value.get("ping_restart"))
        || !valid_go_duration(value.get("renegotiate_interval"))
        || !valid_go_duration(value.get("tls_timeout"))
        || !valid_go_duration(value.get("handshake_window"))
        || value.get("udp_timeout").is_some_and(|timeout| {
            timeout
                .as_u64()
                .is_none_or(|seconds| seconds > u32::MAX as u64)
                && !timeout.as_str().is_some_and(valid_go_duration_text)
        })
        || !valid_singbox_tls_enum(value.get("mode"), &["", "tls", "static_key"])
        || !valid_singbox_tls_enum(
            value.get("network"),
            &["", "udp", "udp4", "udp6", "tcp", "tcp4", "tcp6"],
        )
        || !valid_singbox_tls_enum(value.get("topology"), &["", "net30", "p2p", "subnet"])
        || !valid_singbox_tls_enum(
            value.get("auth_retry"),
            &["", "none", "nointeract", "interact"],
        )
        || !valid_singbox_tls_enum(value.get("key_direction"), &["", "server", "client"])
        || !valid_singbox_tls_enum(value.get("mss_fix_mode"), &["", "mtu", "fixed"])
        || !valid_singbox_tls_enum(
            value.get("compression"),
            &[
                "", "none", "no", "lz4", "lz4-v2", "stub", "stub-v2", "disabled", "off",
            ],
        )
        || !valid_singbox_tls_enum(
            value.get("compression_lzo"),
            &[
                "", "none", "no", "yes", "adaptive", "asym", "disabled", "off",
            ],
        )
        || !valid_singbox_tls_enum(value.get("allow_compression"), &["", "no", "asym", "yes"])
        || !valid_singbox_tls_enum(
            value.get("udp_mapping"),
            &[
                "",
                "endpoint_independent",
                "address_dependent",
                "address_and_port_dependent",
            ],
        )
        || !valid_singbox_tls_enum(
            value.get("udp_filtering"),
            &[
                "",
                "endpoint_independent",
                "address_dependent",
                "address_and_port_dependent",
            ],
        )
    {
        return false;
    }
    if value.get("servers").is_some_and(|servers| {
        servers.as_array().is_none_or(|servers| {
            servers
                .iter()
                .any(|server| !valid_singbox_openvpn_remote(server))
        })
    }) || value
        .get("server_port")
        .is_some_and(|port| port.as_u64().is_none_or(|port| port > u16::MAX as u64))
    {
        return false;
    }
    let server = value
        .get("server")
        .and_then(Value::as_str)
        .filter(|server| !server.is_empty());
    if let Some(server) = server {
        if !valid_singbox_server(server)
            || value
                .get("servers")
                .and_then(Value::as_array)
                .is_some_and(|servers| !servers.is_empty())
            || value
                .get("server_port")
                .and_then(Value::as_u64)
                .is_none_or(|port| !(1..=u16::MAX as u64).contains(&port))
        {
            return false;
        }
    } else {
        let Some(servers) = value.get("servers").and_then(Value::as_array) else {
            return false;
        };
        if servers.is_empty()
            || servers
                .iter()
                .any(|server| !valid_singbox_openvpn_remote(server))
        {
            return false;
        }
    }
    if value.get("pull_filters").is_some_and(|filters| {
        filters.as_array().is_none_or(|filters| {
            filters.iter().any(|filter| {
                !has_only_keys(filter, &["action", "text"])
                    || !valid_singbox_tls_enum(
                        filter.get("action"),
                        &["accept", "ignore", "reject"],
                    )
                    || filter.get("text").and_then(Value::as_str).is_none()
            })
        })
    }) {
        return false;
    }
    let mode = value.get("mode").and_then(Value::as_str).unwrap_or("tls");
    if mode == "tls" {
        if value
            .get("tls")
            .is_none_or(|tls| !valid_singbox_openvpn_tls(tls))
            || value.get("static_key").is_some_and(|key| match key {
                Value::String(value) => !value.is_empty(),
                Value::Array(values) => !values.is_empty(),
                _ => false,
            })
            || value
                .get("static_key_path")
                .and_then(Value::as_str)
                .is_some_and(|path| !path.is_empty())
            || value
                .get("key_direction")
                .and_then(Value::as_str)
                .is_some_and(|direction| !direction.is_empty())
            || value
                .get("cipher")
                .and_then(Value::as_str)
                .is_some_and(|cipher| !cipher.is_empty())
        {
            return false;
        }
    } else {
        if value.get("tls").is_some()
            || value.get("static_key").is_none_or(|key| match key {
                Value::String(value) => value.is_empty(),
                Value::Array(values) => {
                    values.is_empty()
                        || values
                            .iter()
                            .any(|value| value.as_str().is_none_or(str::is_empty))
                }
                _ => true,
            }) && value
                .get("static_key_path")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
            || value
                .get("username")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.is_empty())
            || value
                .get("password")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.is_empty())
            || value
                .get("auth_retry")
                .and_then(Value::as_str)
                .is_some_and(|value| !matches!(value, "" | "none"))
            || value
                .get("static_challenge")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.is_empty())
            || value.get("static_challenge_echo").and_then(Value::as_bool) == Some(true)
            || value.get("route_no_pull").and_then(Value::as_bool) == Some(true)
            || value.get("pull_filters").is_some_and(|filters| {
                filters
                    .as_array()
                    .is_some_and(|filters| !filters.is_empty())
            })
            || value.get("renegotiate_disabled").and_then(Value::as_bool) == Some(true)
            || ["renegotiate_bytes", "renegotiate_packets"]
                .iter()
                .any(|key| {
                    value
                        .get(*key)
                        .and_then(Value::as_u64)
                        .is_some_and(|number| number > 0)
                })
            || ["renegotiate_interval", "tls_timeout", "handshake_window"]
                .iter()
                .any(|key| singbox_openvpn_duration_is_active(value.get(*key)))
            || ["data_ciphers", "data_ciphers_fallback"].iter().any(|key| {
                value.get(*key).is_some_and(|value| match value {
                    Value::Array(items) => !items.is_empty(),
                    Value::String(text) => !text.is_empty(),
                    _ => false,
                })
            })
        {
            return false;
        }
        let addresses = value.get("address");
        let addresses = match addresses {
            Some(Value::String(_)) => vec![addresses.unwrap()],
            Some(Value::Array(items)) => items.iter().collect(),
            _ => Vec::new(),
        };
        if addresses.is_empty() {
            return false;
        }
        let has_ipv4 = addresses.iter().any(|address| {
            address
                .as_str()
                .and_then(|address| address.split_once('/'))
                .and_then(|(address, _)| address.parse::<std::net::IpAddr>().ok())
                .is_some_and(|address| address.is_ipv4())
        });
        let has_ipv6 = addresses.iter().any(|address| {
            address
                .as_str()
                .and_then(|address| address.split_once('/'))
                .and_then(|(address, _)| address.parse::<std::net::IpAddr>().ok())
                .is_some_and(|address| address.is_ipv6())
        });
        if (has_ipv4 && value.get("peer_address").is_none())
            || (has_ipv6 && value.get("peer_address_ipv6").is_none())
            || (value.get("peer_address").is_some() && !has_ipv4)
            || (value.get("peer_address_ipv6").is_some() && !has_ipv6)
        {
            return false;
        }
    }
    true
}

fn valid_singbox_wireguard_key(value: Option<&Value>, required: bool) -> bool {
    match value {
        None => !required,
        Some(Value::String(encoded)) if !encoded.is_empty() => STANDARD
            .decode(encoded.replace(['\r', '\n'], ""))
            .is_ok_and(|decoded| decoded.len() == 32 && decoded.iter().any(|byte| *byte != 0)),
        Some(Value::String(_)) => !required,
        _ => false,
    }
}

fn valid_singbox_wireguard_reserved(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::String(encoded)) => base64::engine::general_purpose::STANDARD
            .decode(encoded.replace(['\r', '\n'], ""))
            .is_ok_and(|bytes| bytes.is_empty() || bytes.len() == 3),
        Some(Value::Array(bytes)) if bytes.is_empty() => true,
        Some(Value::Array(bytes)) if bytes.len() == 3 => bytes
            .iter()
            .all(|byte| byte.as_u64().is_some_and(|byte| byte <= u8::MAX as u64)),
        _ => false,
    }
}

fn valid_singbox_wireguard_peer(value: &Value, version: SingBoxVersion) -> bool {
    let mut allowed = vec![
        "address",
        "port",
        "public_key",
        "pre_shared_key",
        "allowed_ips",
        "persistent_keepalive_interval",
        "reserved",
    ];
    if version == SingBoxVersion::V1_15_0Beta4 {
        allowed.push("tag");
    }
    if !has_only_keys(value, &allowed)
        || !optional_string(value.get("address"))
        || !optional_string(value.get("public_key"))
        || !optional_string(value.get("pre_shared_key"))
        || value
            .get("tag")
            .is_some_and(|tag| tag.as_str().is_none_or(|tag| tag.is_empty()))
        || value
            .get("port")
            .is_some_and(|port| port.as_u64().is_none_or(|port| port > u16::MAX as u64))
        || value
            .get("persistent_keepalive_interval")
            .is_some_and(|interval| {
                interval
                    .as_u64()
                    .is_none_or(|interval| interval > u16::MAX as u64)
            })
        || !valid_singbox_wireguard_key(value.get("public_key"), true)
        || !valid_singbox_wireguard_key(value.get("pre_shared_key"), false)
    {
        return false;
    }
    if value
        .get("address")
        .and_then(Value::as_str)
        .is_some_and(|address| address.is_empty() || !valid_singbox_server(address))
    {
        return false;
    }
    match value.get("allowed_ips") {
        None | Some(Value::Null) if version == SingBoxVersion::V1_15_0Beta4 => {}
        None | Some(Value::Null) => return false,
        Some(allowed_ips) => {
            let allowed_nonempty = match allowed_ips {
                Value::String(prefix) => !prefix.is_empty(),
                Value::Array(prefixes) => !prefixes.is_empty(),
                _ => false,
            };
            if !allowed_nonempty || !valid_singbox_listable_prefixes(Some(allowed_ips)) {
                return false;
            }
        }
    }
    valid_singbox_wireguard_reserved(value.get("reserved"))
}

pub(super) fn valid_singbox_wireguard_endpoint(value: &Value, version: SingBoxVersion) -> bool {
    let mut allowed = vec![
        "type",
        "tag",
        "system",
        "name",
        "mtu",
        "address",
        "private_key",
        "listen_port",
        "peers",
        "udp_timeout",
        "udp_mapping",
        "udp_filtering",
        "udp_nat_max",
        "workers",
        "detour",
        "bind_interface",
        "inet4_bind_address",
        "inet6_bind_address",
        "bind_address_no_port",
        "protect_path",
        "routing_mark",
        "reuse_addr",
        "netns",
        "connect_timeout",
        "tcp_fast_open",
        "tcp_multi_path",
        "disable_tcp_keep_alive",
        "tcp_keep_alive",
        "tcp_keep_alive_interval",
        "udp_fragment",
        "domain_resolver",
        "network_strategy",
        "network_type",
        "fallback_network_type",
        "fallback_delay",
        "domain_strategy",
    ];
    if version == SingBoxVersion::V1_15_0Beta4 {
        allowed.push("on_demand");
    }
    if !has_only_keys(value, &allowed)
        || value.get("type").and_then(Value::as_str) != Some("wireguard")
        || value.get("tag").is_some_and(|tag| !tag.is_string())
        || !valid_singbox_dial_fields_for_version(value, version)
        || !optional_bool(value.get("system"))
        || !optional_bool(value.get("on_demand"))
        || !optional_string(value.get("name"))
        || value
            .get("mtu")
            .is_some_and(|mtu| mtu.as_u64().is_none_or(|mtu| mtu > u32::MAX as u64))
        || value
            .get("listen_port")
            .is_some_and(|port| port.as_u64().is_none_or(|port| port > u16::MAX as u64))
        || value.get("workers").is_some_and(|workers| {
            workers.as_i64().is_none()
                && workers
                    .as_u64()
                    .is_none_or(|workers| workers > i64::MAX as u64)
        })
        || value
            .get("udp_nat_max")
            .is_some_and(|limit| limit.as_u64().is_none_or(|limit| limit > u32::MAX as u64))
        || !valid_go_duration(value.get("udp_timeout"))
        || !valid_singbox_tls_enum(
            value.get("udp_mapping"),
            &[
                "",
                "endpoint_independent",
                "address_dependent",
                "address_and_port_dependent",
            ],
        )
        || !valid_singbox_tls_enum(
            value.get("udp_filtering"),
            &[
                "",
                "endpoint_independent",
                "address_dependent",
                "address_and_port_dependent",
            ],
        )
        || !valid_singbox_wireguard_key(value.get("private_key"), true)
    {
        return false;
    }
    let Some(addresses) = value.get("address") else {
        return false;
    };
    let address_nonempty = match addresses {
        Value::String(prefix) => !prefix.is_empty(),
        Value::Array(prefixes) => !prefixes.is_empty(),
        _ => return false,
    };
    if !address_nonempty || !valid_singbox_listable_prefixes(Some(addresses)) {
        return false;
    }
    if let Some(peers) = value.get("peers").filter(|peers| !peers.is_null()) {
        let Some(peers) = peers.as_array() else {
            return false;
        };
        let mut peer_tags = std::collections::HashSet::new();
        let mut has_legacy_allowed_ips = false;
        for peer in peers {
            if !valid_singbox_wireguard_peer(peer, version) {
                return false;
            }
            // beta5's custom decoder rejects an explicitly supplied null
            // allowed_ips value; only an omitted field selects peer-tag mode.
            let has_allowed_ips = peer.get("allowed_ips").is_some();
            has_legacy_allowed_ips |= has_allowed_ips;
            if let Some(tag) = peer.get("tag").and_then(Value::as_str)
                && (has_allowed_ips || !peer_tags.insert(tag.to_owned()))
            {
                return false;
            }
        }
        if has_legacy_allowed_ips
            && peers
                .iter()
                .any(|peer| peer.get("allowed_ips").is_none_or(Value::is_null))
        {
            return false;
        }
    }
    let detour_active = value
        .get("detour")
        .and_then(|detour| singbox_outbound_reference_tag(detour, version))
        .is_some_and(|detour| !detour.is_empty());
    let listen_port_active = value
        .get("listen_port")
        .and_then(Value::as_u64)
        .is_some_and(|port| port != 0);
    !(detour_active && listen_port_active)
}

fn valid_singbox_tailscale_ssh_server(value: &Value) -> bool {
    match value {
        Value::Bool(_) => true,
        Value::Object(options) => {
            has_only_keys(
                value,
                &[
                    "enabled",
                    "disable_pty",
                    "disable_sftp",
                    "disable_forwarding",
                ],
            ) && [
                "enabled",
                "disable_pty",
                "disable_sftp",
                "disable_forwarding",
            ]
            .iter()
            .all(|key| optional_bool(options.get(*key)))
        }
        _ => false,
    }
}

fn valid_singbox_openconnect_token(value: &Value) -> bool {
    let Some(options) = value.as_object() else {
        return false;
    };
    if !has_only_keys(
        value,
        &[
            "mode",
            "secret",
            "secret_path",
            "pin",
            "password",
            "device_id",
            "counter",
        ],
    ) || [
        "mode",
        "secret",
        "secret_path",
        "pin",
        "password",
        "device_id",
    ]
    .iter()
    .any(|key| options.get(*key).is_some_and(|field| !field.is_string()))
    {
        return false;
    }
    let mode = options.get("mode").and_then(Value::as_str).unwrap_or("");
    let secret = options.get("secret").and_then(Value::as_str).unwrap_or("");
    let secret_path = options
        .get("secret_path")
        .and_then(Value::as_str)
        .unwrap_or("");
    !mode.is_empty()
        && ["totp", "hotp", "stoken", "oidc"].contains(&mode)
        && (!secret.is_empty() ^ !secret_path.is_empty())
        && options
            .get("counter")
            .is_none_or(|counter| counter.as_u64().is_some())
}

fn valid_singbox_openconnect_mobile(value: &Value) -> bool {
    let Some(options) = value.as_object() else {
        return false;
    };
    has_only_keys(
        value,
        &["platform_version", "device_type", "device_unique_id"],
    ) && ["platform_version", "device_type", "device_unique_id"]
        .iter()
        .all(|key| options.get(*key).is_some_and(Value::is_string))
}

fn valid_singbox_openconnect_tls(value: &Value) -> bool {
    let Some(options) = value.as_object() else {
        return false;
    };
    let allowed = [
        "insecure",
        "server_name",
        "peer_fingerprint",
        "system_trust_disabled",
        "certificate_authority",
        "certificate_authority_path",
        "client_certificate",
        "client_certificate_path",
        "client_key",
        "client_key_path",
        "client_key_password",
        "mca_certificate",
        "mca_certificate_path",
        "mca_key",
        "mca_key_path",
        "mca_key_password",
    ];
    if !has_only_keys(value, &allowed)
        || ["insecure", "system_trust_disabled"]
            .iter()
            .any(|key| !optional_bool(options.get(*key)))
        || [
            "server_name",
            "certificate_authority_path",
            "client_certificate_path",
            "client_key_path",
            "client_key_password",
            "mca_certificate_path",
            "mca_key_path",
            "mca_key_password",
        ]
        .iter()
        .any(|key| !optional_string(options.get(*key)))
        || [
            "peer_fingerprint",
            "certificate_authority",
            "client_certificate",
            "client_key",
            "mca_certificate",
            "mca_key",
        ]
        .iter()
        .any(|key| !valid_singbox_listable_strings(options.get(*key)))
    {
        return false;
    }
    let has_material = |inline: &str, path: &str| {
        let inline_set = options.get(inline).is_some_and(|value| match value {
            Value::String(value) => !value.is_empty(),
            Value::Array(values) => !values.is_empty(),
            _ => false,
        });
        let path_set = options
            .get(path)
            .and_then(Value::as_str)
            .is_some_and(|path| !path.is_empty());
        !(inline_set && path_set)
    };
    let material_present = |inline: &str, path: &str| {
        options.get(inline).is_some_and(|value| match value {
            Value::String(value) => !value.is_empty(),
            Value::Array(values) => values
                .iter()
                .any(|item| item.as_str().is_some_and(|item| !item.is_empty())),
            _ => false,
        }) || options
            .get(path)
            .and_then(Value::as_str)
            .is_some_and(|path| !path.is_empty())
    };
    let has_client_certificate = material_present("client_certificate", "client_certificate_path");
    let has_client_key = material_present("client_key", "client_key_path");
    let has_mca_certificate = material_present("mca_certificate", "mca_certificate_path");
    let has_mca_key = material_present("mca_key", "mca_key_path");
    has_material("certificate_authority", "certificate_authority_path")
        && has_material("client_certificate", "client_certificate_path")
        && has_material("client_key", "client_key_path")
        && has_material("mca_certificate", "mca_certificate_path")
        && has_material("mca_key", "mca_key_path")
        && (has_client_certificate == has_client_key)
        && (has_mca_certificate == has_mca_key)
}

fn valid_singbox_openconnect_form_entry(value: &Value) -> bool {
    let Some(options) = value.as_object() else {
        return false;
    };
    if !has_only_keys(
        value,
        &["form_id", "submission_key", "name", "value", "promote"],
    ) || ["form_id", "submission_key", "name", "value"]
        .iter()
        .any(|key| !optional_string(options.get(*key)))
        || !optional_bool(options.get("promote"))
    {
        return false;
    }
    let submission_key = options
        .get("submission_key")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.is_empty());
    let named_field = options
        .get("form_id")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.is_empty())
        && options
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(|value| !value.is_empty());
    let promotes = options
        .get("promote")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    (submission_key || named_field) && !(promotes && options.contains_key("value"))
}

fn valid_singbox_openvpn_server_control_wrap(value: &Value) -> bool {
    let Some(options) = value.as_object() else {
        return false;
    };
    if !has_only_keys(
        value,
        &["type", "key", "key_path", "direction", "force_cookie"],
    ) || !optional_string(options.get("type"))
        || !valid_singbox_listable_strings(options.get("key"))
        || !optional_string(options.get("key_path"))
        || !optional_string(options.get("direction"))
        || !optional_bool(options.get("force_cookie"))
    {
        return false;
    }
    let kind = options.get("type").and_then(Value::as_str).unwrap_or("");
    let direction = options
        .get("direction")
        .and_then(Value::as_str)
        .unwrap_or("");
    let key_set = options.get("key").is_some_and(|key| match key {
        Value::String(value) => !value.is_empty(),
        Value::Array(values) => values
            .iter()
            .any(|value| value.as_str().is_some_and(|value| !value.is_empty())),
        _ => false,
    });
    let path_set = options
        .get("key_path")
        .and_then(Value::as_str)
        .is_some_and(|path| !path.is_empty());
    let configured = !kind.is_empty()
        || key_set
        || path_set
        || !direction.is_empty()
        || options.get("force_cookie").and_then(Value::as_bool) == Some(true);
    if !configured {
        return true;
    }
    (key_set ^ path_set)
        && match kind {
            "tls_auth" => {
                ["", "server", "client"].contains(&direction)
                    && options.get("force_cookie").and_then(Value::as_bool) != Some(true)
            }
            "tls_crypt" => {
                direction.is_empty()
                    && options.get("force_cookie").and_then(Value::as_bool) != Some(true)
            }
            "tls_crypt_v2" => direction.is_empty(),
            _ => false,
        }
}

fn valid_singbox_openvpn_server_tls(value: &Value) -> bool {
    let Some(options) = value.as_object() else {
        return false;
    };
    let allowed = [
        "certificate",
        "certificate_path",
        "key",
        "key_path",
        "client_certificate",
        "client_certificate_path",
        "verify_client_certificate",
        "client_name",
        "client_name_type",
        "peer_fingerprint",
        "crl_path",
        "remote_certificate_ku",
        "remote_certificate_eku",
        "remote_certificate_tls",
        "certificate_profile",
        "ns_certificate_type",
        "version_min",
        "version_max",
        "cipher",
        "groups",
        "control_wrap",
    ];
    if !has_only_keys(value, &allowed)
        || [
            "certificate_path",
            "key_path",
            "client_certificate_path",
            "client_name",
            "crl_path",
            "remote_certificate_eku",
            "cipher",
            "groups",
        ]
        .iter()
        .any(|key| !optional_string(options.get(*key)))
        || [
            "certificate",
            "key",
            "client_certificate",
            "peer_fingerprint",
            "remote_certificate_ku",
        ]
        .iter()
        .any(|key| !valid_singbox_listable_strings(options.get(*key)))
        || !valid_singbox_tls_enum(
            options.get("verify_client_certificate"),
            &["", "require", "optional", "none"],
        )
        || !valid_singbox_tls_enum(
            options.get("client_name_type"),
            &["", "subject", "name", "name-prefix"],
        )
        || !valid_singbox_tls_enum(
            options.get("remote_certificate_tls"),
            &["", "server", "client", "none"],
        )
        || !valid_singbox_tls_enum(
            options.get("certificate_profile"),
            &["", "legacy", "preferred", "insecure", "suiteb"],
        )
        || !valid_singbox_tls_enum(
            options.get("ns_certificate_type"),
            &["", "server", "client"],
        )
        || !valid_singbox_tls_enum(
            options.get("version_min"),
            &["", "1.0", "1.1", "1.2", "1.3"],
        )
        || !valid_singbox_tls_enum(
            options.get("version_max"),
            &["", "1.0", "1.1", "1.2", "1.3"],
        )
    {
        return false;
    }
    let material_present = |inline: &str, path: &str| {
        options.get(inline).is_some_and(|value| match value {
            Value::String(value) => !value.is_empty(),
            Value::Array(values) => values
                .iter()
                .any(|value| value.as_str().is_some_and(|value| !value.is_empty())),
            _ => false,
        }) || options
            .get(path)
            .and_then(Value::as_str)
            .is_some_and(|path| !path.is_empty())
    };
    let material_exclusive = |inline: &str, path: &str| {
        let inline_set = material_present(inline, "");
        let path_set = material_present("", path);
        inline_set ^ path_set
    };
    if !material_exclusive("certificate", "certificate_path")
        || !material_exclusive("key", "key_path")
        || (material_present("client_certificate", "client_certificate_path")
            && !(material_present("client_certificate", "")
                ^ material_present("", "client_certificate_path")))
    {
        return false;
    }
    let policy = options
        .get("verify_client_certificate")
        .and_then(Value::as_str)
        .unwrap_or("require");
    let client_ca = material_present("client_certificate", "client_certificate_path");
    let fingerprint = options
        .get("peer_fingerprint")
        .is_some_and(|value| match value {
            Value::String(value) => !value.is_empty(),
            Value::Array(values) => values
                .iter()
                .any(|value| value.as_str().is_some_and(|value| !value.is_empty())),
            _ => false,
        });
    if policy != "none" && !client_ca && !fingerprint {
        return false;
    }
    let eku = options
        .get("remote_certificate_eku")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.is_empty());
    let tls_role = options
        .get("remote_certificate_tls")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.is_empty());
    !(eku && tls_role)
        && options
            .get("control_wrap")
            .is_none_or(valid_singbox_openvpn_server_control_wrap)
}

fn valid_singbox_openvpn_server_user(value: &Value, version: SingBoxVersion) -> bool {
    let mut allowed = vec!["username", "password"];
    if version == SingBoxVersion::V1_15_0Beta4 {
        allowed.push("address");
    }
    has_only_keys(value, &allowed)
        && value.get("username").and_then(Value::as_str).is_some()
        && value.get("password").and_then(Value::as_str).is_some()
        && value.get("address").is_none_or(|address| {
            address.is_null() || valid_singbox_listable_prefixes(Some(address))
        })
}

fn singbox_prefix_parts(value: &Value) -> Option<(std::net::IpAddr, u8)> {
    let (address, prefix) = value.as_str()?.split_once('/')?;
    let address = address.parse::<std::net::IpAddr>().ok()?;
    let prefix = prefix.parse::<u8>().ok()?;
    let max_prefix = if address.is_ipv4() { 32 } else { 128 };
    (prefix <= max_prefix).then_some((address, prefix))
}

fn singbox_prefix_is_network(address: std::net::IpAddr, prefix: u8) -> bool {
    match address {
        std::net::IpAddr::V4(address) => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            u32::from(address) & mask == u32::from(address)
        }
        std::net::IpAddr::V6(address) => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            u128::from(address) & mask == u128::from(address)
        }
    }
}

fn singbox_prefix_contains(parent: (std::net::IpAddr, u8), child: (std::net::IpAddr, u8)) -> bool {
    if parent.0.is_ipv4() != child.0.is_ipv4() || parent.1 > child.1 {
        return false;
    }
    match (parent.0, child.0) {
        (std::net::IpAddr::V4(parent_address), std::net::IpAddr::V4(child_address)) => {
            let mask = if parent.1 == 0 {
                0
            } else {
                u32::MAX << (32 - parent.1)
            };
            u32::from(parent_address) & mask == u32::from(child_address) & mask
        }
        (std::net::IpAddr::V6(parent_address), std::net::IpAddr::V6(child_address)) => {
            let mask = if parent.1 == 0 {
                0
            } else {
                u128::MAX << (128 - parent.1)
            };
            u128::from(parent_address) & mask == u128::from(child_address) & mask
        }
        _ => false,
    }
}

fn singbox_listable_prefix_parts(value: Option<&Value>) -> Option<Vec<(std::net::IpAddr, u8)>> {
    match value {
        None | Some(Value::Null) => Some(Vec::new()),
        Some(Value::String(_)) => Some(vec![singbox_prefix_parts(value?)?]),
        Some(Value::Array(values)) => values.iter().map(singbox_prefix_parts).collect(),
        _ => None,
    }
}

fn valid_singbox_openvpn_server_user_address_pools(
    users: Option<&Value>,
    server_addresses: Option<&Value>,
) -> bool {
    let Some(users) = users.and_then(Value::as_array) else {
        return true;
    };
    let Some(server_addresses) = singbox_listable_prefix_parts(server_addresses) else {
        return false;
    };
    let mut seen_users: Vec<(String, Vec<(std::net::IpAddr, u8)>)> = Vec::new();
    let mut assigned_prefixes = Vec::new();
    for user in users {
        let Some(addresses) = singbox_listable_prefix_parts(user.get("address")) else {
            return false;
        };
        if addresses.is_empty() {
            continue;
        }
        let Some(username) = user
            .get("username")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty())
        else {
            return false;
        };
        if let Some((_, previous)) = seen_users
            .iter()
            .find(|(name, _)| name.as_str() == username)
        {
            if previous != &addresses {
                return false;
            }
            continue;
        }
        for address in &addresses {
            if !singbox_prefix_is_network(address.0, address.1)
                || !server_addresses
                    .iter()
                    .copied()
                    .any(|server| singbox_prefix_contains(server, *address))
            {
                return false;
            }
            if assigned_prefixes.iter().any(|previous| {
                singbox_prefix_contains(*previous, *address)
                    || singbox_prefix_contains(*address, *previous)
            }) {
                return false;
            }
            assigned_prefixes.push(*address);
        }
        seen_users.push((username.to_owned(), addresses));
    }
    true
}

fn valid_singbox_openvpn_dns_address(value: &str) -> bool {
    value.parse::<std::net::IpAddr>().is_ok()
        || value
            .parse::<std::net::SocketAddr>()
            .is_ok_and(|address| address.port() != 0)
}

fn valid_singbox_openvpn_dns_server(value: &Value) -> bool {
    let Some(options) = value.as_object() else {
        return false;
    };
    if !has_only_keys(
        value,
        &[
            "priority",
            "addresses",
            "resolve_domains",
            "dnssec",
            "transport",
            "sni",
        ],
    ) || options
        .get("priority")
        .is_some_and(|priority| priority.as_i64().is_none())
        || !valid_singbox_listable_strings(options.get("addresses"))
        || !options
            .get("addresses")
            .is_some_and(|addresses| match addresses {
                Value::String(value) => !value.is_empty(),
                Value::Array(values) => !values.is_empty() && values.iter().all(Value::is_string),
                _ => false,
            })
        || !valid_singbox_listable_strings(options.get("resolve_domains"))
        || !optional_string(options.get("sni"))
        || !valid_singbox_tls_enum(options.get("dnssec"), &["", "yes", "optional", "no"])
        || !valid_singbox_tls_enum(options.get("transport"), &["", "plain", "dot", "doh"])
    {
        return false;
    }
    options
        .get("addresses")
        .is_some_and(|addresses| match addresses {
            Value::String(address) => valid_singbox_openvpn_dns_address(address),
            Value::Array(addresses) => addresses.iter().all(|address| {
                address
                    .as_str()
                    .is_some_and(valid_singbox_openvpn_dns_address)
            }),
            _ => false,
        })
}

fn valid_singbox_openvpn_server_push(value: &Value) -> bool {
    let Some(options) = value.as_object() else {
        return false;
    };
    let allowed = [
        "routes",
        "dns",
        "dns_servers",
        "search_domains",
        "dhcp_options",
        "redirect_gateway",
        "redirect_gateway_flags",
        "block_outside_dns",
        "ping_interval",
        "ping_restart",
    ];
    !(!has_only_keys(value, &allowed)
        || !valid_singbox_listable_prefixes(options.get("routes"))
        || !valid_singbox_listable_strings(options.get("dns"))
        || options.get("dns").is_some_and(|dns| match dns {
            Value::String(address) => address.parse::<std::net::IpAddr>().is_err(),
            Value::Array(addresses) => addresses.iter().any(|address| {
                address
                    .as_str()
                    .is_none_or(|address| address.parse::<std::net::IpAddr>().is_err())
            }),
            _ => true,
        })
        || options.get("dns_servers").is_some_and(|servers| {
            servers.as_array().is_none_or(|servers| {
                servers
                    .iter()
                    .any(|server| !valid_singbox_openvpn_dns_server(server))
            })
        })
        || !valid_singbox_listable_strings(options.get("search_domains"))
        || !valid_singbox_listable_strings(options.get("dhcp_options"))
        || !optional_bool(options.get("redirect_gateway"))
        || !valid_singbox_listable_strings(options.get("redirect_gateway_flags"))
        || !optional_bool(options.get("block_outside_dns"))
        || !valid_go_duration(options.get("ping_interval"))
        || !valid_go_duration(options.get("ping_restart")))
}

pub(super) fn valid_singbox_openvpn_server_endpoint(
    value: &Value,
    version: SingBoxVersion,
) -> bool {
    let allowed = [
        "type",
        "tag",
        "listen",
        "listen_port",
        "bind_interface",
        "routing_mark",
        "reuse_addr",
        "netns",
        "disable_tcp_keep_alive",
        "tcp_keep_alive",
        "tcp_keep_alive_interval",
        "tcp_fast_open",
        "tcp_multi_path",
        "udp_fragment",
        "udp_timeout",
        "detour",
        "proxy_protocol",
        "proxy_protocol_accept_no_header",
        "system",
        "name",
        "mtu",
        "udp_mapping",
        "udp_filtering",
        "udp_nat_max",
        "mode",
        "network",
        "remote",
        "remote_port",
        "max_clients",
        "address",
        "peer_address",
        "peer_address_ipv6",
        "topology",
        "duplicate_cn",
        "users",
        "static_key",
        "static_key_path",
        "key_direction",
        "tls",
        "cipher",
        "data_ciphers",
        "data_ciphers_fallback",
        "auth",
        "mss_fix",
        "mss_fix_disabled",
        "mss_fix_mode",
        "replay_window",
        "replay_window_time",
        "push",
        "ping_interval",
        "ping_restart",
        "renegotiate_interval",
        "renegotiate_disabled",
        "renegotiate_bytes",
        "renegotiate_packets",
        "handshake_window",
    ];
    if !has_only_keys(value, &allowed)
        || value.get("type").and_then(Value::as_str) != Some("openvpn-server")
        || value.get("tag").is_some_and(|tag| !tag.is_string())
        || !valid_singbox_listen_options(value)
        || !optional_string(value.get("listen"))
        || value
            .get("listen_port")
            .is_some_and(|port| port.as_u64().is_none_or(|port| port > u16::MAX as u64))
        || !optional_string(value.get("bind_interface"))
        || !optional_string(value.get("netns"))
        || !optional_bool(value.get("disable_tcp_keep_alive"))
        || !valid_go_duration(value.get("tcp_keep_alive"))
        || !valid_go_duration(value.get("tcp_keep_alive_interval"))
        || !optional_bool(value.get("tcp_fast_open"))
        || !optional_bool(value.get("tcp_multi_path"))
        || !optional_bool(value.get("reuse_addr"))
        || !optional_bool(value.get("udp_fragment"))
        || !value.get("udp_timeout").is_none_or(|timeout| {
            timeout
                .as_u64()
                .is_some_and(|timeout| timeout <= u32::MAX as u64)
                || valid_go_duration(Some(timeout))
        })
        || !optional_bool(value.get("proxy_protocol"))
        || !optional_bool(value.get("proxy_protocol_accept_no_header"))
        || !optional_bool(value.get("system"))
        || !optional_string(value.get("name"))
        || value.get("mtu").is_some_and(|number| {
            number
                .as_u64()
                .is_none_or(|number| number > u32::MAX as u64)
        })
        || value.get("udp_nat_max").is_some_and(|number| {
            number
                .as_u64()
                .is_none_or(|number| number > u32::MAX as u64)
        })
        || !valid_singbox_tls_enum(
            value.get("udp_mapping"),
            &[
                "",
                "endpoint_independent",
                "address_dependent",
                "address_and_port_dependent",
            ],
        )
        || !valid_singbox_tls_enum(
            value.get("udp_filtering"),
            &[
                "",
                "endpoint_independent",
                "address_dependent",
                "address_and_port_dependent",
            ],
        )
        || !valid_singbox_tls_enum(value.get("mode"), &["", "tls", "static_key"])
        || !valid_singbox_tls_enum(value.get("network"), &["", "tcp", "udp"])
        || !valid_singbox_listable_prefixes(value.get("address"))
        || !value
            .get("address")
            .is_some_and(|addresses| match addresses {
                Value::String(address) => valid_singbox_prefix(&Value::String(address.clone())),
                Value::Array(addresses) => {
                    !addresses.is_empty() && addresses.iter().all(valid_singbox_prefix)
                }
                _ => false,
            })
        || !valid_singbox_tls_enum(value.get("topology"), &["", "subnet", "p2p", "net30"])
        || !optional_bool(value.get("duplicate_cn"))
        || value.get("users").is_some_and(|users| {
            users.as_array().is_none_or(|users| {
                users
                    .iter()
                    .any(|user| !valid_singbox_openvpn_server_user(user, version))
            })
        })
        || !valid_singbox_listable_strings(value.get("static_key"))
        || !optional_string(value.get("static_key_path"))
        || !valid_singbox_tls_enum(value.get("key_direction"), &["", "server", "client"])
        || value.get("remote").is_some_and(|remote| {
            remote
                .as_str()
                .is_none_or(|remote| !valid_singbox_server(remote))
        })
        || value
            .get("remote_port")
            .is_some_and(|port| port.as_u64().is_none_or(|port| port > u16::MAX as u64))
        || ["peer_address", "peer_address_ipv6"].iter().any(|key| {
            value.get(*key).is_some_and(|address| {
                address
                    .as_str()
                    .is_none_or(|address| address.parse::<std::net::IpAddr>().is_err())
            })
        })
        || !optional_string(value.get("cipher"))
        || !valid_singbox_listable_strings(value.get("data_ciphers"))
        || !optional_string(value.get("data_ciphers_fallback"))
        || !optional_string(value.get("auth"))
        || ["mss_fix", "replay_window"].iter().any(|key| {
            value.get(*key).is_some_and(|number| {
                number
                    .as_u64()
                    .is_none_or(|number| number > u32::MAX as u64)
            })
        })
        || !optional_bool(value.get("mss_fix_disabled"))
        || !valid_singbox_tls_enum(value.get("mss_fix_mode"), &["", "mtu", "fixed"])
        || (value
            .get("mss_fix_mode")
            .and_then(Value::as_str)
            .is_some_and(|mode| !mode.is_empty())
            && value.get("mss_fix").and_then(Value::as_u64).unwrap_or(0) == 0)
        || !valid_go_duration(value.get("replay_window_time"))
        || [
            "ping_interval",
            "ping_restart",
            "renegotiate_interval",
            "handshake_window",
        ]
        .iter()
        .any(|key| !valid_go_duration(value.get(*key)))
        || !optional_bool(value.get("renegotiate_disabled"))
        || ["renegotiate_bytes", "renegotiate_packets"]
            .iter()
            .any(|key| {
                value
                    .get(*key)
                    .is_some_and(|number| number.as_u64().is_none())
            })
        || value
            .get("push")
            .is_some_and(|push| !valid_singbox_openvpn_server_push(push))
    {
        return false;
    }
    if !valid_singbox_openvpn_server_user_address_pools(value.get("users"), value.get("address")) {
        return false;
    }
    let mode = value.get("mode").and_then(Value::as_str).unwrap_or("tls");
    let network = value
        .get("network")
        .and_then(Value::as_str)
        .unwrap_or("udp");
    let addresses = value.get("address").and_then(Value::as_array);
    let mut has_v4 = false;
    let mut has_v6 = false;
    if let Some(addresses) = addresses {
        for address in addresses {
            let Some(address) = address.as_str().and_then(|address| address.split_once('/')) else {
                return false;
            };
            match address.0.parse::<std::net::IpAddr>() {
                Ok(std::net::IpAddr::V4(_)) if !has_v4 => has_v4 = true,
                Ok(std::net::IpAddr::V6(_)) if !has_v6 => has_v6 = true,
                _ => return false,
            }
        }
    } else if let Some(address) = value.get("address").and_then(Value::as_str)
        && let Some((ip, _)) = address.split_once('/')
    {
        match ip.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(_)) => has_v4 = true,
            Ok(std::net::IpAddr::V6(_)) => has_v6 = true,
            Err(_) => return false,
        }
    }
    let peer4 = value
        .get("peer_address")
        .and_then(Value::as_str)
        .unwrap_or("");
    let peer6 = value
        .get("peer_address_ipv6")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !peer4.is_empty()
        && peer4
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| !ip.is_ipv4())
        || !peer6.is_empty()
            && peer6
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| !ip.is_ipv6())
    {
        return false;
    }
    let max_clients = value
        .get("max_clients")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    if value.get("max_clients").is_some_and(|value| {
        value
            .as_i64()
            .is_none_or(|value| !(0..=16_777_215).contains(&value))
    }) {
        return false;
    }
    if mode == "tls" {
        value
            .get("tls")
            .is_some_and(valid_singbox_openvpn_server_tls)
            && !value.get("static_key").is_some_and(|key| match key {
                Value::String(key) => !key.is_empty(),
                Value::Array(keys) => !keys.is_empty(),
                _ => false,
            })
            && !value
                .get("static_key_path")
                .and_then(Value::as_str)
                .is_some_and(|path| !path.is_empty())
            && !value
                .get("key_direction")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.is_empty())
            && !value
                .get("cipher")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.is_empty())
            && !value
                .get("remote")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.is_empty())
            && value
                .get("remote_port")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                == 0
            && peer4.is_empty()
            && peer6.is_empty()
    } else {
        !value.get("tls").is_some()
            && value
                .get("users")
                .is_none_or(|users| users.as_array().is_some_and(Vec::is_empty))
            && value.get("duplicate_cn").and_then(Value::as_bool) != Some(true)
            && !value.get("push").is_some()
            && ![
                "renegotiate_interval",
                "renegotiate_bytes",
                "renegotiate_packets",
                "handshake_window",
            ]
            .iter()
            .any(|key| {
                value.get(*key).is_some_and(|field| {
                    field
                        .as_str()
                        .is_some_and(|text| !matches!(text, "0" | "0s" | "0ns"))
                        || field.as_u64().is_some_and(|number| number != 0)
                        || field.as_bool() == Some(true)
                })
            })
            && value.get("renegotiate_disabled").and_then(Value::as_bool) != Some(true)
            && value.get("data_ciphers").is_none_or(|ciphers| {
                ciphers.as_array().is_some_and(Vec::is_empty)
                    || ciphers.as_str().is_some_and(str::is_empty)
            })
            && value
                .get("data_ciphers_fallback")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
            && (value.get("static_key").is_some_and(|key| match key {
                Value::String(key) => !key.is_empty(),
                Value::Array(keys) => !keys.is_empty() && keys.iter().all(Value::is_string),
                _ => false,
            }) ^ value
                .get("static_key_path")
                .and_then(Value::as_str)
                .is_some_and(|path| !path.is_empty()))
            && ["peer_address", "peer_address_ipv6"].iter().all(|key| {
                value
                    .get(*key)
                    .and_then(Value::as_str)
                    .is_none_or(str::is_empty)
                    || if *key == "peer_address" {
                        has_v4
                    } else {
                        has_v6
                    }
            })
            && (!has_v4 || !peer4.is_empty())
            && (!has_v6 || !peer6.is_empty())
            && (network != "udp"
                || (!value
                    .get("remote")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .is_empty()
                    && value
                        .get("remote_port")
                        .and_then(Value::as_u64)
                        .is_some_and(|port| port > 0)))
            && (network != "tcp"
                || (value
                    .get("remote")
                    .and_then(Value::as_str)
                    .is_none_or(str::is_empty)
                    && value
                        .get("remote_port")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                        == 0))
            && max_clients <= 1
    }
}

fn valid_singbox_ikev2_proposal(value: &str, ike: bool) -> bool {
    let mut cbc = false;
    let mut aead = false;
    let mut integrity = false;
    let mut prf = false;
    let mut key_exchange = false;
    let mut primary_mlkem = false;
    let mut noesn = false;
    const DH: &[&str] = &[
        "none",
        "modpnone",
        "modp1024",
        "modp2048",
        "modp3072",
        "modp4096",
        "ecp256",
        "ecp384",
        "ecp521",
        "curve25519",
        "x25519",
        "mlkem768",
        "mlkem1024",
    ];
    for token in value.trim().to_ascii_lowercase().split('-') {
        if token.is_empty() {
            return false;
        }
        if token.starts_with("ke")
            && let Some((prefix, method)) = token.split_once('_')
        {
            if prefix.len() == 3
                && matches!(prefix.as_bytes()[2], b'1'..=b'7')
                && DH.contains(&method)
            {
                continue;
            }
            return false;
        }
        match token {
            "aes" | "aes128" | "aes192" | "aes256" => cbc = true,
            "aes128gcm" | "aes128gcm16" | "aes128gcm128" | "aes192gcm" | "aes192gcm16"
            | "aes192gcm128" | "aes256gcm" | "aes256gcm16" | "aes256gcm128"
            | "chacha20poly1305" => aead = true,
            "sha" | "sha1" | "sha256" | "sha2_256" | "sha384" | "sha2_384" | "sha512"
            | "sha2_512" => integrity = true,
            "prfsha1" | "prfsha256" | "prfsha384" | "prfsha512" => prf = true,
            "none" | "modpnone" => {}
            "modp1024" | "modp2048" | "modp3072" | "modp4096" | "ecp256" | "ecp384" | "ecp521"
            | "curve25519" | "x25519" => key_exchange = true,
            "mlkem768" | "mlkem1024" => primary_mlkem = true,
            "noesn" => noesn = true,
            _ => return false,
        }
    }
    if (!cbc && !aead) || (cbc && aead) || (!aead && !integrity) {
        return false;
    }
    if ike {
        let has_prf = prf || (!aead && integrity);
        has_prf && !noesn && key_exchange && !primary_mlkem
    } else {
        true
    }
}

fn valid_singbox_ikev2_proposal_list(value: Option<&Value>, ike: bool) -> bool {
    let Some(value) = value else {
        return true;
    };
    match value {
        Value::Null => true,
        Value::String(proposal) => valid_singbox_ikev2_proposal(proposal, ike),
        Value::Array(proposals) => {
            proposals.len() <= 255
                && proposals.iter().all(|proposal| {
                    proposal
                        .as_str()
                        .is_some_and(|proposal| valid_singbox_ikev2_proposal(proposal, ike))
                })
        }
        _ => false,
    }
}

fn valid_singbox_ikev2_proposals(value: &Value) -> bool {
    let post_quantum = value
        .get("post_quantum")
        .and_then(Value::as_str)
        .unwrap_or("");
    let has_custom_ike_proposals =
        value
            .get("ike_proposals")
            .is_some_and(|proposals| match proposals {
                Value::String(_) => true,
                Value::Array(proposals) => !proposals.is_empty(),
                _ => false,
            });
    optional_string(value.get("post_quantum"))
        && valid_singbox_ikev2_proposal_list(value.get("ike_proposals"), true)
        && valid_singbox_ikev2_proposal_list(value.get("esp_proposals"), false)
        && (post_quantum.is_empty() || matches!(post_quantum, "preferred" | "required"))
        && !(has_custom_ike_proposals && !post_quantum.is_empty())
}

fn valid_singbox_ikev2_common_options(value: &Value) -> bool {
    optional_bool(value.get("system"))
        && optional_string(value.get("name"))
        && value.get("mtu").is_none_or(|mtu| {
            mtu.is_null() || mtu.as_u64().is_some_and(|mtu| mtu <= u32::MAX as u64)
        })
        && value.get("udp_nat_max").is_none_or(|max| {
            max.is_null() || max.as_u64().is_some_and(|max| max <= u32::MAX as u64)
        })
        && ["udp_mapping", "udp_filtering"].iter().all(|key| {
            value.get(*key).is_none_or(|field| {
                field.is_null()
                    || field.as_str().is_some_and(|field| {
                        [
                            "",
                            "endpoint_independent",
                            "address_dependent",
                            "address_and_port_dependent",
                        ]
                        .contains(&field)
                    })
            })
        })
        && valid_singbox_ikev2_proposals(value)
        && ["dpd_interval", "ike_lifetime", "child_lifetime"]
            .iter()
            .all(|key| {
                value.get(*key).is_none_or(|duration| {
                    duration.is_null() || valid_nonnegative_go_duration(Some(duration))
                })
            })
}

fn valid_singbox_ikev2_der_value(bytes: &[u8]) -> bool {
    if bytes.len() < 2 {
        return false;
    }
    let mut index = 1;
    if bytes[0] & 0x1f == 0x1f {
        let Some(first) = bytes.get(index) else {
            return false;
        };
        if first & 0x7f == 0 {
            return false;
        }
        let mut tag_number = 0_usize;
        loop {
            let Some(byte) = bytes.get(index).copied() else {
                return false;
            };
            let Some(next) = tag_number
                .checked_mul(128)
                .and_then(|tag| tag.checked_add(usize::from(byte & 0x7f)))
            else {
                return false;
            };
            tag_number = next;
            index += 1;
            if byte & 0x80 == 0 {
                break;
            }
        }
        if tag_number < 31 {
            return false;
        }
    }
    let Some(length_byte) = bytes.get(index).copied() else {
        return false;
    };
    index += 1;
    let content_length = if length_byte & 0x80 == 0 {
        usize::from(length_byte)
    } else {
        let length_bytes = usize::from(length_byte & 0x7f);
        if length_bytes == 0
            || length_bytes > std::mem::size_of::<usize>()
            || index + length_bytes > bytes.len()
            || bytes[index] == 0
        {
            return false;
        }
        let mut length = 0_usize;
        for byte in &bytes[index..index + length_bytes] {
            let Some(next) = length
                .checked_mul(256)
                .and_then(|length| length.checked_add(usize::from(*byte)))
            else {
                return false;
            };
            length = next;
        }
        if length < 128 {
            return false;
        }
        index += length_bytes;
        length
    };
    index.checked_add(content_length) == Some(bytes.len())
}

fn valid_singbox_ikev2_dn(value: &str) -> bool {
    let Some(dn) = value.strip_prefix("dn:") else {
        return false;
    };
    if dn.is_empty() {
        return false;
    }
    const ATTRIBUTE_TYPES: &[&str] = &[
        "CN",
        "SN",
        "SERIALNUMBER",
        "C",
        "L",
        "ST",
        "STREET",
        "O",
        "OU",
        "T",
        "TITLE",
        "POSTALCODE",
        "GN",
        "GIVENNAME",
        "DC",
        "UID",
        "E",
        "EMAILADDRESS",
    ];
    let bytes = dn.as_bytes();
    let mut attributes = Vec::new();
    let mut start = 0;
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => {
                if index + 1 >= bytes.len() {
                    return false;
                }
                if index + 2 < bytes.len()
                    && bytes[index + 1].is_ascii_hexdigit()
                    && bytes[index + 2].is_ascii_hexdigit()
                {
                    index += 3;
                } else {
                    index += 2;
                }
            }
            b',' | b'+' => {
                attributes.push(&dn[start..index]);
                start = index + 1;
                index += 1;
            }
            _ => index += 1,
        }
    }
    attributes.push(&dn[start..]);
    attributes.into_iter().all(|attribute| {
        let Some((kind, encoded_value)) = attribute.split_once('=') else {
            return false;
        };
        let kind = kind.trim().to_ascii_uppercase();
        let oid_components = kind.split('.').collect::<Vec<_>>();
        let oid_valid = oid_components.len() >= 2
            && oid_components.iter().all(|component| {
                !component.is_empty()
                    && component.bytes().all(|byte| byte.is_ascii_digit())
                    && component
                        .parse::<u32>()
                        .is_ok_and(|value| value <= 0x7fff_ffff)
            })
            && oid_components[0]
                .parse::<u32>()
                .is_ok_and(|first| first <= 2)
            && oid_components[1].parse::<u32>().is_ok_and(|second| {
                oid_components[0]
                    .parse::<u32>()
                    .is_ok_and(|first| first == 2 || second <= 39)
            });
        if !ATTRIBUTE_TYPES.contains(&kind.as_str()) && !oid_valid {
            return false;
        }
        if let Some(hex_value) = encoded_value.trim_start_matches(' ').strip_prefix('#') {
            let hex_value = hex_value.trim_end_matches(' ');
            if hex_value.is_empty()
                || hex_value.len() % 2 != 0
                || !hex_value.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return false;
            }
            let mut encoded = Vec::with_capacity(hex_value.len() / 2);
            let (pairs, _) = hex_value.as_bytes().as_chunks::<2>();
            for pair in pairs {
                let Ok(pair) = std::str::from_utf8(pair) else {
                    return false;
                };
                let Ok(byte) = u8::from_str_radix(pair, 16) else {
                    return false;
                };
                encoded.push(byte);
            }
            return valid_singbox_ikev2_der_value(&encoded);
        }
        let bytes = encoded_value.as_bytes();
        let mut decoded = Vec::new();
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] != b'\\' {
                decoded.push(bytes[index]);
                index += 1;
                continue;
            }
            if index + 1 >= bytes.len() {
                return false;
            }
            let escaped = bytes[index + 1];
            if b" \"#+,;<=>\\".contains(&escaped) {
                decoded.push(escaped);
                index += 2;
            } else if index + 2 < bytes.len()
                && bytes[index + 1].is_ascii_hexdigit()
                && bytes[index + 2].is_ascii_hexdigit()
            {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).ok();
                let Some(byte) = hex.and_then(|hex| u8::from_str_radix(hex, 16).ok()) else {
                    return false;
                };
                decoded.push(byte);
                index += 3;
            } else {
                return false;
            }
        }
        std::str::from_utf8(&decoded).is_ok_and(|value| {
            !value
                .chars()
                .any(|character| matches!(character, '\0' | '\r' | '\n'))
        })
    })
}

fn valid_singbox_ikev2_identity_text(value: &str) -> bool {
    if value.is_empty() || value == "%null" {
        return true;
    }
    if value.starts_with("dn:") {
        return valid_singbox_ikev2_dn(value);
    }
    if let Some(key_id) = value.strip_prefix("@#") {
        return !key_id.is_empty()
            && key_id.len() % 2 == 0
            && key_id.bytes().all(|byte| byte.is_ascii_hexdigit());
    }
    if let Some(rfc822) = value.strip_prefix("@@") {
        return !rfc822.is_empty()
            && !rfc822
                .chars()
                .any(|character| matches!(character, '\0' | '\r' | '\n'));
    }
    if let Some(fqdn) = value.strip_prefix('@') {
        return !fqdn.is_empty() && fqdn.bytes().all(|byte| (0x21..=0x7e).contains(&byte));
    }
    if valid_singbox_ip_address_text(value) || value.contains('@') {
        return !value
            .chars()
            .any(|character| matches!(character, '\0' | '\r' | '\n'));
    }
    value.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) && !value.is_empty()
}

fn valid_singbox_ikev2_identity(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        value.is_null()
            || value
                .as_str()
                .is_some_and(valid_singbox_ikev2_identity_text)
    })
}

fn singbox_ikev2_material_slot_present(value: Option<&Value>) -> bool {
    value.is_some_and(|value| match value {
        Value::String(_) => true,
        Value::Array(values) => !values.is_empty(),
        _ => false,
    })
}

fn singbox_ikev2_material_present(inline: Option<&Value>, path: Option<&Value>) -> bool {
    inline.is_some_and(|value| match value {
        Value::String(value) => !value.is_empty(),
        Value::Array(values) => values
            .iter()
            .any(|value| value.as_str().is_some_and(|value| !value.is_empty())),
        _ => false,
    }) || path
        .and_then(Value::as_str)
        .is_some_and(|path| !path.is_empty())
}

fn valid_singbox_ikev2_material_source(inline: Option<&Value>, path: Option<&Value>) -> bool {
    (inline.is_none_or(Value::is_null) || valid_singbox_listable_strings(inline))
        && optional_string(path)
        && !(singbox_ikev2_material_slot_present(inline)
            && path
                .and_then(Value::as_str)
                .is_some_and(|path| !path.is_empty()))
}

fn valid_singbox_ikev2_client_eap_tls(value: &Value) -> bool {
    has_only_keys(
        value,
        &[
            "identity",
            "server_name",
            "certificate",
            "certificate_path",
            "client_certificate",
            "client_certificate_path",
            "client_key",
            "client_key_path",
        ],
    ) && optional_string(value.get("identity"))
        && valid_singbox_ikev2_identity(value.get("server_name"))
        && valid_singbox_ikev2_material_source(
            value.get("certificate"),
            value.get("certificate_path"),
        )
        && valid_singbox_ikev2_material_source(
            value.get("client_certificate"),
            value.get("client_certificate_path"),
        )
        && valid_singbox_ikev2_material_source(
            value.get("client_key"),
            value.get("client_key_path"),
        )
        && singbox_ikev2_material_present(
            value.get("client_certificate"),
            value.get("client_certificate_path"),
        )
        && singbox_ikev2_material_present(value.get("client_key"), value.get("client_key_path"))
}

pub(super) fn valid_singbox_ikev2_client_endpoint(value: &Value, version: SingBoxVersion) -> bool {
    if version != SingBoxVersion::V1_15_0Beta4 {
        return false;
    }
    let mut allowed = vec![
        "type",
        "tag",
        "server",
        "server_port",
        "transport",
        "nat_traversal_port",
        "tcp_fallback",
        "tcp_fallback_port",
        "local_id",
        "remote_id",
        "certificate",
        "certificate_path",
        "pre_shared_key",
        "username",
        "password",
        "client_certificate",
        "client_certificate_path",
        "client_key",
        "client_key_path",
        "eap_tls",
        "on_demand",
        "udp_timeout",
        "system",
        "name",
        "mtu",
        "udp_mapping",
        "udp_filtering",
        "udp_nat_max",
        "ike_proposals",
        "esp_proposals",
        "post_quantum",
        "dpd_interval",
        "ike_lifetime",
        "child_lifetime",
    ];
    allowed.extend_from_slice(SINGBOX_OUTBOUND_DIALER_FIELDS);
    let username = value.get("username").and_then(Value::as_str).unwrap_or("");
    let password = value.get("password").and_then(Value::as_str).unwrap_or("");
    let transport = value.get("transport").and_then(Value::as_str).unwrap_or("");
    let nat_traversal_port = value
        .get("nat_traversal_port")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let tcp_fallback = value
        .get("tcp_fallback")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let tcp_fallback_port = value
        .get("tcp_fallback_port")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let eap_tls = value.get("eap_tls").filter(|eap_tls| !eap_tls.is_null());
    let client_certificate = singbox_ikev2_material_present(
        value.get("client_certificate"),
        value.get("client_certificate_path"),
    );
    let client_key =
        singbox_ikev2_material_present(value.get("client_key"), value.get("client_key_path"));
    let has_mschapv2 = !username.is_empty() || !password.is_empty();
    let auth_method_count = [
        value
            .get("pre_shared_key")
            .and_then(Value::as_str)
            .is_some_and(|key| !key.is_empty()),
        has_mschapv2,
        client_certificate && client_key,
        eap_tls.is_some(),
    ]
    .into_iter()
    .filter(|enabled| *enabled)
    .count();
    has_only_keys(value, &allowed)
        && value.get("type").and_then(Value::as_str) == Some("ikev2-client")
        && value.get("tag").is_none_or(Value::is_string)
        && value
            .get("server")
            .and_then(Value::as_str)
            .is_some_and(valid_singbox_server)
        && value.get("server_port").is_none_or(|port| {
            port.is_null() || port.as_u64().is_some_and(|port| port <= u16::MAX as u64)
        })
        && value.get("transport").is_none_or(|transport| {
            transport.is_null()
                || transport.as_str().is_some_and(|transport| {
                    ["", "udp", "udp_encapsulation", "tcp"].contains(&transport)
                })
        })
        && ["nat_traversal_port", "tcp_fallback_port"]
            .iter()
            .all(|key| {
                value.get(*key).is_none_or(|port| {
                    port.is_null() || port.as_u64().is_some_and(|port| port <= u16::MAX as u64)
                })
            })
        && optional_bool(value.get("tcp_fallback"))
        && optional_bool(value.get("on_demand"))
        && (nat_traversal_port == 0 || transport.is_empty() || transport == "udp")
        && (!tcp_fallback || transport != "tcp")
        && (tcp_fallback || tcp_fallback_port == 0)
        && optional_string(value.get("pre_shared_key"))
        && optional_string(value.get("username"))
        && optional_string(value.get("password"))
        && (!has_mschapv2 || (!username.is_empty() && !password.is_empty()))
        && auth_method_count == 1
        && valid_singbox_ikev2_identity(value.get("local_id"))
        && valid_singbox_ikev2_identity(value.get("remote_id"))
        && valid_singbox_ikev2_material_source(
            value.get("certificate"),
            value.get("certificate_path"),
        )
        && valid_singbox_ikev2_material_source(
            value.get("client_certificate"),
            value.get("client_certificate_path"),
        )
        && valid_singbox_ikev2_material_source(
            value.get("client_key"),
            value.get("client_key_path"),
        )
        && (!client_certificate || client_key)
        && (!client_key || client_certificate)
        && value.get("eap_tls").is_none_or(|eap_tls| {
            eap_tls.is_null()
                || eap_tls
                    .as_object()
                    .is_some_and(|_| valid_singbox_ikev2_client_eap_tls(eap_tls))
        })
        && value
            .get("udp_timeout")
            .is_none_or(|timeout| timeout.is_null() || valid_nonnegative_go_duration(Some(timeout)))
        && valid_singbox_ikev2_common_options(value)
        && valid_singbox_dial_fields_for_version(value, version)
        && valid_singbox_versioned_bind_addresses(value, version)
}

fn valid_singbox_ikev2_dns_address(value: &str) -> bool {
    value
        .parse::<std::net::IpAddr>()
        .is_ok_and(|address| match address {
            std::net::IpAddr::V4(address) => !address.is_unspecified(),
            std::net::IpAddr::V6(address) => address
                .to_ipv4_mapped()
                .map_or(!address.is_unspecified(), |address| {
                    !address.is_unspecified()
                }),
        })
}

fn valid_singbox_ikev2_dns(value: Option<&Value>) -> bool {
    value.is_none_or(|value| match value {
        Value::Null => true,
        Value::String(address) => valid_singbox_ikev2_dns_address(address),
        Value::Array(addresses) => addresses.iter().all(|address| {
            address
                .as_str()
                .is_some_and(valid_singbox_ikev2_dns_address)
        }),
        _ => false,
    })
}

fn valid_singbox_ikev2_domain(value: &str) -> bool {
    let value = value.strip_suffix('.').unwrap_or(value);
    !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
}

fn valid_singbox_ikev2_split_dns_domains(value: Option<&Value>) -> bool {
    value.is_none_or(|value| match value {
        Value::Null => true,
        Value::String(domain) => valid_singbox_ikev2_domain(domain),
        Value::Array(domains) => domains
            .iter()
            .all(|domain| domain.as_str().is_some_and(valid_singbox_ikev2_domain)),
        _ => false,
    })
}

fn valid_singbox_ikev2_server_pool_prefix(value: &Value) -> bool {
    let Some((address, prefix)) = singbox_prefix_parts(value) else {
        return false;
    };
    !matches!(
        address,
        std::net::IpAddr::V6(address)
            if address.to_ipv4_mapped().is_some() && prefix < 96
    )
}

fn valid_singbox_ikev2_server_users(users: Option<&Value>, addresses: Option<&Value>) -> bool {
    let Some(users_value) = users.filter(|users| !users.is_null()) else {
        return true;
    };
    let Some(users) = users_value.as_array() else {
        return false;
    };
    let mut usernames = std::collections::BTreeSet::new();
    if users.iter().any(|user| {
        !valid_singbox_openvpn_server_user(user, SingBoxVersion::V1_15_0Beta4)
            || user
                .get("username")
                .and_then(Value::as_str)
                .is_none_or(|username| {
                    username.is_empty() || !usernames.insert(username.to_owned())
                })
            || user
                .get("password")
                .and_then(Value::as_str)
                .is_none_or(|password| password.is_empty())
    }) {
        return false;
    }
    valid_singbox_openvpn_server_user_address_pools(Some(users_value), addresses)
}

fn valid_singbox_ikev2_server_eap_tls(value: &Value) -> bool {
    has_only_keys(value, &["client_certificate", "client_certificate_path"])
        && valid_singbox_ikev2_material_source(
            value.get("client_certificate"),
            value.get("client_certificate_path"),
        )
        && singbox_ikev2_material_present(
            value.get("client_certificate"),
            value.get("client_certificate_path"),
        )
}

pub(super) fn valid_singbox_ikev2_server_udp_timeout(value: Option<&Value>) -> bool {
    value.is_none_or(|timeout| {
        timeout.is_null()
            || timeout.as_i64().is_some_and(|timeout| timeout >= 0)
            || valid_nonnegative_go_duration(Some(timeout))
    })
}

pub(super) fn valid_singbox_ikev2_server_endpoint(value: &Value, version: SingBoxVersion) -> bool {
    if version != SingBoxVersion::V1_15_0Beta4 {
        return false;
    }
    let allowed = [
        "type",
        "tag",
        "listen",
        "listen_port",
        "bind_interface",
        "routing_mark",
        "reuse_addr",
        "netns",
        "disable_tcp_keep_alive",
        "tcp_keep_alive",
        "tcp_keep_alive_interval",
        "tcp_fast_open",
        "tcp_multi_path",
        "udp_fragment",
        "udp_timeout",
        "detour",
        "proxy_protocol",
        "proxy_protocol_accept_no_header",
        "sniff",
        "sniff_override_destination",
        "sniff_timeout",
        "domain_strategy",
        "udp_disable_domain_unmapping",
        "system",
        "name",
        "mtu",
        "udp_mapping",
        "udp_filtering",
        "udp_nat_max",
        "ike_proposals",
        "esp_proposals",
        "post_quantum",
        "dpd_interval",
        "ike_lifetime",
        "child_lifetime",
        "nat_traversal_port",
        "tcp_encapsulation",
        "tcp_port",
        "local_id",
        "certificate",
        "certificate_path",
        "key",
        "key_path",
        "certificate_provider",
        "pre_shared_key",
        "client_certificate",
        "client_certificate_path",
        "users",
        "eap_tls",
        "address",
        "advertise_routes",
        "dns",
        "split_dns_domains",
    ];
    let certificate_present =
        singbox_ikev2_material_present(value.get("certificate"), value.get("certificate_path"));
    let key_present = singbox_ikev2_material_present(value.get("key"), value.get("key_path"));
    let has_certificate_provider = value
        .get("certificate_provider")
        .is_some_and(|provider| !provider.is_null());
    let client_certificate_present = singbox_ikev2_material_present(
        value.get("client_certificate"),
        value.get("client_certificate_path"),
    );
    let users_present = value
        .get("users")
        .and_then(Value::as_array)
        .is_some_and(|users| !users.is_empty());
    let eap_tls = value.get("eap_tls").filter(|eap_tls| !eap_tls.is_null());
    let psk_present = value
        .get("pre_shared_key")
        .and_then(Value::as_str)
        .is_some_and(|key| !key.is_empty());
    let has_authentication =
        psk_present || client_certificate_present || users_present || eap_tls.is_some();
    let requires_server_certificate =
        client_certificate_present || users_present || eap_tls.is_some();
    let addresses_valid = value.get("address").is_some_and(|addresses| {
        valid_singbox_listable_prefix_values(Some(addresses))
            && singbox_listable_prefix_parts(Some(addresses))
                .is_some_and(|addresses| !addresses.is_empty())
            && match addresses {
                Value::String(_) => valid_singbox_ikev2_server_pool_prefix(addresses),
                Value::Array(prefixes) => {
                    prefixes.iter().all(valid_singbox_ikev2_server_pool_prefix)
                }
                _ => false,
            }
    });
    let split_dns_has_values =
        value
            .get("split_dns_domains")
            .is_some_and(|domains| match domains {
                Value::String(domain) => !domain.is_empty(),
                Value::Array(domains) => !domains.is_empty(),
                _ => false,
            });
    has_only_keys(value, &allowed)
        && value.get("type").and_then(Value::as_str) == Some("ikev2-server")
        && value.get("tag").is_none_or(Value::is_string)
        && valid_singbox_listen_options(value)
        && valid_singbox_ikev2_server_udp_timeout(value.get("udp_timeout"))
        && optional_bool(value.get("tcp_encapsulation"))
        && ["nat_traversal_port", "tcp_port"].iter().all(|key| {
            value.get(*key).is_none_or(|port| {
                port.is_null() || port.as_u64().is_some_and(|port| port <= u16::MAX as u64)
            })
        })
        && valid_singbox_ikev2_identity(value.get("local_id"))
        && valid_singbox_ikev2_common_options(value)
        && valid_singbox_ikev2_material_source(
            value.get("certificate"),
            value.get("certificate_path"),
        )
        && valid_singbox_ikev2_material_source(value.get("key"), value.get("key_path"))
        && (certificate_present == key_present)
        && valid_singbox_certificate_provider_option(value.get("certificate_provider"), version)
        && !(has_certificate_provider && (certificate_present || key_present))
        && valid_singbox_ikev2_material_source(
            value.get("client_certificate"),
            value.get("client_certificate_path"),
        )
        && valid_singbox_ikev2_server_users(value.get("users"), value.get("address"))
        && value.get("eap_tls").is_none_or(|eap_tls| {
            eap_tls.is_null()
                || eap_tls
                    .as_object()
                    .is_some_and(|_| valid_singbox_ikev2_server_eap_tls(eap_tls))
        })
        && has_authentication
        && (!requires_server_certificate
            || has_certificate_provider
            || (certificate_present && key_present))
        && addresses_valid
        && valid_singbox_listable_prefix_values(value.get("advertise_routes"))
        && valid_singbox_ikev2_dns(value.get("dns"))
        && valid_singbox_ikev2_split_dns_domains(value.get("split_dns_domains"))
        && (!split_dns_has_values
            || value.get("dns").is_some_and(|dns| match dns {
                Value::String(address) => !address.is_empty(),
                Value::Array(addresses) => !addresses.is_empty(),
                _ => false,
            }))
}

fn singbox_sstp_auth_methods(value: Option<&Value>) -> Option<Vec<&str>> {
    match value {
        None | Some(Value::Null) => Some(Vec::new()),
        Some(Value::String(method)) => Some(vec![method]),
        Some(Value::Array(methods)) => methods
            .iter()
            .map(Value::as_str)
            .collect::<Option<Vec<_>>>(),
        _ => None,
    }
}

fn valid_singbox_sstp_auth_methods(value: Option<&Value>) -> bool {
    const METHODS: &[&str] = &[
        "mschapv2",
        "eap-mschapv2",
        "peap",
        "mschap",
        "chap",
        "pap",
        "eap-tls",
        "eap-md5",
    ];
    singbox_sstp_auth_methods(value)
        .is_some_and(|methods| methods.iter().all(|method| METHODS.contains(method)))
}

fn valid_singbox_sstp_common(value: &Value) -> bool {
    optional_bool(value.get("system"))
        && optional_string(value.get("name"))
        && value.get("mtu").is_none_or(|mtu| {
            mtu.is_null() || mtu.as_u64().is_some_and(|mtu| mtu <= u32::MAX as u64)
        })
        && value.get("udp_mapping").is_none_or(|mapping| {
            mapping.is_null()
                || mapping.as_str().is_some_and(|mapping| {
                    [
                        "",
                        "endpoint_independent",
                        "address_dependent",
                        "address_and_port_dependent",
                    ]
                    .contains(&mapping)
                })
        })
        && value.get("udp_filtering").is_none_or(|filtering| {
            filtering.is_null()
                || filtering.as_str().is_some_and(|filtering| {
                    [
                        "",
                        "endpoint_independent",
                        "address_dependent",
                        "address_and_port_dependent",
                    ]
                    .contains(&filtering)
                })
        })
        && value.get("udp_nat_max").is_none_or(|maximum| {
            maximum.is_null()
                || maximum
                    .as_u64()
                    .is_some_and(|maximum| maximum <= u32::MAX as u64)
        })
        && optional_bool(value.get("mppe"))
        && valid_singbox_sstp_auth_methods(value.get("auth_methods"))
}

fn valid_singbox_sstp_string_array(value: Option<&Value>) -> bool {
    value.is_none_or(|value| match value {
        Value::Null => true,
        Value::String(value) => !value.is_empty(),
        Value::Array(values) => values
            .iter()
            .all(|value| value.as_str().is_some_and(|value| !value.is_empty())),
        _ => false,
    })
}

fn singbox_sstp_string_array_has_values(value: Option<&Value>) -> bool {
    value.is_some_and(|value| match value {
        Value::String(value) => !value.is_empty(),
        Value::Array(values) => values
            .iter()
            .any(|value| value.as_str().is_some_and(|value| !value.is_empty())),
        _ => false,
    })
}

fn singbox_sstp_client_has_certificate(value: &Value) -> bool {
    let certificate = singbox_sstp_string_array_has_values(value.get("client_certificate"))
        || value
            .get("client_certificate_path")
            .and_then(Value::as_str)
            .is_some_and(|path| !path.is_empty());
    let key = singbox_sstp_string_array_has_values(value.get("client_key"))
        || value
            .get("client_key_path")
            .and_then(Value::as_str)
            .is_some_and(|path| !path.is_empty());
    certificate && key
}

fn valid_singbox_sstp_client_eap_tls(value: &Value) -> bool {
    has_only_keys(
        value,
        &[
            "server_name",
            "insecure",
            "certificate",
            "certificate_path",
            "client_certificate",
            "client_certificate_path",
            "client_key",
            "client_key_path",
        ],
    ) && optional_string(value.get("server_name"))
        && optional_bool(value.get("insecure"))
        && valid_singbox_sstp_string_array(value.get("certificate"))
        && optional_string(value.get("certificate_path"))
        && valid_singbox_sstp_string_array(value.get("client_certificate"))
        && optional_string(value.get("client_certificate_path"))
        && valid_singbox_sstp_string_array(value.get("client_key"))
        && optional_string(value.get("client_key_path"))
        && (singbox_sstp_string_array_has_values(value.get("client_certificate"))
            || value
                .get("client_certificate_path")
                .and_then(Value::as_str)
                .is_some_and(|path| !path.is_empty()))
            == (singbox_sstp_string_array_has_values(value.get("client_key"))
                || value
                    .get("client_key_path")
                    .and_then(Value::as_str)
                    .is_some_and(|path| !path.is_empty()))
}

pub(super) fn valid_singbox_sstp_client_endpoint(value: &Value, version: SingBoxVersion) -> bool {
    if version != SingBoxVersion::V1_15_0Beta4 {
        return false;
    }
    let mut allowed = vec![
        "type",
        "tag",
        "server",
        "server_port",
        "host",
        "tls",
        "username",
        "password",
        "identity",
        "eap_tls",
        "udp_timeout",
        "on_demand",
        "auth_methods",
        "mppe",
        "system",
        "name",
        "mtu",
        "udp_mapping",
        "udp_filtering",
        "udp_nat_max",
    ];
    allowed.extend_from_slice(SINGBOX_OUTBOUND_DIALER_FIELDS);
    let eap_tls = value.get("eap_tls").filter(|options| !options.is_null());
    let auth_methods = value.get("auth_methods");
    let eap_tls_selected = auth_methods.is_some_and(|methods| match methods {
        Value::String(method) => method == "eap-tls",
        Value::Array(methods) => methods
            .iter()
            .any(|method| method.as_str() == Some("eap-tls")),
        _ => false,
    });
    let username_present = value
        .get("username")
        .and_then(Value::as_str)
        .is_some_and(|username| !username.is_empty());
    let password_present = value
        .get("password")
        .and_then(Value::as_str)
        .is_some_and(|password| !password.is_empty());
    let has_password = username_present || password_present;
    let has_certificate = eap_tls.is_some_and(singbox_sstp_client_has_certificate);
    let methods = singbox_sstp_auth_methods(auth_methods).unwrap_or_default();
    let auth_methods_valid = methods.iter().all(|method| match *method {
        "pap" => {
            has_password
                && value
                    .get("username")
                    .and_then(Value::as_str)
                    .is_none_or(|username| username.len() <= 255)
                && value
                    .get("password")
                    .and_then(Value::as_str)
                    .is_none_or(|password| password.len() <= 255)
        }
        "chap" | "mschap" | "mschapv2" | "eap-md5" | "eap-mschapv2" => has_password,
        "eap-tls" => has_certificate,
        "peap" => eap_tls.is_some() && (has_certificate || has_password),
        _ => false,
    });
    has_only_keys(value, &allowed)
        && value.get("type").and_then(Value::as_str) == Some("sstp-client")
        && value.get("tag").is_none_or(Value::is_string)
        && value
            .get("server")
            .and_then(Value::as_str)
            .is_some_and(valid_singbox_server)
        && value.get("server_port").is_none_or(|port| {
            port.is_null() || port.as_u64().is_some_and(|port| port <= u16::MAX as u64)
        })
        && optional_string(value.get("host"))
        && optional_string(value.get("username"))
        && optional_string(value.get("password"))
        && optional_string(value.get("identity"))
        && optional_bool(value.get("on_demand"))
        && value
            .get("udp_timeout")
            .is_none_or(|timeout| timeout.is_null() || valid_nonnegative_go_duration(Some(timeout)))
        && value.get("tls").is_some_and(|tls| {
            tls.as_object().is_some_and(|tls| {
                tls.get("enabled").and_then(Value::as_bool) == Some(true)
                    && valid_singbox_outbound_tls(Some(&Value::Object(tls.clone())), version)
            })
        })
        && value.get("eap_tls").is_none_or(|options| {
            options.is_null()
                || options
                    .as_object()
                    .is_some_and(|_| valid_singbox_sstp_client_eap_tls(options))
        })
        && (!eap_tls_selected || has_certificate)
        && auth_methods_valid
        && valid_singbox_sstp_common(value)
        && valid_singbox_dial_fields_for_version(value, version)
        && valid_singbox_versioned_bind_addresses(value, version)
}

fn valid_singbox_sstp_server_eap_tls(value: &Value) -> bool {
    has_only_keys(value, &["client_certificate", "client_certificate_path"])
        && valid_singbox_sstp_string_array(value.get("client_certificate"))
        && valid_singbox_sstp_string_array(value.get("client_certificate_path"))
        && (singbox_sstp_string_array_has_values(value.get("client_certificate"))
            || singbox_sstp_string_array_has_values(value.get("client_certificate_path")))
}

fn singbox_sstp_prefix_numeric_range(prefix: (std::net::IpAddr, u8)) -> (u128, u128) {
    let (address, bits) = prefix;
    match address {
        std::net::IpAddr::V4(address) => {
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            let network = u32::from(address) & mask;
            (u128::from(network), u128::from(network | !mask))
        }
        std::net::IpAddr::V6(address) => {
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            let network = u128::from(address) & mask;
            (network, network | !mask)
        }
    }
}

fn singbox_sstp_server_usable_range(prefix: (std::net::IpAddr, u8)) -> Option<(u128, u128)> {
    let (network, last) = singbox_sstp_prefix_numeric_range(prefix);
    let is_ipv4 = prefix.0.is_ipv4();
    let trim_network = if is_ipv4 {
        prefix.1 <= 30
    } else {
        prefix.1 <= 126
    };
    let start = if trim_network { network + 1 } else { network };
    let end = if is_ipv4 && trim_network {
        last - 1
    } else {
        last
    };
    let address = match prefix.0 {
        std::net::IpAddr::V4(address) => u128::from(u32::from(address)),
        std::net::IpAddr::V6(address) => u128::from(address),
    };
    (start != end && address >= start && address <= end).then_some((start, end))
}

fn valid_singbox_sstp_server_addresses(
    value: Option<&Value>,
) -> Option<Vec<(std::net::IpAddr, u8)>> {
    let addresses = singbox_listable_prefix_parts(value)?;
    if addresses.is_empty()
        || addresses
            .iter()
            .any(|address| singbox_sstp_server_usable_range(*address).is_none())
    {
        return None;
    }
    Some(addresses)
}

fn singbox_sstp_prefixes_overlap(
    left: (std::net::IpAddr, u8),
    right: (std::net::IpAddr, u8),
) -> bool {
    singbox_prefix_contains(left, right) || singbox_prefix_contains(right, left)
}

fn singbox_sstp_user_prefix_has_usable_addresses(
    user_prefix: (std::net::IpAddr, u8),
    server_addresses: &[(std::net::IpAddr, u8)],
) -> bool {
    let (user_start, user_end) = singbox_sstp_prefix_numeric_range(user_prefix);
    for server_prefix in server_addresses {
        if user_prefix.0.is_ipv4() != server_prefix.0.is_ipv4()
            || !singbox_prefix_contains(*server_prefix, user_prefix)
        {
            continue;
        }
        let Some((server_start, server_end)) = singbox_sstp_server_usable_range(*server_prefix)
        else {
            continue;
        };
        let start = user_start.max(server_start);
        let end = user_end.min(server_end);
        if start > end {
            continue;
        }
        let mut reserved_addresses: Vec<u128> = server_addresses
            .iter()
            .filter(|address| address.0.is_ipv4() == user_prefix.0.is_ipv4())
            .map(|address| match address.0 {
                std::net::IpAddr::V4(address) => u128::from(u32::from(address)),
                std::net::IpAddr::V6(address) => u128::from(address),
            })
            .filter(|address| *address >= start && *address <= end)
            .collect();
        reserved_addresses.sort_unstable();
        reserved_addresses.dedup();
        if end - start + 1 > reserved_addresses.len() as u128 {
            return true;
        }
    }
    false
}

fn valid_singbox_sstp_server_users(
    value: Option<&Value>,
    addresses: &[(std::net::IpAddr, u8)],
) -> bool {
    let Some(users) = value else {
        return true;
    };
    if users.is_null() {
        return true;
    }
    let Some(users) = users.as_array() else {
        return false;
    };
    let mut address_pools: Vec<(String, Vec<(std::net::IpAddr, u8)>)> = Vec::new();
    let mut assigned_prefixes = Vec::new();
    for user in users {
        if !has_only_keys(user, &["username", "password", "address"]) {
            return false;
        }
        let Some(username) = user.get("username").and_then(Value::as_str) else {
            return false;
        };
        if user.get("password").and_then(Value::as_str).is_none() {
            return false;
        }
        let user_addresses = match singbox_listable_prefix_parts(user.get("address")) {
            Some(addresses) => addresses,
            None => return false,
        };
        if user_addresses.is_empty() {
            continue;
        }
        if username.is_empty() {
            return false;
        }
        match address_pools
            .iter()
            .find(|(previous_username, _)| previous_username == username)
        {
            Some((_, previous)) if previous != &user_addresses => return false,
            Some(_) => {}
            None => {
                for prefix in &user_addresses {
                    if !singbox_prefix_is_network(prefix.0, prefix.1)
                        || !addresses.iter().any(|server_prefix| {
                            singbox_prefix_contains(*server_prefix, *prefix)
                                && singbox_sstp_user_prefix_has_usable_addresses(*prefix, addresses)
                        })
                        || assigned_prefixes
                            .iter()
                            .any(|previous| singbox_sstp_prefixes_overlap(*previous, *prefix))
                    {
                        return false;
                    }
                    assigned_prefixes.push(*prefix);
                }
                address_pools.push((username.to_owned(), user_addresses));
            }
        }
    }
    true
}

fn valid_singbox_sstp_server_auth_config(
    methods: &[&str],
    has_users: bool,
    has_client_certificate: bool,
) -> bool {
    methods.iter().all(|method| match *method {
        "eap-tls" => has_client_certificate,
        "peap" => has_users || has_client_certificate,
        "pap" | "chap" | "mschap" | "mschapv2" | "eap-md5" | "eap-mschapv2" => has_users,
        _ => false,
    })
}

fn singbox_sstp_server_eap_tls_has_certificate(value: &Value) -> bool {
    singbox_sstp_string_array_has_values(value.get("client_certificate"))
        || singbox_sstp_string_array_has_values(value.get("client_certificate_path"))
}

pub(super) fn valid_singbox_sstp_server_endpoint(value: &Value, version: SingBoxVersion) -> bool {
    if version != SingBoxVersion::V1_15_0Beta4 {
        return false;
    }
    let allowed = [
        "type",
        "tag",
        "listen",
        "listen_port",
        "bind_interface",
        "routing_mark",
        "reuse_addr",
        "netns",
        "disable_tcp_keep_alive",
        "tcp_keep_alive",
        "tcp_keep_alive_interval",
        "tcp_fast_open",
        "tcp_multi_path",
        "udp_fragment",
        "udp_timeout",
        "detour",
        "system",
        "name",
        "mtu",
        "udp_mapping",
        "udp_filtering",
        "udp_nat_max",
        "tls",
        "address",
        "advertise_routes",
        "users",
        "auth_methods",
        "mppe",
        "dns",
        "search_domains",
        "wins",
        "eap_tls",
    ];
    let Some(addresses) = valid_singbox_sstp_server_addresses(value.get("address")) else {
        return false;
    };
    let tls = value.get("tls");
    let tls_enabled = tls
        .and_then(|tls| tls.get("enabled"))
        .and_then(Value::as_bool)
        == Some(true);
    let tls_has_certificate = tls.is_some_and(|tls| {
        singbox_tls_list_has_values(tls.get("certificate"))
            || tls
                .get("certificate_path")
                .and_then(Value::as_str)
                .is_some_and(|path| !path.is_empty())
    });
    let tls_has_key = tls.is_some_and(|tls| {
        singbox_tls_list_has_values(tls.get("key"))
            || tls
                .get("key_path")
                .and_then(Value::as_str)
                .is_some_and(|path| !path.is_empty())
    });
    let tls_has_provider = tls
        .and_then(|tls| tls.get("certificate_provider"))
        .is_some_and(|provider| !provider.is_null());
    let tls_has_acme = tls
        .and_then(|tls| tls.get("acme"))
        .is_some_and(|acme| !acme.is_null());
    let tls_material_valid =
        ((tls_has_certificate && tls_has_key) || tls_has_provider || tls_has_acme)
            && tls_has_certificate == tls_has_key;
    let users_valid = valid_singbox_sstp_server_users(value.get("users"), &addresses);
    let has_users = value
        .get("users")
        .and_then(Value::as_array)
        .is_some_and(|users| !users.is_empty());
    let eap_tls = value.get("eap_tls").filter(|options| !options.is_null());
    let eap_tls_valid = value.get("eap_tls").is_none_or(|options| {
        options.is_null()
            || options
                .as_object()
                .is_some_and(|_| valid_singbox_sstp_server_eap_tls(options))
    });
    let has_client_certificate = eap_tls.is_some_and(singbox_sstp_server_eap_tls_has_certificate);
    let auth_methods = singbox_sstp_auth_methods(value.get("auth_methods"));
    let auth_methods_valid = auth_methods.as_ref().is_some_and(|methods| {
        valid_singbox_sstp_server_auth_config(methods, has_users, has_client_certificate)
    });
    let dns_valid = value.get("dns").is_none_or(|dns| {
        dns.is_null()
            || match dns {
                Value::String(address) => valid_singbox_ikev2_dns_address(address),
                Value::Array(addresses) => addresses.iter().all(|address| {
                    address
                        .as_str()
                        .is_some_and(valid_singbox_ikev2_dns_address)
                }),
                _ => false,
            }
    });
    let wins_valid = value.get("wins").is_none_or(|wins| {
        wins.is_null()
            || match wins {
                Value::String(address) => address.parse::<std::net::Ipv4Addr>().is_ok(),
                Value::Array(addresses) => addresses.iter().all(|address| {
                    address
                        .as_str()
                        .is_some_and(|address| address.parse::<std::net::Ipv4Addr>().is_ok())
                }),
                _ => false,
            }
    });
    let search_domains_valid = value.get("search_domains").is_none_or(|domains| {
        domains.is_null()
            || match domains {
                Value::String(domain) => valid_singbox_ikev2_domain(domain),
                Value::Array(domains) => domains
                    .iter()
                    .all(|domain| domain.as_str().is_some_and(valid_singbox_ikev2_domain)),
                _ => false,
            }
    });
    has_only_keys(value, &allowed)
        && value.get("type").and_then(Value::as_str) == Some("sstp-server")
        && value.get("tag").is_none_or(Value::is_string)
        && valid_singbox_listen_options(value)
        && tls_enabled
        && valid_singbox_inbound_tls_container(tls, version)
        && tls_material_valid
        && users_valid
        && eap_tls_valid
        && auth_methods_valid
        && valid_singbox_sstp_common(value)
        && valid_singbox_listable_prefix_values(value.get("advertise_routes"))
        && dns_valid
        && search_domains_valid
        && wins_valid
}

fn valid_singbox_masque_http_token(value: &str) -> bool {
    !value.is_empty()
        && value.chars().all(|character| {
            character.is_ascii_alphanumeric()
                || matches!(
                    character,
                    '!' | '#'
                        | '$'
                        | '%'
                        | '&'
                        | '\''
                        | '*'
                        | '+'
                        | '-'
                        | '.'
                        | '^'
                        | '_'
                        | '|'
                        | '~'
                )
                || character == '\u{0060}'
        })
}

fn valid_singbox_masque_headers(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        value.is_null()
            || value.as_object().is_some_and(|headers| {
                headers.iter().all(|(name, value)| {
                    valid_singbox_masque_http_token(name)
                        && match value {
                            Value::String(text) => !text
                                .chars()
                                .any(|character| matches!(character, '\r' | '\n' | '\0')),
                            Value::Array(values) => values.iter().all(|value| {
                                value.as_str().is_some_and(|text| {
                                    !text
                                        .chars()
                                        .any(|character| matches!(character, '\r' | '\n' | '\0'))
                                })
                            }),
                            _ => false,
                        }
                })
            })
    })
}

fn valid_singbox_masque_uri_literal(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let character = bytes[index];
        if character == b'%'
            && (index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit())
        {
            return false;
        }
        if character == b'%' {
            index += 3;
            continue;
        }
        let allowed = character.is_ascii_alphanumeric()
            || matches!(
                character,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b':'
                    | b'@'
                    | b'/'
                    | b'?'
            );
        if !allowed {
            return false;
        }
        index += 1;
    }
    true
}

fn valid_singbox_masque_path(value: Option<&Value>) -> bool {
    let Some(path_value) = value else {
        return true;
    };
    if path_value.is_null() {
        return true;
    }
    let Some(path) = path_value.as_str() else {
        return false;
    };
    if path.is_empty() {
        return true;
    }
    if !path.starts_with('/')
        || path
            .bytes()
            .any(|character| !(0x21..=0x7e).contains(&character))
    {
        return false;
    }

    let mut remaining = path;
    let mut in_query = false;
    let mut expanded = String::new();
    while let Some(open) = remaining.find('{') {
        let literal = &remaining[..open];
        if !valid_singbox_masque_uri_literal(literal) {
            return false;
        }
        expanded.push_str(literal);
        let expression = &remaining[open + 1..];
        let Some(closing) = expression.find('}') else {
            return false;
        };
        let mut body = &expression[..closing];
        if body.is_empty() {
            return false;
        }
        let operator = match body.as_bytes()[0] {
            b'?' | b'&' => {
                let operator = body.as_bytes()[0];
                body = &body[1..];
                operator
            }
            b'+' | b'#' | b'.' | b'/' | b';' => return false,
            _ => 0,
        };
        let variables: Vec<&str> = body.split(',').collect();
        if variables
            .iter()
            .any(|variable| variable.is_empty() || variable.contains(':') || variable.contains('*'))
        {
            return false;
        }
        if !in_query && (literal.contains('?') || operator != 0) {
            in_query = true;
        } else if !in_query && variables.len() != 1 {
            return false;
        }
        if in_query && operator == 0 {
            let query_key = literal
                .rfind(['?', '&'])
                .map_or(literal, |index| &literal[index + 1..]);
            if query_key.len() < 2 || !query_key.ends_with('=') {
                return false;
            }
        }
        let mut separator = operator;
        for variable in variables {
            if variable != "target" && variable != "ipproto" {
                continue;
            }
            if separator != 0 {
                expanded.push(char::from(separator));
                expanded.push_str(variable);
                expanded.push('=');
                separator = b'&';
            }
            expanded.push('*');
        }
        remaining = &expression[closing + 1..];
    }
    if !valid_singbox_masque_uri_literal(remaining) {
        return false;
    }
    expanded.push_str(remaining);
    expanded.starts_with('/')
}

fn valid_singbox_masque_http_transport_fields(
    value: &Value,
    http2_allowed: bool,
    quic_allowed: bool,
) -> bool {
    let http2_fields = [
        "idle_timeout",
        "keep_alive_period",
        "stream_receive_window",
        "connection_receive_window",
        "max_concurrent_streams",
    ];
    let quic_fields = ["initial_packet_size", "disable_path_mtu_discovery"];
    http2_fields.iter().all(|key| {
        value.get(*key).is_none_or(|field| {
            http2_allowed
                && match *key {
                    "idle_timeout" | "keep_alive_period" => valid_go_duration(Some(field)),
                    "stream_receive_window" | "connection_receive_window" => {
                        valid_singbox_memory_bytes(field)
                    }
                    "max_concurrent_streams" => field.is_null() || field.as_i64().is_some(),
                    _ => false,
                }
        })
    }) && quic_fields.iter().all(|key| {
        value.get(*key).is_none_or(|field| {
            quic_allowed
                && match *key {
                    "initial_packet_size" => field.is_null() || field.as_i64().is_some(),
                    "disable_path_mtu_discovery" => optional_bool(Some(field)),
                    _ => false,
                }
        })
    })
}

fn singbox_masque_client_version(value: Option<&Value>) -> Option<i64> {
    match value {
        None | Some(Value::Null) => Some(0),
        Some(Value::Number(number)) => number.as_i64().filter(|version| (0..=3).contains(version)),
        _ => None,
    }
}

fn singbox_masque_server_versions(value: Option<&Value>) -> Option<Vec<i64>> {
    let versions = match value {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Number(number)) => vec![number.as_i64()?],
        Some(Value::Array(values)) => values
            .iter()
            .map(|value| value.as_i64())
            .collect::<Option<Vec<_>>>()?,
        _ => return None,
    };
    if versions.is_empty() {
        Some(vec![1, 2, 3])
    } else if versions.iter().all(|version| (1..=3).contains(version)) {
        Some(versions)
    } else {
        None
    }
}

fn valid_singbox_masque_common(value: &Value) -> bool {
    optional_bool(value.get("system"))
        && optional_string(value.get("name"))
        && value.get("mtu").is_none_or(|mtu| {
            mtu.is_null() || mtu.as_u64().is_some_and(|mtu| mtu <= u32::MAX as u64)
        })
        && value.get("udp_mapping").is_none_or(|mapping| {
            mapping.is_null()
                || mapping.as_str().is_some_and(|mapping| {
                    [
                        "",
                        "endpoint_independent",
                        "address_dependent",
                        "address_and_port_dependent",
                    ]
                    .contains(&mapping)
                })
        })
        && value.get("udp_filtering").is_none_or(|filtering| {
            filtering.is_null()
                || filtering.as_str().is_some_and(|filtering| {
                    [
                        "",
                        "endpoint_independent",
                        "address_dependent",
                        "address_and_port_dependent",
                    ]
                    .contains(&filtering)
                })
        })
        && value.get("udp_nat_max").is_none_or(|maximum| {
            maximum.is_null()
                || maximum
                    .as_u64()
                    .is_some_and(|maximum| maximum <= u32::MAX as u64)
        })
}

fn singbox_masque_prefixes_overlap(
    left: (std::net::IpAddr, u8),
    right: (std::net::IpAddr, u8),
) -> bool {
    singbox_prefix_contains(left, right) || singbox_prefix_contains(right, left)
}

fn singbox_masque_prefix_has_usable_addresses(prefix: (std::net::IpAddr, u8)) -> bool {
    let (address, bits) = prefix;
    match address {
        std::net::IpAddr::V4(address) => {
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            let network = u32::from(address) & mask;
            let last = network | !mask;
            let mut excluded = vec![u32::from(address), network, last];
            excluded.sort_unstable();
            excluded.dedup();
            let total = 1_u64 << (32 - bits);
            total > excluded.len() as u64
        }
        std::net::IpAddr::V6(address) => {
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            let network = u128::from(address) & mask;
            let mut excluded = vec![u128::from(address), network];
            excluded.sort_unstable();
            excluded.dedup();
            if bits == 0 {
                true
            } else {
                (1_u128 << (128 - bits)) > excluded.len() as u128
            }
        }
    }
}

fn singbox_masque_user_prefix_has_usable_addresses(
    user_prefix: (std::net::IpAddr, u8),
    server_prefix: (std::net::IpAddr, u8),
) -> bool {
    let (user_address, user_bits) = user_prefix;
    let (server_address, server_bits) = server_prefix;
    if user_address.is_ipv4() != server_address.is_ipv4() || server_bits > user_bits {
        return false;
    }
    match (user_address, server_address) {
        (std::net::IpAddr::V4(user), std::net::IpAddr::V4(server)) => {
            let server_mask = if server_bits == 0 {
                0
            } else {
                u32::MAX << (32 - server_bits)
            };
            let user_mask = if user_bits == 0 {
                0
            } else {
                u32::MAX << (32 - user_bits)
            };
            let server_network = u32::from(server) & server_mask;
            if (u32::from(user) & server_mask) != server_network
                || (u32::from(user) & user_mask) != u32::from(user)
            {
                return false;
            }
            let server_last = server_network | !server_mask;
            let mut excluded = vec![u32::from(server), server_network, server_last];
            excluded.retain(|address| (u32::from(user) & user_mask) == (*address & user_mask));
            excluded.sort_unstable();
            excluded.dedup();
            (1_u64 << (32 - user_bits)) > excluded.len() as u64
        }
        (std::net::IpAddr::V6(user), std::net::IpAddr::V6(server)) => {
            let server_mask = if server_bits == 0 {
                0
            } else {
                u128::MAX << (128 - server_bits)
            };
            let user_mask = if user_bits == 0 {
                0
            } else {
                u128::MAX << (128 - user_bits)
            };
            let server_network = u128::from(server) & server_mask;
            if (u128::from(user) & server_mask) != server_network
                || (u128::from(user) & user_mask) != u128::from(user)
            {
                return false;
            }
            let mut excluded = vec![u128::from(server), server_network];
            excluded.retain(|address| (u128::from(user) & user_mask) == (*address & user_mask));
            excluded.sort_unstable();
            excluded.dedup();
            if user_bits == 0 {
                true
            } else {
                (1_u128 << (128 - user_bits)) > excluded.len() as u128
            }
        }
        _ => false,
    }
}

fn valid_singbox_masque_server_addresses(
    value: Option<&Value>,
) -> Option<Vec<(std::net::IpAddr, u8)>> {
    let addresses = singbox_listable_prefix_parts(value)?;
    if addresses.is_empty() || addresses.len() > 2 {
        return None;
    }
    let mut has_ipv4 = false;
    let mut has_ipv6 = false;
    for prefix in &addresses {
        if !singbox_masque_prefix_has_usable_addresses(*prefix) {
            return None;
        }
        match prefix.0 {
            std::net::IpAddr::V4(_) if has_ipv4 => return None,
            std::net::IpAddr::V4(_) => has_ipv4 = true,
            std::net::IpAddr::V6(_) if has_ipv6 => return None,
            std::net::IpAddr::V6(_) => has_ipv6 = true,
        }
    }
    Some(addresses)
}

fn valid_singbox_masque_server_users(
    value: Option<&Value>,
    addresses: &[(std::net::IpAddr, u8)],
) -> bool {
    let Some(users) = value else {
        return true;
    };
    if users.is_null() {
        return true;
    }
    let Some(users) = users.as_array() else {
        return false;
    };
    let mut address_pools: Vec<(String, Vec<(std::net::IpAddr, u8)>)> = Vec::new();
    let mut assigned_prefixes: Vec<(String, (std::net::IpAddr, u8))> = Vec::new();
    let mut allowed_routes: Vec<(String, Vec<(std::net::IpAddr, u8)>)> = Vec::new();
    let mut all_allowed_routes: Vec<(String, (std::net::IpAddr, u8))> = Vec::new();

    for user in users {
        if !has_only_keys(user, &["username", "password", "address", "allowed_routes"]) {
            return false;
        }
        let Some(username) = user.get("username").and_then(Value::as_str) else {
            return false;
        };
        if user.get("password").and_then(Value::as_str).is_none() {
            return false;
        }
        let user_addresses = match singbox_listable_prefix_parts(user.get("address")) {
            Some(addresses) => addresses,
            None => return false,
        };
        if !user_addresses.is_empty() && username.is_empty() {
            return false;
        }
        if !user_addresses.is_empty() {
            match address_pools
                .iter()
                .find(|(previous_username, _)| previous_username == username)
            {
                Some((_, previous)) if previous != &user_addresses => return false,
                Some(_) => {}
                None => {
                    for prefix in &user_addresses {
                        if !singbox_prefix_is_network(prefix.0, prefix.1)
                            || !addresses.iter().any(|server_prefix| {
                                singbox_prefix_contains(*server_prefix, *prefix)
                                    && singbox_masque_user_prefix_has_usable_addresses(
                                        *prefix,
                                        *server_prefix,
                                    )
                            })
                            || assigned_prefixes.iter().any(|(_, previous)| {
                                singbox_masque_prefixes_overlap(*previous, *prefix)
                            })
                        {
                            return false;
                        }
                        assigned_prefixes.push((username.to_owned(), *prefix));
                    }
                    address_pools.push((username.to_owned(), user_addresses));
                }
            }
        }

        let user_routes = match singbox_listable_prefix_parts(user.get("allowed_routes")) {
            Some(routes) => routes,
            None => return false,
        };
        if !user_routes.is_empty() && username.is_empty() {
            return false;
        }
        if !user_routes.is_empty() {
            match allowed_routes
                .iter()
                .find(|(previous_username, _)| previous_username == username)
            {
                Some((_, previous)) if previous != &user_routes => return false,
                Some(_) => {}
                None => {
                    for route in &user_routes {
                        if !singbox_prefix_is_network(route.0, route.1)
                            || addresses.iter().any(|address| {
                                let address_bits = if route.0.is_ipv4() { 32 } else { 128 };
                                singbox_prefix_contains(*address, (route.0, address_bits))
                            })
                            || all_allowed_routes
                                .iter()
                                .any(|(previous_username, previous)| {
                                    previous_username.as_str() != username
                                        && singbox_masque_prefixes_overlap(*previous, *route)
                                })
                        {
                            return false;
                        }
                        all_allowed_routes.push((username.to_owned(), *route));
                    }
                    allowed_routes.push((username.to_owned(), user_routes));
                }
            }
        }
    }
    true
}

fn singbox_masque_host_header_nonempty(value: Option<&Value>) -> bool {
    let Some(headers) = value.and_then(Value::as_object) else {
        return false;
    };
    headers.iter().any(|(name, value)| {
        if !name.eq_ignore_ascii_case("host") {
            return false;
        }
        match value {
            Value::String(value) => !value.is_empty(),
            Value::Array(values) => values
                .first()
                .and_then(Value::as_str)
                .is_some_and(|value| !value.is_empty()),
            _ => false,
        }
    })
}

pub(super) fn valid_singbox_masque_client_endpoint(value: &Value, version: SingBoxVersion) -> bool {
    if version != SingBoxVersion::V1_15_0Beta4 {
        return false;
    }
    let mut allowed = vec![
        "type",
        "tag",
        "server",
        "server_port",
        "username",
        "password",
        "tls",
        "protocol",
        "path",
        "headers",
        "version",
        "disable_version_fallback",
        "http2_connect_mode",
        "disable_capsule_context_id",
        "address",
        "advertise_routes",
        "udp_timeout",
        "on_demand",
        "connection_rotation_interval",
        "idle_timeout",
        "keep_alive_period",
        "stream_receive_window",
        "connection_receive_window",
        "max_concurrent_streams",
        "initial_packet_size",
        "disable_path_mtu_discovery",
        "system",
        "name",
        "mtu",
        "udp_mapping",
        "udp_filtering",
        "udp_nat_max",
    ];
    allowed.extend_from_slice(SINGBOX_OUTBOUND_DIALER_FIELDS);
    let Some(version_number) = singbox_masque_client_version(value.get("version")) else {
        return false;
    };
    let resolved_version = if version_number == 0 {
        3
    } else {
        version_number
    };
    let tls_enabled = value
        .get("tls")
        .and_then(|tls| tls.get("enabled"))
        .and_then(Value::as_bool)
        == Some(true);
    let host_header = singbox_masque_host_header_nonempty(value.get("headers"));
    let disable_version_fallback = value
        .get("disable_version_fallback")
        .and_then(Value::as_bool)
        == Some(true);
    let rotation_interval = value.get("connection_rotation_interval");
    let rotation_interval_valid = valid_go_duration(rotation_interval);
    let rotation_interval_compatible = resolved_version != 1
        || rotation_interval
            .is_none_or(|interval| interval.as_str().is_some_and(valid_go_duration_is_zero));
    has_only_keys(value, &allowed)
        && value.get("type").and_then(Value::as_str) == Some("masque-client")
        && value.get("tag").is_none_or(Value::is_string)
        && value
            .get("server")
            .and_then(Value::as_str)
            .is_some_and(valid_singbox_server)
        && value
            .get("server_port")
            .and_then(Value::as_u64)
            .is_some_and(|port| (1..=u16::MAX as u64).contains(&port))
        && optional_string(value.get("username"))
        && optional_string(value.get("password"))
        && value.get("protocol").is_none_or(|protocol| {
            protocol.is_null()
                || protocol.as_str().is_some_and(|protocol| {
                    protocol.is_empty() || valid_singbox_masque_http_token(protocol)
                })
        })
        && valid_singbox_masque_path(value.get("path"))
        && valid_singbox_masque_headers(value.get("headers"))
        && optional_bool(value.get("disable_version_fallback"))
        && valid_singbox_tls_enum(value.get("http2_connect_mode"), &["", "extended", "plain"])
        && optional_bool(value.get("disable_capsule_context_id"))
        && valid_singbox_listable_prefix_values(value.get("address"))
        && valid_singbox_listable_prefix_values(value.get("advertise_routes"))
        && value
            .get("udp_timeout")
            .is_none_or(|timeout| timeout.is_null() || valid_nonnegative_go_duration(Some(timeout)))
        && optional_bool(value.get("on_demand"))
        && rotation_interval_valid
        && rotation_interval_compatible
        && valid_singbox_masque_http_transport_fields(
            value,
            resolved_version >= 2,
            resolved_version == 3,
        )
        && (resolved_version != 3 || tls_enabled)
        && !(resolved_version >= 2 && host_header)
        && !(resolved_version == 2 && disable_version_fallback && !tls_enabled)
        && valid_singbox_outbound_tls(value.get("tls"), version)
        && valid_singbox_masque_common(value)
        && valid_singbox_dial_fields_for_version(value, version)
        && valid_singbox_versioned_bind_addresses(value, version)
}

pub(super) fn valid_singbox_masque_server_endpoint(value: &Value, version: SingBoxVersion) -> bool {
    if version != SingBoxVersion::V1_15_0Beta4 {
        return false;
    }
    let allowed = [
        "type",
        "tag",
        "listen",
        "listen_port",
        "bind_interface",
        "routing_mark",
        "reuse_addr",
        "netns",
        "disable_tcp_keep_alive",
        "tcp_keep_alive",
        "tcp_keep_alive_interval",
        "tcp_fast_open",
        "tcp_multi_path",
        "udp_fragment",
        "udp_timeout",
        "detour",
        "version",
        "users",
        "tls",
        "path",
        "address",
        "advertise_routes",
        "idle_timeout",
        "keep_alive_period",
        "stream_receive_window",
        "connection_receive_window",
        "max_concurrent_streams",
        "initial_packet_size",
        "disable_path_mtu_discovery",
        "system",
        "name",
        "mtu",
        "udp_mapping",
        "udp_filtering",
        "udp_nat_max",
    ];
    let Some(versions) = singbox_masque_server_versions(value.get("version")) else {
        return false;
    };
    let has_http2 = versions.iter().any(|version| matches!(*version, 2 | 3));
    let has_http3 = versions.contains(&3);
    let tls = value.get("tls");
    let tls_enabled = tls
        .and_then(|tls| tls.get("enabled"))
        .and_then(Value::as_bool)
        == Some(true);
    let tls_has_certificate = tls.is_some_and(|tls| {
        singbox_tls_list_has_values(tls.get("certificate"))
            || tls
                .get("certificate_path")
                .and_then(Value::as_str)
                .is_some_and(|path| !path.is_empty())
    });
    let tls_has_key = tls.is_some_and(|tls| {
        singbox_tls_list_has_values(tls.get("key"))
            || tls
                .get("key_path")
                .and_then(Value::as_str)
                .is_some_and(|path| !path.is_empty())
    });
    let tls_has_provider = tls
        .and_then(|tls| tls.get("certificate_provider"))
        .is_some_and(|provider| !provider.is_null());
    let tls_has_acme = tls
        .and_then(|tls| tls.get("acme"))
        .is_some_and(|acme| !acme.is_null());
    let tls_material_valid =
        ((tls_has_certificate && tls_has_key) || tls_has_provider || tls_has_acme)
            && tls_has_certificate == tls_has_key;
    let Some(addresses) = valid_singbox_masque_server_addresses(value.get("address")) else {
        return false;
    };
    has_only_keys(value, &allowed)
        && value.get("type").and_then(Value::as_str) == Some("masque-server")
        && value.get("tag").is_none_or(Value::is_string)
        && valid_singbox_listen_options(value)
        && valid_singbox_masque_path(value.get("path"))
        && valid_singbox_masque_server_users(value.get("users"), &addresses)
        && valid_singbox_listable_prefix_values(value.get("advertise_routes"))
        && valid_singbox_masque_http_transport_fields(value, has_http2, has_http3)
        && (!has_http3 || tls_enabled)
        && valid_singbox_inbound_tls_container(tls, version)
        && (!tls_enabled || tls_material_valid)
        && valid_singbox_masque_common(value)
}

pub(super) fn valid_singbox_openconnect_endpoint(value: &Value, version: SingBoxVersion) -> bool {
    let mut allowed = vec![
        "type",
        "tag",
        "system",
        "name",
        "udp_timeout",
        "udp_mapping",
        "udp_filtering",
        "udp_nat_max",
        "server",
        "flavor",
        "username",
        "password",
        "auth_group",
        "cookie",
        "token",
        "reported_os",
        "user_agent",
        "version",
        "local_hostname",
        "mobile",
        "csd",
        "hip",
        "tncc",
        "fortinet_host_check",
        "no_udp",
        "dtls_local_port",
        "compression_disabled",
        "compression_mode",
        "ipv6_disabled",
        "http_keepalive_disabled",
        "xml_post_disabled",
        "external_auth_disabled",
        "password_authentication_disabled",
        "tcp_keep_alive_enabled",
        "pfs",
        "mtu",
        "base_mtu",
        "dpd_interval",
        "reconnect_timeout",
        "trojan_interval",
        "queue_length",
        "allow_insecure_crypto",
        "tls",
        "form_entries",
        "detour",
        "bind_interface",
        "inet4_bind_address",
        "inet6_bind_address",
        "bind_address_no_port",
        "protect_path",
        "routing_mark",
        "reuse_addr",
        "netns",
        "connect_timeout",
        "tcp_fast_open",
        "tcp_multi_path",
        "disable_tcp_keep_alive",
        "tcp_keep_alive",
        "tcp_keep_alive_interval",
        "udp_fragment",
        "domain_resolver",
        "network_strategy",
        "network_type",
        "fallback_network_type",
        "fallback_delay",
        "domain_strategy",
    ];
    if version == SingBoxVersion::V1_15_0Beta4 {
        allowed.push("on_demand");
    }
    !(!has_only_keys(value, &allowed)
        || value.get("type").and_then(Value::as_str) != Some("openconnect")
        || value.get("tag").is_some_and(|tag| !tag.is_string())
        || !valid_singbox_dial_fields_for_version(value, version)
        || !optional_bool(value.get("on_demand"))
        || [
            "name",
            "server",
            "username",
            "password",
            "auth_group",
            "cookie",
            "reported_os",
            "user_agent",
            "version",
            "local_hostname",
        ]
        .iter()
        .any(|key| value.get(*key).is_some_and(|field| !field.is_string()))
        || [
            "system",
            "no_udp",
            "compression_disabled",
            "ipv6_disabled",
            "http_keepalive_disabled",
            "xml_post_disabled",
            "external_auth_disabled",
            "password_authentication_disabled",
            "tcp_keep_alive_enabled",
            "pfs",
            "allow_insecure_crypto",
        ]
        .iter()
        .any(|key| !optional_bool(value.get(*key)))
        || !valid_singbox_tls_enum(
            value.get("flavor"),
            &["", "anyconnect", "gp", "fortinet", "f5", "pulse", "nc"],
        )
        || !valid_singbox_tls_enum(value.get("compression_mode"), &["", "stateless", "all"])
        || !valid_singbox_tls_enum(
            value.get("udp_mapping"),
            &[
                "",
                "endpoint_independent",
                "address_dependent",
                "address_and_port_dependent",
            ],
        )
        || !valid_singbox_tls_enum(
            value.get("udp_filtering"),
            &[
                "",
                "endpoint_independent",
                "address_dependent",
                "address_and_port_dependent",
            ],
        )
        || ["dtls_local_port"].iter().any(|key| {
            value
                .get(*key)
                .is_some_and(|port| port.as_u64().is_none_or(|port| port > u16::MAX as u64))
        })
        || ["udp_nat_max", "queue_length"].iter().any(|key| {
            value.get(*key).is_some_and(|number| {
                number
                    .as_u64()
                    .is_none_or(|number| number > u32::MAX as u64)
            })
        })
        || ["mtu", "base_mtu"].iter().any(|key| {
            value
                .get(*key)
                .is_some_and(|number| number.as_u64().is_none_or(|number| number > 65_535))
        })
        || [
            "udp_timeout",
            "dpd_interval",
            "reconnect_timeout",
            "trojan_interval",
        ]
        .iter()
        .any(|key| !valid_go_duration(value.get(*key)))
        || ["dpd_interval", "reconnect_timeout", "trojan_interval"]
            .iter()
            .any(|key| {
                value
                    .get(*key)
                    .and_then(Value::as_str)
                    .is_some_and(|duration| duration.starts_with('-'))
            })
        || value
            .get("server")
            .and_then(Value::as_str)
            .is_none_or(|server| {
                if server.is_empty() || server.chars().any(char::is_control) {
                    return true;
                }
                let normalized = if server.contains("://") {
                    server.to_owned()
                } else {
                    format!("https://{server}")
                };
                url::Url::parse(&normalized).map_or(true, |url| {
                    url.scheme() != "https"
                        || url.host_str().is_none_or(str::is_empty)
                        || !url.username().is_empty()
                        || url.password().is_some()
                        || url.query().is_some()
                        || url.fragment().is_some()
                })
            })
        || value
            .get("token")
            .is_some_and(|token| !valid_singbox_openconnect_token(token))
        || value
            .get("mobile")
            .is_some_and(|mobile| !valid_singbox_openconnect_mobile(mobile))
        || ["csd", "hip"].iter().any(|key| {
            value.get(*key).is_some_and(|nested| {
                !has_only_keys(nested, &["wrapper_path"])
                    || !optional_string(nested.get("wrapper_path"))
            })
        })
        || value.get("tncc").is_some_and(|tncc| {
            !has_only_keys(
                tncc,
                &[
                    "wrapper_path",
                    "device_id",
                    "user_agent",
                    "machine_identification_enabled",
                    "certificates",
                ],
            ) || ["wrapper_path", "device_id", "user_agent"]
                .iter()
                .any(|key| !optional_string(tncc.get(*key)))
                || !optional_bool(tncc.get("machine_identification_enabled"))
                || tncc.get("certificates").is_some_and(|certificates| {
                    certificates.as_array().is_none_or(|certificates| {
                        certificates.iter().any(|certificate| {
                            !has_only_keys(certificate, &["certificate", "certificate_path"])
                                || !valid_singbox_listable_strings(certificate.get("certificate"))
                                || !optional_string(certificate.get("certificate_path"))
                        })
                    })
                })
        })
        || value.get("fortinet_host_check").is_some_and(|check| {
            !has_only_keys(check, &["hostcheck", "check_virtual_desktop"])
                || ["hostcheck", "check_virtual_desktop"]
                    .iter()
                    .any(|key| !optional_string(check.get(*key)))
        })
        || value
            .get("tls")
            .is_some_and(|tls| !valid_singbox_openconnect_tls(tls))
        || value.get("form_entries").is_some_and(|entries| {
            entries.as_array().is_none_or(|entries| {
                entries
                    .iter()
                    .any(|entry| !valid_singbox_openconnect_form_entry(entry))
            })
        })
        || (value.get("disable_tcp_keep_alive").and_then(Value::as_bool) == Some(true)
            && (value.get("tcp_keep_alive_enabled").and_then(Value::as_bool) == Some(true)
                || ["tcp_keep_alive", "tcp_keep_alive_interval"]
                    .iter()
                    .any(|key| {
                        value
                            .get(*key)
                            .and_then(Value::as_str)
                            .is_some_and(|duration| {
                                !matches!(
                                    duration,
                                    "0" | "0s"
                                        | "0ns"
                                        | "0us"
                                        | "0µs"
                                        | "0μs"
                                        | "0ms"
                                        | "0m"
                                        | "0h"
                                        | "0d"
                                )
                            })
                    })))
        || (value.get("compression_disabled").and_then(Value::as_bool) == Some(true)
            && value.get("compression_mode").and_then(Value::as_str) == Some("all")))
}

fn valid_singbox_tailscale_derp_server(value: &Value, version: SingBoxVersion) -> bool {
    if let Some(server) = value.as_str() {
        return valid_singbox_server(server);
    }
    has_only_keys(value, &["server", "server_port", "stun_port", "tls"])
        && value
            .get("server")
            .and_then(Value::as_str)
            .is_some_and(valid_singbox_server)
        && ["server_port", "stun_port"].iter().all(|key| {
            value.get(*key).is_none_or(|port| {
                port.is_null() || port.as_u64().is_some_and(|port| port <= u16::MAX as u64)
            })
        })
        && valid_singbox_outbound_tls(value.get("tls"), version)
}

pub(super) fn valid_singbox_tailscale_endpoint(value: &Value, version: SingBoxVersion) -> bool {
    let mut allowed = vec![
        "type",
        "tag",
        "state_directory",
        "auth_key",
        "control_url",
        "ephemeral",
        "hostname",
        "accept_routes",
        "exit_node",
        "exit_node_allow_lan_access",
        "advertise_routes",
        "advertise_exit_node",
        "advertise_tags",
        "listen_port",
        "relay_server_port",
        "relay_server_static_endpoints",
        "system_interface",
        "system_interface_name",
        "system_interface_mtu",
        "udp_timeout",
        "ssh_server",
        "taildrop_directory",
        "on_demand",
        "derp_region",
        "derp_servers",
        "disable_control_derp_servers",
        "derp_dialer",
        "wireguard_dialer",
        "detour",
        "bind_interface",
        "inet4_bind_address",
        "inet6_bind_address",
        "bind_address_no_port",
        "protect_path",
        "routing_mark",
        "reuse_addr",
        "netns",
        "connect_timeout",
        "tcp_fast_open",
        "tcp_multi_path",
        "disable_tcp_keep_alive",
        "tcp_keep_alive",
        "tcp_keep_alive_interval",
        "udp_fragment",
        "domain_resolver",
        "network_strategy",
        "network_type",
        "fallback_network_type",
        "fallback_delay",
        "domain_strategy",
    ];
    if version == SingBoxVersion::V1_14_10 {
        allowed.retain(|key| {
            !matches!(
                *key,
                "on_demand"
                    | "derp_region"
                    | "derp_servers"
                    | "disable_control_derp_servers"
                    | "derp_dialer"
                    | "wireguard_dialer"
            )
        });
    }
    if !has_only_keys(value, &allowed)
        || value.get("type").and_then(Value::as_str) != Some("tailscale")
        || value.get("tag").is_some_and(|tag| !tag.is_string())
        || !valid_singbox_dial_fields_for_version(value, version)
        || [
            "state_directory",
            "auth_key",
            "control_url",
            "hostname",
            "exit_node",
            "system_interface_name",
            "taildrop_directory",
        ]
        .iter()
        .any(|key| !optional_string(value.get(*key)))
        || [
            "ephemeral",
            "accept_routes",
            "exit_node_allow_lan_access",
            "advertise_exit_node",
            "system_interface",
            "on_demand",
            "disable_control_derp_servers",
        ]
        .iter()
        .any(|key| !optional_bool(value.get(*key)))
        || value.get("advertise_routes").is_some_and(|routes| {
            routes
                .as_array()
                .is_none_or(|routes| routes.iter().any(|route| !valid_singbox_prefix(route)))
        })
        || !valid_singbox_listable_strings(value.get("advertise_tags"))
        || value
            .get("listen_port")
            .is_some_and(|port| port.as_u64().is_none_or(|port| port > u16::MAX as u64))
        || value.get("relay_server_port").is_some_and(|port| {
            !port.is_null() && port.as_u64().is_none_or(|port| port > u16::MAX as u64)
        })
        || value
            .get("relay_server_static_endpoints")
            .is_some_and(|items| {
                items.as_array().is_none_or(|items| {
                    items.iter().any(|item| {
                        item.as_str()
                            .is_none_or(|item| item.parse::<std::net::SocketAddr>().is_err())
                    })
                })
            })
        || value
            .get("system_interface_mtu")
            .is_some_and(|mtu| mtu.as_u64().is_none_or(|mtu| mtu > u32::MAX as u64))
        || value.get("udp_timeout").is_some_and(|timeout| {
            !(timeout
                .as_u64()
                .is_some_and(|timeout| timeout <= u32::MAX as u64)
                || timeout.as_str().is_some_and(valid_go_duration_text))
        })
        || value
            .get("ssh_server")
            .is_some_and(|ssh| !valid_singbox_tailscale_ssh_server(ssh))
        || value
            .get("derp_region")
            .is_some_and(|region| !region.is_null() && region.as_i64().is_none())
        || value
            .get("derp_servers")
            .is_some_and(|servers| match servers {
                Value::String(_) | Value::Object(_) => {
                    !valid_singbox_tailscale_derp_server(servers, version)
                }
                Value::Array(servers) => servers
                    .iter()
                    .any(|server| !valid_singbox_tailscale_derp_server(server, version)),
                Value::Null => false,
                _ => true,
            })
        || value.get("derp_dialer").is_some_and(|dialer| {
            !dialer.is_null()
                && (!has_only_keys(dialer, SINGBOX_OUTBOUND_DIALER_FIELDS)
                    || !valid_singbox_dial_fields_for_version(dialer, version))
        })
        || value.get("wireguard_dialer").is_some_and(|dialer| {
            !dialer.is_null()
                && (!has_only_keys(dialer, SINGBOX_OUTBOUND_DIALER_FIELDS)
                    || !valid_singbox_dial_fields_for_version(dialer, version))
        })
    {
        return false;
    }
    let derp_region = value
        .get("derp_region")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let has_custom_derp_servers = value
        .get("derp_servers")
        .is_some_and(|servers| match servers {
            Value::String(server) => !server.is_empty(),
            Value::Object(_) => true,
            Value::Array(servers) => !servers.is_empty(),
            _ => false,
        });
    let disable_control_derp = value
        .get("disable_control_derp_servers")
        .and_then(Value::as_bool)
        == Some(true);
    let derp_dialer_detour = value
        .get("derp_dialer")
        .and_then(|dialer| singbox_outbound_reference_tag(dialer.get("detour")?, version));
    let wireguard_dialer_detour = value
        .get("wireguard_dialer")
        .and_then(|dialer| singbox_outbound_reference_tag(dialer.get("detour")?, version));
    if (derp_region != 0 && (has_custom_derp_servers || disable_control_derp))
        || (value
            .get("derp_dialer")
            .is_some_and(|dialer| !dialer.is_null())
            && !has_custom_derp_servers
            && disable_control_derp)
        || (derp_dialer_detour.is_some_and(|tag| !tag.is_empty())
            && !has_custom_derp_servers
            && !disable_control_derp
            && derp_region == 0)
        || (wireguard_dialer_detour.is_some_and(|tag| !tag.is_empty())
            && (value
                .get("listen_port")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                != 0
                || value
                    .get("relay_server_port")
                    .is_some_and(|port| !port.is_null())))
    {
        return false;
    }
    let advertises_default_route = value
        .get("advertise_routes")
        .and_then(Value::as_array)
        .is_some_and(|routes| {
            routes
                .iter()
                .any(|route| matches!(route.as_str(), Some("0.0.0.0/0" | "::/0")))
        });
    let advertises_exit_node = value
        .get("advertise_exit_node")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let uses_exit_node = value
        .get("exit_node")
        .and_then(Value::as_str)
        .is_some_and(|exit_node| !exit_node.is_empty());
    !advertises_default_route && !(advertises_exit_node && uses_exit_node)
}

fn parse_singbox_tls(value: Option<&Value>, version: SingBoxVersion) -> Option<Vec<OptionEntry>> {
    let Some(tls) = value else {
        return Some(Vec::new());
    };
    let object = tls.as_object()?;
    let allowed_keys: &[&str] = match version {
        SingBoxVersion::V1_14_10 => &[
            "enabled",
            "server_name",
            "insecure",
            "disable_sni",
            "alpn",
            "utls",
            "reality",
            "engine",
            "min_version",
            "max_version",
            "cipher_suites",
            "curve_preferences",
            "certificate",
            "certificate_path",
            "certificate_public_key_sha256",
            "client_certificate",
            "client_certificate_path",
            "client_key",
            "client_key_path",
            "fragment",
            "fragment_fallback_delay",
            "record_fragment",
            "kernel_tx",
            "kernel_rx",
            "handshake_timeout",
            "ech",
            "spoof",
            "spoof_method",
        ],
        SingBoxVersion::V1_15_0Beta4 => &[
            "enabled",
            "server_name",
            "insecure",
            "disable_sni",
            "alpn",
            "utls",
            "reality",
            "engine",
            "min_version",
            "max_version",
            "cipher_suites",
            "curve_preferences",
            "certificate",
            "certificate_path",
            "certificate_sha256",
            "certificate_public_key_sha256",
            "client_certificate",
            "client_certificate_path",
            "client_key",
            "client_key_path",
            "fragment",
            "fragment_fallback_delay",
            "record_fragment",
            "kernel_tx",
            "kernel_rx",
            "handshake_timeout",
            "ech",
            "spoof",
            "spoof_method",
        ],
    };
    if !valid_singbox_utls(object.get("utls"))
        || !valid_singbox_reality(object.get("reality"))
        || !optional_bool(object.get("enabled"))
        || !optional_bool(object.get("insecure"))
        || !optional_bool(object.get("disable_sni"))
        || !optional_string(object.get("server_name"))
        || !optional_string_or_array(object.get("alpn"))
        || !has_only_keys(tls, allowed_keys)
    {
        return None;
    }
    // Apple and Windows expose the common TLS subset, with unsupported
    // options rejected only when they would activate the unsupported feature.
    if !valid_singbox_tls_system_engine_fields(object, version) {
        return None;
    }
    let certificate_sha256_valid = match version {
        SingBoxVersion::V1_14_10 => object.get("certificate_sha256").is_none(),
        SingBoxVersion::V1_15_0Beta4 => valid_singbox_sha256_pins(object.get("certificate_sha256")),
    };
    let fragment_valid = match version {
        SingBoxVersion::V1_14_10 => optional_bool(object.get("fragment")),
        SingBoxVersion::V1_15_0Beta4 => object.get("fragment").is_none_or(|value| {
            value.as_bool().is_some()
                || value
                    .as_str()
                    .is_some_and(|method| ["", "segment", "disorder", "record"].contains(&method))
        }),
    };
    let record_fragment_valid = optional_bool(object.get("record_fragment"))
        && !(version == SingBoxVersion::V1_15_0Beta4
            && object.get("record_fragment").and_then(Value::as_bool) == Some(true)
            && object.get("fragment").is_some_and(|fragment| {
                fragment.as_bool() == Some(true)
                    || fragment.as_str().is_some_and(|method| !method.is_empty())
            }));
    if !certificate_sha256_valid
        || !valid_singbox_sha256_pins(object.get("certificate_public_key_sha256"))
        || !valid_singbox_tls_list(
            object.get("cipher_suites"),
            &[
                "TLS_RSA_WITH_AES_128_CBC_SHA",
                "TLS_RSA_WITH_AES_256_CBC_SHA",
                "TLS_RSA_WITH_AES_128_GCM_SHA256",
                "TLS_RSA_WITH_AES_256_GCM_SHA384",
                "TLS_AES_128_GCM_SHA256",
                "TLS_AES_256_GCM_SHA384",
                "TLS_CHACHA20_POLY1305_SHA256",
                "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
                "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
                "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
                "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
                "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
                "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
                "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            ],
        )
        || !valid_singbox_tls_string_list(object.get("certificate"))
        || !optional_string(object.get("certificate_path"))
        || !valid_singbox_tls_string_list(object.get("client_certificate"))
        || !optional_string(object.get("client_certificate_path"))
        || !valid_singbox_tls_string_list(object.get("client_key"))
        || !optional_string(object.get("client_key_path"))
        || !fragment_valid
        || !valid_singbox_badoption_duration(object.get("fragment_fallback_delay"))
        || !record_fragment_valid
        || !optional_bool(object.get("kernel_tx"))
        || !optional_bool(object.get("kernel_rx"))
        || !valid_singbox_badoption_duration(object.get("handshake_timeout"))
        || !valid_singbox_spoof_name(object.get("spoof"))
        || !valid_singbox_tls_enum(object.get("engine"), &["", "go", "apple", "windows"])
        || !valid_singbox_tls_enum(object.get("min_version"), &["", "1.0", "1.1", "1.2", "1.3"])
        || !valid_singbox_tls_enum(object.get("max_version"), &["", "1.0", "1.1", "1.2", "1.3"])
        || !valid_singbox_tls_list(
            object.get("curve_preferences"),
            &["P256", "P384", "P521", "X25519", "X25519MLKEM768"],
        )
        || !valid_singbox_tls_enum(
            object.get("spoof_method"),
            &[
                "",
                "wrong-sequence",
                "wrong-checksum",
                "wrong-ack",
                "wrong-md5",
                "wrong-timestamp",
            ],
        )
        || !valid_singbox_ech(object.get("ech"))
    {
        return None;
    }
    let has_client_certificate =
        object
            .get("client_certificate")
            .is_some_and(|value| match value {
                Value::String(text) => !text.is_empty(),
                Value::Array(items) => !items.is_empty(),
                _ => false,
            })
            || object
                .get("client_certificate_path")
                .and_then(Value::as_str)
                .is_some_and(|path| !path.is_empty());
    let has_client_key = object.get("client_key").is_some_and(|value| match value {
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        _ => false,
    }) || object
        .get("client_key_path")
        .and_then(Value::as_str)
        .is_some_and(|path| !path.is_empty());
    if has_client_certificate != has_client_key {
        return None;
    }
    let tls_versions = ["1.0", "1.1", "1.2", "1.3"];
    if let (Some(min), Some(max)) = (
        object.get("min_version").and_then(Value::as_str),
        object.get("max_version").and_then(Value::as_str),
    ) && !min.is_empty()
        && !max.is_empty()
        && tls_versions
            .iter()
            .position(|version| *version == min)
            .zip(tls_versions.iter().position(|version| *version == max))
            .is_some_and(|(minimum, maximum)| minimum > maximum)
    {
        return None;
    }
    if object.get("enabled").and_then(Value::as_bool) != Some(true) {
        let mut disabled_entries = vec![OptionEntry {
            key: "tls_config".into(),
            value: tls.clone(),
        }];
        for key in ["enabled", "insecure", "disable_sni"] {
            if let Some(value) = object.get(key) {
                disabled_entries.push(OptionEntry {
                    key: format!("tls_{key}"),
                    value: value.clone(),
                });
            }
        }
        for (source_key, option_key) in [("utls", "tls_utls"), ("reality", "tls_reality")] {
            if let Some(value) = object.get(source_key) {
                disabled_entries.push(OptionEntry {
                    key: option_key.into(),
                    value: value.clone(),
                });
            }
        }
        return Some(disabled_entries);
    }
    let mut entries = vec![OptionEntry {
        key: "security".into(),
        value: Value::String("tls".into()),
    }];
    for key in ["enabled", "insecure", "disable_sni"] {
        if let Some(value) = object.get(key) {
            entries.push(OptionEntry {
                key: format!("tls_{key}"),
                value: value.clone(),
            });
        }
    }
    push_string_option(&mut entries, "sni", object.get("server_name"));
    push_string_option(&mut entries, "alpn", object.get("alpn"));
    push_string_option(&mut entries, "insecure", object.get("insecure"));
    // Preserve advanced sing-box TLS settings verbatim in a namespaced form.
    // The shared node model can retain these even when a downstream core does
    // not yet expose a first-class mapping for every option.
    for key in [
        "engine",
        "min_version",
        "max_version",
        "cipher_suites",
        "curve_preferences",
        "certificate",
        "certificate_path",
        "certificate_sha256",
        "certificate_public_key_sha256",
        "client_certificate",
        "client_certificate_path",
        "client_key",
        "client_key_path",
        "fragment",
        "fragment_fallback_delay",
        "record_fragment",
        "kernel_tx",
        "kernel_rx",
        "handshake_timeout",
        "ech",
        "spoof",
        "spoof_method",
        "ech",
    ] {
        if let Some(value) = object.get(key) {
            entries.push(OptionEntry {
                key: format!("tls_{key}"),
                value: value.clone(),
            });
        }
    }
    if let Some(value) = object.get("disable_sni").and_then(Value::as_bool) {
        entries.push(OptionEntry {
            key: "disable_sni".into(),
            value: Value::String(value.to_string()),
        });
    }
    if let Some(utls) = object.get("utls") {
        let utls = utls.as_object()?;
        push_option(&mut entries, "tls_utls", object.get("utls")?);
        if utls.get("enabled").and_then(Value::as_bool) == Some(true) {
            push_string_option(&mut entries, "fp", utls.get("fingerprint"));
        }
    }
    if let Some(reality) = object.get("reality") {
        let reality = reality.as_object()?;
        push_option(&mut entries, "tls_reality", object.get("reality")?);
        if reality.get("enabled").and_then(Value::as_bool) == Some(true) {
            entries.retain(|entry| entry.key != "security");
            entries.push(OptionEntry {
                key: "security".into(),
                value: Value::String("reality".into()),
            });
            push_string_option(&mut entries, "pbk", reality.get("public_key"));
            push_string_option(&mut entries, "sid", reality.get("short_id"));
            push_string_option(&mut entries, "sni", reality.get("server_name"));
            push_string_option(
                &mut entries,
                "fp",
                object.get("utls").and_then(|v| v.get("fingerprint")),
            );
        }
    }
    Some(entries)
}

fn parse_singbox_transport(value: Option<&Value>, protocol: Protocol) -> Option<Vec<OptionEntry>> {
    let Some(transport) = value else {
        return Some(Vec::new());
    };
    let object = transport.as_object()?;
    let kind = object.get("type").and_then(Value::as_str)?;
    let allowed = match kind {
        "ws" => &[
            "type",
            "path",
            "headers",
            "max_early_data",
            "early_data_header_name",
        ][..],
        "grpc" => &[
            "type",
            "service_name",
            "idle_timeout",
            "ping_timeout",
            "permit_without_stream",
        ][..],
        "http" | "h2" => &[
            "type",
            "path",
            "host",
            "method",
            "headers",
            "idle_timeout",
            "ping_timeout",
        ][..],
        "httpupgrade" => &["type", "host", "path", "headers"][..],
        "quic" => &["type"][..],
        _ => return None,
    };
    if !has_only_keys(transport, allowed) {
        return None;
    }
    let key = if protocol == Protocol::Vmess {
        "net"
    } else {
        "type"
    };
    let mut entries = vec![OptionEntry {
        key: key.into(),
        value: Value::String(kind.into()),
    }];
    match kind {
        "ws" => {
            if !optional_string(object.get("path"))
                || object.get("max_early_data").is_some_and(|value| {
                    value.as_u64().is_none_or(|number| number > u32::MAX as u64)
                })
                || !optional_string(object.get("early_data_header_name"))
            {
                return None;
            }
            push_string_option(&mut entries, "path", object.get("path"));
            if let Some(headers) = object.get("headers") {
                let headers = headers.as_object()?;
                let headers_value = Value::Object(headers.clone());
                if !valid_singbox_headers(Some(&headers_value)) {
                    return None;
                }
                if let Some(host) = headers.get("Host").or_else(|| headers.get("host")) {
                    push_string_option(&mut entries, "host", Some(host));
                }
                entries.push(OptionEntry {
                    key: "ws_headers".into(),
                    value: headers.clone().into(),
                });
            }
            push_string_option(&mut entries, "ed", object.get("max_early_data"));
            if let Some(value) = object.get("max_early_data") {
                entries.push(OptionEntry {
                    key: "ws_max_early_data".into(),
                    value: value.clone(),
                });
            }
            push_string_option(&mut entries, "eh", object.get("early_data_header_name"));
        }
        "grpc" => {
            if !optional_string(object.get("service_name"))
                || !valid_go_duration(object.get("idle_timeout"))
                || !valid_go_duration(object.get("ping_timeout"))
                || !optional_bool(object.get("permit_without_stream"))
            {
                return None;
            }
            push_string_option(&mut entries, "serviceName", object.get("service_name"));
            push_string_option(
                &mut entries,
                "grpc_idle_timeout",
                object.get("idle_timeout"),
            );
            push_string_option(
                &mut entries,
                "grpc_ping_timeout",
                object.get("ping_timeout"),
            );
            if let Some(value) = object.get("permit_without_stream") {
                entries.push(OptionEntry {
                    key: "grpc_permit_without_stream".into(),
                    value: value.clone(),
                });
            }
        }
        "http" | "h2" => {
            if !optional_string(object.get("path"))
                || !optional_string_or_array(object.get("host"))
                || !optional_string(object.get("method"))
                || !valid_go_duration(object.get("idle_timeout"))
                || !valid_go_duration(object.get("ping_timeout"))
                || !valid_singbox_headers(object.get("headers"))
            {
                return None;
            }
            push_string_option(&mut entries, "path", object.get("path"));
            push_string_option(&mut entries, "http_method", object.get("method"));
            push_string_option(
                &mut entries,
                "http_idle_timeout",
                object.get("idle_timeout"),
            );
            push_string_option(
                &mut entries,
                "http_ping_timeout",
                object.get("ping_timeout"),
            );
            if let Some(headers) = object.get("headers") {
                entries.push(OptionEntry {
                    key: "http_headers".into(),
                    value: headers.clone(),
                });
            }
            if let Some(host_value) = object.get("host") {
                let host = match host_value {
                    Value::Array(values) => values
                        .iter()
                        .map(Value::as_str)
                        .collect::<Option<Vec<_>>>()?
                        .join(","),
                    Value::String(value) => value.clone(),
                    _ => return None,
                };
                entries.push(OptionEntry {
                    key: "host".into(),
                    value: Value::String(host),
                });
                entries.push(OptionEntry {
                    key: "http_hosts".into(),
                    value: host_value.clone(),
                });
            }
        }
        "quic" => {}
        "httpupgrade" => {
            if !optional_string(object.get("host"))
                || !optional_string(object.get("path"))
                || !valid_singbox_headers(object.get("headers"))
            {
                return None;
            }
            push_string_option(&mut entries, "host", object.get("host"));
            push_string_option(&mut entries, "path", object.get("path"));
            if let Some(headers) = object.get("headers") {
                entries.push(OptionEntry {
                    key: "httpupgrade_headers".into(),
                    value: headers.clone(),
                });
            }
        }
        _ => return None,
    }
    Some(entries)
}

// Restored shared DNS, route, and inbound validators omitted from the SB-2 integration update.
pub(super) fn valid_singbox_u16_list(value: &Value) -> bool {
    if value.is_null() {
        return true;
    }
    let valid = |item: &Value| {
        item.is_null()
            || item
                .as_u64()
                .is_some_and(|number| number <= u16::MAX as u64)
    };
    if let Some(items) = value.as_array() {
        items.iter().all(valid)
    } else {
        valid(value)
    }
}

fn valid_singbox_headless_rule_maps(value: &Value) -> bool {
    let Some(map) = value.get("network_interface_address") else {
        return true;
    };
    if map.is_null() {
        return true;
    }
    let Some(entries) = map.as_object() else {
        return false;
    };
    const INTERFACE_TYPES: &[&str] = &["wifi", "cellular", "ethernet", "other"];
    entries.iter().all(|(name, addresses)| {
        INTERFACE_TYPES.contains(&name.as_str()) && valid_singbox_prefixable_list(addresses)
    })
}

fn singbox_headless_rule_has_content(value: &Value) -> bool {
    const MATCH_FIELDS: &[&str] = &[
        "query_type",
        "network",
        "domain",
        "domain_suffix",
        "domain_keyword",
        "domain_regex",
        "source_ip_cidr",
        "ip_cidr",
        "source_port",
        "source_port_range",
        "port",
        "port_range",
        "process_name",
        "process_path",
        "process_path_regex",
        "package_name",
        "package_name_regex",
        "network_type",
        "network_is_expensive",
        "network_is_constrained",
        "wifi_ssid",
        "wifi_bssid",
        "network_interface_address",
        "default_interface_address",
    ];
    MATCH_FIELDS.iter().any(|key| {
        let Some(field) = value.get(*key) else {
            return false;
        };
        if field.is_null() {
            return false;
        }
        match *key {
            "network_is_expensive" | "network_is_constrained" => field.as_bool() == Some(true),
            _ => true,
        }
    })
}

fn valid_singbox_headless_rule(value: &Value, version: SingBoxVersion, depth: usize) -> bool {
    if depth > 16 {
        return false;
    }
    let kind = match value.get("type") {
        None | Some(Value::Null) => "",
        Some(value) => {
            let Some(kind) = value.as_str() else {
                return false;
            };
            kind
        }
    };
    if kind == "logical" {
        return has_only_keys(value, &["type", "mode", "rules", "invert"])
            && value
                .get("mode")
                .and_then(Value::as_str)
                .is_some_and(|mode| matches!(mode, "and" | "or"))
            && optional_bool(value.get("invert"))
            && value.get("rules").is_some_and(|rules| {
                rules.as_array().is_some_and(|rules| {
                    !rules.is_empty()
                        && rules.len() <= 4096
                        && rules
                            .iter()
                            .all(|rule| valid_singbox_headless_rule(rule, version, depth + 1))
                })
            });
    }
    if !matches!(kind, "" | "default") {
        return false;
    }
    let allowed = [
        "type",
        "query_type",
        "network",
        "domain",
        "domain_suffix",
        "domain_keyword",
        "domain_regex",
        "source_ip_cidr",
        "ip_cidr",
        "source_port",
        "source_port_range",
        "port",
        "port_range",
        "process_name",
        "process_path",
        "process_path_regex",
        "package_name",
        "package_name_regex",
        "network_type",
        "network_is_expensive",
        "network_is_constrained",
        "wifi_ssid",
        "wifi_bssid",
        "network_interface_address",
        "default_interface_address",
        "invert",
    ];
    if !has_only_keys(value, &allowed)
        || !valid_singbox_domain_match_lists(value)
        || !valid_singbox_dns_query_type_list(value.get("query_type").unwrap_or(&Value::Null))
        || !valid_singbox_string_enum_list(
            value.get("network").unwrap_or(&Value::Null),
            &["tcp", "udp", "icmp"],
        )
        || !valid_singbox_listable_strings(value.get("domain"))
        || !valid_singbox_listable_strings(value.get("domain_suffix"))
        || !valid_singbox_listable_strings(value.get("domain_keyword"))
        || !valid_singbox_listable_strings(value.get("domain_regex"))
        || !valid_singbox_listable_strings(value.get("process_name"))
        || !valid_singbox_listable_strings(value.get("process_path"))
        || !valid_singbox_listable_strings(value.get("process_path_regex"))
        || !valid_singbox_listable_strings(value.get("package_name"))
        || !valid_singbox_listable_strings(value.get("package_name_regex"))
        || !valid_singbox_string_enum_list(
            value.get("network_type").unwrap_or(&Value::Null),
            &["wifi", "cellular", "ethernet", "other"],
        )
        || !optional_bool(value.get("network_is_expensive"))
        || !optional_bool(value.get("network_is_constrained"))
        || !valid_singbox_listable_strings(value.get("wifi_ssid"))
        || !valid_singbox_listable_strings(value.get("wifi_bssid"))
        || !valid_singbox_headless_rule_maps(value)
        || !value
            .get("default_interface_address")
            .is_none_or(valid_singbox_prefixable_list)
        || !value.get("source_port").is_none_or(valid_singbox_u16_list)
        || !value.get("port").is_none_or(valid_singbox_u16_list)
        || !value
            .get("source_port_range")
            .is_none_or(valid_singbox_port_range_list)
        || !value
            .get("port_range")
            .is_none_or(valid_singbox_port_range_list)
        || (version == SingBoxVersion::V1_14_10
            && ["source_ip_cidr", "ip_cidr"].iter().any(|key| {
                value
                    .get(*key)
                    .is_some_and(|items| !valid_singbox_ip_cidr_list(items))
            }))
        || (version == SingBoxVersion::V1_15_0Beta4
            && ["source_ip_cidr", "ip_cidr"].iter().any(|key| {
                value
                    .get(*key)
                    .is_some_and(|items| !valid_singbox_prefixable_list(items))
            }))
        || !optional_bool(value.get("invert"))
    {
        return false;
    }
    singbox_headless_rule_has_content(value)
}

fn singbox_percent_decode_path(path: &str) -> Option<String> {
    let bytes = path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let high = *bytes.get(index + 1)?;
            let low = *bytes.get(index + 2)?;
            let hex = |byte: u8| match byte {
                b'0'..=b'9' => Some(byte - b'0'),
                b'a'..=b'f' => Some(byte - b'a' + 10),
                b'A'..=b'F' => Some(byte - b'A' + 10),
                _ => None,
            };
            decoded.push((hex(high)? << 4) | hex(low)?);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).ok()
}

fn singbox_rule_set_default_format(path: &str) -> Option<&'static str> {
    let has_url_scheme = path.find(':').is_some_and(|colon| {
        colon > 0
            && path[..colon].chars().enumerate().all(|(index, character)| {
                if index == 0 {
                    character.is_ascii_alphabetic()
                } else {
                    character.is_ascii_alphanumeric() || matches!(character, '+' | '-' | '.')
                }
            })
            && !path[..colon].contains('/')
            && !path[..colon].contains('\\')
    });
    let parsed_path = if has_url_scheme {
        url::Url::parse(path)
            .map(|url| {
                if url.cannot_be_a_base() {
                    String::new()
                } else {
                    url.path().to_owned()
                }
            })
            .unwrap_or_else(|_| path.to_owned())
    } else {
        path.split('#')
            .next()
            .unwrap_or(path)
            .split('?')
            .next()
            .unwrap_or(path)
            .to_owned()
    };
    let path = singbox_percent_decode_path(&parsed_path).unwrap_or(parsed_path);
    let file_name = path.rsplit(['/', '\\']).next().unwrap_or(&path);
    let (_, extension) = file_name.rsplit_once('.')?;
    match extension {
        "json" => Some("source"),
        "srs" => Some("binary"),
        _ => None,
    }
}

fn valid_singbox_rule_set_format(value: Option<&Value>, path: &str) -> bool {
    match value {
        Some(format) if format.is_null() => singbox_rule_set_default_format(path).is_some(),
        Some(format) if format.as_str() == Some("") => {
            singbox_rule_set_default_format(path).is_some()
        }
        Some(format) => format
            .as_str()
            .is_some_and(|format| matches!(format, "source" | "binary")),
        None => singbox_rule_set_default_format(path).is_some(),
    }
}

fn valid_singbox_rule_set(value: &Value, version: SingBoxVersion) -> bool {
    let kind = match value.get("type") {
        None | Some(Value::Null) => "",
        Some(value) => {
            let Some(kind) = value.as_str() else {
                return false;
            };
            kind
        }
    };
    let Some(tags) = value.get("tag").and_then(singbox_dns_string_values) else {
        return false;
    };
    if tags.is_empty()
        || tags.iter().any(|tag| tag.is_empty())
        || tags.iter().collect::<std::collections::HashSet<_>>().len() != tags.len()
    {
        return false;
    }
    match kind {
        "" | "inline" => {
            tags.len() == 1
                && has_only_keys(value, &["type", "tag", "rules"])
                && value.get("rules").is_some_and(|rules| {
                    rules.as_array().is_some_and(|rules| {
                        !rules.is_empty()
                            && rules.len() <= 4096
                            && rules
                                .iter()
                                .all(|rule| valid_singbox_headless_rule(rule, version, 0))
                    })
                })
        }
        "local" => {
            has_only_keys(value, &["type", "tag", "format", "path"])
                && value
                    .get("path")
                    .and_then(Value::as_str)
                    .is_some_and(|path| {
                        !path.is_empty()
                            && (tags.len() == 1 || path.contains("{tag}"))
                            && valid_singbox_rule_set_format(value.get("format"), path)
                    })
        }
        "remote" => {
            let Some(url) = value.get("url").and_then(Value::as_str) else {
                return false;
            };
            let initial_path = value.get("initial_path").and_then(Value::as_str);
            let http_client = value.get("http_client");
            let download_detour = value
                .get("download_detour")
                .and_then(|detour| singbox_outbound_reference_tag(detour, version));
            has_only_keys(
                value,
                &[
                    "type",
                    "tag",
                    "format",
                    "url",
                    "initial_path",
                    "http_client",
                    "update_interval",
                    "download_detour",
                ],
            ) && !url.is_empty()
                && (tags.len() == 1 || url.contains("{tag}"))
                && initial_path
                    .is_none_or(|path| path.is_empty() || tags.len() == 1 || path.contains("{tag}"))
                && valid_singbox_rule_set_format(value.get("format"), url)
                && value
                    .get("initial_path")
                    .is_none_or(|path| path.is_null() || path.as_str().is_some())
                && valid_singbox_badoption_duration(value.get("update_interval"))
                && valid_singbox_http_client_options(http_client, version)
                && !http_client.is_some_and(|client| {
                    client
                        .as_object()
                        .is_some_and(|object| object.contains_key("tag"))
                })
                && value
                    .get("download_detour")
                    .is_none_or(|detour| singbox_outbound_reference_tag(detour, version).is_some())
                && !(http_client
                    .is_some_and(|client| !singbox_http_client_options_is_empty(client))
                    && download_detour.is_some_and(|detour| !detour.is_empty()))
        }
        _ => false,
    }
}

fn valid_singbox_route_rule_maps(value: &Value, version: SingBoxVersion) -> bool {
    let valid_map = |field: &str, allowed_keys: Option<&[&str]>, string_values: bool| {
        let Some(map) = value.get(field) else {
            return true;
        };
        if map.is_null() {
            return true;
        }
        let Some(entries) = map.as_object() else {
            return false;
        };
        entries.iter().all(|(name, values)| {
            let key_valid = allowed_keys.is_none_or(|allowed| allowed.contains(&name.as_str()));
            key_valid
                && !name.is_empty()
                && if string_values {
                    valid_singbox_listable_strings(Some(values))
                } else {
                    valid_singbox_prefixable_list(values)
                }
        })
    };
    const INTERFACE_TYPES: &[&str] = &["wifi", "cellular", "ethernet", "other"];
    const DNS_SOURCES: &[&str] = &[
        "local",
        "dhcp",
        "resolved",
        "tailscale",
        "openvpn",
        "openconnect",
        "ikev2",
        "sstp",
    ];
    valid_map("interface_address", None, false)
        && valid_map("network_interface_address", Some(INTERFACE_TYPES), false)
        && (version == SingBoxVersion::V1_15_0Beta4
            || (value.get("dns_server_address").is_none()
                && value.get("dns_search_domain").is_none()))
        && (version != SingBoxVersion::V1_15_0Beta4
            || (valid_map("dns_server_address", Some(DNS_SOURCES), false)
                && valid_map("dns_search_domain", Some(DNS_SOURCES), true)))
}

fn singbox_route_default_rule_has_content(value: &Value) -> bool {
    const MATCH_FIELDS: &[&str] = &[
        "inbound",
        "ip_version",
        "network",
        "auth_user",
        "protocol",
        "client",
        "domain",
        "domain_suffix",
        "domain_keyword",
        "domain_regex",
        "geosite",
        "source_geoip",
        "geoip",
        "source_ip_cidr",
        "source_ip_is_private",
        "ip_cidr",
        "ip_is_private",
        "source_port",
        "source_port_range",
        "port",
        "port_range",
        "process_name",
        "process_path",
        "process_path_regex",
        "package_name",
        "package_name_regex",
        "user",
        "user_id",
        "clash_mode",
        "network_type",
        "network_is_expensive",
        "network_is_constrained",
        "wifi_ssid",
        "wifi_bssid",
        "interface_address",
        "network_interface_address",
        "default_interface_address",
        "source_mac_address",
        "source_hostname",
        "preferred_by",
        "rule_set",
        "rule_set_ip_cidr_match_source",
        "rule_set_ipcidr_match_source",
        "gateway_mac_address",
        "dns_server_address",
        "dns_search_domain",
    ];
    MATCH_FIELDS.iter().any(|key| {
        let Some(field) = value.get(*key) else {
            return false;
        };
        if field.is_null() {
            return false;
        }
        match *key {
            "ip_version" => field.as_i64().is_some_and(|version| version != 0),
            "source_ip_is_private"
            | "ip_is_private"
            | "network_is_expensive"
            | "network_is_constrained"
            | "rule_set_ip_cidr_match_source"
            | "rule_set_ipcidr_match_source" => field.as_bool() == Some(true),
            "clash_mode" => field.as_str().is_some_and(|mode| !mode.is_empty()),
            _ => true,
        }
    })
}

fn valid_singbox_domain_match_lists(value: &Value) -> bool {
    ["domain", "domain_suffix"].iter().all(|key| {
        value.get(*key).is_none_or(|items| {
            singbox_dns_string_values(items)
                .is_some_and(|items| items.iter().all(|item| !item.is_empty()))
        })
    })
}

fn valid_singbox_route_match_fields(value: &Value, version: SingBoxVersion) -> bool {
    const PROTOCOLS_1_14: &[&str] = &[
        "tls",
        "http",
        "quic",
        "dns",
        "stun",
        "bittorrent",
        "dtls",
        "ssh",
        "rdp",
        "ntp",
    ];
    const PROTOCOLS_1_15: &[&str] = &[
        "tls",
        "http",
        "quic",
        "dns",
        "stun",
        "bittorrent",
        "dtls",
        "ssh",
        "rdp",
        "ntp",
        "wireguard",
        "tailscale-disco",
    ];
    let protocols = if version == SingBoxVersion::V1_15_0Beta4 {
        PROTOCOLS_1_15
    } else {
        PROTOCOLS_1_14
    };
    let removed_geo_fields_valid = ["geoip", "source_geoip", "geosite"].iter().all(|key| {
        value.get(*key).is_none_or(|items| {
            singbox_dns_string_values(items).is_some_and(|items| items.is_empty())
        })
    });
    let deprecated_rule_set_match_source = value
        .get("rule_set_ipcidr_match_source")
        .and_then(Value::as_bool)
        == Some(true);
    let has_rule_set = value
        .get("rule_set")
        .and_then(singbox_dns_string_values)
        .is_some_and(|tags| !tags.is_empty());
    let cidr_fields_valid = if version == SingBoxVersion::V1_15_0Beta4 {
        ["source_ip_cidr", "ip_cidr"]
            .iter()
            .all(|key| value.get(*key).is_none_or(valid_singbox_prefixable_list))
    } else {
        ["source_ip_cidr", "ip_cidr"]
            .iter()
            .all(|key| value.get(*key).is_none_or(valid_singbox_ip_cidr_list))
    };
    let allowed: &[&str] = if version == SingBoxVersion::V1_15_0Beta4 {
        &[
            "type",
            "inbound",
            "ip_version",
            "network",
            "auth_user",
            "protocol",
            "client",
            "domain",
            "domain_suffix",
            "domain_keyword",
            "domain_regex",
            "geosite",
            "source_geoip",
            "geoip",
            "source_ip_cidr",
            "source_ip_is_private",
            "ip_cidr",
            "ip_is_private",
            "source_port",
            "source_port_range",
            "port",
            "port_range",
            "process_name",
            "process_path",
            "process_path_regex",
            "package_name",
            "package_name_regex",
            "user",
            "user_id",
            "clash_mode",
            "network_type",
            "network_is_expensive",
            "network_is_constrained",
            "wifi_ssid",
            "wifi_bssid",
            "interface_address",
            "network_interface_address",
            "default_interface_address",
            "source_mac_address",
            "source_hostname",
            "preferred_by",
            "rule_set",
            "rule_set_ip_cidr_match_source",
            "rule_set_ipcidr_match_source",
            "invert",
            "gateway_mac_address",
            "dns_server_address",
            "dns_search_domain",
        ]
    } else {
        &[
            "type",
            "inbound",
            "ip_version",
            "network",
            "auth_user",
            "protocol",
            "client",
            "domain",
            "domain_suffix",
            "domain_keyword",
            "domain_regex",
            "geosite",
            "source_geoip",
            "geoip",
            "source_ip_cidr",
            "source_ip_is_private",
            "ip_cidr",
            "ip_is_private",
            "source_port",
            "source_port_range",
            "port",
            "port_range",
            "process_name",
            "process_path",
            "process_path_regex",
            "package_name",
            "package_name_regex",
            "user",
            "user_id",
            "clash_mode",
            "network_type",
            "network_is_expensive",
            "network_is_constrained",
            "wifi_ssid",
            "wifi_bssid",
            "interface_address",
            "network_interface_address",
            "default_interface_address",
            "source_mac_address",
            "source_hostname",
            "preferred_by",
            "rule_set",
            "rule_set_ip_cidr_match_source",
            "rule_set_ipcidr_match_source",
            "invert",
        ]
    };
    // The full route rule also contains an action and action-specific fields.
    // Keep the matcher allowlist strict while allowing those fields through this
    // first validation pass; valid_singbox_route_rule_action validates them.
    let mut allowed = allowed.to_vec();
    allowed.extend([
        "action",
        "outbound",
        "method",
        "no_drop",
        "sniffer",
        "timeout",
        "server",
        "route_only",
        "disable_cache",
        "disable_optimistic_cache",
        "rewrite_ttl",
        "client_subnet",
        "override_address",
        "override_port",
        "network_strategy",
        "fallback_delay",
        "udp_disable_domain_unmapping",
        "udp_connect",
        "udp_timeout",
        "tls_fragment",
        "tls_fragment_fallback_delay",
        "tls_record_fragment",
        "tls_spoof",
        "tls_spoof_method",
    ]);
    has_only_keys(value, &allowed)
        && value.get("ip_version").is_none_or(|item| {
            item.is_null()
                || item
                    .as_u64()
                    .is_some_and(|version| matches!(version, 4 | 6))
        })
        && valid_singbox_string_enum_list(
            value.get("network").unwrap_or(&Value::Null),
            &["tcp", "udp", "icmp"],
        )
        && valid_singbox_string_enum_list(value.get("protocol").unwrap_or(&Value::Null), protocols)
        && [
            "inbound",
            "auth_user",
            "client",
            "domain",
            "domain_suffix",
            "domain_keyword",
            "domain_regex",
            "process_name",
            "process_path",
            "process_path_regex",
            "package_name",
            "package_name_regex",
            "user",
            "wifi_ssid",
            "wifi_bssid",
            "source_mac_address",
            "source_hostname",
            "preferred_by",
            "rule_set",
        ]
        .iter()
        .all(|key| valid_singbox_listable_strings(value.get(*key)))
        && valid_singbox_domain_match_lists(value)
        && removed_geo_fields_valid
        && cidr_fields_valid
        && value
            .get("source_ip_is_private")
            .is_none_or(optional_bool_value)
        && value.get("ip_is_private").is_none_or(optional_bool_value)
        && value.get("source_port").is_none_or(valid_singbox_u16_list)
        && value.get("port").is_none_or(valid_singbox_u16_list)
        && value
            .get("source_port_range")
            .is_none_or(valid_singbox_port_range_list)
        && value
            .get("port_range")
            .is_none_or(valid_singbox_port_range_list)
        && value.get("user_id").is_none_or(valid_singbox_listable_i32)
        && value.get("clash_mode").is_none_or(optional_string_value)
        && valid_singbox_string_enum_list(
            value.get("network_type").unwrap_or(&Value::Null),
            &["wifi", "cellular", "ethernet", "other"],
        )
        && value
            .get("network_is_expensive")
            .is_none_or(optional_bool_value)
        && value
            .get("network_is_constrained")
            .is_none_or(optional_bool_value)
        && valid_singbox_route_rule_maps(value, version)
        && value
            .get("default_interface_address")
            .is_none_or(valid_singbox_prefixable_list)
        && value
            .get("rule_set_ip_cidr_match_source")
            .is_none_or(optional_bool_value)
        && value
            .get("rule_set_ipcidr_match_source")
            .is_none_or(optional_bool_value)
        && value.get("invert").is_none_or(optional_bool_value)
        && !(deprecated_rule_set_match_source && has_rule_set)
}

fn optional_bool_value(value: &Value) -> bool {
    value.as_bool().is_some()
}

fn optional_string_value(value: &Value) -> bool {
    value.as_str().is_some()
}

fn valid_singbox_fallback_delay(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        value.is_null()
            || value
                .as_u64()
                .is_some_and(|duration| duration <= i64::MAX as u64)
            || valid_singbox_badoption_duration(Some(value))
    })
}

fn valid_singbox_tls_fragment(value: Option<&Value>, version: SingBoxVersion) -> bool {
    let Some(value) = value else {
        return true;
    };
    if value.is_null() {
        return true;
    }
    if version == SingBoxVersion::V1_14_10 {
        return value.as_bool().is_some();
    }
    value.as_bool().is_some()
        || value
            .as_str()
            .is_some_and(|fragment| matches!(fragment, "" | "segment" | "disorder" | "record"))
}

fn singbox_route_options_action_has_content(value: &Value) -> bool {
    value
        .get("override_address")
        .and_then(Value::as_str)
        .is_some_and(|address| !address.is_empty())
        || value
            .get("override_port")
            .and_then(Value::as_u64)
            .is_some_and(|port| port > 0)
        || value
            .get("network_strategy")
            .is_some_and(|strategy| !strategy.is_null())
        || value.get("fallback_delay").is_some_and(|delay| {
            delay.as_u64().is_some_and(|duration| duration > 0)
                || singbox_go_duration_is_nonzero(delay)
        })
        || value
            .get("udp_disable_domain_unmapping")
            .and_then(Value::as_bool)
            == Some(true)
        || value.get("udp_connect").and_then(Value::as_bool) == Some(true)
        || value
            .get("udp_timeout")
            .is_some_and(singbox_go_duration_is_nonzero)
        || value.get("tls_fragment").is_some_and(|fragment| {
            fragment.as_bool() == Some(true)
                || fragment
                    .as_str()
                    .is_some_and(|fragment| !fragment.is_empty())
        })
        || value
            .get("tls_fragment_fallback_delay")
            .is_some_and(singbox_go_duration_is_nonzero)
        || value.get("tls_record_fragment").and_then(Value::as_bool) == Some(true)
        || value
            .get("tls_spoof")
            .and_then(Value::as_str)
            .is_some_and(|spoof| !spoof.is_empty())
        || value
            .get("tls_spoof_method")
            .and_then(Value::as_str)
            .is_some_and(|method| !method.is_empty())
}

fn valid_singbox_route_options_action_fields(value: &Value, version: SingBoxVersion) -> bool {
    let fragment_enabled = value.get("tls_fragment").is_some_and(|fragment| {
        fragment.as_bool() == Some(true)
            || fragment
                .as_str()
                .is_some_and(|fragment| !fragment.is_empty())
    });
    let record_fragment_enabled =
        value.get("tls_record_fragment").and_then(Value::as_bool) == Some(true);
    valid_singbox_tls_enum(
        value.get("network_strategy"),
        &["default", "fallback", "hybrid"],
    ) && valid_singbox_fallback_delay(value.get("fallback_delay"))
        && value
            .get("override_address")
            .is_none_or(optional_string_value)
        && value.get("override_port").is_none_or(|port| {
            port.is_null() || port.as_u64().is_some_and(|port| port <= u16::MAX as u64)
        })
        && value
            .get("udp_disable_domain_unmapping")
            .is_none_or(optional_bool_value)
        && value.get("udp_connect").is_none_or(optional_bool_value)
        && valid_singbox_badoption_duration(value.get("udp_timeout"))
        && valid_singbox_tls_fragment(value.get("tls_fragment"), version)
        && valid_singbox_badoption_duration(value.get("tls_fragment_fallback_delay"))
        && value
            .get("tls_record_fragment")
            .is_none_or(optional_bool_value)
        && value.get("tls_spoof").is_none_or(optional_string_value)
        && valid_singbox_tls_enum(
            value.get("tls_spoof_method"),
            &[
                "wrong-sequence",
                "wrong-checksum",
                "wrong-ack",
                "wrong-md5",
                "wrong-timestamp",
            ],
        )
        // Upstream tlsspoof.ParseOptions rejects a method without a spoof SNI.
        && (value
            .get("tls_spoof_method")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
            || value
                .get("tls_spoof")
                .and_then(Value::as_str)
                .is_some_and(|spoof| !spoof.is_empty()))
        && !(fragment_enabled && record_fragment_enabled)
}

fn valid_singbox_route_rule_action(
    value: &Value,
    version: SingBoxVersion,
    match_keys: &[&str],
) -> bool {
    let action = match value.get("action") {
        None | Some(Value::Null) => "route",
        Some(action) => {
            let Some(action) = action.as_str() else {
                return false;
            };
            if action.is_empty() { "route" } else { action }
        }
    };
    const ROUTE_OPTIONS_FIELDS: &[&str] = &[
        "override_address",
        "override_port",
        "network_strategy",
        "fallback_delay",
        "udp_disable_domain_unmapping",
        "udp_connect",
        "udp_timeout",
        "tls_fragment",
        "tls_fragment_fallback_delay",
        "tls_record_fragment",
        "tls_spoof",
        "tls_spoof_method",
    ];
    let action_fields: &[&str] = match action {
        "route" | "bypass" => &["action", "outbound"],
        "route-options" => &["action"],
        "reject" => &["action", "method", "no_drop"],
        "hijack-dns" => &["action"],
        "sniff" => &["action", "sniffer", "timeout"],
        "resolve" if version == SingBoxVersion::V1_15_0Beta4 => &[
            "action",
            "route_only",
            "server",
            "timeout",
            "strategy",
            "disable_cache",
            "disable_optimistic_cache",
            "rewrite_ttl",
            "client_subnet",
        ],
        "resolve" => &[
            "action",
            "server",
            "timeout",
            "strategy",
            "disable_cache",
            "disable_optimistic_cache",
            "rewrite_ttl",
            "client_subnet",
        ],
        _ => return false,
    };
    let mut allowed = match_keys.to_vec();
    allowed.extend_from_slice(action_fields);
    if matches!(action, "route" | "bypass" | "route-options") {
        allowed.extend_from_slice(ROUTE_OPTIONS_FIELDS);
    }
    if !has_only_keys(value, &allowed) {
        return false;
    }
    match action {
        "route" => {
            value.get("outbound").is_some_and(|outbound| {
                singbox_outbound_reference_tag(outbound, version)
                    .is_some_and(|outbound| !outbound.is_empty())
            }) && valid_singbox_route_options_action_fields(value, version)
        }
        "bypass" => {
            value
                .get("outbound")
                .is_none_or(|outbound| singbox_outbound_reference_tag(outbound, version).is_some())
                && valid_singbox_route_options_action_fields(value, version)
        }
        "route-options" => {
            valid_singbox_route_options_action_fields(value, version)
                && singbox_route_options_action_has_content(value)
        }
        "reject" => {
            valid_singbox_tls_enum(value.get("method"), &["", "default", "drop", "reply"])
                && value.get("no_drop").is_none_or(optional_bool_value)
                && !(value.get("method").and_then(Value::as_str) == Some("drop")
                    && value.get("no_drop").and_then(Value::as_bool) == Some(true))
        }
        "hijack-dns" => true,
        "sniff" => {
            const SNIFFERS_1_14: &[&str] = &[
                "http",
                "tls",
                "quic",
                "dns",
                "stun",
                "bittorrent",
                "dtls",
                "ssh",
                "rdp",
                "ntp",
            ];
            const SNIFFERS_1_15: &[&str] = &[
                "http",
                "tls",
                "quic",
                "dns",
                "stun",
                "bittorrent",
                "dtls",
                "ssh",
                "rdp",
                "ntp",
                "wireguard",
                "tailscale-disco",
            ];
            let sniffers = if version == SingBoxVersion::V1_15_0Beta4 {
                SNIFFERS_1_15
            } else {
                SNIFFERS_1_14
            };
            valid_singbox_string_enum_list(value.get("sniffer").unwrap_or(&Value::Null), sniffers)
                && valid_singbox_badoption_duration(value.get("timeout"))
        }
        "resolve" => {
            value.get("server").is_none_or(optional_string_value)
                && valid_singbox_badoption_duration(value.get("timeout"))
                && valid_singbox_tls_enum(
                    value.get("strategy"),
                    &[
                        "as_is",
                        "prefer_ipv4",
                        "prefer_ipv6",
                        "ipv4_only",
                        "ipv6_only",
                    ],
                )
                && value.get("disable_cache").is_none_or(optional_bool_value)
                && value
                    .get("disable_optimistic_cache")
                    .is_none_or(optional_bool_value)
                && value.get("rewrite_ttl").is_none_or(|ttl| {
                    ttl.is_null() || ttl.as_u64().is_some_and(|ttl| ttl <= u32::MAX as u64)
                })
                && value
                    .get("client_subnet")
                    .is_none_or(|subnet| subnet.is_null() || valid_singbox_prefixable(subnet))
                && (version == SingBoxVersion::V1_15_0Beta4 || value.get("route_only").is_none())
                && value.get("route_only").is_none_or(optional_bool_value)
        }
        _ => false,
    }
}

fn valid_singbox_nested_route_rule(value: &Value, version: SingBoxVersion, depth: usize) -> bool {
    if depth > 16 || !value.is_object() {
        return false;
    }
    let kind = match value.get("type") {
        None | Some(Value::Null) => "",
        Some(value) => {
            let Some(kind) = value.as_str() else {
                return false;
            };
            kind
        }
    };
    if kind == "logical" {
        return has_only_keys(value, &["type", "mode", "rules", "invert"])
            && value
                .get("mode")
                .and_then(Value::as_str)
                .is_some_and(|mode| matches!(mode, "and" | "or"))
            && value.get("invert").is_none_or(optional_bool_value)
            && value.get("rules").is_some_and(|rules| {
                rules.as_array().is_some_and(|rules| {
                    !rules.is_empty()
                        && rules.len() <= 4096
                        && rules
                            .iter()
                            .all(|rule| valid_singbox_nested_route_rule(rule, version, depth + 1))
                })
            });
    }
    if !matches!(kind, "" | "default") {
        return false;
    }
    const MATCH_KEYS: &[&str] = &[
        "type",
        "inbound",
        "ip_version",
        "network",
        "auth_user",
        "protocol",
        "client",
        "domain",
        "domain_suffix",
        "domain_keyword",
        "domain_regex",
        "geosite",
        "source_geoip",
        "geoip",
        "source_ip_cidr",
        "source_ip_is_private",
        "ip_cidr",
        "ip_is_private",
        "source_port",
        "source_port_range",
        "port",
        "port_range",
        "process_name",
        "process_path",
        "process_path_regex",
        "package_name",
        "package_name_regex",
        "user",
        "user_id",
        "clash_mode",
        "network_type",
        "network_is_expensive",
        "network_is_constrained",
        "wifi_ssid",
        "wifi_bssid",
        "interface_address",
        "network_interface_address",
        "default_interface_address",
        "source_mac_address",
        "source_hostname",
        "preferred_by",
        "rule_set",
        "rule_set_ip_cidr_match_source",
        "rule_set_ipcidr_match_source",
        "invert",
        "gateway_mac_address",
        "dns_server_address",
        "dns_search_domain",
    ];
    has_only_keys(value, MATCH_KEYS)
        && valid_singbox_route_match_fields(value, version)
        && singbox_route_default_rule_has_content(value)
}

fn valid_singbox_route_rule(value: &Value, version: SingBoxVersion, depth: usize) -> bool {
    if depth > 16 || !value.is_object() {
        return false;
    }
    let kind = match value.get("type") {
        None | Some(Value::Null) => "",
        Some(value) => {
            let Some(kind) = value.as_str() else {
                return false;
            };
            kind
        }
    };
    if kind == "logical" {
        const MATCH_KEYS: &[&str] = &["type", "mode", "rules", "invert"];
        return value
            .get("mode")
            .and_then(Value::as_str)
            .is_some_and(|mode| matches!(mode, "and" | "or"))
            && value.get("invert").is_none_or(optional_bool_value)
            && value.get("rules").is_some_and(|rules| {
                rules.as_array().is_some_and(|rules| {
                    !rules.is_empty()
                        && rules.len() <= 4096
                        && rules
                            .iter()
                            .all(|rule| valid_singbox_nested_route_rule(rule, version, depth + 1))
                })
            })
            && valid_singbox_route_rule_action(value, version, MATCH_KEYS);
    }
    if !matches!(kind, "" | "default") {
        return false;
    }
    const MATCH_KEYS: &[&str] = &[
        "type",
        "inbound",
        "ip_version",
        "network",
        "auth_user",
        "protocol",
        "client",
        "domain",
        "domain_suffix",
        "domain_keyword",
        "domain_regex",
        "geosite",
        "source_geoip",
        "geoip",
        "source_ip_cidr",
        "source_ip_is_private",
        "ip_cidr",
        "ip_is_private",
        "source_port",
        "source_port_range",
        "port",
        "port_range",
        "process_name",
        "process_path",
        "process_path_regex",
        "package_name",
        "package_name_regex",
        "user",
        "user_id",
        "clash_mode",
        "network_type",
        "network_is_expensive",
        "network_is_constrained",
        "wifi_ssid",
        "wifi_bssid",
        "interface_address",
        "network_interface_address",
        "default_interface_address",
        "source_mac_address",
        "source_hostname",
        "preferred_by",
        "rule_set",
        "rule_set_ip_cidr_match_source",
        "rule_set_ipcidr_match_source",
        "invert",
        "gateway_mac_address",
        "dns_server_address",
        "dns_search_domain",
    ];
    valid_singbox_route_match_fields(value, version)
        && valid_singbox_route_rule_action(value, version, MATCH_KEYS)
}

pub(super) fn valid_singbox_route_options(value: &Value, version: SingBoxVersion) -> bool {
    let allowed = [
        "geoip",
        "geosite",
        "rules",
        "rule_set",
        "final",
        "find_process",
        "find_neighbor",
        "dhcp_lease_files",
        "auto_detect_interface",
        "override_android_vpn",
        "default_interface",
        "default_mark",
        "default_domain_resolver",
        "default_network_strategy",
        "default_network_type",
        "default_fallback_network_type",
        "default_fallback_delay",
        "default_http_client",
    ];
    if !has_only_keys(value, &allowed)
        || (value
            .get("default_network_strategy")
            .is_some_and(|strategy| !strategy.is_null())
            && value
                .get("default_interface")
                .and_then(Value::as_str)
                .is_some_and(|interface| !interface.is_empty()))
        || !value.get("final").is_none_or(|final_reference| {
            singbox_outbound_reference_tag(final_reference, version).is_some()
        })
        || ["default_interface", "default_http_client"]
            .iter()
            .any(|key| !optional_string(value.get(*key)))
        || [
            "find_process",
            "find_neighbor",
            "auto_detect_interface",
            "override_android_vpn",
        ]
        .iter()
        .any(|key| !optional_bool(value.get(*key)))
        || !valid_singbox_listable_strings(value.get("dhcp_lease_files"))
        || !valid_singbox_fwmark(value.get("default_mark"))
        || value
            .get("default_domain_resolver")
            .is_some_and(|resolver| !valid_singbox_domain_resolver(Some(resolver)))
        || value
            .get("default_network_strategy")
            .is_some_and(|strategy| {
                !strategy.is_null()
                    && !valid_singbox_tls_enum(
                        Some(strategy),
                        &["", "default", "fallback", "hybrid"],
                    )
            })
        || !valid_singbox_network_type(value.get("default_network_type"))
        || !valid_singbox_network_type(value.get("default_fallback_network_type"))
        || !valid_singbox_badoption_duration(value.get("default_fallback_delay"))
    {
        return false;
    }
    for key in ["geoip", "geosite"] {
        if let Some(data) = value.get(key)
            && !data.is_null()
            && (!has_only_keys(data, &["path", "download_url", "download_detour"])
                || ["path", "download_url"]
                    .iter()
                    .any(|field| !optional_string(data.get(*field)))
                || !data
                    .get("download_detour")
                    .is_none_or(|detour| singbox_outbound_reference_tag(detour, version).is_some()))
        {
            return false;
        }
    }
    if let Some(rules) = value.get("rules")
        && !rules.is_null()
        && rules.as_array().is_none_or(|rules| {
            rules.len() > 4096
                || rules
                    .iter()
                    .any(|rule| !valid_singbox_route_rule(rule, version, 0))
        })
    {
        return false;
    }
    if value.get("rule_set").is_some_and(|items| {
        !items.is_null()
            && items.as_array().is_none_or(|items| {
                items.len() > 1024
                    || items
                        .iter()
                        .any(|item| !valid_singbox_rule_set(item, version))
            })
    }) {
        return false;
    }
    let mut rule_set_tags = std::collections::HashSet::new();
    if let Some(rule_sets) = value.get("rule_set").and_then(Value::as_array) {
        for rule_set in rule_sets {
            let Some(tags) = rule_set.get("tag").and_then(singbox_dns_string_values) else {
                return false;
            };
            if tags.iter().any(|tag| !rule_set_tags.insert(*tag)) {
                return false;
            }
        }
    }
    true
}

fn valid_singbox_dns_transport(value: &Value, version: SingBoxVersion) -> bool {
    let Some(kind) = value.get("type").and_then(Value::as_str) else {
        return false;
    };
    if kind.is_empty()
        || value
            .get("tag")
            .is_some_and(|tag| !tag.is_null() && !tag.is_string())
    {
        return false;
    }

    let dial_keys = [
        "detour",
        "bind_interface",
        "inet4_bind_address",
        "inet6_bind_address",
        "bind_address_no_port",
        "protect_path",
        "routing_mark",
        "reuse_addr",
        "netns",
        "connect_timeout",
        "tcp_fast_open",
        "tcp_multi_path",
        "disable_tcp_keep_alive",
        "tcp_keep_alive",
        "tcp_keep_alive_interval",
        "udp_fragment",
        "domain_resolver",
        "network_strategy",
        "network_type",
        "fallback_network_type",
        "fallback_delay",
        "domain_strategy",
    ];
    let mut remote_keys = vec!["type", "tag", "server", "server_port"];
    remote_keys.extend(dial_keys);
    let valid_remote = || {
        value
            .get("server")
            .and_then(Value::as_str)
            .is_some_and(valid_singbox_server)
            && value
                .get("server_port")
                .is_none_or(|port| port.as_u64().is_some_and(|port| port <= u16::MAX as u64))
            && valid_singbox_dial_fields_for_version(value, version)
            && valid_singbox_versioned_bind_addresses(value, version)
    };
    match kind {
        "tcp" | "udp" => has_only_keys(value, &remote_keys) && valid_remote(),
        "tls" => {
            let mut allowed = remote_keys.clone();
            allowed.push("tls");
            valid_remote()
                && has_only_keys(value, &allowed)
                && value
                    .get("tls")
                    .is_none_or(|tls| parse_singbox_tls(Some(tls), version).is_some())
        }
        "https" => {
            let mut allowed = remote_keys.clone();
            allowed.extend(["tls", "path", "method", "headers"]);
            valid_remote()
                && has_only_keys(value, &allowed)
                && value
                    .get("tls")
                    .is_none_or(|tls| parse_singbox_tls(Some(tls), version).is_some())
                && optional_string(value.get("path"))
                && optional_string(value.get("method"))
                && valid_singbox_headers(value.get("headers"))
        }
        "hosts" => {
            has_only_keys(value, &["type", "tag", "path", "predefined"])
                && valid_singbox_listable_strings(value.get("path"))
                && value.get("predefined").is_none_or(|predefined| {
                    predefined.as_object().is_some_and(|entries| {
                        entries.iter().all(|(domain, addresses)| {
                            !domain.is_empty()
                                && match addresses {
                                    Value::String(address) => {
                                        address.parse::<std::net::IpAddr>().is_ok()
                                    }
                                    Value::Array(items) => items.iter().all(|item| {
                                        item.as_str().is_some_and(|address| {
                                            address.parse::<std::net::IpAddr>().is_ok()
                                        })
                                    }),
                                    _ => false,
                                }
                        })
                    })
                })
        }
        "local" => {
            let mut allowed = vec!["type", "tag", "prefer_go", "neighbor_domain"];
            allowed.extend(dial_keys);
            has_only_keys(value, &allowed)
                && valid_singbox_dial_fields_for_version(value, version)
                && valid_singbox_versioned_bind_addresses(value, version)
                && optional_bool(value.get("prefer_go"))
                && valid_singbox_listable_strings(value.get("neighbor_domain"))
        }
        "mdns" => {
            let mut allowed = vec!["type", "tag", "prefer_go", "neighbor_domain", "interface"];
            allowed.extend(dial_keys);
            has_only_keys(value, &allowed)
                && valid_singbox_dial_fields_for_version(value, version)
                && valid_singbox_versioned_bind_addresses(value, version)
                && optional_bool(value.get("prefer_go"))
                && valid_singbox_listable_strings(value.get("neighbor_domain"))
                && valid_singbox_listable_strings(value.get("interface"))
        }
        "fakeip" => {
            has_only_keys(value, &["type", "tag", "inet4_range", "inet6_range"])
                && ["inet4_range", "inet6_range"]
                    .iter()
                    .all(|key| value.get(*key).is_none_or(valid_singbox_prefix))
        }
        "quic" => {
            let mut allowed = remote_keys.clone();
            allowed.push("tls");
            valid_remote()
                && has_only_keys(value, &allowed)
                && value
                    .get("tls")
                    .is_none_or(|tls| parse_singbox_tls(Some(tls), version).is_some())
        }
        "h3" => {
            let mut allowed = remote_keys.clone();
            allowed.extend(["tls", "path", "method", "headers"]);
            valid_remote()
                && has_only_keys(value, &allowed)
                && value
                    .get("tls")
                    .is_none_or(|tls| parse_singbox_tls(Some(tls), version).is_some())
                && optional_string(value.get("path"))
                && optional_string(value.get("method"))
                && valid_singbox_headers(value.get("headers"))
        }
        "dhcp" => {
            let mut allowed = vec!["type", "tag", "interface", "prefer_go", "neighbor_domain"];
            allowed.extend(dial_keys);
            has_only_keys(value, &allowed)
                && optional_string(value.get("interface"))
                && valid_singbox_dial_fields_for_version(value, version)
                && valid_singbox_versioned_bind_addresses(value, version)
                && optional_bool(value.get("prefer_go"))
                && valid_singbox_listable_strings(value.get("neighbor_domain"))
        }
        "resolved" => {
            has_only_keys(
                value,
                &["type", "tag", "service", "accept_default_resolvers"],
            ) && value
                .get("service")
                .and_then(Value::as_str)
                .is_some_and(|service| !service.is_empty())
                && optional_bool(value.get("accept_default_resolvers"))
        }
        "tailscale" | "openconnect" | "openvpn" => {
            has_only_keys(
                value,
                &[
                    "type",
                    "tag",
                    "endpoint",
                    "accept_default_resolvers",
                    "accept_search_domain",
                ],
            ) && value
                .get("endpoint")
                .and_then(Value::as_str)
                .is_some_and(|endpoint| !endpoint.is_empty())
                && optional_bool(value.get("accept_default_resolvers"))
                && optional_bool(value.get("accept_search_domain"))
        }
        "ikev2" | "sstp" if version == SingBoxVersion::V1_15_0Beta4 => {
            has_only_keys(
                value,
                &[
                    "type",
                    "tag",
                    "endpoint",
                    "accept_default_resolvers",
                    "accept_search_domain",
                ],
            ) && value
                .get("endpoint")
                .and_then(Value::as_str)
                .is_some_and(|endpoint| !endpoint.is_empty())
                && optional_bool(value.get("accept_default_resolvers"))
                && optional_bool(value.get("accept_search_domain"))
        }
        _ => false,
    }
}

fn valid_singbox_dns_rule(value: &Value, version: SingBoxVersion, depth: usize) -> bool {
    // Bound recursive logical rules to avoid stack exhaustion on untrusted imports.
    if depth > 16 || !value.is_object() {
        return false;
    }
    if value.get("type").is_some_and(|kind| {
        kind.as_str()
            .is_none_or(|kind| !matches!(kind, "" | "default" | "logical"))
    }) {
        return false;
    }
    let kind = value
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("default");
    if kind == "logical" {
        return has_only_keys(
            value,
            &[
                "type",
                "mode",
                "rules",
                "invert",
                "action",
                "race",
                "server",
                "tag",
                "speculative",
                "timeout",
                "strategy",
                "disable_cache",
                "disable_optimistic_cache",
                "rewrite_ttl",
                "client_subnet",
                "remove_client_subnet",
                "method",
                "no_drop",
                "rcode",
                "answer",
                "ns",
                "extra",
            ],
        ) && matches!(
            value.get("mode").and_then(Value::as_str),
            Some("and" | "or")
        ) && value.get("invert").is_none_or(Value::is_boolean)
            && value
                .get("rules")
                .and_then(Value::as_array)
                .is_some_and(|rules| {
                    !rules.is_empty()
                        && rules.len() <= 4096
                        && rules
                            .iter()
                            .all(|rule| valid_singbox_dns_rule(rule, version, depth + 1))
                })
            && valid_singbox_dns_rule_action(value, depth > 0);
    }

    let common = [
        "type",
        "inbound",
        "ip_version",
        "query_type",
        "query_client_subnet",
        "query_dnssec",
        "network",
        "auth_user",
        "protocol",
        "domain",
        "domain_suffix",
        "domain_keyword",
        "domain_regex",
        "source_ip_cidr",
        "source_ip_is_private",
        "source_port",
        "source_port_range",
        "port",
        "port_range",
        "process_name",
        "process_path",
        "process_path_regex",
        "package_name",
        "package_name_regex",
        "user",
        "user_id",
        "outbound",
        "clash_mode",
        "network_type",
        "network_is_expensive",
        "network_is_constrained",
        "wifi_ssid",
        "wifi_bssid",
        "interface_address",
        "network_interface_address",
        "default_interface_address",
        "source_mac_address",
        "source_hostname",
        "preferred_by",
        "rule_set",
        "rule_set_ip_cidr_match_source",
        "match_response",
        "ip_cidr",
        "ip_is_private",
        "ip_accept_any",
        "response_rcode",
        "response_answer",
        "response_ns",
        "response_extra",
        "invert",
        "action",
        "race",
        "server",
        "tag",
        "speculative",
        "timeout",
        "strategy",
        "disable_cache",
        "disable_optimistic_cache",
        "rewrite_ttl",
        "client_subnet",
        "remove_client_subnet",
        "method",
        "no_drop",
        "rcode",
        "answer",
        "ns",
        "extra",
    ];
    let beta_only = [
        "gateway_mac_address",
        "dns_server_address",
        "dns_search_domain",
    ];
    let mut allowed = common.to_vec();
    if version == SingBoxVersion::V1_15_0Beta4 {
        allowed.extend(beta_only);
    }
    if !has_only_keys(value, &allowed) {
        return false;
    }
    let list_strings = [
        "inbound",
        "auth_user",
        "domain",
        "domain_suffix",
        "domain_keyword",
        "domain_regex",
        "source_port_range",
        "port_range",
        "process_name",
        "process_path",
        "process_path_regex",
        "package_name",
        "package_name_regex",
        "user",
        "outbound",
        "wifi_ssid",
        "wifi_bssid",
        "source_mac_address",
        "source_hostname",
        "preferred_by",
        "rule_set",
        "source_ip_cidr",
        "gateway_mac_address",
    ];
    if list_strings.iter().any(|key| !valid_singbox_listable_strings(value.get(*key)))
        || !valid_singbox_domain_match_lists(value)
        || ["query_dnssec", "source_ip_is_private", "network_is_expensive",
            "network_is_constrained", "rule_set_ip_cidr_match_source", "ip_is_private",
            "ip_accept_any", "invert"].iter().any(|key| !optional_bool(value.get(*key)))
        || value.get("ip_version").is_some_and(|v| !matches!(v.as_u64(), Some(4 | 6)))
        || value.get("query_type").is_some_and(|v| !valid_singbox_dns_query_type_list(v))
        || value.get("user_id").is_some_and(|v| !valid_singbox_listable_i32(v))
        || ["source_port", "port"].iter().any(|key| value.get(*key).is_some_and(|v| {
            let valid = |item: &Value| item.as_u64().is_some_and(|n| n <= u16::MAX as u64);
            !(if v.is_null() { true } else if let Some(items) = v.as_array() { items.iter().all(valid) } else { valid(v) })
        }))
        || value.get("network").is_some_and(|v| !valid_singbox_string_enum_list(v, &["tcp", "udp"]))
        || value.get("protocol").is_some_and(|v| !valid_singbox_string_enum_list(v,
            if version == SingBoxVersion::V1_15_0Beta4 {
                &["tls", "http", "quic", "dns", "stun", "bittorrent", "dtls", "ssh", "rdp", "ntp", "wireguard", "tailscale-disco"]
            } else {
                &["tls", "http", "quic", "dns", "stun", "bittorrent", "dtls", "ssh", "rdp", "ntp"]
            }))
        || value.get("network_type").is_some_and(|v| !valid_singbox_string_enum_list(v,
            &["wifi", "cellular", "ethernet", "other"]))
        || value.get("clash_mode").is_some_and(|v| !v.is_string())
        || value.get("match_response").is_some_and(|v| {
            !v.is_null() && !v.is_boolean() && v.as_str().is_none_or(str::is_empty)
        })
        || (singbox_dns_has_response_match_fields(value)
            && !singbox_dns_match_response_enabled(value))
        || value.get("response_rcode").is_some_and(|v| {
            !v.is_null() && !v.is_i64() && !valid_singbox_dns_rcode(v)
        })
        || ["query_client_subnet", "default_interface_address"].iter().any(|key| {
            value.get(*key).is_some_and(|v| !valid_singbox_prefixable_list(v))
        })
        || value.get("ip_cidr").is_some_and(|v| {
            if version == SingBoxVersion::V1_15_0Beta4 {
                !valid_singbox_prefixable_list(v)
            } else {
                !valid_singbox_ip_cidr_list(v)
            }
        })
        // In v1.14, source_ip_cidr is Listable[string], not a parsed Prefixable.
        // Preserve arbitrary string values exactly as the upstream option decoder does.
        || ["source_port_range", "port_range"].iter().any(|key| {
            value.get(*key).is_some_and(|ranges| !valid_singbox_port_range_list(ranges))
        })
        || (version == SingBoxVersion::V1_15_0Beta4
            && value.get("source_ip_cidr").is_some_and(|v| !valid_singbox_prefixable_list(v)))
        || !valid_singbox_dns_rule_maps(value, version)
        || ["response_answer", "response_ns", "response_extra", "answer", "ns", "extra"]
            .iter().any(|key| !valid_singbox_dns_record_list(value.get(*key)))
    {
        return false;
    }
    if depth > 0 && !singbox_dns_default_rule_has_content(value) {
        return false;
    }
    valid_singbox_dns_rule_action(value, depth > 0)
}

fn valid_singbox_string_enum_list(value: &Value, allowed: &[&str]) -> bool {
    if value.is_null() {
        return true;
    }
    let valid = |item: &Value| item.as_str().is_some_and(|text| allowed.contains(&text));
    if let Some(items) = value.as_array() {
        items.iter().all(valid)
    } else {
        valid(value)
    }
}

fn singbox_ip_or_prefix(text: &str) -> bool {
    if text.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    let Some((address, prefix)) = text.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    match address.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => prefix <= 32,
        Ok(std::net::IpAddr::V6(_)) => prefix <= 128,
        Err(_) => false,
    }
}

fn valid_singbox_prefixable(value: &Value) -> bool {
    value.as_str().is_some_and(singbox_ip_or_prefix)
}

fn valid_singbox_ip_cidr_list(value: &Value) -> bool {
    singbox_dns_string_values(value)
        .is_some_and(|values| values.into_iter().all(singbox_ip_or_prefix))
}

fn valid_singbox_port_range_list(value: &Value) -> bool {
    singbox_dns_string_values(value).is_some_and(|ranges| {
        ranges.into_iter().all(|range| {
            let Some((start, end)) = range.split_once(':') else {
                return false;
            };
            if range.matches(':').count() != 1 {
                return false;
            }
            let valid_port = |port: &str| {
                port.is_empty()
                    || port
                        .strip_prefix('+')
                        .unwrap_or(port)
                        .parse::<u16>()
                        .is_ok()
            };
            valid_port(start) && valid_port(end)
        })
    })
}

fn singbox_dns_default_rule_has_content(value: &Value) -> bool {
    const MATCH_FIELDS: &[&str] = &[
        "inbound",
        "ip_version",
        "query_type",
        "query_client_subnet",
        "query_dnssec",
        "network",
        "auth_user",
        "protocol",
        "domain",
        "domain_suffix",
        "domain_keyword",
        "domain_regex",
        "source_ip_cidr",
        "source_ip_is_private",
        "source_port",
        "source_port_range",
        "port",
        "port_range",
        "process_name",
        "process_path",
        "process_path_regex",
        "package_name",
        "package_name_regex",
        "user",
        "user_id",
        "outbound",
        "clash_mode",
        "network_type",
        "network_is_expensive",
        "network_is_constrained",
        "wifi_ssid",
        "wifi_bssid",
        "interface_address",
        "network_interface_address",
        "default_interface_address",
        "source_mac_address",
        "source_hostname",
        "preferred_by",
        "rule_set",
        "rule_set_ip_cidr_match_source",
        "match_response",
        "ip_cidr",
        "ip_is_private",
        "ip_accept_any",
        "response_rcode",
        "response_answer",
        "response_ns",
        "response_extra",
    ];
    MATCH_FIELDS.iter().any(|key| {
        let Some(field) = value.get(*key) else {
            return false;
        };
        if field.is_null() {
            return false;
        }
        match *key {
            "query_dnssec"
            | "source_ip_is_private"
            | "network_is_expensive"
            | "network_is_constrained"
            | "rule_set_ip_cidr_match_source"
            | "ip_is_private"
            | "ip_accept_any" => field.as_bool() == Some(true),
            "match_response" => singbox_dns_match_response_enabled(value),
            "ip_version" => field.as_i64().is_some_and(|version| version != 0),
            "clash_mode" => field.as_str().is_some_and(|mode| !mode.is_empty()),
            _ => true,
        }
    })
}

fn valid_singbox_prefixable_list(value: &Value) -> bool {
    let valid = |item: &Value| valid_singbox_prefixable(item);
    if value.is_null() {
        true
    } else if let Some(items) = value.as_array() {
        items.iter().all(valid)
    } else {
        valid(value)
    }
}

fn valid_singbox_listable_i32(value: &Value) -> bool {
    if value.is_null() {
        return true;
    }
    let valid = |item: &Value| {
        item.is_null()
            || item
                .as_i64()
                .is_some_and(|n| (i32::MIN as i64..=i32::MAX as i64).contains(&n))
    };
    if let Some(items) = value.as_array() {
        items.iter().all(valid)
    } else {
        valid(value)
    }
}

fn valid_singbox_dns_query_type_list(value: &Value) -> bool {
    if value.is_null() {
        return true;
    }
    const QUERY_TYPES: &[&str] = &[
        "A",
        "AAAA",
        "AFSDB",
        "AMTRELAY",
        "ANY",
        "APL",
        "ATMA",
        "AVC",
        "AXFR",
        "CAA",
        "CDNSKEY",
        "CDS",
        "CERT",
        "CNAME",
        "CSYNC",
        "DHCID",
        "DLV",
        "DNAME",
        "DNSKEY",
        "DS",
        "EID",
        "EUI48",
        "EUI64",
        "GID",
        "GPOS",
        "HINFO",
        "HIP",
        "HTTPS",
        "IPSECKEY",
        "ISDN",
        "IXFR",
        "KEY",
        "KX",
        "L32",
        "L64",
        "LOC",
        "LP",
        "MAILA",
        "MAILB",
        "MB",
        "MD",
        "MF",
        "MG",
        "MINFO",
        "MR",
        "MX",
        "NAPTR",
        "NID",
        "NIMLOC",
        "NINFO",
        "NS",
        "NSEC",
        "NSEC3",
        "NSEC3PARAM",
        "NULL",
        "NXNAME",
        "NXT",
        "None",
        "OPENPGPKEY",
        "OPT",
        "PTR",
        "PX",
        "RESINFO",
        "RKEY",
        "RP",
        "RRSIG",
        "RT",
        "Reserved",
        "SIG",
        "SMIMEA",
        "SOA",
        "SPF",
        "SRV",
        "SSHFP",
        "SVCB",
        "TA",
        "TALINK",
        "TKEY",
        "TLSA",
        "TSIG",
        "TXT",
        "UID",
        "UINFO",
        "UNSPEC",
        "URI",
        "X25",
        "ZONEMD",
        "NSAP-PTR",
    ];
    let valid = |item: &Value| {
        item.as_u64().is_some_and(|n| n <= u16::MAX as u64)
            || item
                .as_str()
                .is_some_and(|name| QUERY_TYPES.contains(&name))
    };
    if let Some(items) = value.as_array() {
        items.iter().all(valid)
    } else {
        valid(value)
    }
}

fn valid_singbox_dns_rcode(value: &Value) -> bool {
    value.as_i64().is_some()
        || value.as_str().is_some_and(|name| {
            [
                "NOERROR",
                "FORMERR",
                "SERVFAIL",
                "NXDOMAIN",
                "NOTIMP",
                "REFUSED",
                "YXDOMAIN",
                "YXRRSET",
                "NXRRSET",
                "NOTAUTH",
                "NOTZONE",
                "DSOTYPENI",
                "BADSIG",
                "BADKEY",
                "BADTIME",
                "BADMODE",
                "BADNAME",
                "BADALG",
                "BADTRUNC",
                "BADCOOKIE",
                "NOTIMPL",
            ]
            .contains(&name)
        })
}

fn valid_singbox_dns_record_list(value: Option<&Value>) -> bool {
    let Some(value) = value else {
        return true;
    };
    if value.is_null() {
        return true;
    }
    singbox_dns_string_values(value)
        .is_some_and(|records| records.into_iter().all(|record| !record.is_empty()))
}

fn valid_singbox_dns_rule_maps(value: &Value, version: SingBoxVersion) -> bool {
    for key in ["interface_address", "network_interface_address"] {
        if let Some(map) = value.get(key).filter(|map| !map.is_null()) {
            let Some(entries) = map.as_object() else {
                return false;
            };
            if entries.iter().any(|(name, values)| {
                name.is_empty()
                    || (key == "network_interface_address"
                        && !["wifi", "cellular", "ethernet", "other"].contains(&name.as_str()))
                    || !valid_singbox_prefixable_list(values)
            }) {
                return false;
            }
        }
    }
    if version == SingBoxVersion::V1_15_0Beta4 {
        let allowed_sources = [
            "local",
            "dhcp",
            "resolved",
            "tailscale",
            "openvpn",
            "openconnect",
            "ikev2",
            "sstp",
        ];
        if let Some(map) = value.get("dns_server_address").filter(|map| !map.is_null()) {
            let Some(entries) = map.as_object() else {
                return false;
            };
            if entries.iter().any(|(name, values)| {
                !allowed_sources.contains(&name.as_str()) || !valid_singbox_prefixable_list(values)
            }) {
                return false;
            }
        }
        if let Some(map) = value.get("dns_search_domain").filter(|map| !map.is_null()) {
            let Some(entries) = map.as_object() else {
                return false;
            };
            if entries.iter().any(|(name, values)| {
                !allowed_sources.contains(&name.as_str())
                    || !valid_singbox_listable_strings(Some(values))
            }) {
                return false;
            }
        }
    }
    true
}

fn singbox_dns_rule_has_response_match(value: &Value) -> bool {
    value.get("match_response").is_some_and(|response| {
        response.as_bool() == Some(true) || response.as_str().is_some_and(|tag| !tag.is_empty())
    }) || value
        .get("rules")
        .and_then(Value::as_array)
        .is_some_and(|rules| rules.iter().any(singbox_dns_rule_has_response_match))
}

fn singbox_go_duration_is_nonzero(value: &Value) -> bool {
    let Some(mut rest) = value.as_str() else {
        return false;
    };
    rest = rest
        .strip_prefix('+')
        .or_else(|| rest.strip_prefix('-'))
        .unwrap_or(rest);
    while !rest.is_empty() {
        let number_end = rest
            .char_indices()
            .find_map(|(index, ch)| (!ch.is_ascii_digit() && ch != '.').then_some(index))
            .unwrap_or(rest.len());
        if number_end == 0 {
            return false;
        }
        if rest[..number_end]
            .parse::<f64>()
            .is_ok_and(|amount| amount > 0.0)
        {
            return true;
        }
        rest = &rest[number_end..];
        let Some((unit, _)) = [
            ("ns", 1),
            ("us", 1),
            ("µs", 1),
            ("μs", 1),
            ("ms", 1),
            ("s", 1),
            ("m", 1),
            ("h", 1),
            ("d", 1),
        ]
        .into_iter()
        .find(|(unit, _)| rest.starts_with(*unit)) else {
            return false;
        };
        rest = &rest[unit.len()..];
    }
    false
}

fn singbox_dns_route_options_nonempty(value: &Value) -> bool {
    value
        .get("timeout")
        .is_some_and(singbox_go_duration_is_nonzero)
        || value
            .get("strategy")
            .and_then(Value::as_str)
            .is_some_and(|strategy| !strategy.is_empty() && strategy != "as_is")
        || [
            "disable_cache",
            "disable_optimistic_cache",
            "remove_client_subnet",
        ]
        .iter()
        .any(|key| value.get(*key).and_then(Value::as_bool) == Some(true))
        || value
            .get("rewrite_ttl")
            .is_some_and(|value| !value.is_null())
        || value
            .get("client_subnet")
            .is_some_and(|value| !value.is_null())
}

fn valid_singbox_dns_rule_action(value: &Value, nested: bool) -> bool {
    if nested {
        return value.get("action").is_none()
            && [
                "race",
                "server",
                "tag",
                "speculative",
                "timeout",
                "strategy",
                "disable_cache",
                "disable_optimistic_cache",
                "rewrite_ttl",
                "client_subnet",
                "remove_client_subnet",
                "method",
                "no_drop",
                "rcode",
                "answer",
                "ns",
                "extra",
            ]
            .iter()
            .all(|key| value.get(*key).is_none());
    }
    let action = value
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("route");
    if !matches!(
        action,
        "route" | "evaluate" | "respond" | "route-options" | "reject" | "predefined"
    ) || !optional_bool(value.get("race"))
    {
        return false;
    }
    let race = value.get("race").and_then(Value::as_bool).unwrap_or(false);
    if race && !matches!(action, "route" | "respond" | "reject" | "predefined") {
        return false;
    }
    if race {
        let has_response_match = singbox_dns_rule_has_response_match(value);
        if !has_response_match {
            return false;
        }
    }
    let common_route = [
        "timeout",
        "strategy",
        "disable_cache",
        "disable_optimistic_cache",
        "rewrite_ttl",
        "client_subnet",
        "remove_client_subnet",
    ];
    if value.get("remove_client_subnet").and_then(Value::as_bool) == Some(true)
        && value
            .get("client_subnet")
            .is_some_and(|subnet| !subnet.is_null())
    {
        return false;
    }
    if common_route.iter().any(|key| match *key {
        "timeout" => !valid_singbox_badoption_duration(value.get(*key)),
        "strategy" => !valid_singbox_tls_enum(
            value.get(*key),
            &[
                "",
                "as_is",
                "prefer_ipv4",
                "prefer_ipv6",
                "ipv4_only",
                "ipv6_only",
            ],
        ),
        "disable_cache" | "disable_optimistic_cache" | "remove_client_subnet" => {
            !optional_bool(value.get(*key))
        }
        "rewrite_ttl" => value
            .get(*key)
            .is_some_and(|v| !v.is_null() && v.as_u64().is_none_or(|n| n > u32::MAX as u64)),
        "client_subnet" => value
            .get(*key)
            .is_some_and(|v| !v.is_null() && !valid_singbox_prefixable(v)),
        _ => false,
    }) {
        return false;
    }
    match action {
        "route" => {
            !nested
                && optional_string(value.get("server"))
                && optional_bool(value.get("speculative"))
                && !(race && value.get("speculative").and_then(Value::as_bool) == Some(true))
                && ["tag", "method", "no_drop", "rcode", "answer", "ns", "extra"]
                    .iter()
                    .all(|k| value.get(*k).is_none())
        }
        "evaluate" => {
            value
                .get("server")
                .and_then(Value::as_str)
                .is_some_and(|server| !server.is_empty())
                && optional_string(value.get("tag"))
                && optional_bool(value.get("speculative"))
                && !(race && value.get("speculative").and_then(Value::as_bool) == Some(true))
                && ["method", "no_drop", "rcode", "answer", "ns", "extra"]
                    .iter()
                    .all(|k| value.get(*k).is_none())
        }
        "respond" => [
            "server",
            "tag",
            "speculative",
            "timeout",
            "strategy",
            "disable_cache",
            "disable_optimistic_cache",
            "rewrite_ttl",
            "client_subnet",
            "remove_client_subnet",
            "method",
            "no_drop",
            "rcode",
            "answer",
            "ns",
            "extra",
        ]
        .iter()
        .all(|k| value.get(*k).is_none()),
        "route-options" => {
            [
                "server",
                "tag",
                "speculative",
                "method",
                "no_drop",
                "rcode",
                "answer",
                "ns",
                "extra",
            ]
            .iter()
            .all(|k| value.get(*k).is_none())
                && singbox_dns_route_options_nonempty(value)
        }
        "reject" => {
            let method = value
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("default");
            matches!(method, "default" | "drop")
                && optional_bool(value.get("no_drop"))
                && !(method == "drop"
                    && value.get("no_drop").and_then(Value::as_bool) == Some(true))
                && [
                    "server",
                    "tag",
                    "speculative",
                    "timeout",
                    "strategy",
                    "disable_cache",
                    "disable_optimistic_cache",
                    "rewrite_ttl",
                    "client_subnet",
                    "remove_client_subnet",
                    "rcode",
                    "answer",
                    "ns",
                    "extra",
                ]
                .iter()
                .all(|k| value.get(*k).is_none())
        }
        "predefined" => {
            [
                "server",
                "tag",
                "speculative",
                "timeout",
                "strategy",
                "disable_cache",
                "disable_optimistic_cache",
                "rewrite_ttl",
                "client_subnet",
                "remove_client_subnet",
                "method",
                "no_drop",
            ]
            .iter()
            .all(|k| value.get(*k).is_none())
                && value
                    .get("rcode")
                    .is_none_or(|rcode| rcode.is_null() || valid_singbox_dns_rcode(rcode))
                && ["answer", "ns", "extra"]
                    .iter()
                    .all(|k| valid_singbox_listable_strings(value.get(*k)))
        }
        _ => false,
    }
}

pub(super) fn valid_singbox_dns_options(value: &Value, version: SingBoxVersion) -> bool {
    let allowed = [
        "servers",
        "rules",
        "final",
        "reverse_mapping",
        "strategy",
        "timeout",
        "disable_cache",
        "disable_expire",
        "independent_cache",
        "cache_capacity",
        "optimistic",
        "client_subnet",
    ];
    if !has_only_keys(value, &allowed)
        || value
            .get("final")
            .is_some_and(|final_tag| !optional_string(Some(final_tag)))
        || !optional_bool(value.get("reverse_mapping"))
        || !valid_singbox_tls_enum(
            value.get("strategy"),
            &[
                "",
                "as_is",
                "prefer_ipv4",
                "prefer_ipv6",
                "ipv4_only",
                "ipv6_only",
            ],
        )
        || !valid_singbox_badoption_duration(value.get("timeout"))
        || ["disable_cache", "disable_expire", "independent_cache"]
            .iter()
            .any(|key| !optional_bool(value.get(*key)))
        || value.get("cache_capacity").is_some_and(|capacity| {
            capacity
                .as_u64()
                .is_none_or(|capacity| capacity > u32::MAX as u64)
        })
        || value
            .get("client_subnet")
            .is_some_and(|subnet| !subnet.is_null() && !valid_singbox_prefixable(subnet))
    {
        return false;
    }
    if let Some(optimistic) = value.get("optimistic") {
        match optimistic {
            Value::Bool(_) | Value::Null => {}
            Value::Object(_) => {
                if !has_only_keys(optimistic, &["enabled", "timeout"])
                    || !optional_bool(optimistic.get("enabled"))
                    || !valid_singbox_badoption_duration(optimistic.get("timeout"))
                {
                    return false;
                }
            }
            _ => return false,
        }
    }
    let optimistic_enabled = match value.get("optimistic") {
        Some(Value::Bool(enabled)) => *enabled,
        Some(Value::Object(options)) => options
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        _ => false,
    };
    if optimistic_enabled
        && (value.get("disable_cache").and_then(Value::as_bool) == Some(true)
            || value.get("disable_expire").and_then(Value::as_bool) == Some(true))
    {
        return false;
    }
    if let Some(servers) = value.get("servers").filter(|servers| !servers.is_null()) {
        let Some(servers) = servers.as_array() else {
            return false;
        };
        if servers.len() > 1024
            || servers
                .iter()
                .any(|server| !valid_singbox_dns_transport(server, version))
        {
            return false;
        }
    }
    let rules_valid = value.get("rules").is_none_or(|rules| {
        rules.is_null()
            || rules.as_array().is_some_and(|rules| {
                rules.len() <= 4096
                    && rules
                        .iter()
                        .all(|rule| valid_singbox_dns_rule(rule, version, 0))
            })
    });
    rules_valid && valid_singbox_dns_references(value)
}

fn singbox_dns_has_response_match_fields(rule: &Value) -> bool {
    rule.get("ip_cidr")
        .and_then(singbox_dns_string_values)
        .is_some_and(|values| !values.is_empty())
        || rule.get("ip_is_private").and_then(Value::as_bool) == Some(true)
        || rule.get("ip_accept_any").and_then(Value::as_bool) == Some(true)
        || rule
            .get("response_rcode")
            .is_some_and(|rcode| !rcode.is_null())
        || ["response_answer", "response_ns", "response_extra"]
            .iter()
            .any(|key| {
                rule.get(*key)
                    .and_then(singbox_dns_string_values)
                    .is_some_and(|records| !records.is_empty())
            })
}

fn singbox_dns_match_response_enabled(rule: &Value) -> bool {
    rule.get("match_response").is_some_and(|response| {
        response.as_bool() == Some(true) || response.as_str().is_some_and(|tag| !tag.is_empty())
    })
}

fn singbox_dns_string_values(value: &Value) -> Option<Vec<&str>> {
    if value.is_null() {
        Some(Vec::new())
    } else if let Some(items) = value.as_array() {
        items.iter().map(Value::as_str).collect()
    } else {
        value.as_str().map(|value| vec![value])
    }
}

fn valid_singbox_udp_timeout(value: Option<&Value>) -> bool {
    value.is_none_or(|timeout| {
        timeout.is_null() || timeout.as_i64().is_some() || valid_go_duration(Some(timeout))
    })
}

fn valid_singbox_ip_address_text(address: &str) -> bool {
    if address.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    address.split_once('%').is_some_and(|(address, zone)| {
        !zone.is_empty() && address.parse::<std::net::Ipv6Addr>().is_ok()
    })
}

fn valid_singbox_ip_address_family(address: &str, ipv4: bool) -> bool {
    match address.split_once('/') {
        Some((address, prefix)) => {
            if address.contains('%') {
                return false;
            }
            let Ok(prefix) = prefix.parse::<u8>() else {
                return false;
            };
            if ipv4 {
                prefix <= 32 && address.parse::<std::net::Ipv4Addr>().is_ok()
            } else {
                prefix <= 128 && address.parse::<std::net::Ipv6Addr>().is_ok()
            }
        }
        None if ipv4 => address.parse::<std::net::Ipv4Addr>().is_ok(),
        None => {
            let (address, zone) = address
                .split_once('%')
                .map_or((address, None), |(address, zone)| (address, Some(zone)));
            zone.is_none_or(|zone| !zone.is_empty())
                && address.parse::<std::net::Ipv6Addr>().is_ok()
        }
    }
}

fn valid_singbox_listen_options(value: &Value) -> bool {
    value.get("listen").is_none_or(|listen| {
        listen.is_null() || listen.as_str().is_some_and(valid_singbox_ip_address_text)
    }) && value.get("listen_port").is_none_or(|port| {
        port.is_null() || port.as_u64().is_some_and(|port| port <= u16::MAX as u64)
    }) && optional_string(value.get("bind_interface"))
        && valid_singbox_fwmark(value.get("routing_mark"))
        && optional_bool(value.get("reuse_addr"))
        && optional_string(value.get("netns"))
        && optional_bool(value.get("disable_tcp_keep_alive"))
        && valid_go_duration(value.get("tcp_keep_alive"))
        && valid_go_duration(value.get("tcp_keep_alive_interval"))
        && optional_bool(value.get("tcp_fast_open"))
        && optional_bool(value.get("tcp_multi_path"))
        && optional_bool(value.get("udp_fragment"))
        && valid_singbox_udp_timeout(value.get("udp_timeout"))
        && optional_string(value.get("detour"))
        && value
            .get("proxy_protocol")
            .is_none_or(|field| field.is_null() || field.as_bool() == Some(false))
        && value
            .get("proxy_protocol_accept_no_header")
            .is_none_or(|field| field.is_null() || field.as_bool() == Some(false))
        && value
            .get("sniff")
            .is_none_or(|field| field.is_null() || field.as_bool() == Some(false))
        && value
            .get("sniff_override_destination")
            .is_none_or(|field| field.is_null() || field.as_bool() == Some(false))
        && value.get("sniff_timeout").is_none_or(|field| {
            valid_go_duration(Some(field)) && !singbox_go_duration_is_nonzero(field)
        })
        && value.get("domain_strategy").is_none_or(|field| {
            field.is_null()
                || field
                    .as_str()
                    .is_some_and(|strategy| strategy.is_empty() || strategy == "as_is")
        })
        && value
            .get("udp_disable_domain_unmapping")
            .is_none_or(|field| field.is_null() || field.as_bool() == Some(false))
}

fn valid_singbox_auth_users(value: Option<&Value>) -> bool {
    value.is_none_or(|users| {
        users.is_null()
            || users.as_array().is_some_and(|users| {
                users.iter().all(|user| {
                    has_only_keys(user, &["username", "password"])
                        && optional_string(user.get("username"))
                        && optional_string(user.get("password"))
                })
            })
    })
}

fn valid_singbox_inbound_acme_dns01(value: Option<&Value>) -> bool {
    let Some(value) = value else {
        return true;
    };
    if value.is_null() {
        return true;
    }
    match value.get("provider").and_then(Value::as_str) {
        Some("alidns") => {
            has_only_keys(
                value,
                &[
                    "provider",
                    "access_key_id",
                    "access_key_secret",
                    "region_id",
                    "security_token",
                ],
            ) && [
                "access_key_id",
                "access_key_secret",
                "region_id",
                "security_token",
            ]
            .iter()
            .all(|key| optional_string(value.get(*key)))
        }
        Some("cloudflare") => {
            has_only_keys(value, &["provider", "api_token", "zone_token"])
                && ["api_token", "zone_token"]
                    .iter()
                    .all(|key| optional_string(value.get(*key)))
        }
        Some("acmedns") => {
            has_only_keys(
                value,
                &[
                    "provider",
                    "username",
                    "password",
                    "subdomain",
                    "server_url",
                ],
            ) && ["username", "password", "subdomain", "server_url"]
                .iter()
                .all(|key| optional_string(value.get(*key)))
        }
        _ => false,
    }
}

fn valid_singbox_inbound_acme(value: Option<&Value>) -> bool {
    let Some(acme) = value else {
        return true;
    };
    if acme.is_null() {
        return true;
    }
    has_only_keys(
        acme,
        &[
            "domain",
            "data_directory",
            "default_server_name",
            "email",
            "provider",
            "disable_http_challenge",
            "disable_tls_alpn_challenge",
            "alternative_http_port",
            "alternative_tls_port",
            "external_account",
            "dns01_challenge",
            "profile",
        ],
    ) && acme.get("domain").is_none_or(|domains| {
        domains.is_null()
            || match domains {
                Value::String(domain) => {
                    !domain.trim().is_empty()
                        && !domain
                            .chars()
                            .any(|ch| ch.is_whitespace() || ch.is_control())
                }
                Value::Array(domains) => domains.iter().all(|domain| {
                    domain.as_str().is_some_and(|domain| {
                        !domain.trim().is_empty()
                            && !domain
                                .chars()
                                .any(|ch| ch.is_whitespace() || ch.is_control())
                    })
                }),
                _ => false,
            }
    }) && [
        "data_directory",
        "default_server_name",
        "email",
        "provider",
        "profile",
    ]
    .iter()
    .all(|key| optional_string(acme.get(*key)))
        && acme
            .get("provider")
            .and_then(Value::as_str)
            .is_none_or(|provider| {
                provider.is_empty()
                    || matches!(provider, "letsencrypt" | "zerossl")
                    || provider.starts_with("https://")
            })
        && ["disable_http_challenge", "disable_tls_alpn_challenge"]
            .iter()
            .all(|key| optional_bool(acme.get(*key)))
        && ["alternative_http_port", "alternative_tls_port"]
            .iter()
            .all(|key| {
                acme.get(*key)
                    .is_none_or(|port| port.as_u64().is_some_and(|port| port <= u16::MAX as u64))
            })
        && valid_singbox_acme_external_account(acme.get("external_account"))
        && valid_singbox_inbound_acme_dns01(acme.get("dns01_challenge"))
}

fn valid_singbox_certificate_provider_option(
    value: Option<&Value>,
    version: SingBoxVersion,
) -> bool {
    let Some(provider) = value else {
        return true;
    };
    if provider.is_null() {
        return true;
    }
    if let Some(tag) = provider.as_str() {
        return !tag.trim().is_empty();
    }
    // Inline CertificateProviderOptions has only a type discriminator; tags
    // belong to entries in the top-level certificate_providers registry.
    if provider.get("tag").is_some() {
        return false;
    }
    match provider.get("type").and_then(Value::as_str) {
        Some("acme") => valid_singbox_acme_certificate_provider(provider, version),
        Some("tailscale") => {
            has_only_keys(provider, &["type", "endpoint"])
                && valid_singbox_tailscale_certificate_provider(provider)
        }
        Some("cloudflare-origin-ca") => {
            valid_singbox_cloudflare_origin_ca_provider(provider, version)
        }
        _ => false,
    }
}

fn valid_singbox_inbound_ech(value: Option<&Value>, tls_enabled: bool) -> bool {
    let Some(ech) = value else {
        return true;
    };
    if ech.is_null() {
        return true;
    }
    if !has_only_keys(
        ech,
        &[
            "enabled",
            "key",
            "key_path",
            "pq_signature_schemes_enabled",
            "dynamic_record_sizing_disabled",
        ],
    ) || !optional_bool(ech.get("enabled"))
        || !valid_singbox_tls_string_list(ech.get("key"))
        || !optional_string(ech.get("key_path"))
        || !optional_bool(ech.get("pq_signature_schemes_enabled"))
        || !optional_bool(ech.get("dynamic_record_sizing_disabled"))
    {
        return false;
    }
    if tls_enabled {
        !ech.get("pq_signature_schemes_enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            && !ech
                .get("dynamic_record_sizing_disabled")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            && (singbox_tls_list_has_values(ech.get("key"))
                || ech
                    .get("key_path")
                    .and_then(Value::as_str)
                    .is_some_and(|path| !path.is_empty()))
    } else {
        true
    }
}

fn singbox_tls_list_has_values(value: Option<&Value>) -> bool {
    match value {
        Some(Value::String(_)) => true,
        Some(Value::Array(values)) => !values.is_empty(),
        _ => false,
    }
}

fn valid_singbox_inbound_reality(
    value: Option<&Value>,
    tls_enabled: bool,
    version: SingBoxVersion,
) -> bool {
    let Some(reality) = value else {
        return true;
    };
    if reality.is_null() {
        return true;
    }
    let handshake_keys = [
        "server",
        "server_port",
        "detour",
        "bind_interface",
        "inet4_bind_address",
        "inet6_bind_address",
        "bind_address_no_port",
        "protect_path",
        "routing_mark",
        "reuse_addr",
        "netns",
        "connect_timeout",
        "tcp_fast_open",
        "tcp_multi_path",
        "disable_tcp_keep_alive",
        "tcp_keep_alive",
        "tcp_keep_alive_interval",
        "udp_fragment",
        "domain_resolver",
        "network_strategy",
        "network_type",
        "fallback_network_type",
        "fallback_delay",
        "domain_strategy",
    ];
    let handshake_valid = reality.get("handshake").is_none_or(|handshake| {
        handshake.is_null()
            || (has_only_keys(handshake, &handshake_keys)
                && optional_string(handshake.get("server"))
                && handshake.get("server_port").is_none_or(|port| {
                    port.is_null() || port.as_u64().is_some_and(|port| port <= u16::MAX as u64)
                })
                && valid_singbox_dial_fields_for_version(handshake, version))
    });
    if !has_only_keys(
        reality,
        &[
            "enabled",
            "handshake",
            "private_key",
            "short_id",
            "max_time_difference",
        ],
    ) || !optional_bool(reality.get("enabled"))
        || !handshake_valid
        || !optional_string(reality.get("private_key"))
        || !valid_singbox_tls_string_list(reality.get("short_id"))
        || !valid_singbox_badoption_duration(reality.get("max_time_difference"))
    {
        return false;
    }
    if tls_enabled && reality.get("enabled").and_then(Value::as_bool) == Some(true) {
        let private_key = reality
            .get("private_key")
            .and_then(Value::as_str)
            .unwrap_or("");
        let key_valid = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(private_key)
            .is_ok_and(|key| key.len() == 32);
        let short_ids_valid = match reality.get("short_id") {
            None | Some(Value::Null) => true,
            Some(Value::String(short_id)) => valid_singbox_reality_short_id(short_id),
            Some(Value::Array(short_ids)) => short_ids.first().is_none_or(|short_id| {
                short_id.as_str().is_none_or(valid_singbox_reality_short_id)
            }),
            _ => false,
        };
        key_valid && short_ids_valid
    } else {
        true
    }
}

fn valid_singbox_reality_short_id(value: &str) -> bool {
    value.len() <= 16
        && value.len().is_multiple_of(2)
        && value.chars().all(|character| character.is_ascii_hexdigit())
}

fn valid_singbox_inbound_tls(value: Option<&Value>, version: SingBoxVersion) -> bool {
    let Some(tls) = value else {
        return true;
    };
    if tls.is_null() {
        return true;
    }
    let mut allowed = vec![
        "enabled",
        "server_name",
        "insecure",
        "alpn",
        "min_version",
        "max_version",
        "cipher_suites",
        "curve_preferences",
        "certificate",
        "certificate_path",
        "client_authentication",
        "client_certificate",
        "client_certificate_path",
        "client_certificate_public_key_sha256",
        "key",
        "key_path",
        "kernel_tx",
        "kernel_rx",
        "handshake_timeout",
        "certificate_provider",
        "acme",
        "ech",
        "reality",
    ];
    if version == SingBoxVersion::V1_15_0Beta4 {
        allowed.push("client_certificate_sha256");
    }
    let tls_enabled = tls.get("enabled").and_then(Value::as_bool) == Some(true);
    let reality_enabled = tls
        .get("reality")
        .and_then(|reality| reality.get("enabled"))
        .and_then(Value::as_bool)
        == Some(true);
    let ech_enabled = tls
        .get("ech")
        .and_then(|ech| ech.get("enabled"))
        .and_then(Value::as_bool)
        == Some(true);
    if !has_only_keys(tls, &allowed)
        || !optional_bool(tls.get("enabled"))
        || !optional_string(tls.get("server_name"))
        || !optional_bool(tls.get("insecure"))
        || !valid_singbox_tls_string_list(tls.get("alpn"))
        || !tls.get("min_version").is_none_or(|field| {
            field.is_null()
                || valid_singbox_tls_enum(Some(field), &["", "1.0", "1.1", "1.2", "1.3"])
        })
        || !tls.get("max_version").is_none_or(|field| {
            field.is_null()
                || valid_singbox_tls_enum(Some(field), &["", "1.0", "1.1", "1.2", "1.3"])
        })
        || !valid_singbox_tls_string_list(tls.get("cipher_suites"))
        || !tls.get("curve_preferences").is_none_or(|field| {
            field.is_null()
                || valid_singbox_tls_list(
                    Some(field),
                    &[
                        "P256",
                        "P384",
                        "P521",
                        "X25519",
                        "X25519MLKEM768",
                        "p256",
                        "p384",
                        "p521",
                        "x25519",
                        "x25519mlkem768",
                    ],
                )
        })
        || !valid_singbox_tls_string_list(tls.get("certificate"))
        || !optional_string(tls.get("certificate_path"))
        || !valid_singbox_tls_enum(
            tls.get("client_authentication"),
            &[
                "no",
                "request",
                "require-any",
                "verify-if-given",
                "require-and-verify",
            ],
        )
        || !valid_singbox_tls_string_list(tls.get("client_certificate"))
        || !valid_singbox_tls_string_list(tls.get("client_certificate_path"))
        || !tls
            .get("client_certificate_public_key_sha256")
            .is_none_or(|field| field.is_null() || valid_singbox_sha256_pins(Some(field)))
        || (version == SingBoxVersion::V1_15_0Beta4
            && !tls
                .get("client_certificate_sha256")
                .is_none_or(|field| field.is_null() || valid_singbox_sha256_pins(Some(field))))
        || !valid_singbox_tls_string_list(tls.get("key"))
        || !optional_string(tls.get("key_path"))
        || !optional_bool(tls.get("kernel_tx"))
        || !optional_bool(tls.get("kernel_rx"))
        || !valid_go_duration(tls.get("handshake_timeout"))
        || !valid_singbox_certificate_provider_option(tls.get("certificate_provider"), version)
        || !valid_singbox_inbound_acme(tls.get("acme"))
        || !valid_singbox_inbound_ech(tls.get("ech"), tls_enabled && !reality_enabled)
        || !valid_singbox_inbound_reality(tls.get("reality"), tls_enabled, version)
    {
        return false;
    }
    if !tls_enabled {
        return true;
    }

    let certificate_provider = tls
        .get("certificate_provider")
        .filter(|provider| !provider.is_null());
    let acme = tls.get("acme").filter(|acme| !acme.is_null());
    let acme_has_domains = acme
        .and_then(|acme| acme.get("domain"))
        .is_some_and(|domains| singbox_tls_list_has_values(Some(domains)));
    let insecure = tls.get("insecure").and_then(Value::as_bool) == Some(true);
    let has_certificate = singbox_tls_list_has_values(tls.get("certificate"))
        || tls
            .get("certificate_path")
            .and_then(Value::as_str)
            .is_some_and(|path| !path.is_empty());
    let has_key = singbox_tls_list_has_values(tls.get("key"))
        || tls
            .get("key_path")
            .and_then(Value::as_str)
            .is_some_and(|path| !path.is_empty());
    let client_auth = tls
        .get("client_authentication")
        .and_then(Value::as_str)
        .unwrap_or("no");
    let client_certificates = singbox_tls_list_has_values(tls.get("client_certificate"))
        || singbox_tls_list_has_values(tls.get("client_certificate_path"));
    let client_pins = singbox_tls_list_has_values(tls.get("client_certificate_public_key_sha256"))
        || singbox_tls_list_has_values(tls.get("client_certificate_sha256"));
    let client_material = client_certificates || client_pins;
    let verify_client = matches!(client_auth, "verify-if-given" | "require-and-verify")
        || (client_auth == "no" && client_material);

    if reality_enabled {
        let curve_preferences_present = singbox_tls_list_has_values(tls.get("curve_preferences"));
        if certificate_provider.is_some()
            || acme_has_domains
            || ech_enabled
            || curve_preferences_present
            || has_certificate
            || client_auth != "no"
            || client_material
            || has_key
        {
            return false;
        }
    } else {
        if certificate_provider.is_some() && acme.is_some() {
            return false;
        }
        if certificate_provider.is_some() && insecure {
            return false;
        }
        if matches!(client_auth, "verify-if-given" | "require-and-verify") && !client_material {
            return false;
        }
        if verify_client && client_pins && client_certificates {
            return false;
        }
    }
    true
}

fn singbox_http_inbound_versions(value: Option<&Value>) -> Option<Vec<i64>> {
    match value {
        None | Some(Value::Null) => Some(vec![1, 2]),
        Some(Value::Number(number)) => number.as_i64().map(|version| vec![version]),
        Some(Value::Array(versions)) if versions.is_empty() => Some(vec![1, 2]),
        Some(Value::Array(versions)) => versions.iter().map(Value::as_i64).collect(),
        _ => None,
    }
}

fn valid_singbox_memory_bytes(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Number(number) => number.as_i64().is_some_and(|number| number >= 0),
        Value::String(text) => {
            let Some(unit_start) = text.bytes().position(|byte| !byte.is_ascii_digit()) else {
                return false;
            };
            if unit_start == 0 {
                return false;
            }
            let Ok(amount) = text[..unit_start].parse::<u64>() else {
                return false;
            };
            let unit = text[unit_start..].trim().to_ascii_lowercase();
            let multiplier = match unit.as_str() {
                "b" => 1,
                "k" | "kb" => 1_u64 << 10,
                "m" | "mb" => 1_u64 << 20,
                "g" | "gb" => 1_u64 << 30,
                "t" | "tb" => 1_u64 << 40,
                "p" | "pb" => 1_u64 << 50,
                "e" | "eb" => 1_u64 << 60,
                _ => return false,
            };
            amount.checked_mul(multiplier).is_some()
        }
        _ => false,
    }
}

fn valid_singbox_http2_inbound_fields(value: &Value, allow_quic: bool) -> bool {
    value
        .get("idle_timeout")
        .is_none_or(|field| valid_singbox_badoption_duration(Some(field)))
        && value
            .get("keep_alive_period")
            .is_none_or(|field| valid_singbox_badoption_duration(Some(field)))
        && ["stream_receive_window", "connection_receive_window"]
            .iter()
            .all(|key| value.get(*key).is_none_or(valid_singbox_memory_bytes))
        && value
            .get("max_concurrent_streams")
            .is_none_or(|number| number.is_null() || number.as_i64().is_some())
        && (allow_quic
            || (value.get("initial_packet_size").is_none()
                && value.get("disable_path_mtu_discovery").is_none()))
        && (!allow_quic
            || (value
                .get("initial_packet_size")
                .is_none_or(|number| number.is_null() || number.as_i64().is_some())
                && optional_bool(value.get("disable_path_mtu_discovery"))))
}

fn valid_singbox_http_mixed_inbound(
    value: &Value,
    version: SingBoxVersion,
    http_inbound: bool,
) -> bool {
    let beta_http = http_inbound && version == SingBoxVersion::V1_15_0Beta4;
    let mut allowed = vec![
        "type",
        "tag",
        "listen",
        "listen_port",
        "bind_interface",
        "routing_mark",
        "reuse_addr",
        "netns",
        "disable_tcp_keep_alive",
        "tcp_keep_alive",
        "tcp_keep_alive_interval",
        "tcp_fast_open",
        "tcp_multi_path",
        "udp_fragment",
        "udp_timeout",
        "detour",
        "proxy_protocol",
        "proxy_protocol_accept_no_header",
        "sniff",
        "sniff_override_destination",
        "sniff_timeout",
        "domain_strategy",
        "udp_disable_domain_unmapping",
        "users",
        "domain_resolver",
        "set_system_proxy",
        "tls",
    ];
    if beta_http {
        allowed.extend([
            "version",
            "idle_timeout",
            "keep_alive_period",
            "stream_receive_window",
            "connection_receive_window",
            "max_concurrent_streams",
            "initial_packet_size",
            "disable_path_mtu_discovery",
        ]);
    }
    if !has_only_keys(value, &allowed)
        || !valid_singbox_auth_users(value.get("users"))
        || !optional_bool(value.get("set_system_proxy"))
        || !valid_singbox_inbound_tls(value.get("tls"), version)
        || value.get("domain_resolver").is_some_and(|resolver| {
            !resolver.is_null() && !valid_singbox_domain_resolver(Some(resolver))
        })
    {
        return false;
    }
    if !beta_http {
        return true;
    }

    let Some(versions) = singbox_http_inbound_versions(value.get("version")) else {
        return false;
    };
    if versions.iter().any(|version| !matches!(*version, 1..=3)) {
        return false;
    }
    let has_http2_fields = [
        "idle_timeout",
        "keep_alive_period",
        "stream_receive_window",
        "connection_receive_window",
        "max_concurrent_streams",
    ]
    .iter()
    .any(|key| value.get(*key).is_some());
    let has_quic_fields = ["initial_packet_size", "disable_path_mtu_discovery"]
        .iter()
        .any(|key| value.get(*key).is_some());
    let has_http2 = versions.iter().any(|version| matches!(*version, 2 | 3));
    let has_http3 = versions.contains(&3);
    if (has_http2_fields && !has_http2)
        || (has_quic_fields && !has_http3)
        || (has_http3
            && value
                .get("tls")
                .and_then(|tls| tls.get("enabled"))
                .and_then(Value::as_bool)
                != Some(true))
        || (value.get("set_system_proxy").and_then(Value::as_bool) == Some(true)
            && !versions.iter().any(|version| matches!(*version, 1 | 2)))
    {
        return false;
    }
    valid_singbox_http2_inbound_fields(value, has_http3)
}

fn valid_singbox_inbound_keys(value: &Value, protocol_keys: &[&str]) -> bool {
    let mut allowed = vec![
        "type",
        "tag",
        "listen",
        "listen_port",
        "bind_interface",
        "routing_mark",
        "reuse_addr",
        "netns",
        "disable_tcp_keep_alive",
        "tcp_keep_alive",
        "tcp_keep_alive_interval",
        "tcp_fast_open",
        "tcp_multi_path",
        "udp_fragment",
        "udp_timeout",
        "detour",
        "proxy_protocol",
        "proxy_protocol_accept_no_header",
        "sniff",
        "sniff_override_destination",
        "sniff_timeout",
        "domain_strategy",
        "udp_disable_domain_unmapping",
    ];
    allowed.extend_from_slice(protocol_keys);
    has_only_keys(value, &allowed) && optional_string(value.get("tag"))
}

fn valid_singbox_network_list(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        if value.is_null() {
            return true;
        }
        let valid = |network: &Value| {
            network
                .as_str()
                .is_some_and(|network| matches!(network, "tcp" | "udp"))
        };
        match value {
            Value::String(_) => valid(value),
            Value::Array(networks) => networks.iter().all(valid),
            _ => false,
        }
    })
}

fn valid_singbox_inbound_multiplex(value: Option<&Value>) -> bool {
    let Some(multiplex) = value else {
        return true;
    };
    if multiplex.is_null() {
        return true;
    }
    has_only_keys(multiplex, &["enabled", "padding", "brutal"])
        && optional_bool(multiplex.get("enabled"))
        && optional_bool(multiplex.get("padding"))
        && multiplex.get("brutal").is_none_or(|brutal| {
            brutal.is_null()
                || (has_only_keys(brutal, &["enabled", "up_mbps", "down_mbps"])
                    && optional_bool(brutal.get("enabled"))
                    && ["up_mbps", "down_mbps"].iter().all(|key| {
                        brutal
                            .get(*key)
                            .is_none_or(|value| value.is_null() || value.as_i64().is_some())
                    }))
        })
}

fn valid_singbox_shadowsocks_2022_password_string(password: &str, key_length: usize) -> bool {
    if password.is_empty() {
        return false;
    }
    let normalized = password
        .chars()
        .filter(|character| !matches!(*character, '\r' | '\n'))
        .collect::<String>();
    base64::engine::general_purpose::STANDARD
        .decode(normalized)
        .is_ok_and(|key| key.len() >= key_length)
}

fn valid_singbox_shadowsocks_2022_password(value: Option<&Value>, key_length: usize) -> bool {
    value.and_then(Value::as_str).is_some_and(|password| {
        valid_singbox_shadowsocks_2022_password_string(password, key_length)
    })
}

fn valid_singbox_shadowsocks_users(
    value: Option<&Value>,
    is_2022: bool,
    key_length: usize,
) -> bool {
    value.is_none_or(|users| {
        users.is_null()
            || users.as_array().is_some_and(|users| {
                users.iter().all(|user| {
                    if !has_only_keys(user, &["name", "password"])
                        || !optional_string(user.get("name"))
                    {
                        return false;
                    }
                    let Some(password) = user.get("password").and_then(Value::as_str) else {
                        return false;
                    };
                    if is_2022 {
                        valid_singbox_shadowsocks_2022_password_string(password, key_length)
                    } else {
                        !password.is_empty()
                    }
                })
            })
    })
}

fn valid_singbox_shadowsocks_destinations(value: Option<&Value>, key_length: usize) -> bool {
    value.is_none_or(|destinations| {
        destinations.is_null()
            || destinations.as_array().is_some_and(|destinations| {
                destinations.iter().all(|destination| {
                    if !has_only_keys(destination, &["name", "password", "server", "server_port"])
                        || !optional_string(destination.get("name"))
                    {
                        return false;
                    }
                    let server = destination.get("server").and_then(Value::as_str);
                    let port = destination.get("server_port").and_then(Value::as_u64);
                    let password = destination.get("password").and_then(Value::as_str);
                    server.is_some_and(valid_singbox_server)
                        && port.is_some_and(|port| port > 0 && port <= u16::MAX as u64)
                        && password.is_some_and(|password| {
                            valid_singbox_shadowsocks_2022_password_string(password, key_length)
                        })
                })
            })
    })
}

fn valid_singbox_shadowsocks_inbound(value: &Value) -> bool {
    let methods = [
        "none",
        "aes-128-gcm",
        "aes-192-gcm",
        "aes-256-gcm",
        "chacha20-ietf-poly1305",
        "xchacha20-ietf-poly1305",
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305",
    ];
    if !valid_singbox_inbound_keys(
        value,
        &[
            "network",
            "method",
            "password",
            "users",
            "destinations",
            "multiplex",
            "managed",
        ],
    ) || !valid_singbox_network_list(value.get("network"))
        || !value
            .get("method")
            .and_then(Value::as_str)
            .is_some_and(|method| methods.contains(&method))
        || !optional_string(value.get("password"))
        || !optional_bool(value.get("managed"))
        || !valid_singbox_inbound_multiplex(value.get("multiplex"))
    {
        return false;
    }
    let users = value
        .get("users")
        .and_then(Value::as_array)
        .map_or(0, |users| users.len());
    let destinations = value
        .get("destinations")
        .and_then(Value::as_array)
        .map_or(0, |destinations| destinations.len());
    let managed = value.get("managed").and_then(Value::as_bool) == Some(true);
    let method = value.get("method").and_then(Value::as_str).unwrap_or("");
    let is_2022 = method.starts_with("2022-");
    let key_length = match method {
        "2022-blake3-aes-128-gcm" => 16,
        "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => 32,
        _ => 0,
    };
    let password_present = value
        .get("password")
        .and_then(Value::as_str)
        .is_some_and(|password| !password.is_empty());
    let password_required =
        method != "none" && ((users == 0 && destinations == 0 && !managed) || is_2022);
    let users_valid = valid_singbox_shadowsocks_users(value.get("users"), is_2022, key_length);
    let destinations_valid =
        valid_singbox_shadowsocks_destinations(value.get("destinations"), key_length);
    let multi_or_relay = users > 0 || destinations > 0 || managed;
    let password_valid = if password_required {
        if is_2022 {
            valid_singbox_shadowsocks_2022_password(value.get("password"), key_length)
        } else {
            password_present
        }
    } else {
        // The upstream option struct accepts Password in every mode, but the
        // constructor ignores it for "none" and for AEAD multi-user/managed
        // inbounds. Do not reject an otherwise valid configuration for it.
        true
    };
    users_valid
        && destinations_valid
        && (users == 0 || destinations == 0)
        && (!managed || (users == 0 && destinations == 0))
        && (destinations == 0 || is_2022)
        && !(is_2022 && multi_or_relay && method == "2022-blake3-chacha20-poly1305")
        && (method != "none" || (users == 0 && !managed))
        && password_valid
}

fn valid_singbox_http_header(value: Option<&Value>) -> bool {
    value.is_none_or(|headers| {
        headers.is_null()
            || headers.as_object().is_some_and(|headers| {
                headers
                    .values()
                    .all(|values| valid_singbox_tls_string_list(Some(values)))
            })
    })
}

fn valid_singbox_v2ray_transport(value: Option<&Value>) -> bool {
    let Some(transport) = value else {
        return true;
    };
    if transport.is_null() {
        return true;
    }
    let Some(kind) = transport.get("type").and_then(Value::as_str) else {
        return false;
    };
    match kind {
        "http" => {
            has_only_keys(
                transport,
                &[
                    "type",
                    "host",
                    "path",
                    "method",
                    "headers",
                    "idle_timeout",
                    "ping_timeout",
                ],
            ) && valid_singbox_tls_string_list(transport.get("host"))
                && optional_string(transport.get("path"))
                && optional_string(transport.get("method"))
                && valid_singbox_http_header(transport.get("headers"))
                && valid_go_duration(transport.get("idle_timeout"))
                && valid_go_duration(transport.get("ping_timeout"))
        }
        "ws" => {
            has_only_keys(
                transport,
                &[
                    "type",
                    "path",
                    "headers",
                    "max_early_data",
                    "early_data_header_name",
                ],
            ) && optional_string(transport.get("path"))
                && valid_singbox_http_header(transport.get("headers"))
                && optional_string(transport.get("early_data_header_name"))
                && transport.get("max_early_data").is_none_or(|maximum| {
                    maximum.is_null()
                        || maximum
                            .as_u64()
                            .is_some_and(|maximum| maximum <= u32::MAX as u64)
                })
        }
        "quic" => has_only_keys(transport, &["type"]),
        "grpc" => {
            has_only_keys(
                transport,
                &[
                    "type",
                    "service_name",
                    "idle_timeout",
                    "ping_timeout",
                    "permit_without_stream",
                ],
            ) && optional_string(transport.get("service_name"))
                && valid_go_duration(transport.get("idle_timeout"))
                && valid_go_duration(transport.get("ping_timeout"))
                && optional_bool(transport.get("permit_without_stream"))
        }
        "httpupgrade" => {
            has_only_keys(transport, &["type", "host", "path", "headers"])
                && optional_string(transport.get("host"))
                && optional_string(transport.get("path"))
                && valid_singbox_http_header(transport.get("headers"))
        }
        _ => false,
    }
}

fn valid_singbox_outbound_tls(value: Option<&Value>, version: SingBoxVersion) -> bool {
    value.is_none_or(|tls| tls.is_null() || parse_singbox_tls(Some(tls), version).is_some())
}

fn valid_singbox_outbound_multiplex(value: Option<&Value>, runtime_enabled: bool) -> bool {
    let Some(multiplex) = value else {
        return true;
    };
    if multiplex.is_null() {
        return true;
    }
    let multiplex_enabled =
        runtime_enabled && multiplex.get("enabled").and_then(Value::as_bool) == Some(true);
    let valid_brutal = multiplex.get("brutal").is_none_or(|brutal| {
        if brutal.is_null() {
            return true;
        }
        if !has_only_keys(brutal, &["enabled", "up_mbps", "down_mbps"])
            || !optional_bool(brutal.get("enabled"))
            || !["up_mbps", "down_mbps"].iter().all(|key| {
                brutal
                    .get(*key)
                    .is_none_or(|speed| speed.is_null() || speed.as_i64().is_some())
            })
        {
            return false;
        }
        if !multiplex_enabled || brutal.get("enabled").and_then(Value::as_bool) != Some(true) {
            return true;
        }
        ["up_mbps", "down_mbps"].iter().all(|key| {
            brutal
                .get(*key)
                .and_then(Value::as_i64)
                .is_some_and(|speed| speed > 0 && speed <= i64::MAX / 125_000)
        })
    });
    has_only_keys(
        multiplex,
        &[
            "enabled",
            "protocol",
            "max_connections",
            "min_streams",
            "max_streams",
            "padding",
            "brutal",
        ],
    ) && optional_bool(multiplex.get("enabled"))
        && valid_singbox_tls_enum(multiplex.get("protocol"), &["", "h2mux", "smux", "yamux"])
        && ["max_connections", "min_streams", "max_streams"]
            .iter()
            .all(|key| {
                multiplex
                    .get(*key)
                    .is_none_or(|number| number.is_null() || number.as_i64().is_some())
            })
        && optional_bool(multiplex.get("padding"))
        && valid_brutal
}

fn singbox_udp_over_tcp_enabled(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Bool(enabled)) => *enabled,
        Some(Value::Object(options)) => {
            options.get("enabled").and_then(Value::as_bool) == Some(true)
        }
        _ => false,
    }
}

fn valid_singbox_udp_over_tcp(value: Option<&Value>) -> bool {
    let Some(options) = value else {
        return true;
    };
    if options.is_null() || options.as_bool().is_some() {
        return true;
    }
    has_only_keys(options, &["enabled", "version"])
        && optional_bool(options.get("enabled"))
        && options.get("version").is_none_or(|version| {
            version.is_null() || version.as_u64().is_some_and(|version| version <= 2)
        })
}

fn valid_singbox_outbound_server(value: &Value) -> bool {
    value
        .get("server")
        .and_then(Value::as_str)
        .is_some_and(valid_singbox_server)
        && value
            .get("server_port")
            .and_then(Value::as_u64)
            .is_some_and(|port| port > 0 && port <= u16::MAX as u64)
}

fn valid_singbox_outbound_transport(value: Option<&Value>, tls_enabled: bool) -> bool {
    valid_singbox_v2ray_transport(value)
        && value
            .and_then(|transport| transport.get("type"))
            .and_then(Value::as_str)
            .is_none_or(|kind| kind != "quic" || tls_enabled)
}

fn valid_singbox_shadowsocks_2022_outbound_password(
    value: Option<&Value>,
    key_length: usize,
    allow_multiple_keys: bool,
) -> bool {
    let Some(password) = value
        .and_then(Value::as_str)
        .filter(|password| !password.is_empty())
    else {
        return false;
    };
    let mut keys = password.split(':');
    let Some(first_key) = keys.next() else {
        return false;
    };
    if first_key.is_empty() || (!allow_multiple_keys && keys.next().is_some()) {
        return false;
    }
    std::iter::once(first_key).chain(keys).all(|key| {
        let normalized = key
            .chars()
            .filter(|character| !matches!(*character, '\r' | '\n'))
            .collect::<String>();
        !key.is_empty()
            && base64::engine::general_purpose::STANDARD
                .decode(normalized)
                .is_ok_and(|decoded| decoded.len() == key_length)
    })
}

fn valid_singbox_core_proxy_outbound(value: &Value, version: SingBoxVersion) -> bool {
    const DIALER_FIELDS: &[&str] = &[
        "detour",
        "bind_interface",
        "inet4_bind_address",
        "inet6_bind_address",
        "bind_address_no_port",
        "protect_path",
        "routing_mark",
        "reuse_addr",
        "netns",
        "connect_timeout",
        "tcp_fast_open",
        "tcp_multi_path",
        "disable_tcp_keep_alive",
        "tcp_keep_alive",
        "tcp_keep_alive_interval",
        "udp_fragment",
        "domain_resolver",
        "network_strategy",
        "network_type",
        "fallback_network_type",
        "fallback_delay",
        "domain_strategy",
    ];
    let kind = value.get("type").and_then(Value::as_str).unwrap_or("");
    match kind {
        "vless" => {
            let mut allowed = vec![
                "type",
                "tag",
                "server",
                "server_port",
                "uuid",
                "flow",
                "network",
                "tls",
                "multiplex",
                "transport",
                "packet_encoding",
            ];
            allowed.extend_from_slice(DIALER_FIELDS);
            let flow = value.get("flow").and_then(Value::as_str).unwrap_or("");
            let tls_enabled = value
                .get("tls")
                .and_then(|tls| tls.get("enabled"))
                .and_then(Value::as_bool)
                == Some(true);
            has_only_keys(value, &allowed)
                && valid_singbox_outbound_server(value)
                && value.get("uuid").is_some_and(Value::is_string)
                && optional_string(value.get("flow"))
                && matches!(flow, "" | "xtls-rprx-vision")
                && valid_singbox_network_list(value.get("network"))
                && valid_singbox_outbound_tls(value.get("tls"), version)
                && valid_singbox_outbound_multiplex(value.get("multiplex"), true)
                && valid_singbox_outbound_transport(value.get("transport"), tls_enabled)
                && value.get("packet_encoding").is_none_or(|encoding| {
                    encoding.is_null()
                        || encoding
                            .as_str()
                            .is_some_and(|encoding| matches!(encoding, "" | "packetaddr" | "xudp"))
                })
                && (flow != "xtls-rprx-vision"
                    || (tls_enabled && value.get("transport").is_none_or(Value::is_null)))
        }
        "vmess" => {
            let mut allowed = vec![
                "type",
                "tag",
                "server",
                "server_port",
                "uuid",
                "security",
                "alter_id",
                "global_padding",
                "authenticated_length",
                "network",
                "tls",
                "packet_encoding",
                "multiplex",
                "transport",
            ];
            allowed.extend_from_slice(DIALER_FIELDS);
            let tls_enabled = value
                .get("tls")
                .and_then(|tls| tls.get("enabled"))
                .and_then(Value::as_bool)
                == Some(true);
            has_only_keys(value, &allowed)
                && valid_singbox_outbound_server(value)
                && value.get("uuid").is_some_and(Value::is_string)
                && valid_singbox_tls_enum(
                    value.get("security"),
                    &[
                        "",
                        "auto",
                        "none",
                        "zero",
                        "aes-128-cfb",
                        "aes-128-gcm",
                        "chacha20-poly1305",
                    ],
                )
                && value
                    .get("alter_id")
                    .is_none_or(|alter_id| alter_id.is_null() || alter_id.as_i64().is_some())
                && optional_bool(value.get("global_padding"))
                && optional_bool(value.get("authenticated_length"))
                && valid_singbox_network_list(value.get("network"))
                && valid_singbox_outbound_tls(value.get("tls"), version)
                && value.get("packet_encoding").is_none_or(|encoding| {
                    encoding.is_null()
                        || encoding
                            .as_str()
                            .is_some_and(|encoding| matches!(encoding, "" | "packetaddr" | "xudp"))
                })
                && valid_singbox_outbound_multiplex(value.get("multiplex"), true)
                && valid_singbox_outbound_transport(value.get("transport"), tls_enabled)
        }
        "trojan" => {
            let mut allowed = vec![
                "type",
                "tag",
                "server",
                "server_port",
                "password",
                "network",
                "tls",
                "multiplex",
                "transport",
            ];
            allowed.extend_from_slice(DIALER_FIELDS);
            let tls_enabled = value
                .get("tls")
                .and_then(|tls| tls.get("enabled"))
                .and_then(Value::as_bool)
                == Some(true);
            has_only_keys(value, &allowed)
                && valid_singbox_outbound_server(value)
                && value.get("password").is_some_and(Value::is_string)
                && valid_singbox_network_list(value.get("network"))
                && valid_singbox_outbound_tls(value.get("tls"), version)
                && valid_singbox_outbound_multiplex(value.get("multiplex"), true)
                && valid_singbox_outbound_transport(value.get("transport"), tls_enabled)
        }
        "shadowsocks" => {
            let mut allowed = vec![
                "type",
                "tag",
                "server",
                "server_port",
                "method",
                "password",
                "plugin",
                "plugin_opts",
                "network",
                "udp_over_tcp",
                "multiplex",
            ];
            allowed.extend_from_slice(DIALER_FIELDS);
            let methods = [
                "none",
                "aes-128-gcm",
                "aes-192-gcm",
                "aes-256-gcm",
                "chacha20-ietf-poly1305",
                "xchacha20-ietf-poly1305",
                "2022-blake3-aes-128-gcm",
                "2022-blake3-aes-256-gcm",
                "2022-blake3-chacha20-poly1305",
                "aes-128-ctr",
                "aes-192-ctr",
                "aes-256-ctr",
                "aes-128-cfb",
                "aes-192-cfb",
                "aes-256-cfb",
                "rc4-md5",
                "chacha20-ietf",
                "xchacha20",
            ];
            let method = value.get("method").and_then(Value::as_str).unwrap_or("");
            let key_length = match method {
                "2022-blake3-aes-128-gcm" => 16,
                "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => 32,
                _ => 0,
            };
            let password_valid = if method == "none" {
                true
            } else if key_length > 0 {
                valid_singbox_shadowsocks_2022_outbound_password(
                    value.get("password"),
                    key_length,
                    method != "2022-blake3-chacha20-poly1305",
                )
            } else {
                value
                    .get("password")
                    .and_then(Value::as_str)
                    .is_some_and(|password| !password.is_empty())
            };
            has_only_keys(value, &allowed)
                && valid_singbox_outbound_server(value)
                && methods.contains(&method)
                && optional_string(value.get("password"))
                && password_valid
                && optional_string(value.get("plugin"))
                && optional_string(value.get("plugin_opts"))
                && valid_singbox_network_list(value.get("network"))
                && valid_singbox_udp_over_tcp(value.get("udp_over_tcp"))
                && valid_singbox_outbound_multiplex(
                    value.get("multiplex"),
                    !singbox_udp_over_tcp_enabled(value.get("udp_over_tcp")),
                )
        }
        _ => true,
    }
}

fn valid_singbox_inbound_tls_container(value: Option<&Value>, version: SingBoxVersion) -> bool {
    // InboundTLSOptionsContainer embeds InboundTLSOptions directly; the
    // "tls" field is the options object, not another { "tls": ... } wrapper.
    valid_singbox_inbound_tls(value, version)
}

fn singbox_inbound_tls_options(value: Option<&Value>) -> Option<&Value> {
    let value = value?;
    if value.is_null() {
        return None;
    }
    match value.get("tls") {
        Some(tls) if tls.is_null() => None,
        Some(tls) => Some(tls),
        None => Some(value),
    }
}

fn valid_singbox_vmess_users(value: Option<&Value>) -> bool {
    let Some(users) = value.and_then(Value::as_array) else {
        return false;
    };
    if users.is_empty() {
        return false;
    }
    let mut user_ids = std::collections::HashSet::new();
    users.iter().all(|user| {
        if !has_only_keys(user, &["name", "uuid", "alterId"])
            || !optional_string(user.get("name"))
            || !user.get("uuid").is_some_and(Value::is_string)
        {
            return false;
        }
        let uuid = user.get("uuid").and_then(Value::as_str).unwrap_or("");
        let unique_id = singbox_uuid_bytes(uuid)
            .map(|uuid| format!("uuid:{uuid:?}"))
            .unwrap_or_else(|| format!("raw:{uuid}"));
        user_ids.insert(unique_id)
            && user
                .get("alterId")
                .is_none_or(|alter_id| alter_id.is_null() || alter_id.as_i64().is_some())
    })
}

fn valid_singbox_vmess_inbound(value: &Value, version: SingBoxVersion) -> bool {
    valid_singbox_inbound_keys(value, &["users", "tls", "multiplex", "transport"])
        && valid_singbox_vmess_users(value.get("users"))
        && valid_singbox_inbound_tls_container(value.get("tls"), version)
        && valid_singbox_inbound_multiplex(value.get("multiplex"))
        && valid_singbox_v2ray_transport(value.get("transport"))
}

fn valid_singbox_trojan_users(value: Option<&Value>) -> bool {
    let Some(users) = value.and_then(Value::as_array) else {
        return false;
    };
    !users.is_empty()
        && users.iter().all(|user| {
            has_only_keys(user, &["name", "password"])
                && optional_string(user.get("name"))
                && user.get("password").is_some_and(Value::is_string)
        })
}

fn valid_singbox_server_options(value: &Value, require_address: bool) -> bool {
    has_only_keys(value, &["server", "server_port"])
        && optional_string(value.get("server"))
        && value.get("server_port").is_none_or(|port| {
            port.as_u64()
                .is_some_and(|port| port > 0 && port <= u16::MAX as u64)
        })
        && (if require_address {
            value
                .get("server")
                .and_then(Value::as_str)
                .is_some_and(valid_singbox_server)
                && value
                    .get("server_port")
                    .and_then(Value::as_u64)
                    .is_some_and(|port| port > 0 && port <= u16::MAX as u64)
        } else {
            let server = value.get("server").and_then(Value::as_str).unwrap_or("");
            let port = value
                .get("server_port")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if server.is_empty() {
                port == 0
            } else {
                valid_singbox_server(server) && port > 0
            }
        })
}

fn valid_singbox_trojan_fallback_for_alpn(value: Option<&Value>) -> bool {
    value.is_none_or(|fallbacks| {
        fallbacks.is_null()
            || fallbacks.as_object().is_some_and(|fallbacks| {
                fallbacks.iter().all(|(alpn, destination)| {
                    !alpn.is_empty()
                        && !destination.is_null()
                        && valid_singbox_server_options(destination, true)
                })
            })
    })
}

fn valid_singbox_trojan_inbound(value: &Value, version: SingBoxVersion) -> bool {
    if !valid_singbox_inbound_keys(
        value,
        &[
            "users",
            "tls",
            "fallback",
            "fallback_for_alpn",
            "multiplex",
            "transport",
        ],
    ) || !valid_singbox_trojan_users(value.get("users"))
        || !valid_singbox_inbound_tls_container(value.get("tls"), version)
        || !valid_singbox_inbound_multiplex(value.get("multiplex"))
        || !valid_singbox_v2ray_transport(value.get("transport"))
        || !valid_singbox_trojan_fallback_for_alpn(value.get("fallback_for_alpn"))
        || !value.get("fallback").is_none_or(|fallback| {
            fallback.is_null() || valid_singbox_server_options(fallback, false)
        })
    {
        return false;
    }
    let fallback_for_alpn_count = value
        .get("fallback_for_alpn")
        .and_then(Value::as_object)
        .map_or(0, |fallbacks| fallbacks.len());
    let tls_enabled = singbox_inbound_tls_options(value.get("tls"))
        .and_then(|tls| tls.get("enabled"))
        .and_then(Value::as_bool)
        == Some(true);
    fallback_for_alpn_count == 0 || tls_enabled
}

fn valid_singbox_network_bytes_compat(value: Option<&Value>) -> bool {
    let Some(value) = value else {
        return true;
    };
    if value.is_null() {
        return true;
    }
    match value {
        Value::Number(number) => number.as_i64().is_some_and(|number| number >= 0),
        Value::String(value) => {
            let Some(unit_start) = value.bytes().position(|byte| !byte.is_ascii_digit()) else {
                return false;
            };
            if unit_start == 0 {
                return false;
            }
            let Ok(amount) = value[..unit_start].parse::<u64>() else {
                return false;
            };
            let raw_unit = value[unit_start..].trim();
            let network_multiplier = match raw_unit {
                "Bps" => Some(1_u64),
                "Kbps" => Some(1_000 / 8),
                "KBps" => Some(1_000),
                "Mbps" => Some(1_000_000 / 8),
                "MBps" => Some(1_000_000),
                "Gbps" => Some(1_000_000_000 / 8),
                "GBps" => Some(1_000_000_000),
                "Tbps" => Some(1_000_000_000_000 / 8),
                "TBps" => Some(1_000_000_000_000),
                "Pbps" => Some(1_000_000_000_000_000 / 8),
                "PBps" => Some(1_000_000_000_000_000),
                "Ebps" => Some(1_000_000_000_000_000_000 / 8),
                "EBps" => Some(1_000_000_000_000_000_000),
                _ => None,
            };
            let generic_multiplier = match raw_unit.to_ascii_lowercase().as_str() {
                "b" => Some(1_u64),
                "k" | "kb" => Some(1_000),
                "ki" | "kib" => Some(1_u64 << 10),
                "m" | "mb" => Some(1_000_000),
                "mi" | "mib" => Some(1_u64 << 20),
                "g" | "gb" => Some(1_000_000_000),
                "gi" | "gib" => Some(1_u64 << 30),
                "t" | "tb" => Some(1_000_000_000_000),
                "ti" | "tib" => Some(1_u64 << 40),
                "p" | "pb" => Some(1_000_000_000_000_000),
                "pi" | "pib" => Some(1_u64 << 50),
                "e" | "eb" => Some(1_000_000_000_000_000_000),
                "ei" | "eib" => Some(1_u64 << 60),
                _ => None,
            };
            network_multiplier
                .or(generic_multiplier)
                .is_some_and(|multiplier| amount.checked_mul(multiplier).is_some())
        }
        _ => false,
    }
}

fn valid_singbox_hysteria_users(value: Option<&Value>) -> bool {
    let Some(value) = value else {
        return true;
    };
    if value.is_null() {
        return true;
    }
    let Some(users) = value.as_array() else {
        return false;
    };
    let mut passwords = std::collections::HashSet::new();
    users.iter().all(|user| {
        if !has_only_keys(user, &["name", "auth", "auth_str"])
            || !optional_string(user.get("name"))
            || !optional_string(user.get("auth_str"))
        {
            return false;
        }
        let auth = match user.get("auth") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::String(auth)) => {
                let normalized = auth
                    .chars()
                    .filter(|character| !matches!(*character, '\r' | '\n'))
                    .collect::<String>();
                let Ok(auth) = STANDARD.decode(normalized) else {
                    return false;
                };
                auth
            }
            _ => return false,
        };
        let auth_string = user.get("auth_str").and_then(Value::as_str).unwrap_or("");
        let password = if auth_string.is_empty() {
            auth
        } else {
            auth_string.as_bytes().to_vec()
        };
        passwords.insert(password)
    })
}

fn valid_singbox_hysteria_inbound(value: &Value, version: SingBoxVersion) -> bool {
    let protocol_keys = [
        "up",
        "up_mbps",
        "down",
        "down_mbps",
        "obfs",
        "users",
        "recv_window_conn",
        "recv_window_client",
        "max_conn_client",
        "disable_mtu_discovery",
        "tls",
        "idle_timeout",
        "keep_alive_period",
        "stream_receive_window",
        "connection_receive_window",
        "max_concurrent_streams",
        "initial_packet_size",
        "disable_path_mtu_discovery",
    ];
    valid_singbox_inbound_keys(value, &protocol_keys)
        && valid_singbox_network_bytes_compat(value.get("up"))
        && valid_singbox_network_bytes_compat(value.get("down"))
        && ["up_mbps", "down_mbps"].iter().all(|key| {
            value
                .get(*key)
                .is_none_or(|number| number.is_null() || number.as_i64().is_some_and(|n| n >= 0))
        })
        && optional_string(value.get("obfs"))
        && valid_singbox_hysteria_users(value.get("users"))
        && ["recv_window_conn", "recv_window_client"]
            .iter()
            .all(|key| {
                value
                    .get(*key)
                    .is_none_or(|number| number.is_null() || number.as_u64().is_some())
            })
        && value
            .get("max_conn_client")
            .is_none_or(|number| number.is_null() || number.as_i64().is_some())
        && optional_bool(value.get("disable_mtu_discovery"))
        && valid_singbox_inbound_tls_container(value.get("tls"), version)
        && singbox_inbound_tls_options(value.get("tls"))
            .and_then(|tls| tls.get("enabled"))
            .and_then(Value::as_bool)
            == Some(true)
        && valid_singbox_http2_inbound_fields(value, true)
}

fn valid_singbox_hysteria2_users(value: Option<&Value>) -> bool {
    let Some(value) = value else {
        return true;
    };
    if value.is_null() {
        return true;
    }
    let Some(users) = value.as_array() else {
        return false;
    };
    let mut passwords = std::collections::HashSet::new();
    users.iter().all(|user| {
        if !has_only_keys(user, &["name", "password"])
            || !optional_string(user.get("name"))
            || !optional_string(user.get("password"))
        {
            return false;
        }
        let password = user.get("password").and_then(Value::as_str).unwrap_or("");
        passwords.insert(password.to_owned())
    })
}

fn valid_singbox_hysteria2_obfs(value: Option<&Value>) -> bool {
    let Some(value) = value else {
        return true;
    };
    if value.is_null() {
        return true;
    }
    let Some(kind) = value.get("type").and_then(Value::as_str) else {
        return false;
    };
    let allowed = match kind {
        "salamander" => &["type", "password"][..],
        "gecko" => &["type", "password", "min_packet_size", "max_packet_size"][..],
        _ => return false,
    };
    has_only_keys(value, allowed)
        && value
            .get("password")
            .and_then(Value::as_str)
            .is_some_and(|password| !password.is_empty())
        && ["min_packet_size", "max_packet_size"].iter().all(|key| {
            value
                .get(*key)
                .is_none_or(|number| number.is_null() || number.as_i64().is_some())
        })
}

fn valid_singbox_url_percent_escapes(value: &str) -> bool {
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
            if bytes[index].is_ascii_control() {
                return false;
            }
            index += 1;
        }
    }
    true
}

fn valid_singbox_hysteria2_masquerade_url(value: &str, file_allowed: bool) -> bool {
    if file_allowed && value.starts_with("file:") {
        return valid_singbox_url_percent_escapes(value);
    }
    url::Url::parse(value).is_ok_and(|url| {
        matches!(url.scheme(), "http" | "https")
            && url.host_str().is_some_and(|host| !host.is_empty())
    })
}

fn valid_singbox_hysteria2_masquerade(value: Option<&Value>) -> bool {
    let Some(value) = value else {
        return true;
    };
    if value.is_null() {
        return true;
    }
    if let Some(url) = value.as_str() {
        return valid_singbox_hysteria2_masquerade_url(url, true);
    }
    let Some(kind) = value.get("type").and_then(Value::as_str) else {
        return false;
    };
    match kind {
        "file" => {
            has_only_keys(value, &["type", "directory"])
                && value.get("directory").is_some_and(Value::is_string)
        }
        "proxy" => {
            has_only_keys(value, &["type", "url", "rewrite_host"])
                && value
                    .get("url")
                    .and_then(Value::as_str)
                    .is_some_and(|url| valid_singbox_hysteria2_masquerade_url(url, false))
                && optional_bool(value.get("rewrite_host"))
        }
        "string" => {
            has_only_keys(value, &["type", "status_code", "headers", "content"])
                && value.get("content").is_some_and(Value::is_string)
                && value.get("status_code").is_none_or(|status| {
                    status.is_null()
                        || status
                            .as_i64()
                            .is_some_and(|status| status == 0 || (100..=999).contains(&status))
                })
                && valid_singbox_headers(value.get("headers"))
        }
        _ => false,
    }
}

fn valid_singbox_stun_server(value: &str) -> bool {
    if value.is_empty() || value.chars().any(char::is_whitespace) {
        return false;
    }
    // sing-quic defaults an omitted STUN port to 3478. Match its
    // net.SplitHostPort fallback: bare IPs (including unbracketed IPv6) and
    // bare hostnames are valid; explicit ports must fit in uint16.
    if value.parse::<std::net::IpAddr>().is_ok() || value.parse::<std::net::SocketAddr>().is_ok() {
        return true;
    }
    let Some((host, port)) = value.rsplit_once(':') else {
        return valid_singbox_server(value);
    };
    port.parse::<u16>().is_ok()
        && !host.is_empty()
        && !host.contains(':')
        && valid_singbox_server(host)
}

fn valid_singbox_hysteria2_realm(
    value: Option<&Value>,
    inbound: &Value,
    version: SingBoxVersion,
) -> bool {
    let Some(value) = value else {
        return true;
    };
    if value.is_null() {
        return true;
    }
    if !has_only_keys(
        value,
        &[
            "server_url",
            "token",
            "realm_id",
            "stun_servers",
            "ip_version",
            "port_mapping",
            "http_client",
            "stun_domain_resolver",
        ],
    ) {
        return false;
    }
    let Some(server_url) = value.get("server_url").and_then(Value::as_str) else {
        return false;
    };
    let Some(realm_id) = value.get("realm_id").and_then(Value::as_str) else {
        return false;
    };
    if server_url.is_empty()
        || !url::Url::parse(server_url).is_ok_and(|url| {
            matches!(url.scheme(), "http" | "https")
                && url.host_str().is_some_and(|host| !host.is_empty())
        })
        || realm_id.is_empty()
        || !optional_string(value.get("token"))
    {
        return false;
    }
    let stun_servers = match value.get("stun_servers") {
        Some(Value::String(server)) => Some(vec![server.as_str()]),
        Some(Value::Array(servers)) => servers
            .iter()
            .map(Value::as_str)
            .collect::<Option<Vec<_>>>(),
        _ => None,
    };
    let Some(stun_servers) = stun_servers else {
        return false;
    };
    if stun_servers.is_empty()
        || !stun_servers
            .iter()
            .all(|server| valid_singbox_stun_server(server))
    {
        return false;
    }
    let ip_version = match value.get("ip_version") {
        None | Some(Value::Null) => 0,
        Some(version) => {
            let Some(version) = version.as_i64() else {
                return false;
            };
            version
        }
    };
    if !matches!(ip_version, 0 | 4 | 6) {
        return false;
    }
    let port_mapping = value.get("port_mapping");
    let port_mapping_enabled = match port_mapping {
        None | Some(Value::Null) => false,
        Some(port_mapping) => {
            if !has_only_keys(port_mapping, &["enabled", "timeout", "lifetime"])
                || !optional_bool(port_mapping.get("enabled"))
                || !valid_go_duration(port_mapping.get("timeout"))
                || !valid_go_duration(port_mapping.get("lifetime"))
            {
                return false;
            }
            port_mapping
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        }
    };
    if (ip_version == 6 && port_mapping_enabled)
        || !valid_singbox_http_client_options(value.get("http_client"), version)
        || !valid_singbox_domain_resolver(value.get("stun_domain_resolver"))
    {
        return false;
    }
    if ip_version != 0
        && let Some(listen) = inbound.get("listen").and_then(Value::as_str)
        && let Ok(address) = listen.parse::<std::net::IpAddr>()
    {
        let address = match address {
            std::net::IpAddr::V6(address) => address
                .to_ipv4_mapped()
                .map(std::net::IpAddr::V4)
                .unwrap_or(std::net::IpAddr::V6(address)),
            address => address,
        };
        match (ip_version, address) {
            (6, std::net::IpAddr::V4(_)) => return false,
            (4, std::net::IpAddr::V6(address)) if !address.is_unspecified() => return false,
            _ => {}
        }
    }
    true
}

fn valid_singbox_hysteria2_inbound(value: &Value, version: SingBoxVersion) -> bool {
    let protocol_keys = [
        "up_mbps",
        "down_mbps",
        "obfs",
        "users",
        "ignore_client_bandwidth",
        "tls",
        "idle_timeout",
        "keep_alive_period",
        "stream_receive_window",
        "connection_receive_window",
        "max_concurrent_streams",
        "initial_packet_size",
        "disable_path_mtu_discovery",
        "masquerade",
        "bbr_profile",
        "brutal_debug",
        "realm",
    ];
    valid_singbox_inbound_keys(value, &protocol_keys)
        && ["up_mbps", "down_mbps"].iter().all(|key| {
            value
                .get(*key)
                .is_none_or(|number| number.is_null() || number.as_i64().is_some_and(|n| n >= 0))
        })
        && valid_singbox_hysteria2_obfs(value.get("obfs"))
        && valid_singbox_hysteria2_users(value.get("users"))
        && optional_bool(value.get("ignore_client_bandwidth"))
        && valid_singbox_inbound_tls_container(value.get("tls"), version)
        && singbox_inbound_tls_options(value.get("tls"))
            .and_then(|tls| tls.get("enabled"))
            .and_then(Value::as_bool)
            == Some(true)
        && valid_singbox_http2_inbound_fields(value, true)
        && valid_singbox_hysteria2_masquerade(value.get("masquerade"))
        && valid_singbox_tls_enum(
            value.get("bbr_profile"),
            &["", "standard", "conservative", "aggressive"],
        )
        && optional_bool(value.get("brutal_debug"))
        && valid_singbox_hysteria2_realm(value.get("realm"), value, version)
}

fn valid_singbox_tuic_users(value: Option<&Value>) -> bool {
    let Some(value) = value else {
        return true;
    };
    if value.is_null() {
        return true;
    }
    let Some(users) = value.as_array() else {
        return false;
    };
    let mut user_ids = std::collections::HashSet::new();
    users.iter().all(|user| {
        if !has_only_keys(user, &["name", "uuid", "password"])
            || !optional_string(user.get("name"))
            || !optional_string(user.get("password"))
        {
            return false;
        }
        let Some(uuid) = user
            .get("uuid")
            .and_then(Value::as_str)
            .and_then(singbox_uuid_bytes)
        else {
            return false;
        };
        user_ids.insert(uuid)
    })
}

fn valid_singbox_tuic_inbound(value: &Value, version: SingBoxVersion) -> bool {
    let protocol_keys = [
        "users",
        "congestion_control",
        "auth_timeout",
        "zero_rtt_handshake",
        "heartbeat",
        "tls",
        "idle_timeout",
        "keep_alive_period",
        "stream_receive_window",
        "connection_receive_window",
        "max_concurrent_streams",
        "initial_packet_size",
        "disable_path_mtu_discovery",
    ];
    valid_singbox_inbound_keys(value, &protocol_keys)
        && valid_singbox_tuic_users(value.get("users"))
        && valid_singbox_tls_enum(
            value.get("congestion_control"),
            &["", "cubic", "new_reno", "bbr"],
        )
        && valid_nonnegative_go_duration(value.get("auth_timeout"))
        && optional_bool(value.get("zero_rtt_handshake"))
        && valid_nonnegative_go_duration(value.get("heartbeat"))
        && valid_singbox_inbound_tls_container(value.get("tls"), version)
        && singbox_inbound_tls_options(value.get("tls"))
            .and_then(|tls| tls.get("enabled"))
            .and_then(Value::as_bool)
            == Some(true)
        && valid_singbox_http2_inbound_fields(value, true)
}

fn valid_singbox_vless_users(value: Option<&Value>) -> bool {
    let Some(users) = value.and_then(Value::as_array) else {
        return false;
    };
    if users.is_empty() {
        return false;
    }
    let mut parsed_user_ids = std::collections::HashSet::new();
    let mut fallback_user_ids = std::collections::HashSet::new();
    users.iter().all(|user| {
        if !has_only_keys(user, &["name", "uuid", "flow"])
            || !optional_string(user.get("name"))
            || !optional_string(user.get("flow"))
            || !user
                .get("flow")
                .and_then(Value::as_str)
                .is_none_or(|flow| matches!(flow, "" | "xtls-rprx-vision"))
        {
            return false;
        }
        let Some(uuid) = user.get("uuid").and_then(Value::as_str) else {
            return false;
        };
        if let Some(uuid) = singbox_uuid_bytes(uuid) {
            parsed_user_ids.insert(uuid)
        } else {
            fallback_user_ids.insert(uuid.to_owned())
        }
    })
}

fn valid_singbox_vless_inbound(value: &Value, version: SingBoxVersion) -> bool {
    if !valid_singbox_inbound_keys(value, &["users", "tls", "multiplex", "transport"])
        || !valid_singbox_vless_users(value.get("users"))
        || !valid_singbox_inbound_tls_container(value.get("tls"), version)
        || !valid_singbox_inbound_multiplex(value.get("multiplex"))
        || !valid_singbox_v2ray_transport(value.get("transport"))
    {
        return false;
    }
    let has_vision_flow = value
        .get("users")
        .and_then(Value::as_array)
        .is_some_and(|users| {
            users
                .iter()
                .any(|user| user.get("flow").and_then(Value::as_str) == Some("xtls-rprx-vision"))
        });
    let tls_enabled = singbox_inbound_tls_options(value.get("tls"))
        .and_then(|tls| tls.get("enabled"))
        .and_then(Value::as_bool)
        == Some(true);
    !has_vision_flow || (tls_enabled && value.get("transport").is_none_or(Value::is_null))
}

fn valid_singbox_required_auth_users(value: Option<&Value>) -> bool {
    let Some(users) = value.and_then(Value::as_array) else {
        return false;
    };
    !users.is_empty()
        && users.iter().all(|user| {
            has_only_keys(user, &["username", "password"])
                && user.get("username").is_some_and(Value::is_string)
                && user.get("password").is_some_and(Value::is_string)
        })
}

fn valid_singbox_naive_inbound(value: &Value, version: SingBoxVersion) -> bool {
    if !valid_singbox_inbound_keys(
        value,
        &["users", "network", "quic_congestion_control", "tls"],
    ) || !valid_singbox_required_auth_users(value.get("users"))
        || !valid_singbox_network_list(value.get("network"))
        || !valid_singbox_tls_enum(
            value.get("quic_congestion_control"),
            &["", "bbr", "cubic", "reno"],
        )
        || !valid_singbox_inbound_tls_container(value.get("tls"), version)
    {
        return false;
    }
    let uses_udp = match value.get("network") {
        None | Some(Value::Null) => true,
        Some(Value::String(network)) => network.is_empty() || network == "udp",
        Some(Value::Array(networks)) => {
            networks.is_empty()
                || networks
                    .iter()
                    .any(|network| network.as_str() == Some("udp"))
        }
        _ => false,
    };
    !uses_udp
        || singbox_inbound_tls_options(value.get("tls"))
            .and_then(|tls| tls.get("enabled"))
            .and_then(Value::as_bool)
            == Some(true)
}

fn valid_singbox_anytls_users(value: Option<&Value>) -> bool {
    let Some(users) = value.and_then(Value::as_array) else {
        return false;
    };
    if users.is_empty() {
        return false;
    }
    let mut passwords = std::collections::HashSet::new();
    users.iter().all(|user| {
        if !has_only_keys(user, &["name", "password"])
            || !optional_string(user.get("name"))
            || !optional_string(user.get("password"))
        {
            return false;
        }
        let password = user.get("password").and_then(Value::as_str).unwrap_or("");
        passwords.insert(password.to_owned())
    })
}

fn valid_singbox_anytls_padding_scheme(value: Option<&Value>, version: SingBoxVersion) -> bool {
    let Some(value) = value else {
        return true;
    };
    if value.is_null() {
        return true;
    }
    let raw = match value {
        Value::String(value) => value.clone(),
        Value::Array(values) if values.iter().all(Value::is_string) => values
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("\n"),
        _ => return false,
    };
    if raw.is_empty() {
        return match (version, value) {
            (SingBoxVersion::V1_14_10, Value::String(_)) => false,
            (SingBoxVersion::V1_14_10, Value::Array(values)) => values.is_empty(),
            _ => true,
        };
    }
    let mut stop = None;
    for line in raw.split('\n') {
        if let Some((key, value)) = line.split_once('=')
            && key == "stop"
        {
            stop = Some(value);
        }
    }
    stop.is_some_and(|value| value.parse::<i64>().is_ok())
}

fn valid_singbox_anytls_inbound(value: &Value, version: SingBoxVersion) -> bool {
    valid_singbox_inbound_keys(value, &["users", "padding_scheme", "tls"])
        && valid_singbox_anytls_users(value.get("users"))
        && valid_singbox_anytls_padding_scheme(value.get("padding_scheme"), version)
        && valid_singbox_inbound_tls_container(value.get("tls"), version)
}

fn valid_singbox_shadowtls_users(value: Option<&Value>) -> bool {
    let Some(users) = value.and_then(Value::as_array) else {
        return false;
    };
    !users.is_empty()
        && users.iter().all(|user| {
            has_only_keys(user, &["name", "password"])
                && optional_string(user.get("name"))
                && optional_string(user.get("password"))
        })
}

fn valid_singbox_shadowtls_handshake(
    value: &Value,
    version: SingBoxVersion,
    server_required: bool,
) -> bool {
    let allowed = [
        "server",
        "server_port",
        "detour",
        "bind_interface",
        "inet4_bind_address",
        "inet6_bind_address",
        "routing_mark",
        "reuse_addr",
        "bind_address_no_port",
        "protect_path",
        "netns",
        "connect_timeout",
        "tcp_fast_open",
        "tcp_multi_path",
        "udp_fragment",
        "disable_tcp_keep_alive",
        "tcp_keep_alive",
        "tcp_keep_alive_interval",
        "domain_resolver",
        "network_strategy",
        "network_type",
        "fallback_network_type",
        "fallback_delay",
        "domain_strategy",
    ];
    if !has_only_keys(value, &allowed)
        || !valid_singbox_dial_fields_for_version(value, version)
        || !valid_singbox_versioned_bind_addresses(value, version)
        || value
            .get("server")
            .is_some_and(|server| !server.is_string())
        || value.get("server_port").is_some_and(|port| {
            !port.is_null() && port.as_u64().is_none_or(|port| port > u16::MAX as u64)
        })
    {
        return false;
    }
    let server = value.get("server").and_then(Value::as_str).unwrap_or("");
    let port = value
        .get("server_port")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if server_required {
        valid_singbox_server(server) && port > 0
    } else if server.is_empty() {
        true
    } else {
        valid_singbox_server(server) && port > 0
    }
}

fn valid_singbox_shadowtls_handshake_map(value: Option<&Value>, version: SingBoxVersion) -> bool {
    value.is_none_or(|value| {
        value.is_null()
            || value.as_object().is_some_and(|handshakes| {
                handshakes.iter().all(|(server_name, handshake)| {
                    valid_singbox_server(server_name)
                        && valid_singbox_shadowtls_handshake(handshake, version, true)
                })
            })
    })
}

fn valid_singbox_shadowtls_inbound(value: &Value, version: SingBoxVersion) -> bool {
    if !valid_singbox_inbound_keys(
        value,
        &[
            "version",
            "password",
            "users",
            "handshake",
            "handshake_for_server_name",
            "strict_mode",
            "wildcard_sni",
        ],
    ) {
        return false;
    }
    let protocol_version = match value.get("version") {
        None => 1,
        Some(version) => {
            let Some(version) = version.as_i64() else {
                return false;
            };
            version
        }
    };
    if !matches!(protocol_version, 1..=3)
        || !value
            .get("strict_mode")
            .is_none_or(|strict_mode| optional_bool(Some(strict_mode)))
        || !valid_singbox_tls_enum(value.get("wildcard_sni"), &["", "off", "authed", "all"])
    {
        return false;
    }
    let wildcard_sni = value
        .get("wildcard_sni")
        .and_then(Value::as_str)
        .unwrap_or("");
    let handshake = value.get("handshake");
    if !handshake.is_some_and(|handshake| {
        !handshake.is_null()
            && valid_singbox_shadowtls_handshake(handshake, version, wildcard_sni != "all")
    }) {
        return false;
    }
    let handshake_map_valid =
        valid_singbox_shadowtls_handshake_map(value.get("handshake_for_server_name"), version);
    if !handshake_map_valid {
        return false;
    }
    match protocol_version {
        1 => [
            "password",
            "users",
            "handshake_for_server_name",
            "strict_mode",
            "wildcard_sni",
        ]
        .iter()
        .all(|key| value.get(*key).is_none_or(Value::is_null)),
        2 => {
            optional_string(value.get("password"))
                && value.get("users").is_none_or(Value::is_null)
                && value.get("strict_mode").is_none_or(Value::is_null)
                && value.get("wildcard_sni").is_none_or(Value::is_null)
        }
        3 => {
            value.get("password").is_none_or(Value::is_null)
                && valid_singbox_shadowtls_users(value.get("users"))
        }
        _ => false,
    }
}

fn valid_singbox_snell_inbound(value: &Value) -> bool {
    if !valid_singbox_inbound_keys(value, &["version", "psk", "users", "obfs_mode", "mode"])
        || !value
            .get("version")
            .and_then(Value::as_i64)
            .is_some_and(|version| matches!(version, 5 | 6))
    {
        return false;
    }
    let version = value.get("version").and_then(Value::as_i64).unwrap_or(0);
    let Some(psk) = value.get("psk").and_then(Value::as_str) else {
        return false;
    };
    let psk_length = psk.len();
    if (version == 5 && psk_length == 0) || (version == 6 && !(12..=255).contains(&psk_length)) {
        return false;
    }
    let users_valid = value.get("users").is_none_or(|users| {
        users.is_null()
            || users.as_array().is_some_and(|users| {
                let mut user_keys = std::collections::HashSet::new();
                users.iter().all(|user| {
                    if !has_only_keys(user, &["name", "userkey"])
                        || !optional_string(user.get("name"))
                    {
                        return false;
                    }
                    let Some(userkey) = user.get("userkey").and_then(Value::as_str) else {
                        return false;
                    };
                    !userkey.is_empty()
                        && userkey.len() <= 255
                        && user_keys.insert(userkey.to_owned())
                })
            })
    });
    if !users_valid {
        return false;
    }
    let obfs_mode = value.get("obfs_mode").and_then(Value::as_str).unwrap_or("");
    let v6_mode = value.get("mode").and_then(Value::as_str).unwrap_or("");
    let obfs_valid = value.get("obfs_mode").is_none_or(|mode| {
        optional_string(Some(mode)) && matches!(obfs_mode, "" | "none" | "http" | "tls")
    });
    let v6_valid = value.get("mode").is_none_or(|mode| {
        optional_string(Some(mode)) && matches!(v6_mode, "" | "default" | "unshaped" | "unsafe-raw")
    });
    users_valid
        && obfs_valid
        && v6_valid
        && match version {
            // Snell's versioned option decoder flattens these fields and
            // rejects every key belonging to the other version.
            5 => value.get("mode").is_none(),
            6 => value.get("obfs_mode").is_none(),
            _ => false,
        }
}

#[cfg(test)]
pub(super) fn parse_singbox(v: &Value) -> Option<ProxyNode> {
    parse_singbox_with_version(v, SingBoxVersion::V1_14_10)
}

const SINGBOX_OUTBOUND_DIALER_FIELDS: &[&str] = &[
    "detour",
    "bind_interface",
    "inet4_bind_address",
    "inet6_bind_address",
    "bind_address_no_port",
    "protect_path",
    "routing_mark",
    "reuse_addr",
    "netns",
    "connect_timeout",
    "tcp_fast_open",
    "tcp_multi_path",
    "disable_tcp_keep_alive",
    "tcp_keep_alive",
    "tcp_keep_alive_interval",
    "udp_fragment",
    "domain_resolver",
    "network_strategy",
    "network_type",
    "fallback_network_type",
    "fallback_delay",
    "domain_strategy",
];

fn has_only_singbox_outbound_fields(value: &Value, fields: &[&str]) -> bool {
    let mut allowed = fields.to_vec();
    allowed.extend_from_slice(SINGBOX_OUTBOUND_DIALER_FIELDS);
    has_only_keys(value, &allowed)
}

fn valid_singbox_optional_string_list_is_empty(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        value.is_null()
            || match value {
                Value::String(value) => value.is_empty(),
                Value::Array(values) => values.is_empty(),
                _ => false,
            }
    })
}

fn singbox_string_list_is_present(value: Option<&Value>) -> bool {
    match value {
        Some(Value::String(_)) => true,
        Some(Value::Array(values)) => !values.is_empty(),
        _ => false,
    }
}

fn valid_singbox_naive_headers(value: Option<&Value>) -> bool {
    value.is_none_or(|headers| {
        headers.is_null()
            || headers.as_object().is_some_and(|headers| {
                headers.values().all(|values| match values {
                    Value::String(_) => true,
                    Value::Array(values) => {
                        values.len() <= 1 && values.iter().all(Value::is_string)
                    }
                    _ => false,
                })
            })
    })
}

fn singbox_http_header_has_host(value: Option<&Value>) -> bool {
    value
        .and_then(Value::as_object)
        .and_then(|headers| {
            headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("host"))
                .map(|(_, values)| values)
        })
        .and_then(|values| match values {
            Value::String(value) => Some(value.as_str()),
            Value::Array(values) => values.first().and_then(Value::as_str),
            _ => None,
        })
        .is_some_and(|host| !host.is_empty())
}

fn valid_singbox_naive_tls(value: Option<&Value>, version: SingBoxVersion) -> bool {
    let Some(tls) = value.filter(|tls| !tls.is_null()) else {
        return false;
    };
    let no_enabled_unsupported_options = [
        "disable_sni",
        "insecure",
        "fragment",
        "record_fragment",
        "kernel_tx",
        "kernel_rx",
    ]
    .iter()
    .all(|key| tls.get(*key).and_then(Value::as_bool) != Some(true));
    let no_string_unsupported_options = [
        "engine",
        "min_version",
        "max_version",
        "client_certificate_path",
        "client_key_path",
        "spoof",
        "spoof_method",
    ]
    .iter()
    .all(|key| {
        tls.get(*key)
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
    });
    let no_list_unsupported_options = [
        "alpn",
        "cipher_suites",
        "curve_preferences",
        "client_certificate",
        "client_key",
        "certificate_public_key_sha256",
        "certificate_sha256",
    ]
    .iter()
    .all(|key| valid_singbox_optional_string_list_is_empty(tls.get(*key)));
    let utls_disabled = tls
        .get("utls")
        .and_then(|utls| utls.get("enabled"))
        .and_then(Value::as_bool)
        != Some(true);
    let reality_disabled = tls
        .get("reality")
        .and_then(|reality| reality.get("enabled"))
        .and_then(Value::as_bool)
        != Some(true);
    let ech = tls.get("ech");
    let ech_legacy_flags_disabled = [
        "pq_signature_schemes_enabled",
        "dynamic_record_sizing_disabled",
    ]
    .iter()
    .all(|key| ech.and_then(|ech| ech.get(*key)).and_then(Value::as_bool) != Some(true));
    let ech_config_not_duplicated = !(ech.is_some_and(|ech| {
        singbox_string_list_is_present(ech.get("config"))
            && ech
                .get("config_path")
                .and_then(Value::as_str)
                .is_some_and(|path| !path.is_empty())
    }));
    let certificate_not_duplicated = !(singbox_string_list_is_present(tls.get("certificate"))
        && tls
            .get("certificate_path")
            .and_then(Value::as_str)
            .is_some_and(|path| !path.is_empty()));
    tls.get("enabled").and_then(Value::as_bool) == Some(true)
        && valid_singbox_outbound_tls(Some(tls), version)
        && no_enabled_unsupported_options
        && no_string_unsupported_options
        && no_list_unsupported_options
        && valid_singbox_badoption_duration_value_is_zero(tls.get("handshake_timeout"))
        && valid_singbox_badoption_duration_value_is_zero(tls.get("fragment_fallback_delay"))
        && utls_disabled
        && reality_disabled
        && ech_legacy_flags_disabled
        && ech_config_not_duplicated
        && certificate_not_duplicated
}

fn valid_singbox_snell_outbound(value: &Value) -> bool {
    let Some(version) = value.get("version").and_then(Value::as_i64) else {
        return false;
    };
    let user_key_valid = value.get("userkey").is_none_or(|user_key| {
        user_key.is_null()
            || user_key
                .as_str()
                .is_some_and(|user_key| user_key.len() <= 255)
    });
    has_only_singbox_outbound_fields(
        value,
        &[
            "type",
            "tag",
            "server",
            "server_port",
            "version",
            "psk",
            "userkey",
            "reuse",
            "network",
            "obfs_mode",
            "obfs_host",
            "mode",
        ],
    ) && valid_singbox_outbound_server(value)
        && matches!(version, 4 | 6)
        && value
            .get("psk")
            .and_then(Value::as_str)
            .is_some_and(|psk| !psk.is_empty() && (version != 6 || psk.len() >= 12))
        && optional_string(value.get("userkey"))
        && user_key_valid
        && optional_bool(value.get("reuse"))
        && valid_singbox_network_list(value.get("network"))
        && if version == 4 {
            value.get("mode").is_none()
                && valid_singbox_tls_enum(value.get("obfs_mode"), &["", "none", "http", "tls"])
                && optional_string(value.get("obfs_host"))
        } else {
            value.get("obfs_mode").is_none()
                && value.get("obfs_host").is_none()
                && valid_singbox_tls_enum(
                    value.get("mode"),
                    &["", "default", "unshaped", "unsafe-raw"],
                )
        }
}

fn valid_singbox_ssh_outbound(value: &Value) -> bool {
    has_only_singbox_outbound_fields(
        value,
        &[
            "type",
            "tag",
            "server",
            "server_port",
            "user",
            "password",
            "private_key",
            "private_key_path",
            "private_key_passphrase",
            "host_key",
            "host_key_algorithms",
            "client_version",
            "cipher",
            "mac",
            "kex_algorithm",
        ],
    ) && value
        .get("server")
        .and_then(Value::as_str)
        .is_some_and(valid_singbox_server)
        && value.get("server_port").is_none_or(|port| {
            port.is_null() || port.as_u64().is_some_and(|port| port <= u16::MAX as u64)
        })
        && [
            "user",
            "password",
            "private_key_path",
            "private_key_passphrase",
            "client_version",
        ]
        .iter()
        .all(|key| optional_string(value.get(*key)))
        && [
            "private_key",
            "host_key",
            "host_key_algorithms",
            "cipher",
            "mac",
            "kex_algorithm",
        ]
        .iter()
        .all(|key| optional_string_or_array(value.get(*key)))
        && !(value.get("private_key").is_some_and(Value::is_string)
            && value
                .get("private_key_path")
                .and_then(Value::as_str)
                .is_some_and(|path| !path.is_empty()))
        && (value
            .get("private_key_passphrase")
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
            || singbox_string_list_is_present(value.get("private_key"))
            || value
                .get("private_key_path")
                .and_then(Value::as_str)
                .is_some_and(|path| !path.is_empty()))
}

fn valid_singbox_socks_outbound(value: &Value) -> bool {
    has_only_singbox_outbound_fields(
        value,
        &[
            "type",
            "tag",
            "server",
            "server_port",
            "version",
            "username",
            "password",
            "network",
            "udp_over_tcp",
        ],
    ) && valid_singbox_outbound_server(value)
        && valid_singbox_tls_enum(value.get("version"), &["", "4", "4a", "5"])
        && optional_string(value.get("username"))
        && optional_string(value.get("password"))
        && valid_singbox_network_list(value.get("network"))
        && valid_singbox_udp_over_tcp(value.get("udp_over_tcp"))
}

fn valid_singbox_http_outbound(value: &Value, version: SingBoxVersion) -> bool {
    let beta = version == SingBoxVersion::V1_15_0Beta4;
    let http_version = if beta {
        value.get("version").and_then(Value::as_i64).unwrap_or(0)
    } else {
        0
    };
    let mut fields = vec![
        "type",
        "tag",
        "server",
        "server_port",
        "username",
        "password",
        "tls",
        "path",
        "headers",
    ];
    if beta {
        fields.extend_from_slice(&[
            "version",
            "disable_version_fallback",
            "connection_rotation_interval",
        ]);
        match http_version {
            0 | 2 => fields.extend_from_slice(&[
                "idle_timeout",
                "keep_alive_period",
                "stream_receive_window",
                "connection_receive_window",
                "max_concurrent_streams",
            ]),
            3 => fields.extend_from_slice(&[
                "idle_timeout",
                "keep_alive_period",
                "stream_receive_window",
                "connection_receive_window",
                "max_concurrent_streams",
                "initial_packet_size",
                "disable_path_mtu_discovery",
            ]),
            _ => {}
        }
    }
    let version_valid = !beta
        || value.get("version").is_none_or(|version| {
            version.is_null()
                || version
                    .as_i64()
                    .is_some_and(|version| (0..=3).contains(&version))
        });
    let path_set = value
        .get("path")
        .and_then(Value::as_str)
        .is_some_and(|path| !path.is_empty());
    let host_set = singbox_http_header_has_host(value.get("headers"));
    let disable_fallback = value
        .get("disable_version_fallback")
        .and_then(Value::as_bool)
        == Some(true);
    let tls_enabled = value
        .get("tls")
        .and_then(|tls| tls.get("enabled"))
        .and_then(Value::as_bool)
        == Some(true);
    let resolved_version = if http_version == 0 {
        if path_set || host_set { 1 } else { 2 }
    } else {
        http_version
    };
    let version_options_valid = if !beta {
        true
    } else {
        valid_go_duration(value.get("connection_rotation_interval"))
            && (http_version != 1
                || valid_singbox_badoption_duration_value_is_zero(
                    value.get("connection_rotation_interval"),
                ))
            && match http_version {
                0 | 2 => valid_singbox_http2_inbound_fields(value, false),
                3 => valid_singbox_http2_inbound_fields(value, true),
                1 => true,
                _ => false,
            }
    };
    has_only_singbox_outbound_fields(value, &fields)
        && valid_singbox_outbound_server(value)
        && optional_string(value.get("username"))
        && optional_string(value.get("password"))
        && optional_string(value.get("path"))
        && valid_singbox_http_header(value.get("headers"))
        && valid_singbox_outbound_tls(value.get("tls"), version)
        && version_valid
        && (!beta || optional_bool(value.get("disable_version_fallback")))
        && version_options_valid
        && !(resolved_version >= 2 && (path_set || host_set))
        && !(resolved_version == 3 && !tls_enabled)
        && !(resolved_version == 2 && !tls_enabled && disable_fallback)
}

fn valid_singbox_anytls_outbound(value: &Value, version: SingBoxVersion) -> bool {
    let tls_enabled = value
        .get("tls")
        .and_then(|tls| tls.get("enabled"))
        .and_then(Value::as_bool)
        == Some(true);
    has_only_singbox_outbound_fields(
        value,
        &[
            "type",
            "tag",
            "server",
            "server_port",
            "password",
            "idle_session_check_interval",
            "idle_session_timeout",
            "min_idle_session",
            "client_metadata",
            "tls",
        ],
    ) && valid_singbox_outbound_server(value)
        && optional_string(value.get("password"))
        && valid_go_duration(value.get("idle_session_check_interval"))
        && valid_go_duration(value.get("idle_session_timeout"))
        && value
            .get("min_idle_session")
            .is_none_or(|count| count.is_null() || count.as_i64().is_some())
        && optional_string(value.get("client_metadata"))
        && tls_enabled
        && valid_singbox_outbound_tls(value.get("tls"), version)
        && value.get("tcp_fast_open").and_then(Value::as_bool) != Some(true)
}

fn valid_singbox_shadowtls_outbound(value: &Value, version: SingBoxVersion) -> bool {
    let shadowtls_version = value.get("version").and_then(Value::as_i64).unwrap_or(1);
    let version_valid = value.get("version").is_none_or(|version| {
        version.is_null()
            || version
                .as_i64()
                .is_some_and(|version| (1..=3).contains(&version))
    });
    let tls_enabled = value
        .get("tls")
        .and_then(|tls| tls.get("enabled"))
        .and_then(Value::as_bool)
        == Some(true);
    let ech_enabled = value
        .get("tls")
        .and_then(|tls| tls.get("ech"))
        .and_then(|ech| ech.get("enabled"))
        .and_then(Value::as_bool)
        == Some(true);
    has_only_singbox_outbound_fields(
        value,
        &[
            "type",
            "tag",
            "server",
            "server_port",
            "version",
            "password",
            "tls",
        ],
    ) && valid_singbox_outbound_server(value)
        && version_valid
        && (1..=3).contains(&shadowtls_version)
        && optional_string(value.get("password"))
        && tls_enabled
        && valid_singbox_outbound_tls(value.get("tls"), version)
        && (shadowtls_version == 2 || !ech_enabled)
        && (shadowtls_version != 1
            || ["min_version", "max_version"].iter().all(|key| {
                value
                    .get("tls")
                    .and_then(|tls| tls.get(*key))
                    .and_then(Value::as_str)
                    .is_none_or(|tls_version| tls_version.is_empty() || tls_version == "1.2")
            }))
}

fn valid_singbox_naive_outbound(value: &Value, version: SingBoxVersion) -> bool {
    let beta = version == SingBoxVersion::V1_15_0Beta4;
    let mut fields = vec![
        "type",
        "tag",
        "server",
        "server_port",
        "username",
        "password",
        "insecure_concurrency",
        "extra_headers",
        "stream_receive_window",
        "udp_over_tcp",
        "quic",
        "quic_congestion_control",
        "quic_session_receive_window",
        "tls",
    ];
    if beta {
        fields.extend_from_slice(&["connection_receive_window", "connection_rotation_interval"]);
    }
    has_only_singbox_outbound_fields(value, &fields)
        && valid_singbox_outbound_server(value)
        && optional_string(value.get("username"))
        && optional_string(value.get("password"))
        && value
            .get("insecure_concurrency")
            .is_none_or(|count| count.is_null() || count.as_i64().is_some())
        && valid_singbox_naive_headers(value.get("extra_headers"))
        && ["stream_receive_window", "quic_session_receive_window"]
            .iter()
            .all(|key| value.get(*key).is_none_or(valid_singbox_memory_bytes))
        && (!beta
            || (value
                .get("connection_receive_window")
                .is_none_or(valid_singbox_memory_bytes)
                && valid_go_duration(value.get("connection_rotation_interval"))))
        && valid_singbox_udp_over_tcp(value.get("udp_over_tcp"))
        && optional_bool(value.get("quic"))
        && valid_singbox_tls_enum(
            value.get("quic_congestion_control"),
            &["", "bbr", "bbr2", "cubic", "reno"],
        )
        && valid_singbox_naive_tls(value.get("tls"), version)
}

fn singbox_go_duration_nanos(value: Option<&Value>) -> Option<f64> {
    let Some(value) = value else {
        return Some(0.0);
    };
    if value.is_null() {
        return Some(0.0);
    }
    let value = value.as_str()?;
    if !valid_go_duration_text(value) {
        return None;
    }
    let (sign, mut rest) = if let Some(rest) = value.strip_prefix('-') {
        (-1.0, rest)
    } else if let Some(rest) = value.strip_prefix('+') {
        (1.0, rest)
    } else {
        (1.0, value)
    };
    if rest == "0" {
        return Some(0.0);
    }
    let mut total = 0.0_f64;
    while !rest.is_empty() {
        let number_end = rest
            .char_indices()
            .find_map(|(index, ch)| (!ch.is_ascii_digit() && ch != '.').then_some(index))
            .unwrap_or(rest.len());
        let amount = rest[..number_end].parse::<f64>().ok()?;
        if !amount.is_finite() || amount < 0.0 {
            return None;
        }
        rest = &rest[number_end..];
        let (unit, multiplier) = [
            ("ns", 1.0),
            ("us", 1_000.0),
            ("µs", 1_000.0),
            ("μs", 1_000.0),
            ("ms", 1_000_000.0),
            ("s", 1_000_000_000.0),
            ("m", 60_000_000_000.0),
            ("h", 3_600_000_000_000.0),
        ]
        .into_iter()
        .find(|(unit, _)| rest.starts_with(*unit))?;
        total += amount * multiplier;
        if !total.is_finite() || total > i64::MAX as f64 {
            return None;
        }
        rest = &rest[unit.len()..];
    }
    Some(sign * total)
}

fn valid_singbox_port_hopping(value: Option<&Value>) -> Option<bool> {
    let ports = match value {
        None | Some(Value::Null) => return Some(false),
        Some(Value::String(port)) => vec![port.as_str()],
        Some(Value::Array(ports)) => ports
            .iter()
            .map(Value::as_str)
            .collect::<Option<Vec<_>>>()?,
        _ => return None,
    };
    if ports.is_empty() {
        return Some(false);
    }
    for range in ports {
        let (start, end) = range.split_once(':')?;
        if end.contains(':') {
            return None;
        }
        let start = if start.is_empty() {
            0
        } else {
            start.parse::<u16>().ok()?
        };
        let end = if end.is_empty() {
            u16::MAX
        } else {
            end.parse::<u16>().ok()?
        };
        if start > end {
            return None;
        }
    }
    Some(true)
}

fn valid_singbox_hop_intervals(
    has_ports: bool,
    interval: Option<&Value>,
    interval_max: Option<&Value>,
) -> bool {
    if !valid_go_duration(interval) || !valid_go_duration(interval_max) {
        return false;
    }
    let Some(interval) = singbox_go_duration_nanos(interval) else {
        return false;
    };
    let Some(interval_max) = singbox_go_duration_nanos(interval_max) else {
        return false;
    };
    // Without a port range the client has no hop schedule to apply, so
    // syntactically valid values are inert and retained as source options.
    if !has_ports {
        return true;
    }
    if interval < 0.0 || interval_max < 0.0 {
        return false;
    }
    if interval == 0.0 && interval_max == 0.0 {
        return true;
    }
    interval >= 5_000_000_000.0 && (interval_max == 0.0 || interval_max >= interval)
}

fn valid_singbox_quic_outbound_options(value: &Value) -> bool {
    valid_nonnegative_go_duration(value.get("idle_timeout"))
        && singbox_go_duration_nanos(value.get("idle_timeout")).is_some()
        && valid_nonnegative_go_duration(value.get("keep_alive_period"))
        && singbox_go_duration_nanos(value.get("keep_alive_period")).is_some()
        && ["stream_receive_window", "connection_receive_window"]
            .iter()
            .all(|key| value.get(*key).is_none_or(valid_singbox_memory_bytes))
        && value
            .get("max_concurrent_streams")
            .is_none_or(|number| number.is_null() || number.as_u64().is_some())
        && value.get("initial_packet_size").is_none_or(|number| {
            number.is_null()
                || number
                    .as_i64()
                    .is_some_and(|number| (0..=u16::MAX as i64).contains(&number))
        })
        && optional_bool(value.get("disable_path_mtu_discovery"))
}

fn valid_singbox_hysteria_server(value: &Value, has_ports: bool) -> bool {
    value
        .get("server")
        .and_then(Value::as_str)
        .is_some_and(valid_singbox_server)
        && if has_ports {
            value
                .get("server_port")
                .is_none_or(|port| port.is_null() || port.as_u64() == Some(0))
        } else {
            value
                .get("server_port")
                .and_then(Value::as_u64)
                .is_some_and(|port| port > 0 && port <= u16::MAX as u64)
        }
}

fn singbox_network_bytes_compat_bps(value: Option<&Value>) -> Option<u64> {
    let Some(value) = value else {
        return Some(0);
    };
    if value.is_null() {
        return Some(0);
    }
    match value {
        Value::Number(number) => number
            .as_i64()
            .and_then(|number| u64::try_from(number).ok()),
        Value::String(value) => {
            let unit_start = value.bytes().position(|byte| !byte.is_ascii_digit())?;
            if unit_start == 0 {
                return None;
            }
            let amount = value[..unit_start].parse::<u64>().ok()?;
            let raw_unit = value[unit_start..].trim();
            let network_multiplier = match raw_unit {
                "Bps" => Some(1_u64),
                "Kbps" => Some(1_000 / 8),
                "KBps" => Some(1_000),
                "Mbps" => Some(1_000_000 / 8),
                "MBps" => Some(1_000_000),
                "Gbps" => Some(1_000_000_000 / 8),
                "GBps" => Some(1_000_000_000),
                "Tbps" => Some(1_000_000_000_000 / 8),
                "TBps" => Some(1_000_000_000_000),
                "Pbps" => Some(1_000_000_000_000_000 / 8),
                "PBps" => Some(1_000_000_000_000_000),
                "Ebps" => Some(1_000_000_000_000_000_000 / 8),
                "EBps" => Some(1_000_000_000_000_000_000),
                _ => None,
            };
            let generic_multiplier = match raw_unit.to_ascii_lowercase().as_str() {
                "b" => Some(1_u64),
                "k" | "kb" => Some(1_000),
                "ki" | "kib" => Some(1_u64 << 10),
                "m" | "mb" => Some(1_000_000),
                "mi" | "mib" => Some(1_u64 << 20),
                "g" | "gb" => Some(1_000_000_000),
                "gi" | "gib" => Some(1_u64 << 30),
                "t" | "tb" => Some(1_000_000_000_000),
                "ti" | "tib" => Some(1_u64 << 40),
                "p" | "pb" => Some(1_000_000_000_000_000),
                "pi" | "pib" => Some(1_u64 << 50),
                "e" | "eb" => Some(1_000_000_000_000_000_000),
                "ei" | "eib" => Some(1_u64 << 60),
                _ => None,
            };
            amount.checked_mul(network_multiplier.or(generic_multiplier)?)
        }
        _ => None,
    }
}

fn valid_singbox_hysteria_speed(bytes: Option<&Value>, mbps: Option<&Value>) -> bool {
    let Some(bytes_per_second) = singbox_network_bytes_compat_bps(bytes) else {
        return false;
    };
    let mbps = match mbps {
        None | Some(Value::Null) => 0,
        Some(value) => {
            let Some(mbps) = value.as_i64() else {
                return false;
            };
            mbps
        }
    };
    // sing-box's constructor prefers a positive byte-rate value and only
    // consults the Mbps field when the byte-rate is zero. Keep the ignored
    // legacy Mbps value type-checked without applying its range constraints.
    let speed = if bytes_per_second > 0 {
        bytes_per_second
    } else {
        if !(0..=i64::MAX / 125_000).contains(&mbps) {
            return false;
        }
        (mbps as u64).saturating_mul(125_000)
    };
    speed >= 16_384
}

fn valid_singbox_hysteria_outbound(value: &Value, version: SingBoxVersion) -> bool {
    let Some(has_ports) = valid_singbox_port_hopping(value.get("server_ports")) else {
        return false;
    };
    let auth = match value.get("auth") {
        None | Some(Value::Null) => Some(Vec::new()),
        Some(Value::String(auth)) => {
            let normalized = auth
                .chars()
                .filter(|character| !matches!(*character, '\r' | '\n'))
                .collect::<String>();
            STANDARD.decode(normalized).ok()
        }
        _ => None,
    };
    let mut fields = vec![
        "type",
        "tag",
        "server",
        "server_port",
        "server_ports",
        "hop_interval",
        "up",
        "up_mbps",
        "down",
        "down_mbps",
        "obfs",
        "auth",
        "auth_str",
        "recv_window_conn",
        "recv_window",
        "disable_mtu_discovery",
        "network",
        "tls",
        "idle_timeout",
        "keep_alive_period",
        "stream_receive_window",
        "connection_receive_window",
        "max_concurrent_streams",
        "initial_packet_size",
        "disable_path_mtu_discovery",
    ];
    fields.extend_from_slice(SINGBOX_OUTBOUND_DIALER_FIELDS);
    has_only_keys(value, &fields)
        && valid_singbox_hysteria_server(value, has_ports)
        && valid_singbox_hop_intervals(has_ports, value.get("hop_interval"), None)
        && valid_singbox_network_bytes_compat(value.get("up"))
        && valid_singbox_network_bytes_compat(value.get("down"))
        && valid_singbox_hysteria_speed(value.get("up"), value.get("up_mbps"))
        && valid_singbox_hysteria_speed(value.get("down"), value.get("down_mbps"))
        && optional_string(value.get("obfs"))
        && auth.is_some()
        && optional_string(value.get("auth_str"))
        && value
            .get("recv_window_conn")
            .is_none_or(|window| window.is_null() || window.as_u64().is_some())
        && value
            .get("recv_window")
            .is_none_or(|window| window.is_null() || window.as_u64().is_some())
        && value
            .get("disable_mtu_discovery")
            .is_none_or(|enabled| enabled.is_null() || enabled.as_bool().is_some())
        && valid_singbox_network_list(value.get("network"))
        && value
            .get("tls")
            .and_then(|tls| tls.get("enabled"))
            .and_then(Value::as_bool)
            == Some(true)
        && valid_singbox_outbound_tls(value.get("tls"), version)
        && valid_singbox_quic_outbound_options(value)
}

fn valid_singbox_hysteria2_outbound_obfs(value: Option<&Value>) -> bool {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return true;
    };
    let Some(kind) = value.get("type").and_then(Value::as_str) else {
        return false;
    };
    let allowed = match kind {
        "salamander" => &["type", "password"][..],
        "gecko" => &["type", "password", "min_packet_size", "max_packet_size"][..],
        _ => return false,
    };
    if !has_only_keys(value, allowed)
        || !value
            .get("password")
            .and_then(Value::as_str)
            .is_some_and(|password| !password.is_empty())
    {
        return false;
    }
    if kind == "salamander" {
        return true;
    }
    let min = value
        .get("min_packet_size")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let max = value
        .get("max_packet_size")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let min = if min == 0 { 512 } else { min };
    let max = if max == 0 { 1200 } else { max };
    value
        .get("min_packet_size")
        .is_none_or(|size| size.is_null() || size.as_i64().is_some_and(|size| size >= 0))
        && value
            .get("max_packet_size")
            .is_none_or(|size| size.is_null() || size.as_i64().is_some_and(|size| size >= 0))
        && min > 0
        && min <= max
        && max <= 2048
}

fn singbox_stun_server_ip(value: &str) -> Option<std::net::IpAddr> {
    if let Ok(address) = value.parse::<std::net::IpAddr>() {
        return Some(address);
    }
    if let Ok(address) = value.parse::<std::net::SocketAddr>() {
        return Some(address.ip());
    }
    let host = value.rsplit_once(':').map_or(value, |(host, _)| host);
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    host.parse::<std::net::IpAddr>().ok()
}

fn valid_singbox_hysteria2_realm_outbound(value: Option<&Value>, version: SingBoxVersion) -> bool {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return true;
    };
    if !has_only_keys(
        value,
        &[
            "server_url",
            "token",
            "realm_id",
            "stun_servers",
            "ip_version",
            "port_mapping",
            "http_client",
        ],
    ) {
        return false;
    }
    let Some(server_url) = value.get("server_url").and_then(Value::as_str) else {
        return false;
    };
    let Some(realm_id) = value.get("realm_id").and_then(Value::as_str) else {
        return false;
    };
    if server_url.is_empty()
        || !url::Url::parse(server_url).is_ok_and(|url| {
            matches!(url.scheme(), "http" | "https")
                && url.host_str().is_some_and(|host| !host.is_empty())
        })
        || realm_id.is_empty()
        || !optional_string(value.get("token"))
    {
        return false;
    }
    let stun_servers = match value.get("stun_servers") {
        Some(Value::String(server)) => vec![server.as_str()],
        Some(Value::Array(servers)) => servers
            .iter()
            .map(Value::as_str)
            .collect::<Option<Vec<_>>>()
            .unwrap_or_default(),
        _ => return false,
    };
    if stun_servers.is_empty()
        || !stun_servers
            .iter()
            .all(|server| valid_singbox_stun_server(server))
    {
        return false;
    }
    let ip_version = match value.get("ip_version") {
        None | Some(Value::Null) => 0,
        Some(version) => {
            let Some(version) = version.as_i64() else {
                return false;
            };
            version
        }
    };
    if !matches!(ip_version, 0 | 4 | 6)
        || !valid_singbox_http_client_options(value.get("http_client"), version)
        || !stun_servers.iter().any(
            |server| match (ip_version, singbox_stun_server_ip(server)) {
                (4, Some(address)) => address.is_ipv4(),
                (6, Some(address)) => address.is_ipv6(),
                (_, Some(_)) | (_, None) => true,
            },
        )
    {
        return false;
    }
    let port_mapping_enabled = match value.get("port_mapping") {
        None | Some(Value::Null) => false,
        Some(mapping) => {
            if !has_only_keys(mapping, &["enabled", "timeout", "lifetime"])
                || !optional_bool(mapping.get("enabled"))
                // NewPortMapper treats nonpositive values as defaults.
                || !valid_go_duration(mapping.get("timeout"))
                || singbox_go_duration_nanos(mapping.get("timeout")).is_none()
                || !valid_go_duration(mapping.get("lifetime"))
                || singbox_go_duration_nanos(mapping.get("lifetime")).is_none()
            {
                return false;
            }
            mapping
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        }
    };
    // The upstream outbound only forwards port-mapping settings when
    // enabled; a disabled object (including its timeout/lifetime values) is
    // inert and does not conflict with IPv6.
    !(ip_version == 6 && port_mapping_enabled)
}

fn valid_singbox_hysteria2_outbound(value: &Value, version: SingBoxVersion) -> bool {
    let Some(has_ports) = valid_singbox_port_hopping(value.get("server_ports")) else {
        return false;
    };
    let realm = value.get("realm").filter(|realm| !realm.is_null());
    let realm_enabled = realm.is_some();
    let mut fields = vec![
        "type",
        "tag",
        "server",
        "server_port",
        "server_ports",
        "hop_interval",
        "hop_interval_max",
        "up_mbps",
        "down_mbps",
        "obfs",
        "password",
        "network",
        "tls",
        "idle_timeout",
        "keep_alive_period",
        "stream_receive_window",
        "connection_receive_window",
        "max_concurrent_streams",
        "initial_packet_size",
        "disable_path_mtu_discovery",
        "bbr_profile",
        "brutal_debug",
        "disable_chrome_parrot",
        "realm",
    ];
    fields.extend_from_slice(SINGBOX_OUTBOUND_DIALER_FIELDS);
    let server_valid = if realm_enabled {
        value
            .get("server")
            .is_none_or(|server| server.is_null() || server.as_str().is_some_and(str::is_empty))
            && value
                .get("server_port")
                .is_none_or(|port| port.is_null() || port.as_u64() == Some(0))
            && !has_ports
    } else {
        valid_singbox_hysteria_server(value, has_ports)
    };
    has_only_keys(value, &fields)
        && server_valid
        && valid_singbox_hop_intervals(
            has_ports,
            value.get("hop_interval"),
            value.get("hop_interval_max"),
        )
        && (!realm_enabled
            || (valid_singbox_hop_intervals(
                false,
                value.get("hop_interval"),
                value.get("hop_interval_max"),
            ) && value.get("server_ports").is_none_or(|ports| {
                ports.is_null()
                    || ports.as_array().is_some_and(Vec::is_empty)
                    || ports.as_str().is_some_and(str::is_empty)
            }) && valid_singbox_hysteria2_realm_outbound(realm, version)))
        && ["up_mbps", "down_mbps"].iter().all(|key| {
            value.get(*key).is_none_or(|number| {
                number.is_null()
                    || number
                        .as_i64()
                        .is_some_and(|number| (0..=i64::MAX / 125_000).contains(&number))
            })
        })
        && valid_singbox_hysteria2_outbound_obfs(value.get("obfs"))
        && optional_string(value.get("password"))
        && valid_singbox_network_list(value.get("network"))
        && value
            .get("tls")
            .and_then(|tls| tls.get("enabled"))
            .and_then(Value::as_bool)
            == Some(true)
        && valid_singbox_outbound_tls(value.get("tls"), version)
        && valid_singbox_quic_outbound_options(value)
        && valid_singbox_tls_enum(
            value.get("bbr_profile"),
            &["", "standard", "conservative", "aggressive"],
        )
        && optional_bool(value.get("brutal_debug"))
        && optional_bool(value.get("disable_chrome_parrot"))
}

fn valid_singbox_tuic_outbound(value: &Value, version: SingBoxVersion) -> bool {
    has_only_keys(
        value,
        &[
            "type",
            "tag",
            "server",
            "server_port",
            "uuid",
            "password",
            "congestion_control",
            "udp_relay_mode",
            "udp_over_stream",
            "zero_rtt_handshake",
            "heartbeat",
            "network",
            "tls",
            "idle_timeout",
            "keep_alive_period",
            "stream_receive_window",
            "connection_receive_window",
            "max_concurrent_streams",
            "initial_packet_size",
            "disable_path_mtu_discovery",
        ]
        .iter()
        .copied()
        .chain(SINGBOX_OUTBOUND_DIALER_FIELDS.iter().copied())
        .collect::<Vec<_>>(),
    ) && valid_singbox_outbound_server(value)
        && value
            .get("uuid")
            .and_then(Value::as_str)
            .is_some_and(|uuid| singbox_uuid_bytes(uuid).is_some())
        && optional_string(value.get("password"))
        && valid_singbox_tls_enum(
            value.get("congestion_control"),
            &["", "cubic", "new_reno", "bbr"],
        )
        && valid_singbox_tls_enum(value.get("udp_relay_mode"), &["", "native", "quic"])
        && optional_bool(value.get("udp_over_stream"))
        && optional_bool(value.get("zero_rtt_handshake"))
        && !(value.get("udp_over_stream").and_then(Value::as_bool) == Some(true)
            && value
                .get("udp_relay_mode")
                .and_then(Value::as_str)
                .is_some_and(|mode| !mode.is_empty()))
        && valid_nonnegative_go_duration(value.get("heartbeat"))
        && singbox_go_duration_nanos(value.get("heartbeat")).is_some()
        && valid_singbox_network_list(value.get("network"))
        && value
            .get("tls")
            .and_then(|tls| tls.get("enabled"))
            .and_then(Value::as_bool)
            == Some(true)
        && valid_singbox_outbound_tls(value.get("tls"), version)
        && valid_singbox_quic_outbound_options(value)
}

fn valid_singbox_quic_proxy_outbound(value: &Value, version: SingBoxVersion) -> bool {
    match value.get("type").and_then(Value::as_str).unwrap_or("") {
        "hysteria" => valid_singbox_hysteria_outbound(value, version),
        "hysteria2" => valid_singbox_hysteria2_outbound(value, version),
        "tuic" => valid_singbox_tuic_outbound(value, version),
        _ => true,
    }
}

fn valid_singbox_extended_proxy_outbound(value: &Value, version: SingBoxVersion) -> bool {
    match value.get("type").and_then(Value::as_str).unwrap_or("") {
        "snell" => valid_singbox_snell_outbound(value),
        "ssh" => valid_singbox_ssh_outbound(value),
        "socks" => valid_singbox_socks_outbound(value),
        "http" => valid_singbox_http_outbound(value, version),
        "anytls" => valid_singbox_anytls_outbound(value, version),
        "shadowtls" => valid_singbox_shadowtls_outbound(value, version),
        "naive" => valid_singbox_naive_outbound(value, version),
        _ => true,
    }
}

pub(super) fn parse_singbox_with_version(v: &Value, version: SingBoxVersion) -> Option<ProxyNode> {
    if !valid_singbox_dial_fields_for_version(v, version) {
        return None;
    }
    let kind = v.get("type")?.as_str()?;
    // Keep this admission list aligned with the pinned sing-box outbound
    // registry and the standalone ProxyNode mapping. Endpoint-only, removed
    // stub, overlay, and importer-only aliases must not become proxy nodes.
    if matches!(kind, "vless" | "vmess" | "trojan" | "shadowsocks")
        && !valid_singbox_core_proxy_outbound(v, version)
    {
        return None;
    }
    if matches!(
        kind,
        "snell" | "ssh" | "socks" | "http" | "anytls" | "shadowtls" | "naive"
    ) && !valid_singbox_extended_proxy_outbound(v, version)
    {
        return None;
    }
    if matches!(kind, "hysteria" | "hysteria2" | "tuic")
        && !valid_singbox_quic_proxy_outbound(v, version)
    {
        return None;
    }
    if !matches!(
        kind,
        "vless"
            | "vmess"
            | "trojan"
            | "shadowsocks"
            | "hysteria"
            | "hysteria2"
            | "tuic"
            | "anytls"
            | "naive"
            | "snell"
            | "ssh"
            | "socks"
            | "http"
            | "shadowtls"
    ) {
        return None;
    }
    if let Some(detour) = v.get("detour") {
        let detour_tag = singbox_outbound_reference_tag(detour, version)?;
        let outbound_tag = v.get("tag").and_then(Value::as_str).unwrap_or("");
        if !detour_tag.is_empty() && detour_tag == outbound_tag {
            return None;
        }
    }
    let p = if kind == "shadowtls" {
        Protocol::ShadowTls
    } else {
        proto(kind)?
    };
    let ssh = p == Protocol::Ssh;
    let server = v.get("server")?.as_str()?.to_owned();
    if !valid_singbox_server(&server) || v.get("tag").is_some_and(|tag| !tag.is_string()) {
        return None;
    }
    let port: u16 = if ssh && v.get("server_port").is_none() {
        22
    } else {
        v.get("server_port")?.as_u64()?.try_into().ok()?
    };
    if server.trim().is_empty() || port == 0 {
        return None;
    }
    let name = v.get("tag").and_then(Value::as_str).map(str::to_owned);
    let identity = match p {
        Protocol::Vless | Protocol::Vmess | Protocol::Tuic | Protocol::Juicity => {
            v.get("uuid").and_then(Value::as_str)
        }
        Protocol::WireGuard => v.get("peer_public_key").and_then(Value::as_str),
        Protocol::Snell => v.get("userkey").and_then(Value::as_str),
        Protocol::Shadowsocks => v.get("method").and_then(Value::as_str),
        Protocol::Socks | Protocol::Http | Protocol::Naive => {
            v.get("username").and_then(Value::as_str)
        }
        Protocol::Ssh => Some(v.get("user").and_then(Value::as_str).unwrap_or("root")),
        _ => None,
    };
    let secret = match p {
        Protocol::Vless | Protocol::Vmess => None,
        Protocol::Hysteria => v
            .get("auth_str")
            .or_else(|| v.get("auth"))
            .and_then(Value::as_str),
        Protocol::WireGuard => v.get("private_key").and_then(Value::as_str),
        Protocol::Snell => v.get("psk").and_then(Value::as_str),
        Protocol::Ssh => v.get("password").and_then(Value::as_str),
        Protocol::Mieru
        | Protocol::TrustTunnel
        | Protocol::Masque
        | Protocol::ShadowQuic
        | Protocol::Sudoku
        | Protocol::OpenVpn => None,
        Protocol::Socks | Protocol::Http | Protocol::Naive => {
            v.get("password").and_then(Value::as_str)
        }
        _ => v.get("password").and_then(Value::as_str),
    };
    if p == Protocol::ShadowTls {
        if !has_only_keys(
            v,
            &[
                "type",
                "tag",
                "server",
                "server_port",
                "version",
                "password",
                "tls",
            ],
        ) {
            return None;
        }
        let version = match v.get("version") {
            Some(value) => value.as_u64()?,
            None => 1,
        };
        if !(1..=3).contains(&version)
            || (version == 1 && v.get("password").is_some())
            || !optional_string(v.get("password"))
            || !v.get("tls").is_some_and(Value::is_object)
            || v.get("tls")
                .and_then(|tls| tls.get("enabled"))
                .and_then(Value::as_bool)
                == Some(false)
        {
            return None;
        }
    }
    let mut e = entries(
        v,
        &[
            "type",
            "tag",
            "server",
            "server_port",
            "uuid",
            "username",
            "password",
            "private_key",
            "peer_public_key",
            "psk",
            "userkey",
            "method",
            "tls",
            "transport",
            "obfs",
            "plugin",
            "plugin_opts",
            "alter_id",
            "version",
        ],
    );
    if p == Protocol::ShadowTls {
        let version = v.get("version").and_then(Value::as_u64).unwrap_or(1);
        e.push(OptionEntry {
            key: "version".into(),
            value: Value::String(version.to_string()),
        });
    }
    if p == Protocol::Snell {
        e.retain(|entry| entry.key != "mode" && entry.key != "version");
        e.push(OptionEntry {
            key: "version".into(),
            value: Value::String(v.get("version")?.as_u64()?.to_string()),
        });
        if let Some(value) = v.get("userkey") {
            e.push(OptionEntry {
                key: "userkey".into(),
                value: value.clone(),
            });
        }
        if let Some(value) = v.get("reuse").and_then(Value::as_bool) {
            e.push(OptionEntry {
                key: "reuse".into(),
                value: Value::String(value.to_string()),
            });
        }
        if let Some(value) = v.get("mode") {
            e.push(OptionEntry {
                key: "snell_mode".into(),
                value: value.clone(),
            });
        }
    }
    if p == Protocol::WireGuard {
        for key in ["local_address", "reserved"] {
            if let Some(value) = v.get(key) {
                let joined = value
                    .as_array()
                    .map(|values| {
                        values
                            .iter()
                            .map(|value| {
                                value
                                    .as_str()
                                    .map(str::to_owned)
                                    .unwrap_or_else(|| value.to_string())
                            })
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .or_else(|| value.as_str().map(str::to_owned));
                if let Some(joined) = joined {
                    e.retain(|entry| entry.key != key);
                    e.push(OptionEntry {
                        key: key.into(),
                        value: Value::String(joined),
                    });
                }
            }
        }
        for key in ["mtu", "persistent_keepalive_interval", "workers"] {
            if let Some(value) = v.get(key).and_then(Value::as_u64) {
                e.retain(|entry| entry.key != key);
                e.push(OptionEntry {
                    key: key.into(),
                    value: Value::String(value.to_string()),
                });
            }
        }
        if let Some(value) = v.get("udp").and_then(Value::as_bool) {
            e.retain(|entry| entry.key != "udp");
            e.push(OptionEntry {
                key: "udp".into(),
                value: Value::String(value.to_string()),
            });
        }
    }
    if p == Protocol::Hysteria {
        for key in ["up_mbps", "down_mbps", "recv_window_conn", "recv_window"] {
            if let Some(value) = v.get(key).and_then(Value::as_u64) {
                e.retain(|entry| entry.key != key);
                e.push(OptionEntry {
                    key: key.into(),
                    value: Value::String(value.to_string()),
                });
            }
        }
        if let Some(value) = v.get("disable_mtu_discovery").and_then(Value::as_bool) {
            e.retain(|entry| entry.key != "disable_mtu_discovery");
            e.push(OptionEntry {
                key: "disable_mtu_discovery".into(),
                value: Value::String(value.to_string()),
            });
        }
    }
    if p == Protocol::AnyTls {
        let key = "min_idle_session";
        if let Some(value) = v.get(key).and_then(Value::as_u64) {
            e.retain(|entry| entry.key != key);
            e.push(OptionEntry {
                key: key.into(),
                value: Value::String(value.to_string()),
            });
        }
    }
    if p == Protocol::Tuic
        && let Some(value) = v.get("zero_rtt_handshake").and_then(Value::as_bool)
    {
        e.retain(|entry| entry.key != "zero_rtt_handshake");
        e.push(OptionEntry {
            key: "zero_rtt_handshake".into(),
            value: Value::String(value.to_string()),
        });
    }
    e.extend(parse_singbox_tls(v.get("tls"), version)?);
    e.extend(parse_singbox_transport(v.get("transport"), p)?);
    if p == Protocol::Vmess {
        push_string_option(&mut e, "aid", v.get("alter_id"));
    }
    if let Some(plugin) = v.get("plugin") {
        if p != Protocol::Shadowsocks {
            return None;
        }
        let plugin = plugin.as_str()?;
        let plugin_options = match v.get("plugin_opts") {
            Some(value) => value.as_str()?,
            None => "",
        };
        let value = if plugin_options.is_empty() {
            plugin.to_owned()
        } else {
            format!("{plugin};{plugin_options}")
        };
        e.push(OptionEntry {
            key: "plugin".into(),
            value: Value::String(value),
        });
    } else if v.get("plugin_opts").is_some() {
        return None;
    }
    if let Some(obfs) = v.get("obfs") {
        if p == Protocol::Hysteria2 {
            let obfs = obfs.as_object()?;
            if !obfs.keys().all(|key| {
                ["type", "password", "min_packet_size", "max_packet_size"].contains(&key.as_str())
            }) {
                return None;
            }
            let obfs_type = obfs.get("type").and_then(Value::as_str)?;
            let min_packet_size = obfs.get("min_packet_size");
            let max_packet_size = obfs.get("max_packet_size");
            if (min_packet_size.is_some() || max_packet_size.is_some()) && obfs_type != "gecko" {
                return None;
            }
            for value in [min_packet_size, max_packet_size].into_iter().flatten() {
                if value.as_u64().is_none_or(|size| size > u16::MAX as u64) {
                    return None;
                }
            }
            if let (Some(min), Some(max)) = (min_packet_size, max_packet_size)
                && min.as_u64()? > max.as_u64()?
            {
                return None;
            }
            push_string_option(&mut e, "obfs", obfs.get("type"));
            push_string_option(&mut e, "obfs-password", obfs.get("password"));
            if let Some(value) = min_packet_size {
                push_string_option(
                    &mut e,
                    "obfs-min-packet-size",
                    Some(&Value::String(value.as_u64()?.to_string())),
                );
            }
            if let Some(value) = max_packet_size {
                push_string_option(
                    &mut e,
                    "obfs-max-packet-size",
                    Some(&Value::String(value.as_u64()?.to_string())),
                );
            }
        } else if p != Protocol::Hysteria || !obfs.is_string() {
            return None;
        }
    }
    if ssh {
        e.retain(|entry| {
            ![
                "user",
                "private_key_path",
                "private_key_passphrase",
                "host_key",
                "host_key_algorithms",
                "client_version",
                "cipher",
                "mac",
                "kex_algorithm",
            ]
            .contains(&entry.key.as_str())
        });
        if v.get("password")
            .and_then(Value::as_str)
            .is_some_and(str::is_empty)
            || v.get("private_key")
                .and_then(Value::as_str)
                .is_some_and(str::is_empty)
            || v.get("private_key_path")
                .and_then(Value::as_str)
                .is_some_and(str::is_empty)
            || (v.get("private_key_passphrase").is_some()
                && v.get("private_key").is_none()
                && v.get("private_key_path").is_none())
        {
            return None;
        }
        for key in [
            "private_key",
            "private_key_path",
            "private_key_passphrase",
            "client_version",
            "host_key",
            "host_key_algorithms",
            "cipher",
            "mac",
            "kex_algorithm",
        ] {
            if let Some(value) = v.get(key) {
                e.push(OptionEntry {
                    key: key.to_owned(),
                    value: value.clone(),
                });
            }
        }
    }
    if p != Protocol::ShadowTls && !ssh && !credentials_valid(p, identity, secret) {
        return None;
    }
    Some(node(p, server, port, name, identity, secret, e))
}

pub(super) fn valid_singbox_cloudflare_origin_ca_provider(
    value: &Value,
    version: SingBoxVersion,
) -> bool {
    let allowed = [
        "type",
        "tag",
        "domain",
        "data_directory",
        "api_token",
        "origin_ca_key",
        "request_type",
        "requested_validity",
        "http_client",
    ];
    if !has_only_keys(value, &allowed)
        || value.get("type").and_then(Value::as_str) != Some("cloudflare-origin-ca")
        || value.get("tag").is_some_and(|tag| tag.as_str().is_none())
        || !valid_singbox_listable_strings(value.get("domain"))
        || !value.get("domain").is_some_and(|domains| match domains {
            Value::String(domain) => valid_singbox_cloudflare_origin_ca_domain(domain),
            Value::Array(domains) => {
                !domains.is_empty()
                    && domains.iter().all(|domain| {
                        domain
                            .as_str()
                            .is_some_and(valid_singbox_cloudflare_origin_ca_domain)
                    })
            }
            _ => false,
        })
        || !optional_string(value.get("data_directory"))
        || !optional_string(value.get("api_token"))
        || !optional_string(value.get("origin_ca_key"))
        || !value.get("request_type").is_none_or(|request_type| {
            request_type.is_null()
                || request_type.as_str().is_some_and(|request_type| {
                    matches!(
                        request_type.to_ascii_lowercase().as_str(),
                        "" | "origin-rsa" | "origin-ecc"
                    )
                })
        })
        || value.get("requested_validity").is_some_and(|validity| {
            !validity.is_null()
                && !matches!(
                    validity.as_u64(),
                    Some(0 | 7 | 30 | 90 | 365 | 730 | 1095 | 5475)
                )
        })
        || !valid_singbox_http_client_options(value.get("http_client"), version)
    {
        return false;
    }
    let api_token = value
        .get("api_token")
        .and_then(Value::as_str)
        .is_some_and(|token| !token.trim().is_empty());
    let origin_ca_key = value
        .get("origin_ca_key")
        .and_then(Value::as_str)
        .is_some_and(|key| !key.trim().is_empty());
    api_token ^ origin_ca_key
}

fn valid_singbox_cloudflare_origin_ca_domain(domain: &str) -> bool {
    let domain = domain.trim();
    let domain = domain
        .strip_suffix('.')
        .unwrap_or(domain)
        .to_ascii_lowercase();
    if domain.is_empty() || domain.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    if domain.contains('*') {
        if !domain.starts_with("*.") || domain.matches('*').count() != 1 {
            return false;
        }
        let suffix = domain.trim_start_matches("*.");
        if suffix.matches('.').count() == 0 {
            return false;
        }
    }
    true
}

fn valid_singbox_http_client_options(value: Option<&Value>, version: SingBoxVersion) -> bool {
    let Some(value) = value else {
        return true;
    };
    if value.is_null() {
        return true;
    }
    if value.is_string() {
        return true;
    }
    let allowed = [
        "tag",
        "engine",
        "version",
        "disable_version_fallback",
        "headers",
        "idle_timeout",
        "keep_alive_period",
        "connection_rotation_interval",
        "stream_receive_window",
        "connection_receive_window",
        "max_concurrent_streams",
        "initial_packet_size",
        "disable_path_mtu_discovery",
        "tls",
        "detour",
        "bind_interface",
        "inet4_bind_address",
        "inet6_bind_address",
        "bind_address_no_port",
        "protect_path",
        "routing_mark",
        "reuse_addr",
        "netns",
        "connect_timeout",
        "tcp_fast_open",
        "tcp_multi_path",
        "disable_tcp_keep_alive",
        "tcp_keep_alive",
        "tcp_keep_alive_interval",
        "udp_fragment",
        "domain_resolver",
        "network_strategy",
        "network_type",
        "fallback_network_type",
        "fallback_delay",
        "domain_strategy",
    ];
    if !has_only_keys(value, &allowed)
        || value
            .get("tag")
            .is_some_and(|tag| !optional_string(Some(tag)))
        || !valid_singbox_tls_enum(value.get("engine"), &["", "go", "apple"])
        || value.get("version").is_some_and(|field_version| {
            !field_version.is_null() && !matches!(field_version.as_i64(), Some(0..=3))
        })
        || !optional_bool(value.get("disable_version_fallback"))
        || !valid_singbox_headers(value.get("headers"))
        || !valid_singbox_badoption_duration(value.get("idle_timeout"))
        || !valid_singbox_badoption_duration(value.get("keep_alive_period"))
        || (version == SingBoxVersion::V1_14_10
            && value.get("connection_rotation_interval").is_some())
        || (version == SingBoxVersion::V1_15_0Beta4
            && value.get("version").and_then(Value::as_i64).unwrap_or(2) == 1
            && !valid_singbox_badoption_duration_value_is_zero(
                value.get("connection_rotation_interval"),
            ))
        || !valid_singbox_badoption_duration(value.get("connection_rotation_interval"))
        || ["stream_receive_window", "connection_receive_window"]
            .iter()
            .any(|key| {
                value
                    .get(*key)
                    .is_some_and(|window| !valid_singbox_memory_bytes(window))
            })
        || ["max_concurrent_streams", "initial_packet_size"]
            .iter()
            .any(|key| {
                value
                    .get(*key)
                    .is_some_and(|number| !number.is_null() && number.as_i64().is_none())
            })
        || !optional_bool(value.get("disable_path_mtu_discovery"))
        || ["inet4_bind_address", "inet6_bind_address"]
            .iter()
            .any(|key| {
                value
                    .get(*key)
                    .is_some_and(|address| !optional_string(Some(address)))
            })
        || !valid_singbox_dial_fields_for_version(value, version)
        || !valid_singbox_versioned_bind_addresses(value, version)
        || !valid_singbox_http_client_tls(
            value.get("engine").and_then(Value::as_str),
            value.get("tls"),
            version,
        )
    {
        return false;
    }

    let version = value.get("version").and_then(Value::as_i64).unwrap_or(2);
    let has_http2_fields = [
        "idle_timeout",
        "keep_alive_period",
        "stream_receive_window",
        "connection_receive_window",
        "max_concurrent_streams",
    ]
    .iter()
    .any(|key| value.get(*key).is_some());
    let has_quic_fields = ["initial_packet_size", "disable_path_mtu_discovery"]
        .iter()
        .any(|key| value.get(*key).is_some());

    (match version {
        0 => !has_quic_fields,
        1 => !has_http2_fields && !has_quic_fields,
        2 => !has_quic_fields,
        // QUICOptions embeds HTTP2Options in both pinned upstream schemas.
        3 => true,
        _ => false,
    }) && if value.get("engine").and_then(Value::as_str) == Some("apple") {
        !matches!(version, 1 | 3)
            && !value
                .get("disable_version_fallback")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            && valid_singbox_badoption_duration_value_is_zero(
                value.get("connection_rotation_interval"),
            )
            && value
                .get("idle_timeout")
                .is_none_or(|field| valid_singbox_badoption_duration_value_is_zero(Some(field)))
            && value
                .get("keep_alive_period")
                .is_none_or(|field| valid_singbox_badoption_duration_value_is_zero(Some(field)))
            && value
                .get("stream_receive_window")
                .is_none_or(Value::is_null)
            && value
                .get("connection_receive_window")
                .is_none_or(Value::is_null)
            && value
                .get("max_concurrent_streams")
                .is_none_or(|field| field.is_null() || field.as_i64() == Some(0))
            && value
                .get("initial_packet_size")
                .is_none_or(|field| field.is_null() || field.as_i64() == Some(0))
            && value
                .get("disable_path_mtu_discovery")
                .is_none_or(|field| field.is_null() || field.as_bool() == Some(false))
    } else {
        true
    }
}

fn singbox_http_client_options_is_empty(value: &Value) -> bool {
    if value.is_null() {
        return true;
    }
    if let Some(tag) = value.as_str() {
        return tag.is_empty();
    }
    let Some(object) = value.as_object() else {
        return true;
    };
    object.iter().all(|(key, field)| match key.as_str() {
        "headers"
        | "tls"
        | "stream_receive_window"
        | "connection_receive_window"
        | "network_type"
        | "fallback_network_type" => field.is_null(),
        "domain_resolver" | "network_strategy" => field.is_null(),
        "idle_timeout"
        | "keep_alive_period"
        | "connection_rotation_interval"
        | "connect_timeout"
        | "tcp_keep_alive"
        | "tcp_keep_alive_interval"
        | "fallback_delay" => valid_singbox_badoption_duration_value_is_zero(Some(field)),
        "version" | "max_concurrent_streams" | "initial_packet_size" => {
            field.is_null() || field.as_i64() == Some(0)
        }
        "routing_mark" => {
            field.is_null()
                || field.as_i64() == Some(0)
                || field.as_u64() == Some(0)
                || field.as_str().is_some_and(|text| {
                    let (radix, digits) = if let Some(digits) =
                        text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"))
                    {
                        (16, digits)
                    } else if let Some(digits) =
                        text.strip_prefix("0b").or_else(|| text.strip_prefix("0B"))
                    {
                        (2, digits)
                    } else if let Some(digits) =
                        text.strip_prefix("0o").or_else(|| text.strip_prefix("0O"))
                    {
                        (8, digits)
                    } else if text.len() > 1 && text.starts_with('0') {
                        (8, &text[1..])
                    } else {
                        (10, text)
                    };
                    !digits.is_empty() && u32::from_str_radix(digits, radix).ok() == Some(0)
                })
        }
        "disable_version_fallback"
        | "disable_path_mtu_discovery"
        | "bind_address_no_port"
        | "reuse_addr"
        | "tcp_fast_open"
        | "tcp_multi_path"
        | "disable_tcp_keep_alive"
        | "udp_fragment" => field.is_null() || field.as_bool() == Some(false),
        "tag" | "engine" | "detour" | "bind_interface" | "inet4_bind_address"
        | "inet6_bind_address" | "protect_path" | "netns" | "domain_strategy" => {
            field.is_null() || field.as_str() == Some("")
        }
        _ => true,
    })
}

struct SingBoxHttpClientReferenceContext<'a> {
    version: SingBoxVersion,
    http_client_tags: &'a std::collections::HashSet<String>,
    network_namespace_tags: &'a std::collections::HashSet<String>,
    dns_server_tags: &'a std::collections::HashSet<String>,
    outbound_reference_tags: &'a std::collections::HashSet<String>,
    endpoints: &'a [Value],
}

fn valid_singbox_http_client_dependencies(
    object: &serde_json::Map<String, Value>,
    context: &SingBoxHttpClientReferenceContext<'_>,
) -> bool {
    if let Some(detour) = object.get("detour").filter(|value| !value.is_null()) {
        if singbox_outbound_reference_resolved_tag(
            detour,
            context.version,
            context.outbound_reference_tags,
            context.endpoints,
        )
        .is_none()
        {
            return false;
        }
        let Some(tag) = singbox_outbound_reference_tag(detour, context.version) else {
            return false;
        };
        if !tag.is_empty() && !context.outbound_reference_tags.contains(tag) {
            return false;
        }
    }
    if let Some(netns) = object.get("netns").and_then(Value::as_str)
        && !netns.is_empty()
        && !context.network_namespace_tags.contains(netns)
    {
        return false;
    }
    if let Some(resolver) = object.get("domain_resolver")
        && !resolver.is_null()
    {
        let Some(server) = singbox_domain_resolver_server(resolver) else {
            return false;
        };
        if !server.is_empty() && !context.dns_server_tags.contains(server) {
            return false;
        }
    }
    true
}

fn valid_singbox_http_client_reference(
    value: Option<&Value>,
    context: &SingBoxHttpClientReferenceContext<'_>,
    allow_object_tag: bool,
) -> bool {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return true;
    };
    match value {
        Value::String(tag) => tag.is_empty() || context.http_client_tags.contains(tag),
        Value::Object(object) => {
            if let Some(tag_value) = object.get("tag") {
                let Some(tag) = tag_value.as_str() else {
                    return false;
                };
                if !tag.is_empty() {
                    return allow_object_tag
                        && context.http_client_tags.contains(tag)
                        && object
                            .keys()
                            .all(|key| matches!(key.as_str(), "url" | "tag"));
                }
                if !allow_object_tag {
                    return false;
                }
            }
            valid_singbox_http_client_dependencies(object, context)
        }
        _ => false,
    }
}

fn valid_singbox_http_client_tls(
    engine: Option<&str>,
    value: Option<&Value>,
    version: SingBoxVersion,
) -> bool {
    if parse_singbox_tls(value, version).is_none() {
        return false;
    }
    if engine != Some("apple") {
        return true;
    }
    let Some(value) = value else {
        return true;
    };
    has_only_keys(
        value,
        &[
            "enabled",
            "server_name",
            "insecure",
            "min_version",
            "max_version",
            "certificate",
            "certificate_path",
            "certificate_public_key_sha256",
        ],
    )
}

fn valid_go_base0_uint32(value: &str) -> bool {
    let value = value.strip_prefix('+').unwrap_or(value);
    if value.is_empty() {
        return false;
    }
    let prefix = value
        .as_bytes()
        .get(1)
        .copied()
        .map(|byte| byte.to_ascii_lowercase());
    let has_prefix =
        value.len() >= 3 && value.starts_with('0') && matches!(prefix, Some(b'x' | b'b' | b'o'));
    let (radix, digits) = match (has_prefix, prefix) {
        (true, Some(b'x')) => (16, &value[2..]),
        (true, Some(b'b')) => (2, &value[2..]),
        (true, Some(b'o')) => (8, &value[2..]),
        _ if value.len() > 1 && value.starts_with('0') => (8, &value[1..]),
        _ => (10, value),
    };
    let legacy_octal_prefix =
        radix == 8 && value.len() > 1 && value.starts_with('0') && !has_prefix;
    let mut saw_digit = has_prefix || legacy_octal_prefix;
    let mut previous_underscore = false;
    let mut normalized = String::with_capacity(digits.len());
    for byte in digits.bytes() {
        if byte == b'_' {
            if !saw_digit || previous_underscore {
                return false;
            }
            previous_underscore = true;
            continue;
        }
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' | b'A'..=b'F' if radix == 16 => byte.to_ascii_lowercase() - b'a' + 10,
            _ => return false,
        };
        if u32::from(digit) >= radix {
            return false;
        }
        normalized.push(char::from(byte));
        saw_digit = true;
        previous_underscore = false;
    }
    saw_digit && !previous_underscore && u32::from_str_radix(&normalized, radix).is_ok()
}

fn valid_singbox_fwmark(value: Option<&Value>) -> bool {
    value.is_none_or(|mark| match mark {
        Value::Number(number) => number
            .as_u64()
            .is_some_and(|number| number <= u32::MAX as u64),
        Value::String(text) => valid_go_base0_uint32(text),
        _ => false,
    })
}

fn valid_singbox_listable_string_values(value: Option<&Value>) -> bool {
    value.is_none_or(|value| match value {
        Value::Null | Value::String(_) => true,
        Value::Array(values) => values.iter().all(Value::is_string),
        _ => false,
    })
}

fn valid_singbox_listable_ip_values(value: Option<&Value>) -> bool {
    value.is_none_or(|value| match value {
        Value::Null => true,
        Value::String(text) => text.parse::<std::net::IpAddr>().is_ok(),
        Value::Array(values) => values.iter().all(|item| {
            item.as_str()
                .is_some_and(|text| text.parse::<std::net::IpAddr>().is_ok())
        }),
        _ => false,
    })
}

fn valid_singbox_listable_prefix_values(value: Option<&Value>) -> bool {
    value.is_none_or(|value| match value {
        Value::Null => true,
        Value::String(_) => valid_singbox_prefix(value),
        Value::Array(values) => values.iter().all(valid_singbox_prefix),
        _ => false,
    })
}

fn valid_singbox_listable_u32_values(value: Option<&Value>) -> bool {
    value.is_none_or(|value| match value {
        Value::Null => true,
        Value::Number(number) => number
            .as_u64()
            .is_some_and(|number| number <= u32::MAX as u64),
        Value::Array(values) => values.iter().all(|item| {
            item.as_u64()
                .is_some_and(|number| number <= u32::MAX as u64)
        }),
        _ => false,
    })
}

fn valid_singbox_listable_i64_values(value: Option<&Value>) -> bool {
    value.is_none_or(|value| match value {
        Value::Null => true,
        Value::Number(number) => number.as_i64().is_some(),
        Value::Array(values) => values.iter().all(|item| item.as_i64().is_some()),
        _ => false,
    })
}

fn valid_singbox_uid_range_values(value: Option<&Value>) -> bool {
    value.is_none_or(|value| match value {
        Value::Null => true,
        Value::String(range) => {
            let Some((start, end)) = range.split_once(':') else {
                return false;
            };
            !start.is_empty()
                && !end.is_empty()
                && !end.contains(':')
                && valid_go_base0_uint32(start)
                && valid_go_base0_uint32(end)
        }
        Value::Array(ranges) => ranges.iter().all(|range| {
            range.as_str().is_some_and(|range| {
                let Some((start, end)) = range.split_once(':') else {
                    return false;
                };
                !start.is_empty()
                    && !end.is_empty()
                    && !end.contains(':')
                    && valid_go_base0_uint32(start)
                    && valid_go_base0_uint32(end)
            })
        }),
        _ => false,
    })
}

fn valid_singbox_mac_values(value: Option<&Value>) -> bool {
    value.is_none_or(|value| match value {
        Value::Null => true,
        Value::String(text) => {
            let parts = if text.contains(':') || text.contains('-') {
                text.split([':', '-']).collect::<Vec<_>>()
            } else if text.contains('.') {
                text.split('.').collect::<Vec<_>>()
            } else {
                return false;
            };
            (parts.len() == 6 || parts.len() == 8)
                && parts.iter().all(|part| {
                    part.len() == 2 && part.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
                || (parts.len() == 3
                    && parts.iter().all(|part| {
                        part.len() == 4 && part.bytes().all(|byte| byte.is_ascii_hexdigit())
                    }))
        }
        Value::Array(values) => values.iter().all(|item| {
            item.as_str()
                .is_some_and(|text| valid_singbox_mac_values(Some(&Value::String(text.to_owned()))))
        }),
        _ => false,
    })
}

fn valid_singbox_tun_platform(value: Option<&Value>) -> bool {
    value.is_none_or(|value| {
        if value.is_null() {
            return true;
        }
        has_only_keys(value, &["http_proxy"])
            && value.get("http_proxy").is_none_or(|proxy| {
                if proxy.is_null() {
                    return true;
                }
                let enabled = proxy.get("enabled").and_then(Value::as_bool) == Some(true);
                let server = proxy.get("server").and_then(Value::as_str);
                let server_port = proxy
                    .get("server_port")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                has_only_keys(
                    proxy,
                    &[
                        "enabled",
                        "server",
                        "server_port",
                        "bypass_domain",
                        "match_domain",
                    ],
                ) && optional_bool(proxy.get("enabled"))
                    && server.is_some()
                    && optional_string(proxy.get("server"))
                    && proxy.get("server_port").is_none_or(|port| {
                        port.is_null() || port.as_u64().is_some_and(|port| port <= u16::MAX as u64)
                    })
                    && (!enabled
                        || server.is_some_and(|server| {
                            !server.is_empty() && valid_singbox_server(server)
                        }) && (1..=u16::MAX as u64).contains(&server_port))
                    && valid_singbox_listable_string_values(proxy.get("bypass_domain"))
                    && valid_singbox_listable_string_values(proxy.get("match_domain"))
            })
    })
}

fn valid_singbox_tun_legacy_addresses(value: Option<&Value>) -> bool {
    value.is_none_or(|value| match value {
        Value::Null => true,
        Value::Array(values) => values.is_empty(),
        _ => false,
    })
}

fn valid_singbox_tun_udp_timeout(value: Option<&Value>) -> bool {
    value.is_none_or(|value| match value {
        Value::Null => true,
        Value::Number(number) => number
            .as_u64()
            .is_some_and(|seconds| seconds <= u32::MAX as u64),
        Value::String(duration) => !duration.starts_with('-') && valid_go_duration_text(duration),
        _ => false,
    })
}

fn valid_singbox_tun_inbound(value: &Value, version: SingBoxVersion) -> bool {
    let allowed = [
        "type",
        "tag",
        "interface_name",
        "netns",
        "mtu",
        "address",
        "dns_mode",
        "dns_address",
        "auto_route",
        "iproute2_table_index",
        "iproute2_rule_index",
        "auto_redirect",
        "auto_redirect_input_mark",
        "auto_redirect_output_mark",
        "auto_redirect_reset_mark",
        "auto_redirect_nfqueue",
        "auto_redirect_iproute2_fallback_rule_index",
        "exclude_mptcp",
        "loopback_address",
        "strict_route",
        "route_address",
        "route_address_set",
        "route_exclude_address",
        "route_exclude_address_set",
        "include_interface",
        "exclude_interface",
        "include_uid",
        "include_uid_range",
        "exclude_uid",
        "exclude_uid_range",
        "include_android_user",
        "include_package",
        "exclude_package",
        "include_mac_address",
        "exclude_mac_address",
        "udp_timeout",
        "udp_mapping",
        "udp_filtering",
        "udp_nat_max",
        "stack",
        "multi_queue",
        "platform",
        "gso",
        "inet4_address",
        "inet6_address",
        "inet4_route_address",
        "inet6_route_address",
        "inet4_route_exclude_address",
        "inet6_route_exclude_address",
        "endpoint_independent_nat",
        "sniff",
        "sniff_override_destination",
        "sniff_timeout",
        "domain_strategy",
        "udp_disable_domain_unmapping",
    ];
    if !has_only_keys(value, &allowed)
        || ["interface_name", "netns"]
            .iter()
            .any(|key| !optional_string(value.get(*key)))
        || value.get("mtu").is_some_and(|field| {
            !field.is_null() && field.as_u64().is_none_or(|n| n > u32::MAX as u64)
        })
        || !valid_singbox_listable_prefix_values(value.get("address"))
        || !valid_singbox_tls_enum(value.get("dns_mode"), &["", "disabled", "native", "hijack"])
        || !valid_singbox_listable_ip_values(value.get("dns_address"))
        || [
            "auto_route",
            "auto_redirect",
            "exclude_mptcp",
            "strict_route",
            "gso",
            "endpoint_independent_nat",
        ]
        .iter()
        .any(|key| !optional_bool(value.get(*key)))
        || [
            "iproute2_table_index",
            "iproute2_rule_index",
            "auto_redirect_iproute2_fallback_rule_index",
        ]
        .iter()
        .any(|key| {
            value
                .get(*key)
                .is_some_and(|field| !field.is_null() && field.as_i64().is_none())
        })
        || [
            "auto_redirect_input_mark",
            "auto_redirect_output_mark",
            "auto_redirect_reset_mark",
        ]
        .iter()
        .any(|key| !valid_singbox_fwmark(value.get(*key)))
        || value.get("auto_redirect_nfqueue").is_some_and(|field| {
            !field.is_null() && field.as_u64().is_none_or(|n| n > u16::MAX as u64)
        })
        || !valid_singbox_listable_ip_values(value.get("loopback_address"))
        || !valid_singbox_listable_prefix_values(value.get("route_address"))
        || !valid_singbox_listable_string_values(value.get("route_address_set"))
        || !valid_singbox_listable_prefix_values(value.get("route_exclude_address"))
        || !valid_singbox_listable_string_values(value.get("route_exclude_address_set"))
        || [
            "include_interface",
            "exclude_interface",
            "include_package",
            "exclude_package",
        ]
        .iter()
        .any(|key| !valid_singbox_listable_string_values(value.get(*key)))
        || !valid_singbox_uid_range_values(value.get("include_uid_range"))
        || !valid_singbox_uid_range_values(value.get("exclude_uid_range"))
        || !valid_singbox_mac_values(value.get("include_mac_address"))
        || !valid_singbox_mac_values(value.get("exclude_mac_address"))
        || !valid_singbox_listable_u32_values(value.get("include_uid"))
        || !valid_singbox_listable_u32_values(value.get("exclude_uid"))
        || !valid_singbox_listable_i64_values(value.get("include_android_user"))
        || !valid_singbox_tun_udp_timeout(value.get("udp_timeout"))
        || !valid_singbox_tls_enum(
            value.get("udp_mapping"),
            &[
                "",
                "endpoint_independent",
                "address_dependent",
                "address_and_port_dependent",
            ],
        )
        || !valid_singbox_tls_enum(
            value.get("udp_filtering"),
            &[
                "",
                "endpoint_independent",
                "address_dependent",
                "address_and_port_dependent",
            ],
        )
        || value.get("udp_nat_max").is_some_and(|field| {
            !field.is_null() && field.as_u64().is_none_or(|n| n > u32::MAX as u64)
        })
        || !valid_singbox_tls_enum(
            value.get("stack"),
            if version == SingBoxVersion::V1_14_10 {
                &["", "system", "gvisor", "mixed"][..]
            } else {
                &["", "system", "gvisor", "mixed", "go"][..]
            },
        )
        || (version == SingBoxVersion::V1_14_10 && value.get("multi_queue").is_some())
        || !optional_bool(value.get("multi_queue"))
        || (value.get("multi_queue").and_then(Value::as_bool) == Some(true)
            && !matches!(
                value.get("stack").and_then(Value::as_str).unwrap_or(""),
                "" | "go"
            ))
        || !valid_singbox_tun_platform(value.get("platform"))
        || [
            "inet4_address",
            "inet6_address",
            "inet4_route_address",
            "inet6_route_address",
            "inet4_route_exclude_address",
            "inet6_route_exclude_address",
        ]
        .iter()
        .any(|key| !valid_singbox_tun_legacy_addresses(value.get(*key)))
        || value.get("gso").and_then(Value::as_bool) == Some(true)
        || value
            .get("endpoint_independent_nat")
            .and_then(Value::as_bool)
            == Some(true)
        || [
            "sniff",
            "sniff_override_destination",
            "udp_disable_domain_unmapping",
        ]
        .iter()
        .any(|key| {
            value
                .get(*key)
                .is_some_and(|field| field.as_bool() == Some(true))
        })
        || value
            .get("sniff_timeout")
            .is_some_and(|field| !field.as_str().is_some_and(valid_go_duration_is_zero))
        || value
            .get("domain_strategy")
            .is_some_and(|field| !field.is_null() && !field.as_str().is_some_and(str::is_empty))
    {
        return false;
    }
    !(value.get("auto_redirect").and_then(Value::as_bool) == Some(true)
        && value.get("auto_route").and_then(Value::as_bool) != Some(true))
}

fn valid_singbox_cloudflared_dialer(value: Option<&Value>, version: SingBoxVersion) -> bool {
    value.is_none_or(|value| {
        value.is_null()
            || (has_only_keys(
                value,
                &[
                    "detour",
                    "bind_interface",
                    "inet4_bind_address",
                    "inet6_bind_address",
                    "bind_address_no_port",
                    "protect_path",
                    "routing_mark",
                    "reuse_addr",
                    "netns",
                    "connect_timeout",
                    "tcp_fast_open",
                    "tcp_multi_path",
                    "disable_tcp_keep_alive",
                    "tcp_keep_alive",
                    "tcp_keep_alive_interval",
                    "udp_fragment",
                    "domain_resolver",
                    "network_strategy",
                    "network_type",
                    "fallback_network_type",
                    "fallback_delay",
                    "domain_strategy",
                ],
            ) && valid_singbox_dial_fields_for_version(value, version)
                && valid_singbox_versioned_bind_addresses(value, version)
                && valid_singbox_domain_resolver(value.get("domain_resolver")))
    })
}

fn singbox_uuid_bytes(value: &str) -> Option<[u8; 16]> {
    let value = value.strip_prefix("urn:uuid:").unwrap_or(value);
    let value = if value.starts_with('{') && value.ends_with('}') {
        value.get(1..value.len().checked_sub(1)?)?
    } else {
        value
    };
    let compact = if value.len() == 36 {
        let bytes = value.as_bytes();
        if bytes[8] != b'-' || bytes[13] != b'-' || bytes[18] != b'-' || bytes[23] != b'-' {
            return None;
        }
        value
            .chars()
            .filter(|character| *character != '-')
            .collect::<String>()
    } else if value.len() == 32 && !value.contains('-') {
        value.to_owned()
    } else {
        return None;
    };
    let mut decoded = [0_u8; 16];
    let (pairs, remainder) = compact.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() || pairs.len() != decoded.len() {
        return None;
    }
    for (index, pair) in pairs.iter().enumerate() {
        let pair = std::str::from_utf8(pair).ok()?;
        decoded[index] = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(decoded)
}

fn valid_singbox_cloudflared_token(value: Option<&Value>) -> Option<bool> {
    let token = value?.as_str()?;
    if token.is_empty() {
        return None;
    }
    let normalized = token
        .chars()
        .filter(|character| !matches!(*character, '\r' | '\n'))
        .collect::<String>();
    let token_bytes = STANDARD.decode(normalized).ok()?;
    let token: Value = serde_json::from_slice(&token_bytes).ok()?;
    let account_tag = token.get("a").and_then(Value::as_str)?;
    if account_tag.is_empty() {
        return None;
    }
    match token.get("s") {
        None | Some(Value::Null) => {}
        Some(Value::String(secret)) => {
            let normalized_secret = secret
                .chars()
                .filter(|character| !matches!(*character, '\r' | '\n'))
                .collect::<String>();
            STANDARD.decode(normalized_secret).ok()?;
        }
        _ => return None,
    }
    let tunnel_id = token
        .get("t")
        .and_then(Value::as_str)
        .and_then(singbox_uuid_bytes)?;
    if tunnel_id.iter().all(|byte| *byte == 0) {
        return None;
    }
    match token.get("e") {
        None | Some(Value::Null) => Some(false),
        Some(Value::String(endpoint)) => Some(!endpoint.is_empty()),
        _ => None,
    }
}

fn valid_singbox_cloudflared_inbound(value: &Value, version: SingBoxVersion) -> bool {
    let Some(token_has_endpoint) = valid_singbox_cloudflared_token(value.get("token")) else {
        return false;
    };
    has_only_keys(
        value,
        &[
            "type",
            "tag",
            "token",
            "ha_connections",
            "protocol",
            "post_quantum",
            "edge_ip_version",
            "datagram_version",
            "grace_period",
            "region",
            "control_dialer",
            "tunnel_dialer",
        ],
    ) && value
        .get("ha_connections")
        .is_none_or(|field| field.is_null() || field.as_i64().is_some())
        && valid_singbox_tls_enum(
            value.get("protocol"),
            &["", "auto", "quic", "http2", "h2mux"],
        )
        && optional_bool(value.get("post_quantum"))
        && value
            .get("edge_ip_version")
            .is_none_or(|field| field.is_null() || matches!(field.as_i64(), Some(0 | 4 | 6)))
        && valid_singbox_tls_enum(value.get("datagram_version"), &["", "v2", "v3"])
        && valid_go_duration(value.get("grace_period"))
        && optional_string(value.get("region"))
        && !(token_has_endpoint
            && value
                .get("region")
                .and_then(Value::as_str)
                .is_some_and(|region| !region.is_empty()))
        && valid_singbox_cloudflared_dialer(value.get("control_dialer"), version)
        && valid_singbox_cloudflared_dialer(value.get("tunnel_dialer"), version)
}

fn decode_singbox_tailcat_key(value: &str) -> Option<Vec<u8>> {
    let normalized = value
        .chars()
        .filter(|character| !matches!(*character, '\r' | '\n'))
        .collect::<String>();
    let key = STANDARD.decode(normalized).ok()?;
    (key.len() == 32).then_some(key)
}

fn valid_singbox_tailcat_inbound(value: &Value, version: SingBoxVersion) -> bool {
    let private_key = value
        .get("private_key")
        .and_then(Value::as_str)
        .and_then(decode_singbox_tailcat_key);
    let users_valid = value.get("users").is_none_or(|users| {
        if users.is_null() {
            return true;
        }
        let Some(users) = users.as_array() else {
            return false;
        };
        let mut public_keys = std::collections::HashSet::new();
        users.iter().all(|user| {
            if !has_only_keys(user, &["name", "public_key"]) || !optional_string(user.get("name")) {
                return false;
            }
            let Some(public_key) = user
                .get("public_key")
                .and_then(Value::as_str)
                .and_then(decode_singbox_tailcat_key)
            else {
                return false;
            };
            public_key.iter().any(|byte| *byte != 0) && public_keys.insert(public_key)
        })
    });
    let valid_derp_server = |server: &Value| match server {
        Value::String(server) => !server.is_empty() && valid_singbox_server(server),
        Value::Object(_) => {
            has_only_keys(server, &["server", "server_port", "stun_port", "tls"])
                && server
                    .get("server")
                    .and_then(Value::as_str)
                    .is_some_and(|server| !server.is_empty() && valid_singbox_server(server))
                && ["server_port", "stun_port"].iter().all(|key| {
                    server.get(*key).is_none_or(|port| {
                        port.is_null() || port.as_u64().is_some_and(|port| port <= u16::MAX as u64)
                    })
                })
                && valid_singbox_http_client_tls(None, server.get("tls"), version)
        }
        _ => false,
    };
    let derp_servers_nonempty = value
        .get("derp_servers")
        .is_some_and(|servers| match servers {
            Value::String(server) => !server.is_empty(),
            Value::Object(_) => true,
            Value::Array(servers) => !servers.is_empty(),
            Value::Null => false,
            _ => false,
        });
    let derp_servers_valid = value.get("derp_servers").is_none_or(|servers| {
        servers.is_null()
            || match servers {
                Value::String(_) | Value::Object(_) => valid_derp_server(servers),
                Value::Array(servers) => servers.iter().all(valid_derp_server),
                _ => false,
            }
    });
    let derp_region = value
        .get("derp_region")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let derp_map_url = value
        .get("derp_map_url")
        .and_then(Value::as_str)
        .unwrap_or("");
    let derp_map_url_valid = derp_map_url.is_empty()
        || url::Url::parse(derp_map_url).is_ok_and(|url| {
            matches!(url.scheme(), "http" | "https")
                && url.host_str().is_some_and(|host| !host.is_empty())
        });
    let pre_shared_key_valid = match value.get("pre_shared_key") {
        None | Some(Value::Null) => true,
        Some(Value::String(key)) if key.is_empty() => true,
        Some(Value::String(key)) => decode_singbox_tailcat_key(key).is_some(),
        _ => false,
    };
    has_only_keys(
        value,
        &[
            "type",
            "tag",
            "private_key",
            "pre_shared_key",
            "users",
            "derp_map_url",
            "derp_region",
            "derp_servers",
            "http_client",
            "detour",
            "bind_interface",
            "inet4_bind_address",
            "inet6_bind_address",
            "bind_address_no_port",
            "protect_path",
            "routing_mark",
            "reuse_addr",
            "netns",
            "connect_timeout",
            "tcp_fast_open",
            "tcp_multi_path",
            "disable_tcp_keep_alive",
            "tcp_keep_alive",
            "tcp_keep_alive_interval",
            "udp_fragment",
            "domain_resolver",
            "network_strategy",
            "network_type",
            "fallback_network_type",
            "fallback_delay",
            "domain_strategy",
        ],
    ) && private_key
        .as_ref()
        .is_some_and(|key| key.iter().any(|byte| *byte != 0))
        && pre_shared_key_valid
        && users_valid
        && optional_string(value.get("derp_map_url"))
        && derp_map_url_valid
        && value.get("derp_region").is_none_or(|region| {
            region.is_null() || region.as_i64().is_some_and(|region| region >= 0)
        })
        && derp_servers_valid
        && valid_singbox_http_client_options(value.get("http_client"), version)
        && valid_singbox_dial_fields_for_version(value, version)
        && valid_singbox_versioned_bind_addresses(value, version)
        && valid_singbox_domain_resolver(value.get("domain_resolver"))
        && if derp_servers_nonempty {
            derp_region == 0
                && derp_map_url.is_empty()
                && value.get("http_client").is_none_or(Value::is_null)
        } else {
            derp_region > 0
        }
}

pub(super) fn valid_singbox_inbound(value: &Value, version: SingBoxVersion) -> bool {
    if !value.is_object() {
        return false;
    }
    let Some(kind) = value.get("type").and_then(Value::as_str) else {
        return false;
    };
    let stable_types = [
        "direct",
        "redirect",
        "tproxy",
        "tun",
        "socks",
        "http",
        "mixed",
        "shadowsocks",
        "snell",
        "vmess",
        "trojan",
        "naive",
        "shadowtls",
        "vless",
        "anytls",
        "hysteria",
        "tuic",
        "hysteria2",
        "cloudflared",
        "shadowsocksr",
    ];
    let beta_types = ["tailcat"];
    if !stable_types.contains(&kind)
        && !(version == SingBoxVersion::V1_15_0Beta4 && beta_types.contains(&kind))
    {
        return false;
    }
    if value
        .get("tag")
        .is_some_and(|tag| !optional_string(Some(tag)))
    {
        return false;
    }
    if kind == "shadowsocksr" {
        return false;
    }

    match kind {
        "tun" => return valid_singbox_tun_inbound(value, version),
        "cloudflared" => return valid_singbox_cloudflared_inbound(value, version),
        "tailcat" => {
            return version == SingBoxVersion::V1_15_0Beta4
                && valid_singbox_tailcat_inbound(value, version);
        }
        _ => {}
    }
    if !valid_singbox_listen_options(value) {
        return false;
    }

    match kind {
        "direct" => {
            has_only_keys(
                value,
                &[
                    "type",
                    "tag",
                    "listen",
                    "listen_port",
                    "bind_interface",
                    "routing_mark",
                    "reuse_addr",
                    "netns",
                    "disable_tcp_keep_alive",
                    "tcp_keep_alive",
                    "tcp_keep_alive_interval",
                    "tcp_fast_open",
                    "tcp_multi_path",
                    "udp_fragment",
                    "udp_timeout",
                    "detour",
                    "proxy_protocol",
                    "proxy_protocol_accept_no_header",
                    "sniff",
                    "sniff_override_destination",
                    "sniff_timeout",
                    "domain_strategy",
                    "udp_disable_domain_unmapping",
                    "network",
                    "override_address",
                    "override_port",
                ],
            ) && valid_singbox_string_enum_list(
                value.get("network").unwrap_or(&Value::Null),
                &["tcp", "udp"],
            ) && optional_string(value.get("override_address"))
                && value.get("override_port").is_none_or(|port| {
                    port.is_null() || port.as_u64().is_some_and(|port| port <= u16::MAX as u64)
                })
        }
        "redirect" => has_only_keys(
            value,
            &[
                "type",
                "tag",
                "listen",
                "listen_port",
                "bind_interface",
                "routing_mark",
                "reuse_addr",
                "netns",
                "disable_tcp_keep_alive",
                "tcp_keep_alive",
                "tcp_keep_alive_interval",
                "tcp_fast_open",
                "tcp_multi_path",
                "udp_fragment",
                "udp_timeout",
                "detour",
                "proxy_protocol",
                "proxy_protocol_accept_no_header",
                "sniff",
                "sniff_override_destination",
                "sniff_timeout",
                "domain_strategy",
                "udp_disable_domain_unmapping",
            ],
        ),
        "tproxy" => {
            has_only_keys(
                value,
                &[
                    "type",
                    "tag",
                    "listen",
                    "listen_port",
                    "bind_interface",
                    "routing_mark",
                    "reuse_addr",
                    "netns",
                    "disable_tcp_keep_alive",
                    "tcp_keep_alive",
                    "tcp_keep_alive_interval",
                    "tcp_fast_open",
                    "tcp_multi_path",
                    "udp_fragment",
                    "udp_timeout",
                    "detour",
                    "proxy_protocol",
                    "proxy_protocol_accept_no_header",
                    "sniff",
                    "sniff_override_destination",
                    "sniff_timeout",
                    "domain_strategy",
                    "udp_disable_domain_unmapping",
                    "network",
                    "udp_mapping",
                    "udp_filtering",
                    "udp_nat_max",
                ],
            ) && valid_singbox_string_enum_list(
                value.get("network").unwrap_or(&Value::Null),
                &["tcp", "udp"],
            ) && value.get("udp_mapping").is_none_or(|field| {
                field.is_null()
                    || valid_singbox_tls_enum(
                        Some(field),
                        &[
                            "",
                            "endpoint_independent",
                            "address_dependent",
                            "address_and_port_dependent",
                        ],
                    )
            }) && value.get("udp_filtering").is_none_or(|field| {
                field.is_null()
                    || valid_singbox_tls_enum(
                        Some(field),
                        &[
                            "",
                            "endpoint_independent",
                            "address_dependent",
                            "address_and_port_dependent",
                        ],
                    )
            }) && value.get("udp_nat_max").is_none_or(|maximum| {
                maximum.is_null()
                    || maximum
                        .as_u64()
                        .is_some_and(|maximum| maximum <= u32::MAX as u64)
            })
        }
        "socks" => {
            has_only_keys(
                value,
                &[
                    "type",
                    "tag",
                    "listen",
                    "listen_port",
                    "bind_interface",
                    "routing_mark",
                    "reuse_addr",
                    "netns",
                    "disable_tcp_keep_alive",
                    "tcp_keep_alive",
                    "tcp_keep_alive_interval",
                    "tcp_fast_open",
                    "tcp_multi_path",
                    "udp_fragment",
                    "udp_timeout",
                    "detour",
                    "proxy_protocol",
                    "proxy_protocol_accept_no_header",
                    "sniff",
                    "sniff_override_destination",
                    "sniff_timeout",
                    "domain_strategy",
                    "udp_disable_domain_unmapping",
                    "users",
                    "domain_resolver",
                ],
            ) && valid_singbox_auth_users(value.get("users"))
                && value.get("domain_resolver").is_none_or(|resolver| {
                    resolver.is_null() || valid_singbox_domain_resolver(Some(resolver))
                })
        }
        "http" | "mixed" => valid_singbox_http_mixed_inbound(value, version, kind == "http"),
        "shadowsocks" => valid_singbox_shadowsocks_inbound(value),
        "snell" => valid_singbox_snell_inbound(value),
        "vmess" => valid_singbox_vmess_inbound(value, version),
        "trojan" => valid_singbox_trojan_inbound(value, version),
        "naive" => valid_singbox_naive_inbound(value, version),
        "vless" => valid_singbox_vless_inbound(value, version),
        "anytls" => valid_singbox_anytls_inbound(value, version),
        "shadowtls" => valid_singbox_shadowtls_inbound(value, version),
        "hysteria" => valid_singbox_hysteria_inbound(value, version),
        "hysteria2" => valid_singbox_hysteria2_inbound(value, version),
        "tuic" => valid_singbox_tuic_inbound(value, version),
        _ => false,
    }
}

fn singbox_domain_resolver_server(value: &Value) -> Option<&str> {
    match value {
        Value::String(server) => Some(server),
        Value::Object(object) => object.get("server").and_then(Value::as_str),
        _ => None,
    }
}

fn singbox_outbound_reference_tag(value: &Value, version: SingBoxVersion) -> Option<&str> {
    match value {
        Value::Null => Some(""),
        Value::String(tag) => Some(tag),
        Value::Object(object) if version == SingBoxVersion::V1_15_0Beta4 => object
            .get("tag")
            .and_then(Value::as_str)
            .filter(|tag| !tag.is_empty()),
        _ => None,
    }
}

fn valid_singbox_urltest_durations(interval: Option<&Value>, idle_timeout: Option<&Value>) -> bool {
    if !valid_nonnegative_go_duration(interval) || !valid_nonnegative_go_duration(idle_timeout) {
        return false;
    }
    let Some(interval) = singbox_go_duration_nanos(interval) else {
        return false;
    };
    let Some(idle_timeout) = singbox_go_duration_nanos(idle_timeout) else {
        return false;
    };
    let interval = if interval == 0.0 {
        180_000_000_000.0
    } else {
        interval
    };
    let idle_timeout = if idle_timeout == 0.0 {
        1_800_000_000_000.0
    } else {
        idle_timeout
    };
    interval <= idle_timeout
}

fn valid_singbox_outbound_reference_parameters(
    reference: &Value,
    version: SingBoxVersion,
    endpoints: &[Value],
) -> bool {
    let Some(tag) = singbox_outbound_reference_tag(reference, version) else {
        return false;
    };
    let Some(object) = reference.as_object() else {
        return true;
    };
    if object.keys().all(|key| key == "tag") {
        return true;
    }
    let Some(endpoint) = endpoints
        .iter()
        .find(|endpoint| endpoint.get("tag").and_then(Value::as_str) == Some(tag))
    else {
        return false;
    };
    match endpoint.get("type").and_then(Value::as_str) {
        Some("wireguard") => {
            if !has_only_keys(reference, &["tag", "peer"]) {
                return false;
            }
            let Some(peer_tag) = reference
                .get("peer")
                .and_then(Value::as_str)
                .filter(|peer_tag| !peer_tag.is_empty())
            else {
                return false;
            };
            let Some(peers) = endpoint.get("peers").and_then(Value::as_array) else {
                return false;
            };
            peers
                .iter()
                .any(|peer| peer.get("tag").and_then(Value::as_str) == Some(peer_tag))
                && peers
                    .iter()
                    .all(|peer| peer.get("allowed_ips").is_none_or(Value::is_null))
        }
        Some("tailscale") => {
            has_only_keys(reference, &["tag", "exit_node"])
                && reference
                    .get("exit_node")
                    .and_then(Value::as_str)
                    .is_some_and(|exit_node| !exit_node.is_empty())
        }
        _ => false,
    }
}

fn singbox_outbound_reference_resolved_tag(
    reference: &Value,
    version: SingBoxVersion,
    known_tags: &std::collections::HashSet<String>,
    endpoints: &[Value],
) -> Option<String> {
    let tag = singbox_outbound_reference_tag(reference, version)?;
    if !valid_singbox_outbound_reference_parameters(reference, version, endpoints) {
        return None;
    }
    let Some(object) = reference.as_object() else {
        return Some(tag.to_owned());
    };
    if object.keys().all(|key| key == "tag") {
        return Some(tag.to_owned());
    }
    let endpoint = endpoints
        .iter()
        .find(|endpoint| endpoint.get("tag").and_then(Value::as_str) == Some(tag))?;
    match endpoint.get("type").and_then(Value::as_str)? {
        "wireguard" => {
            let peer_tag = reference.get("peer")?.as_str()?;
            let peers = endpoint.get("peers")?.as_array()?;
            let peer_index = peers
                .iter()
                .position(|peer| peer.get("tag").and_then(Value::as_str) == Some(peer_tag))?;
            if peer_index == 0 {
                Some(tag.to_owned())
            } else {
                let resolved_tag = format!("{tag}[peer={peer_tag}]");
                (!known_tags.contains(&resolved_tag)).then_some(resolved_tag)
            }
        }
        "tailscale" => {
            let exit_node = reference.get("exit_node")?.as_str()?;
            let resolved_tag = format!("{tag}[exit_node={exit_node}]");
            (!known_tags.contains(&resolved_tag)).then_some(resolved_tag)
        }
        _ => None,
    }
}

fn valid_singbox_outbound_group(
    value: &Value,
    version: SingBoxVersion,
    outbound_tags: &std::collections::HashSet<String>,
    endpoints: &[Value],
) -> bool {
    let kind = value.get("type").and_then(Value::as_str).unwrap_or("");
    let allowed: &[&str] = if kind == "selector" {
        &[
            "type",
            "tag",
            "outbounds",
            "default",
            "interrupt_exist_connections",
        ]
    } else {
        &[
            "type",
            "tag",
            "outbounds",
            "url",
            "interval",
            "tolerance",
            "idle_timeout",
            "interrupt_exist_connections",
        ]
    };
    let Some(references) = value.get("outbounds").and_then(Value::as_array) else {
        return false;
    };
    if !has_only_keys(value, allowed)
        || references.is_empty()
        || !optional_bool(value.get("interrupt_exist_connections"))
        || (kind == "urltest"
            && (!optional_string(value.get("url"))
                || !valid_singbox_urltest_durations(
                    value.get("interval"),
                    value.get("idle_timeout"),
                )
                || value.get("tolerance").is_some_and(|tolerance| {
                    !tolerance.is_null()
                        && tolerance
                            .as_u64()
                            .is_none_or(|tolerance| tolerance > u16::MAX as u64)
                })))
    {
        return false;
    }
    let group_tag = value.get("tag").and_then(Value::as_str).unwrap_or("");
    let mut members = std::collections::HashSet::<String>::new();
    for reference in references {
        let Some(tag) = singbox_outbound_reference_tag(reference, version) else {
            return false;
        };
        let Some(resolved_tag) =
            singbox_outbound_reference_resolved_tag(reference, version, outbound_tags, endpoints)
        else {
            return false;
        };
        if tag.is_empty()
            || tag == group_tag
            || resolved_tag == group_tag
            || !outbound_tags.contains(tag)
            || !members.insert(resolved_tag)
        {
            return false;
        }
    }
    if kind == "selector"
        && let Some(default) = value.get("default").filter(|default| !default.is_null())
    {
        let default_tag = if version == SingBoxVersion::V1_14_10 {
            let Some(default_tag) = default.as_str() else {
                return false;
            };
            default_tag.to_owned()
        } else {
            let Some(default_tag) =
                singbox_outbound_reference_resolved_tag(default, version, outbound_tags, endpoints)
            else {
                return false;
            };
            default_tag
        };
        if !default_tag.is_empty() && !members.contains(&default_tag) {
            return false;
        }
    }
    true
}

fn valid_singbox_tailcat_derp_server(value: &Value, version: SingBoxVersion) -> bool {
    match value {
        Value::String(server) => !server.is_empty() && valid_singbox_server(server),
        Value::Object(_) => {
            has_only_keys(value, &["server", "server_port", "stun_port", "tls"])
                && value
                    .get("server")
                    .and_then(Value::as_str)
                    .is_some_and(|server| !server.is_empty() && valid_singbox_server(server))
                && ["server_port", "stun_port"].iter().all(|key| {
                    value.get(*key).is_none_or(|port| {
                        port.is_null() || port.as_u64().is_some_and(|port| port <= u16::MAX as u64)
                    })
                })
                && valid_singbox_http_client_tls(None, value.get("tls"), version)
        }
        _ => false,
    }
}

fn valid_singbox_tailcat_outbound(value: &Value, version: SingBoxVersion) -> bool {
    if version != SingBoxVersion::V1_15_0Beta4 {
        return false;
    }
    let allowed = [
        "type",
        "tag",
        "private_key",
        "server_public_key",
        "server_disco_key",
        "pre_shared_key",
        "derp_map_url",
        "derp_region",
        "derp_servers",
        "http_client",
        "detour",
        "bind_interface",
        "inet4_bind_address",
        "inet6_bind_address",
        "bind_address_no_port",
        "protect_path",
        "routing_mark",
        "reuse_addr",
        "netns",
        "connect_timeout",
        "tcp_fast_open",
        "tcp_multi_path",
        "disable_tcp_keep_alive",
        "tcp_keep_alive",
        "tcp_keep_alive_interval",
        "udp_fragment",
        "domain_resolver",
        "network_strategy",
        "network_type",
        "fallback_network_type",
        "fallback_delay",
        "domain_strategy",
    ];
    let server_public_key_valid = value
        .get("server_public_key")
        .and_then(Value::as_str)
        .and_then(decode_singbox_tailcat_key)
        .is_some();
    let server_disco_key_valid = value
        .get("server_disco_key")
        .and_then(Value::as_str)
        .and_then(decode_singbox_tailcat_key)
        .is_some();
    let private_key_valid = value.get("private_key").is_none_or(|key| {
        key.is_null()
            || key
                .as_str()
                .is_some_and(|key| key.is_empty() || decode_singbox_tailcat_key(key).is_some())
    });
    let pre_shared_key_valid = value.get("pre_shared_key").is_none_or(|key| {
        key.is_null()
            || key
                .as_str()
                .is_some_and(|key| key.is_empty() || decode_singbox_tailcat_key(key).is_some())
    });
    let derp_servers_nonempty = value
        .get("derp_servers")
        .is_some_and(|servers| match servers {
            Value::String(_) | Value::Object(_) => true,
            Value::Array(servers) => !servers.is_empty(),
            _ => false,
        });
    let derp_servers_valid = value.get("derp_servers").is_none_or(|servers| {
        servers.is_null()
            || match servers {
                Value::String(_) | Value::Object(_) => {
                    valid_singbox_tailcat_derp_server(servers, version)
                }
                Value::Array(servers) => servers
                    .iter()
                    .all(|server| valid_singbox_tailcat_derp_server(server, version)),
                _ => false,
            }
    });
    let derp_region = value
        .get("derp_region")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let derp_map_url = value
        .get("derp_map_url")
        .and_then(Value::as_str)
        .unwrap_or("");
    has_only_keys(value, &allowed)
        && server_public_key_valid
        && server_disco_key_valid
        && private_key_valid
        && pre_shared_key_valid
        && optional_string(value.get("derp_map_url"))
        && value.get("derp_region").is_none_or(|region| {
            region.is_null() || region.as_i64().is_some_and(|region| region >= 0)
        })
        && derp_servers_valid
        && valid_singbox_http_client_options(value.get("http_client"), version)
        && valid_singbox_dial_fields_for_version(value, version)
        && if derp_servers_nonempty {
            derp_region == 0
                && derp_map_url.is_empty()
                && value.get("http_client").is_none_or(Value::is_null)
        } else {
            derp_region > 0
        }
}

fn valid_singbox_non_node_outbound(value: &Value, version: SingBoxVersion) -> bool {
    const DIALER_FIELDS: &[&str] = &[
        "detour",
        "bind_interface",
        "inet4_bind_address",
        "inet6_bind_address",
        "bind_address_no_port",
        "protect_path",
        "routing_mark",
        "reuse_addr",
        "netns",
        "connect_timeout",
        "tcp_fast_open",
        "tcp_multi_path",
        "disable_tcp_keep_alive",
        "tcp_keep_alive",
        "tcp_keep_alive_interval",
        "udp_fragment",
        "domain_resolver",
        "network_strategy",
        "network_type",
        "fallback_network_type",
        "fallback_delay",
        "domain_strategy",
    ];
    let kind = value.get("type").and_then(Value::as_str).unwrap_or("");
    match kind {
        "direct" => {
            let allowed = [
                "type",
                "tag",
                "override_address",
                "override_port",
                "proxy_protocol",
                "detour",
                "bind_interface",
                "inet4_bind_address",
                "inet6_bind_address",
                "bind_address_no_port",
                "protect_path",
                "routing_mark",
                "reuse_addr",
                "netns",
                "connect_timeout",
                "tcp_fast_open",
                "tcp_multi_path",
                "disable_tcp_keep_alive",
                "tcp_keep_alive",
                "tcp_keep_alive_interval",
                "udp_fragment",
                "domain_resolver",
                "network_strategy",
                "network_type",
                "fallback_network_type",
                "fallback_delay",
                "domain_strategy",
            ];
            has_only_keys(value, &allowed)
                && valid_singbox_dial_fields_for_version(value, version)
                && optional_string(value.get("override_address"))
                && value
                    .get("override_address")
                    .and_then(Value::as_str)
                    .is_none_or(str::is_empty)
                && value
                    .get("override_port")
                    .is_none_or(|port| port.is_null() || port.as_u64() == Some(0))
                && value
                    .get("proxy_protocol")
                    .is_none_or(|protocol| protocol.is_null() || protocol.as_u64() == Some(0))
        }
        "block" => has_only_keys(value, &["type", "tag"]),
        "bridge" => {
            has_only_keys(
                value,
                &[
                    "type",
                    "tag",
                    "interface",
                    "bridge_name",
                    "iproute2_table_index",
                    "iproute2_rule_index",
                ],
            ) && optional_string(value.get("interface"))
                && optional_string(value.get("bridge_name"))
                && ["iproute2_table_index", "iproute2_rule_index"]
                    .iter()
                    .all(|key| {
                        value.get(*key).is_none_or(|index| {
                            index.is_null()
                                || index.as_u64().is_some_and(|index| index <= u32::MAX as u64)
                        })
                    })
        }
        "selector" | "urltest" => true,
        "tor" => {
            let mut allowed = vec![
                "type",
                "tag",
                "executable_path",
                "extra_args",
                "data_directory",
                "torrc",
            ];
            allowed.extend_from_slice(DIALER_FIELDS);
            has_only_keys(value, &allowed)
                && valid_singbox_dial_fields_for_version(value, version)
                && optional_string(value.get("executable_path"))
                && optional_string(value.get("data_directory"))
                && value.get("extra_args").is_none_or(|args| {
                    args.is_null()
                        || args
                            .as_array()
                            .is_some_and(|args| args.iter().all(Value::is_string))
                })
                && value.get("torrc").is_none_or(|options| {
                    options.is_null()
                        || options
                            .as_object()
                            .is_some_and(|options| options.values().all(Value::is_string))
                })
        }
        _ => true,
    }
}

fn singbox_endpoint_uses_listener_detour(kind: &str) -> bool {
    matches!(
        kind,
        "openvpn-server" | "ikev2-server" | "sstp-server" | "masque-server"
    )
}

fn valid_singbox_outbound_dependency_graph(
    outbounds: &[Value],
    endpoints: &[Value],
    version: SingBoxVersion,
) -> bool {
    let mut known_tags = std::collections::HashSet::<String>::new();
    known_tags.extend(
        endpoints
            .iter()
            .filter_map(|endpoint| endpoint.get("tag").and_then(Value::as_str))
            .filter(|tag| !tag.is_empty())
            .map(str::to_owned),
    );
    known_tags.extend(
        outbounds
            .iter()
            .filter_map(|outbound| outbound.get("tag").and_then(Value::as_str))
            .filter(|tag| !tag.is_empty())
            .map(str::to_owned),
    );
    let mut dependencies = std::collections::HashMap::<String, Vec<String>>::new();
    for endpoint in endpoints {
        let Some(tag) = endpoint
            .get("tag")
            .and_then(Value::as_str)
            .filter(|tag| !tag.is_empty())
        else {
            continue;
        };
        let kind = endpoint.get("type").and_then(Value::as_str).unwrap_or("");
        let listener_endpoint = singbox_endpoint_uses_listener_detour(kind);
        let mut endpoint_dependencies = Vec::new();
        if !listener_endpoint && let Some(detour) = endpoint.get("detour") {
            if singbox_outbound_reference_resolved_tag(detour, version, &known_tags, endpoints)
                .is_none()
            {
                return false;
            }
            let Some(detour_tag) = singbox_outbound_reference_tag(detour, version) else {
                return false;
            };
            if !detour_tag.is_empty() {
                endpoint_dependencies.push(detour_tag.to_owned());
            }
        }
        for key in ["derp_dialer", "wireguard_dialer"] {
            if let Some(detour) = endpoint.get(key).and_then(|dialer| dialer.get("detour")) {
                if singbox_outbound_reference_resolved_tag(detour, version, &known_tags, endpoints)
                    .is_none()
                {
                    return false;
                }
                let Some(detour_tag) = singbox_outbound_reference_tag(detour, version) else {
                    return false;
                };
                if !detour_tag.is_empty() {
                    endpoint_dependencies.push(detour_tag.to_owned());
                }
            }
        }
        dependencies.insert(tag.to_owned(), endpoint_dependencies);
    }
    for outbound in outbounds {
        let Some(tag) = outbound
            .get("tag")
            .and_then(Value::as_str)
            .filter(|tag| !tag.is_empty())
        else {
            continue;
        };
        let kind = outbound.get("type").and_then(Value::as_str).unwrap_or("");
        let mut outbound_dependencies = Vec::new();
        if matches!(kind, "selector" | "urltest")
            && let Some(references) = outbound.get("outbounds").and_then(Value::as_array)
        {
            for reference in references {
                if singbox_outbound_reference_resolved_tag(
                    reference,
                    version,
                    &known_tags,
                    endpoints,
                )
                .is_none()
                {
                    return false;
                }
                let Some(reference) = singbox_outbound_reference_tag(reference, version) else {
                    return false;
                };
                if !reference.is_empty() {
                    outbound_dependencies.push(reference.to_owned());
                }
            }
        }
        if matches!(
            kind,
            "direct"
                | "socks"
                | "http"
                | "shadowsocks"
                | "snell"
                | "vmess"
                | "trojan"
                | "ssh"
                | "shadowtls"
                | "vless"
                | "anytls"
                | "naive"
                | "hysteria"
                | "hysteria2"
                | "tuic"
                | "tailcat"
                | "tor"
        ) && let Some(detour) = outbound.get("detour")
        {
            if singbox_outbound_reference_resolved_tag(detour, version, &known_tags, endpoints)
                .is_none()
            {
                return false;
            }
            let Some(detour_tag) = singbox_outbound_reference_tag(detour, version) else {
                return false;
            };
            if !detour_tag.is_empty() {
                outbound_dependencies.push(detour_tag.to_owned());
            }
        }
        dependencies.insert(tag.to_owned(), outbound_dependencies);
    }

    let mut remaining = std::collections::HashMap::<String, usize>::new();
    let mut dependents = std::collections::HashMap::<String, Vec<String>>::new();
    for (tag, references) in &dependencies {
        remaining.insert(tag.clone(), references.len());
        for reference in references {
            dependents
                .entry(reference.clone())
                .or_default()
                .push(tag.clone());
        }
    }

    let mut ready = std::collections::VecDeque::new();
    for (tag, count) in &remaining {
        if *count == 0 {
            ready.push_back(tag.clone());
        }
    }
    let mut visited = 0;
    while let Some(tag) = ready.pop_front() {
        visited += 1;
        if let Some(referencing_outbounds) = dependents.get(&tag) {
            for referencing_outbound in referencing_outbounds {
                let Some(count) = remaining.get_mut(referencing_outbound) else {
                    return false;
                };
                *count -= 1;
                if *count == 0 {
                    ready.push_back(referencing_outbound.clone());
                }
            }
        }
    }
    visited == dependencies.len()
}

#[cfg(test)]
pub(super) fn valid_singbox_dns_profile_references(root: &Value, version: SingBoxVersion) -> bool {
    if let Some(outbounds) = root.get("outbounds").and_then(Value::as_array) {
        for outbound in outbounds {
            let kind = outbound.get("type").and_then(Value::as_str).unwrap_or("");
            if matches!(kind, "vless" | "vmess" | "trojan" | "shadowsocks")
                && !valid_singbox_core_proxy_outbound(outbound, version)
            {
                return false;
            }
            if matches!(
                kind,
                "snell" | "ssh" | "socks" | "http" | "anytls" | "shadowtls" | "naive"
            ) && !valid_singbox_extended_proxy_outbound(outbound, version)
            {
                return false;
            }
            if matches!(kind, "hysteria" | "hysteria2" | "tuic")
                && !valid_singbox_quic_proxy_outbound(outbound, version)
            {
                return false;
            }
            if matches!(
                kind,
                "direct" | "block" | "bridge" | "selector" | "urltest" | "tor"
            ) && !valid_singbox_non_node_outbound(outbound, version)
            {
                return false;
            }
        }
    }
    valid_singbox_profile_references_for_import(root, version)
}

pub(super) fn valid_singbox_profile_references_for_import(
    root: &Value,
    version: SingBoxVersion,
) -> bool {
    let dns = match root.get("dns") {
        None => None,
        Some(dns) => {
            let Some(dns) = dns.as_object() else {
                return false;
            };
            Some(dns)
        }
    };

    let mut dns_server_tags = std::collections::HashSet::<String>::new();
    if let Some(dns) = dns
        && let Some(servers) = dns.get("servers").and_then(Value::as_array)
    {
        for server in servers {
            if let Some(tag) = server.get("tag").and_then(Value::as_str)
                && !tag.is_empty()
                && !dns_server_tags.insert(tag.to_owned())
            {
                return false;
            }
        }
    }

    let mut network_namespace_tags = std::collections::HashSet::<String>::new();
    if let Some(namespaces) = root.get("network_namespaces")
        && !namespaces.is_null()
    {
        let Some(namespaces) = namespaces.as_array() else {
            return false;
        };
        for namespace in namespaces {
            let Some(tag) = namespace
                .get("tag")
                .and_then(Value::as_str)
                .filter(|tag| !tag.is_empty())
            else {
                return false;
            };
            if !network_namespace_tags.insert(tag.to_owned()) {
                return false;
            }
        }
    }

    let mut endpoint_types = std::collections::HashMap::<String, String>::new();
    if let Some(endpoints) = root.get("endpoints").and_then(Value::as_array) {
        for endpoint in endpoints {
            let Some(tag) = endpoint
                .get("tag")
                .and_then(Value::as_str)
                .filter(|tag| !tag.is_empty())
            else {
                continue;
            };
            let Some(kind) = endpoint.get("type").and_then(Value::as_str) else {
                return false;
            };
            if endpoint_types
                .insert(tag.to_owned(), kind.to_owned())
                .is_some()
            {
                return false;
            }
        }
    }

    let mut service_types = std::collections::HashMap::<String, String>::new();
    if let Some(services) = root.get("services").and_then(Value::as_array) {
        for service in services {
            let Some(tag) = service
                .get("tag")
                .and_then(Value::as_str)
                .filter(|tag| !tag.is_empty())
            else {
                continue;
            };
            let Some(kind) = service.get("type").and_then(Value::as_str) else {
                return false;
            };
            if service_types
                .insert(tag.to_owned(), kind.to_owned())
                .is_some()
            {
                return false;
            }
        }
    }

    let mut rule_set_tags = std::collections::HashSet::<String>::new();
    let route_rule_sets = root
        .get("route")
        .and_then(|route| route.get("rule_set"))
        .and_then(Value::as_array);
    if let Some(rule_sets) = route_rule_sets {
        for rule_set in rule_sets {
            let Some(tag_value) = rule_set.get("tag") else {
                return false;
            };
            let Some(tags) = singbox_dns_string_values(tag_value) else {
                return false;
            };
            if tags.is_empty()
                || tags
                    .into_iter()
                    .any(|tag| tag.is_empty() || !rule_set_tags.insert(tag.to_owned()))
            {
                return false;
            }
        }
    }

    let mut inbound_tags = std::collections::HashSet::<String>::new();
    let mut inbound_types = std::collections::HashMap::<String, String>::new();
    let mut inbound_options = std::collections::HashMap::<String, &Value>::new();
    if let Some(inbounds) = root.get("inbounds").and_then(Value::as_array) {
        for inbound in inbounds {
            if let Some(tag) = inbound.get("tag").and_then(Value::as_str)
                && !tag.is_empty()
            {
                if !inbound_tags.insert(tag.to_owned()) {
                    return false;
                }
                let Some(kind) = inbound.get("type").and_then(Value::as_str) else {
                    return false;
                };
                inbound_types.insert(tag.to_owned(), kind.to_owned());
                inbound_options.insert(tag.to_owned(), inbound);
            }
        }
    }

    // Dialer-bearing root sections and services share the declared namespace
    // registry. Validate references without creating or entering namespaces.
    if let Some(ntp) = root.get("ntp")
        && let Some(tag) = ntp.get("netns").and_then(Value::as_str)
        && !tag.is_empty()
        && !network_namespace_tags.contains(tag)
    {
        return false;
    }
    if let Some(clients) = root.get("http_clients").and_then(Value::as_array) {
        for client in clients {
            if let Some(tag) = client.get("netns").and_then(Value::as_str)
                && !tag.is_empty()
                && !network_namespace_tags.contains(tag)
            {
                return false;
            }
        }
    }
    if let Some(services) = root.get("services").and_then(Value::as_array) {
        for service in services {
            if let Some(tag) = service.get("netns").and_then(Value::as_str)
                && !tag.is_empty()
                && !network_namespace_tags.contains(tag)
            {
                return false;
            }
        }
    }

    let mut certificate_provider_tags = std::collections::HashSet::<String>::new();
    if let Some(providers) = root.get("certificate_providers").and_then(Value::as_array) {
        for (index, provider) in providers.iter().enumerate() {
            let tag = provider
                .get("tag")
                .and_then(Value::as_str)
                .filter(|tag| !tag.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| index.to_string());
            if !certificate_provider_tags.insert(tag) {
                return false;
            }
        }
    }

    let mut http_client_tags = std::collections::HashSet::<String>::new();
    if let Some(http_clients) = root.get("http_clients").and_then(Value::as_array) {
        for http_client in http_clients {
            if let Some(tag) = http_client.get("tag").and_then(Value::as_str)
                && !tag.is_empty()
                && !http_client_tags.insert(tag.to_owned())
            {
                return false;
            }
        }
    }

    if let Some(providers) = root.get("certificate_providers").and_then(Value::as_array) {
        for provider in providers {
            if let Some(http_client_tag) = provider.get("http_client").and_then(Value::as_str)
                && !http_client_tags.contains(http_client_tag)
            {
                return false;
            }
        }
    }
    if let Some(services) = root.get("services").and_then(Value::as_array) {
        for service in services {
            if let Some(provider) = service
                .get("tls")
                .and_then(|tls| tls.get("certificate_provider"))
                .and_then(Value::as_str)
                && !provider.is_empty()
                && !certificate_provider_tags.contains(provider)
            {
                return false;
            }
        }
    }

    // Service HTTP requests use the same shared-client registry as providers
    // and remote rule sets. Inline client objects are validated by the service
    // schema; string forms must resolve to a declared top-level client.
    if let Some(services) = root.get("services").and_then(Value::as_array) {
        for service in services {
            let kind = service.get("type").and_then(Value::as_str).unwrap_or("");
            if kind == "api"
                && let Some(client) = service
                    .get("dashboard")
                    .and_then(Value::as_object)
                    .and_then(|dashboard| dashboard.get("http_client"))
                && let Some(tag) = client.as_str()
                && !tag.is_empty()
                && !http_client_tags.contains(tag)
            {
                return false;
            }
            if kind == "derp"
                && let Some(verify_urls) = service.get("verify_client_url")
            {
                let urls: Vec<&Value> = match verify_urls {
                    Value::Array(items) => items.iter().collect(),
                    other => vec![other],
                };
                for url in urls {
                    if let Some(tag) = url
                        .as_object()
                        .and_then(|object| object.get("tag"))
                        .and_then(Value::as_str)
                        && !tag.is_empty()
                        && !http_client_tags.contains(tag)
                    {
                        return false;
                    }
                }
            }
        }
    }
    // SSM API routes are keyed by URL path and point to managed Shadowsocks
    // multi-user inbounds; a mere existing inbound tag is insufficient.
    if let Some(services) = root.get("services").and_then(Value::as_array) {
        for service in services {
            if service.get("type").and_then(Value::as_str) != Some("ssm-api") {
                continue;
            }
            if let Some(servers) = service.get("servers").and_then(Value::as_object) {
                for inbound_tag in servers.values().filter_map(Value::as_str) {
                    if inbound_types.get(inbound_tag).map(String::as_str) != Some("shadowsocks") {
                        return false;
                    }
                    let Some(inbound) = inbound_options.get(inbound_tag).copied() else {
                        return false;
                    };
                    let managed = inbound.get("managed").and_then(Value::as_bool) == Some(true);
                    let users = inbound
                        .get("users")
                        .and_then(Value::as_array)
                        .is_some_and(|users| !users.is_empty());
                    let destinations = inbound
                        .get("destinations")
                        .and_then(Value::as_array)
                        .is_some_and(|destinations| !destinations.is_empty());
                    if !(managed || users)
                        || (managed && users)
                        || (managed && destinations)
                        || (users && destinations)
                    {
                        return false;
                    }
                }
            }
        }
    }

    let mut outbound_tags = std::collections::HashSet::<String>::new();
    let mut preferred_by_tags = std::collections::HashSet::<String>::new();
    if let Some(outbounds) = root.get("outbounds").and_then(Value::as_array) {
        for outbound in outbounds {
            if let Some(tag) = outbound
                .get("tag")
                .and_then(Value::as_str)
                .filter(|tag| !tag.is_empty())
            {
                if !outbound_tags.insert(tag.to_owned()) {
                    return false;
                }
                if outbound.get("type").and_then(Value::as_str) == Some("bridge")
                    && !preferred_by_tags.insert(tag.to_owned())
                {
                    return false;
                }
            }
        }
    }
    if endpoint_types.keys().any(|tag| outbound_tags.contains(tag)) {
        return false;
    }
    let mut outbound_reference_tags = outbound_tags.clone();
    outbound_reference_tags.extend(endpoint_types.keys().cloned());
    let profile_endpoints = root
        .get("endpoints")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let http_client_context = SingBoxHttpClientReferenceContext {
        version,
        http_client_tags: &http_client_tags,
        network_namespace_tags: &network_namespace_tags,
        dns_server_tags: &dns_server_tags,
        outbound_reference_tags: &outbound_reference_tags,
        endpoints: profile_endpoints,
    };
    let check_http_client = |client: Option<&Value>, allow_object_tag: bool| {
        valid_singbox_http_client_reference(client, &http_client_context, allow_object_tag)
    };
    if let Some(http_clients) = root.get("http_clients").and_then(Value::as_array)
        && !http_clients.iter().all(|client| {
            client.as_object().is_some_and(|object| {
                valid_singbox_http_client_dependencies(object, &http_client_context)
            })
        })
    {
        return false;
    }

    // Resolve shared references and dialer dependencies for inline HTTP-client
    // options in every consumer; top-level registry entries were validated
    // separately as complete client definitions.
    if let Some(providers) = root.get("certificate_providers").and_then(Value::as_array) {
        for provider in providers {
            if !check_http_client(provider.get("http_client"), false) {
                return false;
            }
        }
    }
    if let Some(services) = root.get("services").and_then(Value::as_array) {
        for service in services {
            if service.get("type").and_then(Value::as_str) == Some("api")
                && let Some(dashboard) = service.get("dashboard")
                && !check_http_client(dashboard.get("http_client"), false)
            {
                return false;
            }
            if service.get("type").and_then(Value::as_str) == Some("derp")
                && let Some(verify_urls) = service.get("verify_client_url")
            {
                let urls: Vec<&Value> = match verify_urls {
                    Value::Array(items) => items.iter().collect(),
                    other => vec![other],
                };
                for url in urls {
                    if url.is_object() && !check_http_client(Some(url), true) {
                        return false;
                    }
                }
            }
            if let Some(tls) = service.get("tls")
                && let Some(provider) = tls.get("certificate_provider")
                && !check_http_client(provider.get("http_client"), false)
            {
                return false;
            }
        }
    }
    for section in ["inbounds", "outbounds", "endpoints"] {
        if let Some(items) = root.get(section).and_then(Value::as_array) {
            for item in items {
                if let Some(tls) = item.get("tls")
                    && let Some(provider) = tls.get("certificate_provider")
                    && !check_http_client(provider.get("http_client"), false)
                {
                    return false;
                }
                let kind = item.get("type").and_then(Value::as_str).unwrap_or("");
                if kind == "tailcat" && !check_http_client(item.get("http_client"), false) {
                    return false;
                }
                if kind == "hysteria2"
                    && let Some(realm) = item.get("realm")
                {
                    if !check_http_client(realm.get("http_client"), false) {
                        return false;
                    }
                    if let Some(resolver) = realm.get("stun_domain_resolver") {
                        let Some(tag) = singbox_domain_resolver_server(resolver) else {
                            return false;
                        };
                        if !tag.is_empty() && !dns_server_tags.contains(tag) {
                            return false;
                        }
                    }
                }
            }
        }
    }
    if let Some(rule_sets) = root
        .get("route")
        .and_then(|route| route.get("rule_set"))
        .and_then(Value::as_array)
    {
        for rule_set in rule_sets {
            if rule_set.get("type").and_then(Value::as_str) == Some("remote")
                && !check_http_client(rule_set.get("http_client"), false)
            {
                return false;
            }
        }
    }

    // Shared root dialers use the same outbound/endpoint and DNS registries.
    if let Some(ntp) = root.get("ntp") {
        if let Some(detour) = ntp.get("detour").filter(|value| !value.is_null()) {
            if singbox_outbound_reference_resolved_tag(
                detour,
                version,
                &outbound_reference_tags,
                root.get("endpoints")
                    .and_then(Value::as_array)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]),
            )
            .is_none()
            {
                return false;
            }
            let Some(tag) = singbox_outbound_reference_tag(detour, version) else {
                return false;
            };
            if !tag.is_empty() && !outbound_reference_tags.contains(tag) {
                return false;
            }
        }
        if let Some(resolver) = ntp.get("domain_resolver") {
            let Some(server) = singbox_domain_resolver_server(resolver) else {
                return false;
            };
            if !server.is_empty() && !dns_server_tags.contains(server) {
                return false;
            }
        }
    }
    if let Some(clients) = root.get("http_clients").and_then(Value::as_array) {
        for client in clients {
            if let Some(detour) = client.get("detour").filter(|value| !value.is_null()) {
                if singbox_outbound_reference_resolved_tag(
                    detour,
                    version,
                    &outbound_reference_tags,
                    root.get("endpoints")
                        .and_then(Value::as_array)
                        .map(Vec::as_slice)
                        .unwrap_or(&[]),
                )
                .is_none()
                {
                    return false;
                }
                let Some(tag) = singbox_outbound_reference_tag(detour, version) else {
                    return false;
                };
                if !tag.is_empty() && !outbound_reference_tags.contains(tag) {
                    return false;
                }
            }
            if let Some(resolver) = client.get("domain_resolver") {
                let Some(server) = singbox_domain_resolver_server(resolver) else {
                    return false;
                };
                if !server.is_empty() && !dns_server_tags.contains(server) {
                    return false;
                }
            }
        }
    }
    if let Some(services) = root.get("services").and_then(Value::as_array) {
        for service in services {
            let kind = service.get("type").and_then(Value::as_str).unwrap_or("");
            if kind == "usbip-client" {
                if let Some(detour) = service.get("detour").filter(|value| !value.is_null()) {
                    if singbox_outbound_reference_resolved_tag(
                        detour,
                        version,
                        &outbound_reference_tags,
                        profile_endpoints,
                    )
                    .is_none()
                    {
                        return false;
                    }
                    let Some(tag) = singbox_outbound_reference_tag(detour, version) else {
                        return false;
                    };
                    if !tag.is_empty() && !outbound_reference_tags.contains(tag) {
                        return false;
                    }
                }
                if let Some(resolver) = service.get("domain_resolver")
                    && !resolver.is_null()
                {
                    let Some(tag) = singbox_domain_resolver_server(resolver) else {
                        return false;
                    };
                    if !tag.is_empty() && !dns_server_tags.contains(tag) {
                        return false;
                    }
                }
            } else if let Some(detour) = service.get("detour").and_then(Value::as_str)
                && !detour.is_empty()
                && !inbound_tags.contains(detour)
            {
                return false;
            }
            if kind == "derp"
                && let Some(stun) = service.get("stun")
            {
                if let Some(netns) = stun.get("netns").and_then(Value::as_str)
                    && !netns.is_empty()
                    && !network_namespace_tags.contains(netns)
                {
                    return false;
                }
                if let Some(detour) = stun.get("detour").and_then(Value::as_str)
                    && !detour.is_empty()
                    && !inbound_tags.contains(detour)
                {
                    return false;
                }
            }
            if service.get("type").and_then(Value::as_str) == Some("derp")
                && let Some(meshes) = service.get("mesh_with")
            {
                let meshes: Vec<&Value> = match meshes {
                    Value::Array(items) => items.iter().collect(),
                    Value::Object(_) => vec![meshes],
                    _ => Vec::new(),
                };
                for mesh in meshes {
                    if let Some(detour) = mesh.get("detour").filter(|value| !value.is_null()) {
                        if singbox_outbound_reference_resolved_tag(
                            detour,
                            version,
                            &outbound_reference_tags,
                            root.get("endpoints")
                                .and_then(Value::as_array)
                                .map(Vec::as_slice)
                                .unwrap_or(&[]),
                        )
                        .is_none()
                        {
                            return false;
                        }
                        let Some(tag) = singbox_outbound_reference_tag(detour, version) else {
                            return false;
                        };
                        if !tag.is_empty() && !outbound_reference_tags.contains(tag) {
                            return false;
                        }
                    }
                    if let Some(netns) = mesh.get("netns").and_then(Value::as_str)
                        && !netns.is_empty()
                        && !network_namespace_tags.contains(netns)
                    {
                        return false;
                    }
                }
            }
        }
    }
    if let Some(dns) = dns
        && let Some(servers) = dns.get("servers").and_then(Value::as_array)
    {
        for server in servers {
            if let Some(detour) = server.get("detour").filter(|value| !value.is_null()) {
                if singbox_outbound_reference_resolved_tag(
                    detour,
                    version,
                    &outbound_reference_tags,
                    root.get("endpoints")
                        .and_then(Value::as_array)
                        .map(Vec::as_slice)
                        .unwrap_or(&[]),
                )
                .is_none()
                {
                    return false;
                }
                let Some(detour_tag) = singbox_outbound_reference_tag(detour, version) else {
                    return false;
                };
                if !detour_tag.is_empty() && !outbound_reference_tags.contains(detour_tag) {
                    return false;
                }
            }
            if let Some(netns) = server.get("netns").and_then(Value::as_str)
                && !netns.is_empty()
                && !network_namespace_tags.contains(netns)
            {
                return false;
            }
            if let Some(resolver) = server.get("domain_resolver") {
                let Some(tag) = singbox_domain_resolver_server(resolver) else {
                    return false;
                };
                if !tag.is_empty() && !dns_server_tags.contains(tag) {
                    return false;
                }
            }
        }
    }

    // DNS domain-resolver references form a dependency graph. Reject cycles
    // instead of accepting a profile that can recurse while resolving hosts.
    let mut dns_resolver_edges = std::collections::HashMap::<String, String>::new();
    if let Some(dns) = dns
        && let Some(servers) = dns.get("servers").and_then(Value::as_array)
    {
        for server in servers {
            let Some(tag) = server.get("tag").and_then(Value::as_str) else {
                continue;
            };
            if let Some(resolver) = server.get("domain_resolver") {
                let Some(target) = singbox_domain_resolver_server(resolver) else {
                    return false;
                };
                if !target.is_empty() {
                    if target == tag || !dns_server_tags.contains(target) {
                        return false;
                    }
                    dns_resolver_edges.insert(tag.to_owned(), target.to_owned());
                }
            }
        }
    }
    for start in dns_resolver_edges.keys() {
        let mut visited = std::collections::HashSet::<String>::new();
        let mut current = start.as_str();
        while let Some(next) = dns_resolver_edges.get(current) {
            if !visited.insert(current.to_owned()) {
                return false;
            }
            current = next;
        }
    }

    let endpoints = root
        .get("endpoints")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let outbounds = root
        .get("outbounds")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    if let Some(outbounds) = root.get("outbounds").and_then(Value::as_array) {
        for outbound in outbounds {
            let kind = outbound.get("type").and_then(Value::as_str).unwrap_or("");
            if matches!(
                kind,
                "direct" | "block" | "bridge" | "selector" | "urltest" | "tor"
            ) && !valid_singbox_non_node_outbound(outbound, version)
            {
                return false;
            }
            if matches!(kind, "selector" | "urltest")
                && !valid_singbox_outbound_group(
                    outbound,
                    version,
                    &outbound_reference_tags,
                    endpoints,
                )
            {
                return false;
            }
            if kind == "tailcat"
                && version == SingBoxVersion::V1_15_0Beta4
                && !valid_singbox_tailcat_outbound(outbound, version)
            {
                return false;
            }
            if matches!(
                kind,
                "direct"
                    | "socks"
                    | "http"
                    | "shadowsocks"
                    | "snell"
                    | "vmess"
                    | "trojan"
                    | "naive"
                    | "tor"
                    | "ssh"
                    | "shadowtls"
                    | "vless"
                    | "anytls"
                    | "hysteria"
                    | "hysteria2"
                    | "tuic"
                    | "tailcat"
            ) {
                if !valid_singbox_dial_fields_for_version(outbound, version) {
                    return false;
                }
                if let Some(detour) = outbound.get("detour") {
                    let Some(detour_tag) = singbox_outbound_reference_tag(detour, version) else {
                        return false;
                    };
                    let outbound_tag = outbound.get("tag").and_then(Value::as_str).unwrap_or("");
                    if !detour_tag.is_empty()
                        && (detour_tag == outbound_tag
                            || !outbound_reference_tags.contains(detour_tag))
                    {
                        return false;
                    }
                    if kind == "direct"
                        && outbounds.iter().any(|target| {
                            target.get("tag").and_then(Value::as_str) == Some(detour_tag)
                                && target.get("type").and_then(Value::as_str) == Some("block")
                        })
                    {
                        return false;
                    }
                }
            }
        }
    }
    if !valid_singbox_outbound_dependency_graph(outbounds, endpoints, version) {
        return false;
    }

    const STABLE_PREFERRED_ENDPOINT_TYPES: &[&str] =
        &["wireguard", "openconnect", "openvpn-client", "tailscale"];
    const BETA_PREFERRED_ENDPOINT_TYPES: &[&str] = &[
        "ikev2-client",
        "ikev2-server",
        "sstp-client",
        "sstp-server",
        "masque-client",
        "masque-server",
    ];
    if let Some(endpoints) = root.get("endpoints").and_then(Value::as_array) {
        for endpoint in endpoints {
            let kind = endpoint.get("type").and_then(Value::as_str).unwrap_or("");
            let listener_endpoint = singbox_endpoint_uses_listener_detour(kind);
            if let Some(detour) = endpoint.get("detour") {
                if listener_endpoint {
                    let Some(detour_tag) = detour.as_str() else {
                        return false;
                    };
                    if !detour_tag.is_empty() && !inbound_tags.contains(detour_tag) {
                        return false;
                    }
                } else {
                    if singbox_outbound_reference_resolved_tag(
                        detour,
                        version,
                        &outbound_reference_tags,
                        endpoints,
                    )
                    .is_none()
                    {
                        return false;
                    }
                    let Some(detour_tag) = singbox_outbound_reference_tag(detour, version) else {
                        return false;
                    };
                    if !detour_tag.is_empty() && !outbound_reference_tags.contains(detour_tag) {
                        return false;
                    }
                }
            }
            for dialer_key in ["", "derp_dialer", "wireguard_dialer"] {
                let dialer = if dialer_key.is_empty() {
                    Some(endpoint)
                } else {
                    endpoint.get(dialer_key).filter(|value| !value.is_null())
                };
                let Some(dialer) = dialer else {
                    continue;
                };
                if let Some(netns) = dialer.get("netns").and_then(Value::as_str)
                    && !netns.is_empty()
                    && !network_namespace_tags.contains(netns)
                {
                    return false;
                }
                if let Some(resolver) = dialer.get("domain_resolver")
                    && !resolver.is_null()
                {
                    let Some(server) = singbox_domain_resolver_server(resolver) else {
                        return false;
                    };
                    if !server.is_empty() && !dns_server_tags.contains(server) {
                        return false;
                    }
                }
                if !dialer_key.is_empty()
                    && let Some(detour) = dialer.get("detour")
                {
                    if singbox_outbound_reference_resolved_tag(
                        detour,
                        version,
                        &outbound_reference_tags,
                        endpoints,
                    )
                    .is_none()
                    {
                        return false;
                    }
                    let Some(detour_tag) = singbox_outbound_reference_tag(detour, version) else {
                        return false;
                    };
                    if !detour_tag.is_empty() && !outbound_reference_tags.contains(detour_tag) {
                        return false;
                    }
                }
            }
            if let Some(provider) = endpoint.get("certificate_provider") {
                match provider {
                    Value::String(tag) => {
                        if !tag.is_empty() && !certificate_provider_tags.contains(tag) {
                            return false;
                        }
                    }
                    Value::Object(provider) => {
                        if let Some(http_client_tag) =
                            provider.get("http_client").and_then(Value::as_str)
                            && !http_client_tag.is_empty()
                            && !http_client_tags.contains(http_client_tag)
                        {
                            return false;
                        }
                    }
                    Value::Null => {}
                    _ => return false,
                }
            }
            if let Some(tls) = singbox_inbound_tls_options(endpoint.get("tls"))
                && let Some(provider) = tls.get("certificate_provider").and_then(Value::as_str)
                && !provider.is_empty()
                && !certificate_provider_tags.contains(provider)
            {
                return false;
            }
            if let Some(tls) = singbox_inbound_tls_options(endpoint.get("tls"))
                && let Some(provider) = tls.get("certificate_provider").and_then(Value::as_object)
                && let Some(http_client_tag) = provider.get("http_client").and_then(Value::as_str)
                && !http_client_tag.is_empty()
                && !http_client_tags.contains(http_client_tag)
            {
                return false;
            }
        }
    }
    for (tag, kind) in &endpoint_types {
        let supports_preferred_routes = STABLE_PREFERRED_ENDPOINT_TYPES.contains(&kind.as_str())
            || (version == SingBoxVersion::V1_15_0Beta4
                && BETA_PREFERRED_ENDPOINT_TYPES.contains(&kind.as_str()));
        if supports_preferred_routes && !preferred_by_tags.insert(tag.clone()) {
            return false;
        }
    }
    if let Some(route) = root.get("route").and_then(Value::as_object)
        && let Some(tag) = route.get("default_http_client").and_then(Value::as_str)
        && !tag.is_empty()
        && !http_client_tags.contains(tag)
    {
        return false;
    }
    if let Some(detour) = root
        .get("experimental")
        .and_then(Value::as_object)
        .and_then(|experimental| experimental.get("clash_api"))
        .and_then(Value::as_object)
        .and_then(|clash_api| clash_api.get("external_ui_download_detour"))
    {
        if singbox_outbound_reference_resolved_tag(
            detour,
            version,
            &outbound_reference_tags,
            endpoints,
        )
        .is_none()
        {
            return false;
        }
        let Some(detour_tag) = singbox_outbound_reference_tag(detour, version) else {
            return false;
        };
        if !detour_tag.is_empty() && !outbound_reference_tags.contains(detour_tag) {
            return false;
        }
    }
    if let Some(resolver) = root
        .get("route")
        .and_then(Value::as_object)
        .and_then(|route| route.get("default_domain_resolver"))
    {
        let server_tag = match resolver {
            Value::String(tag) => tag.as_str(),
            Value::Object(options) => options.get("server").and_then(Value::as_str).unwrap_or(""),
            _ => "",
        };
        if !server_tag.is_empty() && !dns_server_tags.contains(server_tag) {
            return false;
        }
    }

    if let Some(rule_sets) = route_rule_sets {
        for rule_set in rule_sets {
            if rule_set.get("type").and_then(Value::as_str) != Some("remote") {
                continue;
            }
            if let Some(http_client_tag) = rule_set.get("http_client").and_then(Value::as_str)
                && !http_client_tags.contains(http_client_tag)
            {
                return false;
            }
            if let Some(download_detour) = rule_set.get("download_detour") {
                if singbox_outbound_reference_resolved_tag(
                    download_detour,
                    version,
                    &outbound_reference_tags,
                    endpoints,
                )
                .is_none()
                {
                    return false;
                }
                let Some(download_detour) =
                    singbox_outbound_reference_tag(download_detour, version)
                else {
                    return false;
                };
                if !download_detour.is_empty() && !outbound_reference_tags.contains(download_detour)
                {
                    return false;
                }
            }
        }
    }

    if let Some(route) = root.get("route").and_then(Value::as_object)
        && let Some(final_reference) = route.get("final")
    {
        if singbox_outbound_reference_resolved_tag(
            final_reference,
            version,
            &outbound_reference_tags,
            endpoints,
        )
        .is_none()
        {
            return false;
        }
        let Some(final_tag) = singbox_outbound_reference_tag(final_reference, version) else {
            return false;
        };
        if !final_tag.is_empty() && !outbound_reference_tags.contains(final_tag) {
            return false;
        }
    }
    if let Some(route) = root.get("route").and_then(Value::as_object) {
        for key in ["geoip", "geosite"] {
            if let Some(download_detour) = route
                .get(key)
                .and_then(|options| options.get("download_detour"))
            {
                if singbox_outbound_reference_resolved_tag(
                    download_detour,
                    version,
                    &outbound_reference_tags,
                    endpoints,
                )
                .is_none()
                {
                    return false;
                }
                let Some(download_detour) =
                    singbox_outbound_reference_tag(download_detour, version)
                else {
                    return false;
                };
                if !download_detour.is_empty() && !outbound_reference_tags.contains(download_detour)
                {
                    return false;
                }
            }
        }
        if let Some(rules) = route.get("rules").and_then(Value::as_array)
            && !rules.iter().all(|rule| {
                valid_singbox_route_rule_references(
                    rule,
                    &SingBoxRouteReferenceContext {
                        inbound_tags: &inbound_tags,
                        outbound_tags: &outbound_reference_tags,
                        dns_server_tags: &dns_server_tags,
                        rule_set_tags: &rule_set_tags,
                        preferred_by_tags: &preferred_by_tags,
                        endpoints,
                        version,
                    },
                    true,
                )
            })
        {
            return false;
        }
    }

    if let Some(inbounds) = root.get("inbounds").and_then(Value::as_array) {
        for inbound in inbounds {
            if inbound.get("type").and_then(Value::as_str) != Some("tailcat")
                && let Some(detour) = inbound.get("detour").and_then(Value::as_str)
                && !detour.is_empty()
                && !inbound_tags.contains(detour)
            {
                return false;
            }
            if let Some(resolver) = inbound.get("domain_resolver")
                && !resolver.is_null()
            {
                let Some(server) = singbox_domain_resolver_server(resolver) else {
                    return false;
                };
                if !server.is_empty() && !dns_server_tags.contains(server) {
                    return false;
                }
            }
            if let Some(tls) = singbox_inbound_tls_options(inbound.get("tls"))
                && let Some(provider) = tls.get("certificate_provider").and_then(Value::as_str)
                && !certificate_provider_tags.contains(provider)
            {
                return false;
            }
            if let Some(tls) = singbox_inbound_tls_options(inbound.get("tls"))
                && let Some(provider) = tls.get("certificate_provider").and_then(Value::as_object)
                && let Some(http_client_tag) = provider.get("http_client").and_then(Value::as_str)
                && !http_client_tags.contains(http_client_tag)
            {
                return false;
            }
            if let Some(handshake) = singbox_inbound_tls_options(inbound.get("tls"))
                .and_then(|tls| tls.get("reality"))
                .and_then(|reality| reality.get("handshake"))
            {
                if let Some(detour) = handshake.get("detour") {
                    if singbox_outbound_reference_resolved_tag(
                        detour,
                        version,
                        &outbound_reference_tags,
                        endpoints,
                    )
                    .is_none()
                    {
                        return false;
                    }
                    let Some(detour_tag) = singbox_outbound_reference_tag(detour, version) else {
                        return false;
                    };
                    if !detour_tag.is_empty() && !outbound_reference_tags.contains(detour_tag) {
                        return false;
                    }
                }
                if let Some(resolver) = handshake.get("domain_resolver")
                    && !resolver.is_null()
                {
                    let Some(server) = singbox_domain_resolver_server(resolver) else {
                        return false;
                    };
                    if !server.is_empty() && !dns_server_tags.contains(server) {
                        return false;
                    }
                }
            }
        }
    }

    if let Some(outbounds) = root.get("outbounds").and_then(Value::as_array) {
        for outbound in outbounds {
            let kind = outbound.get("type").and_then(Value::as_str).unwrap_or("");
            if !matches!(
                kind,
                "direct"
                    | "socks"
                    | "http"
                    | "shadowsocks"
                    | "snell"
                    | "vmess"
                    | "trojan"
                    | "naive"
                    | "tor"
                    | "ssh"
                    | "shadowtls"
                    | "vless"
                    | "anytls"
                    | "hysteria"
                    | "hysteria2"
                    | "tuic"
                    | "tailcat"
            ) {
                continue;
            }
            if let Some(netns) = outbound.get("netns").and_then(Value::as_str)
                && !netns.is_empty()
                && !network_namespace_tags.contains(netns)
            {
                return false;
            }
            if let Some(resolver) = outbound.get("domain_resolver")
                && !resolver.is_null()
            {
                let Some(server) = singbox_domain_resolver_server(resolver) else {
                    return false;
                };
                if !server.is_empty() && !dns_server_tags.contains(server) {
                    return false;
                }
            }
            let http_client_reference = if kind == "tailcat" {
                outbound.get("http_client")
            } else if kind == "hysteria2" {
                outbound
                    .get("realm")
                    .and_then(|realm| realm.get("http_client"))
            } else {
                None
            };
            if let Some(tag) = http_client_reference.and_then(Value::as_str)
                && !tag.is_empty()
                && !http_client_tags.contains(tag)
            {
                return false;
            }
        }
    }

    if let Some(inbounds) = root.get("inbounds").and_then(Value::as_array) {
        for inbound in inbounds {
            let kind = inbound.get("type").and_then(Value::as_str).unwrap_or("");
            if let Some(netns) = inbound.get("netns").and_then(Value::as_str)
                && !netns.is_empty()
                && !network_namespace_tags.contains(netns)
            {
                return false;
            }
            if kind == "tun" {
                for key in ["route_address_set", "route_exclude_address_set"] {
                    if let Some(value) = inbound.get(key) {
                        let Some(tags) = singbox_dns_string_values(value) else {
                            return false;
                        };
                        if tags.iter().any(|tag| !rule_set_tags.contains(*tag)) {
                            return false;
                        }
                    }
                }
            }

            let dialer_keys: &[&str] = if kind == "cloudflared" {
                &["control_dialer", "tunnel_dialer"][..]
            } else if kind == "tailcat" {
                &[""][..]
            } else {
                &[][..]
            };
            for key in dialer_keys {
                let dialer = if key.is_empty() {
                    Some(inbound)
                } else {
                    inbound.get(*key)
                };
                let Some(dialer) = dialer else {
                    continue;
                };
                if let Some(detour) = dialer.get("detour") {
                    if singbox_outbound_reference_resolved_tag(
                        detour,
                        version,
                        &outbound_reference_tags,
                        endpoints,
                    )
                    .is_none()
                    {
                        return false;
                    }
                    let Some(detour_tag) = singbox_outbound_reference_tag(detour, version) else {
                        return false;
                    };
                    if !detour_tag.is_empty() && !outbound_reference_tags.contains(detour_tag) {
                        return false;
                    }
                }
                if let Some(netns) = dialer.get("netns").and_then(Value::as_str)
                    && !netns.is_empty()
                    && !network_namespace_tags.contains(netns)
                {
                    return false;
                }
                if let Some(resolver) = dialer.get("domain_resolver")
                    && !resolver.is_null()
                {
                    let Some(server) = singbox_domain_resolver_server(resolver) else {
                        return false;
                    };
                    if !server.is_empty() && !dns_server_tags.contains(server) {
                        return false;
                    }
                }
            }

            if kind == "tailcat"
                && let Some(http_client) = inbound.get("http_client")
            {
                let http_client_tag = match http_client {
                    Value::String(tag) => Some(tag.as_str()),
                    Value::Object(object) => object.get("tag").and_then(Value::as_str),
                    _ => None,
                };
                if let Some(tag) = http_client_tag
                    && !tag.is_empty()
                    && !http_client_tags.contains(tag)
                {
                    return false;
                }
            }
        }
    }

    if let Some(dns) = dns
        && let Some(servers) = dns.get("servers").and_then(Value::as_array)
    {
        for server in servers {
            let kind = server.get("type").and_then(Value::as_str).unwrap_or("");
            match kind {
                "tailscale" | "openconnect" | "openvpn" | "ikev2" | "sstp" => {
                    if matches!(kind, "ikev2" | "sstp") && version != SingBoxVersion::V1_15_0Beta4 {
                        return false;
                    }
                    let endpoint_tag = server.get("endpoint").and_then(Value::as_str).unwrap_or("");
                    let Some(expected_type) = (match kind {
                        "tailscale" => Some("tailscale"),
                        "openconnect" => Some("openconnect"),
                        "openvpn" => Some("openvpn-client"),
                        "ikev2" => Some("ikev2-client"),
                        "sstp" => Some("sstp-client"),
                        _ => None,
                    }) else {
                        return false;
                    };
                    if endpoint_types.get(endpoint_tag).map(String::as_str) != Some(expected_type) {
                        return false;
                    }
                }
                "resolved" => {
                    let service_tag = server.get("service").and_then(Value::as_str).unwrap_or("");
                    if service_types.get(service_tag).map(String::as_str) != Some("resolved") {
                        return false;
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(dns) = dns
        && let Some(rules) = dns.get("rules").and_then(Value::as_array)
    {
        for rule in rules {
            if !valid_singbox_dns_rule_set_references(rule, &rule_set_tags)
                || !valid_singbox_preferred_by_references(rule, &preferred_by_tags)
            {
                return false;
            }
        }
    }
    true
}

struct SingBoxRouteReferenceContext<'a> {
    inbound_tags: &'a std::collections::HashSet<String>,
    outbound_tags: &'a std::collections::HashSet<String>,
    dns_server_tags: &'a std::collections::HashSet<String>,
    rule_set_tags: &'a std::collections::HashSet<String>,
    preferred_by_tags: &'a std::collections::HashSet<String>,
    endpoints: &'a [Value],
    version: SingBoxVersion,
}

fn valid_singbox_route_rule_references(
    rule: &Value,
    context: &SingBoxRouteReferenceContext<'_>,
    has_action: bool,
) -> bool {
    for (field, allowed) in [
        ("inbound", context.inbound_tags),
        ("rule_set", context.rule_set_tags),
        ("preferred_by", context.preferred_by_tags),
    ] {
        if let Some(value) = rule.get(field)
            && singbox_dns_string_values(value).is_none_or(|tags| {
                tags.into_iter()
                    .any(|tag| tag.is_empty() || !allowed.contains(tag))
            })
        {
            return false;
        }
    }

    if has_action {
        let action = rule
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("route");
        match action {
            "route" => {
                let Some(outbound_reference) = rule.get("outbound") else {
                    return false;
                };
                if singbox_outbound_reference_resolved_tag(
                    outbound_reference,
                    context.version,
                    context.outbound_tags,
                    context.endpoints,
                )
                .is_none()
                {
                    return false;
                }
                let Some(outbound) =
                    singbox_outbound_reference_tag(outbound_reference, context.version)
                else {
                    return false;
                };
                if outbound.is_empty() || !context.outbound_tags.contains(outbound) {
                    return false;
                }
            }
            "bypass" => {
                if let Some(outbound_reference) = rule.get("outbound") {
                    if singbox_outbound_reference_resolved_tag(
                        outbound_reference,
                        context.version,
                        context.outbound_tags,
                        context.endpoints,
                    )
                    .is_none()
                    {
                        return false;
                    }
                    let Some(outbound) =
                        singbox_outbound_reference_tag(outbound_reference, context.version)
                    else {
                        return false;
                    };
                    if !outbound.is_empty() && !context.outbound_tags.contains(outbound) {
                        return false;
                    }
                }
            }
            "resolve" => {
                if let Some(server) = rule.get("server").and_then(Value::as_str)
                    && !server.is_empty()
                    && !context.dns_server_tags.contains(server)
                {
                    return false;
                }
            }
            _ => {}
        }
    }

    rule.get("rules")
        .and_then(Value::as_array)
        .is_none_or(|rules| {
            rules
                .iter()
                .all(|rule| valid_singbox_route_rule_references(rule, context, false))
        })
}

fn valid_singbox_preferred_by_references(
    rule: &Value,
    preferred_by_tags: &std::collections::HashSet<String>,
) -> bool {
    if let Some(value) = rule.get("preferred_by")
        && singbox_dns_string_values(value).is_none_or(|tags| {
            tags.into_iter()
                .any(|tag| tag.is_empty() || !preferred_by_tags.contains(tag))
        })
    {
        return false;
    }
    rule.get("rules")
        .and_then(Value::as_array)
        .is_none_or(|rules| {
            rules
                .iter()
                .all(|rule| valid_singbox_preferred_by_references(rule, preferred_by_tags))
        })
}

fn valid_singbox_dns_rule_set_references(
    rule: &Value,
    rule_set_tags: &std::collections::HashSet<String>,
) -> bool {
    if let Some(tag_value) = rule.get("rule_set")
        && singbox_dns_string_values(tag_value).is_none_or(|tags| {
            tags.into_iter()
                .any(|tag| tag.is_empty() || !rule_set_tags.contains(tag))
        })
    {
        return false;
    }
    rule.get("rules")
        .and_then(Value::as_array)
        .is_none_or(|rules| {
            rules
                .iter()
                .all(|rule| valid_singbox_dns_rule_set_references(rule, rule_set_tags))
        })
}

fn valid_singbox_dns_references(value: &Value) -> bool {
    let mut server_types = std::collections::HashMap::<String, String>::new();
    let mut first_server = None;
    if let Some(servers) = value.get("servers").and_then(Value::as_array) {
        for server in servers {
            let Some(tag) = server.get("tag").and_then(Value::as_str) else {
                return false;
            };
            let Some(kind) = server.get("type").and_then(Value::as_str) else {
                return false;
            };
            if tag.is_empty()
                || server_types
                    .insert(tag.to_owned(), kind.to_owned())
                    .is_some()
            {
                return false;
            }
            first_server.get_or_insert_with(|| tag.to_owned());
        }
    }
    let final_tag = value.get("final").and_then(Value::as_str).unwrap_or("");
    if !final_tag.is_empty() && !server_types.contains_key(final_tag) {
        return false;
    }
    let default_tag = if final_tag.is_empty() {
        first_server.as_deref()
    } else {
        Some(final_tag)
    };
    if default_tag
        .and_then(|tag| server_types.get(tag))
        .is_some_and(|kind| kind == "fakeip")
    {
        return false;
    }

    let mut evaluate_tags = std::collections::HashSet::<String>::new();
    let mut anonymous_evaluate = false;
    if let Some(rules) = value.get("rules").and_then(Value::as_array) {
        for rule in rules {
            if !valid_singbox_dns_rule_references(
                rule,
                &server_types,
                &mut evaluate_tags,
                &mut anonymous_evaluate,
                false,
            ) {
                return false;
            }
        }
    }
    true
}

fn singbox_dns_rule_tree_has_tagged_response_match(rule: &Value) -> bool {
    rule.get("match_response").and_then(Value::as_str).is_some()
        || rule
            .get("rules")
            .and_then(Value::as_array)
            .is_some_and(|rules| {
                rules
                    .iter()
                    .any(singbox_dns_rule_tree_has_tagged_response_match)
            })
}

fn valid_singbox_dns_rule_references(
    rule: &Value,
    server_types: &std::collections::HashMap<String, String>,
    evaluate_tags: &mut std::collections::HashSet<String>,
    anonymous_evaluate: &mut bool,
    nested: bool,
) -> bool {
    if rule.get("type").and_then(Value::as_str) == Some("logical") {
        let mut nested_tagged_match = false;
        if let Some(rules) = rule.get("rules").and_then(Value::as_array) {
            for sub_rule in rules {
                if !valid_singbox_dns_rule_references(
                    sub_rule,
                    server_types,
                    evaluate_tags,
                    anonymous_evaluate,
                    true,
                ) {
                    return false;
                }
                nested_tagged_match |= singbox_dns_rule_tree_has_tagged_response_match(sub_rule);
            }
        }
        let action = rule
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("route");
        if action == "respond" && (nested_tagged_match || !*anonymous_evaluate) {
            return false;
        }
        return valid_singbox_dns_rule_action_reference(
            rule,
            server_types,
            evaluate_tags,
            anonymous_evaluate,
            nested,
        );
    }

    let match_response = rule.get("match_response");
    if let Some(tag) = match_response.and_then(Value::as_str)
        && !evaluate_tags.contains(tag)
    {
        return false;
    } else if match_response.and_then(Value::as_bool) == Some(true) && !*anonymous_evaluate {
        return false;
    }

    valid_singbox_dns_rule_action_reference(
        rule,
        server_types,
        evaluate_tags,
        anonymous_evaluate,
        nested,
    )
}

fn valid_singbox_dns_rule_action_reference(
    rule: &Value,
    server_types: &std::collections::HashMap<String, String>,
    evaluate_tags: &mut std::collections::HashSet<String>,
    anonymous_evaluate: &mut bool,
    nested: bool,
) -> bool {
    let action = rule
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("route");
    let server = rule.get("server").and_then(Value::as_str).unwrap_or("");
    if !nested && matches!(action, "route" | "evaluate") && server.is_empty() {
        return false;
    }
    if !server.is_empty() {
        let Some(kind) = server_types.get(server) else {
            return false;
        };
        if action == "evaluate" && kind == "fakeip" {
            return false;
        }
    }
    if action == "evaluate" && server.is_empty() {
        return false;
    }
    if action == "evaluate" {
        let tag = rule.get("tag").and_then(Value::as_str).unwrap_or("");
        if tag.is_empty() {
            *anonymous_evaluate = true;
        } else if !evaluate_tags.insert(tag.to_owned()) {
            return false;
        }
    } else if action == "respond"
        && rule.get("match_response").and_then(Value::as_str).is_none()
        && !*anonymous_evaluate
    {
        return false;
    }
    true
}

pub(super) fn valid_singbox_experimental_options(value: &Value, version: SingBoxVersion) -> bool {
    has_only_keys(value, &["cache_file", "clash_api", "v2ray_api", "debug"])
        && value.get("cache_file").is_none_or(|cache_file| {
            cache_file.is_null() || valid_singbox_cache_file(cache_file, version)
        })
        && value.get("clash_api").is_none_or(|clash_api| {
            clash_api.is_null() || valid_singbox_clash_api(clash_api, version)
        })
        && value
            .get("v2ray_api")
            .is_none_or(|v2ray_api| v2ray_api.is_null() || valid_singbox_v2ray_api(v2ray_api))
        && value
            .get("debug")
            .is_none_or(|debug| debug.is_null() || valid_singbox_debug_options(debug))
}

fn valid_singbox_cache_duration(value: Option<&Value>) -> bool {
    valid_singbox_badoption_duration(value)
}

fn valid_singbox_cache_file(value: &Value, version: SingBoxVersion) -> bool {
    let beta_fields = version == SingBoxVersion::V1_15_0Beta4;
    has_only_keys(
        value,
        &[
            "enabled",
            "path",
            "cache_id",
            "store_fakeip",
            "store_rdrc",
            "rdrc_timeout",
            "store_dns",
            "buffer_size",
            "flush_interval",
        ],
    ) && (beta_fields
        || (!value
            .as_object()
            .is_some_and(|object| object.contains_key("buffer_size"))
            && !value
                .as_object()
                .is_some_and(|object| object.contains_key("flush_interval"))))
        && ["enabled", "store_fakeip", "store_rdrc", "store_dns"]
            .iter()
            .all(|key| optional_bool(value.get(*key)))
        && ["path", "cache_id"]
            .iter()
            .all(|key| optional_string(value.get(*key)))
        && valid_singbox_cache_duration(value.get("rdrc_timeout"))
        && value
            .get("buffer_size")
            .is_none_or(valid_singbox_memory_bytes)
        && valid_singbox_badoption_duration(value.get("flush_interval"))
}

fn valid_singbox_clash_api(value: &Value, version: SingBoxVersion) -> bool {
    has_only_keys(
        value,
        &[
            "external_controller",
            "external_ui",
            "external_ui_download_url",
            "external_ui_download_detour",
            "secret",
            "default_mode",
            "access_control_allow_origin",
            "access_control_allow_private_network",
            "cache_file",
            "cache_id",
            "store_mode",
            "store_selected",
            "store_fakeip",
        ],
    ) && [
        "external_controller",
        "external_ui",
        "external_ui_download_url",
        "secret",
        "default_mode",
    ]
    .iter()
    .all(|key| optional_string(value.get(*key)))
        && value
            .get("external_ui_download_detour")
            .is_none_or(|detour| {
                detour.is_null() || singbox_outbound_reference_tag(detour, version).is_some()
            })
        && optional_bool(value.get("access_control_allow_private_network"))
        && ["store_mode", "store_selected", "store_fakeip"]
            .iter()
            .all(|key| {
                value
                    .get(*key)
                    .is_none_or(|field| field.is_null() || field.as_bool() == Some(false))
            })
        && value
            .get("cache_file")
            .is_none_or(|field| field.is_null() || field.as_str() == Some(""))
        && value
            .get("cache_id")
            .is_none_or(|field| field.is_null() || field.as_str() == Some(""))
        && valid_singbox_listable_strings(value.get("access_control_allow_origin"))
}

fn valid_singbox_v2ray_api(value: &Value) -> bool {
    has_only_keys(value, &["listen", "stats"])
        && optional_string(value.get("listen"))
        && value.get("stats").is_none_or(|stats| {
            stats.is_null()
                || (has_only_keys(stats, &["enabled", "inbounds", "outbounds", "users"])
                    && optional_bool(stats.get("enabled"))
                    && ["inbounds", "outbounds", "users"].iter().all(|key| {
                        stats.get(*key).is_none_or(|items| {
                            items.is_null()
                                || items.as_array().is_some_and(|items| {
                                    items.iter().all(|item| item.is_string() || item.is_null())
                                })
                        })
                    }))
        })
}

fn valid_singbox_debug_options(value: &Value) -> bool {
    has_only_keys(
        value,
        &[
            "listen",
            "gc_percent",
            "max_stack",
            "max_threads",
            "panic_on_fault",
            "trace_back",
            "memory_limit",
            "oom_killer",
        ],
    ) && optional_string(value.get("listen"))
        && value
            .get("gc_percent")
            .is_none_or(|number| number.is_null() || number.as_i64().is_some())
        && value
            .get("max_stack")
            .is_none_or(|number| number.is_null() || number.as_i64().is_some_and(|n| n != 0))
        && value
            .get("max_threads")
            .is_none_or(|number| number.is_null() || number.as_i64().is_some_and(|n| n > 0))
        && value
            .get("panic_on_fault")
            .is_none_or(|field| field.is_null() || field.as_bool().is_some())
        && optional_string(value.get("trace_back"))
        && value
            .get("memory_limit")
            .is_none_or(valid_singbox_memory_bytes)
        && value.get("oom_killer").is_none_or(Value::is_null)
}

pub(super) fn valid_singbox_certificate_options(value: &Value) -> bool {
    has_only_keys(
        value,
        &[
            "store",
            "certificate",
            "certificate_path",
            "certificate_directory_path",
        ],
    ) && valid_singbox_tls_enum(
        value.get("store"),
        &["", "system", "mozilla", "chrome", "none"],
    ) && [
        "certificate",
        "certificate_path",
        "certificate_directory_path",
    ]
    .iter()
    .all(|key| valid_singbox_listable_strings(value.get(*key)))
}

pub(super) fn valid_singbox_log_options(value: &Value) -> bool {
    has_only_keys(value, &["disabled", "level", "output", "timestamp"])
        && optional_bool(value.get("disabled"))
        && valid_singbox_tls_enum(
            value.get("level"),
            &[
                "", "trace", "debug", "info", "warn", "warning", "error", "fatal", "panic",
            ],
        )
        && optional_string(value.get("output"))
        && optional_bool(value.get("timestamp"))
}

pub(super) fn valid_singbox_ntp_options(value: &Value) -> bool {
    has_only_keys(
        value,
        &[
            "enabled",
            "interval",
            "write_to_system",
            "server",
            "server_port",
            "detour",
            "bind_interface",
            "inet4_bind_address",
            "inet6_bind_address",
            "bind_address_no_port",
            "protect_path",
            "routing_mark",
            "reuse_addr",
            "netns",
            "connect_timeout",
            "tcp_fast_open",
            "tcp_multi_path",
            "disable_tcp_keep_alive",
            "tcp_keep_alive",
            "tcp_keep_alive_interval",
            "udp_fragment",
            "domain_resolver",
            "network_strategy",
            "network_type",
            "fallback_network_type",
            "fallback_delay",
            "domain_strategy",
        ],
    ) && optional_bool(value.get("enabled"))
        && valid_go_duration(value.get("interval"))
        && optional_bool(value.get("write_to_system"))
        && if value
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            value
                .get("server")
                .and_then(Value::as_str)
                .is_some_and(valid_singbox_server)
        } else {
            optional_string(value.get("server"))
        }
        && value.get("server_port").is_none_or(|port| {
            port.is_null() || port.as_u64().is_some_and(|port| port <= u16::MAX as u64)
        })
        && ["inet4_bind_address", "inet6_bind_address"]
            .iter()
            .all(|key| optional_string(value.get(*key)))
        && valid_singbox_dial_fields(value)
}

pub(super) fn valid_singbox_network_namespace(value: &Value) -> bool {
    let Some(tag) = value.get("tag").and_then(Value::as_str) else {
        return false;
    };
    if tag.trim().is_empty() {
        return false;
    }
    match value
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("default")
    {
        "default" => {
            has_only_keys(value, &["type", "tag", "path"])
                && value
                    .get("path")
                    .and_then(Value::as_str)
                    .is_some_and(|path| !path.trim().is_empty())
        }
        "unshare" => {
            has_only_keys(value, &["type", "tag", "pid_file"])
                && optional_string(value.get("pid_file"))
        }
        _ => false,
    }
}

pub(super) fn valid_singbox_http_client_definition(value: &Value, version: SingBoxVersion) -> bool {
    value
        .get("tag")
        .and_then(Value::as_str)
        .is_some_and(|tag| !tag.trim().is_empty())
        && valid_singbox_http_client_options(Some(value), version)
}

fn valid_singbox_service_listen_fields(value: &Value, version: SingBoxVersion) -> bool {
    optional_string(value.get("detour"))
        && valid_singbox_listen_options(value)
        && valid_singbox_dial_fields_for_version(value, version)
}

fn valid_singbox_service_tls(value: &Value, version: SingBoxVersion) -> bool {
    valid_singbox_inbound_tls(value.get("tls"), version)
}

fn valid_singbox_api_dashboard(value: Option<&Value>, version: SingBoxVersion) -> bool {
    let Some(value) = value else {
        return true;
    };
    if value.is_null() || value.is_boolean() || value.as_str().is_some() {
        return true;
    }
    has_only_keys(
        value,
        &[
            "enabled",
            "path",
            "download_url",
            "http_client",
            "update_interval",
        ],
    ) && optional_bool(value.get("enabled"))
        && optional_string(value.get("path"))
        && optional_string(value.get("download_url"))
        && valid_singbox_http_client_options(value.get("http_client"), version)
        && valid_go_duration(value.get("update_interval"))
}

fn valid_singbox_service_users(value: Option<&Value>) -> bool {
    let Some(users) = value else {
        return false;
    };
    let Some(users) = users.as_array() else {
        return false;
    };
    if users.is_empty() {
        return false;
    }
    let mut tokens = std::collections::HashSet::new();
    users.iter().all(|user| {
        has_only_keys(user, &["name", "token", "max_realms"])
            && user
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(|name| !name.trim().is_empty())
            && user
                .get("token")
                .and_then(Value::as_str)
                .is_some_and(|token| !token.trim().is_empty() && tokens.insert(token.to_owned()))
            && user
                .get("max_realms")
                .is_none_or(|value| value.is_null() || value.as_i64().is_some())
    })
}

fn valid_singbox_derp_verify_url(value: &Value, version: SingBoxVersion) -> bool {
    if let Some(url) = value.as_str() {
        return !url.trim().is_empty();
    }
    let Some(object) = value.as_object() else {
        return false;
    };
    let Some(url) = object.get("url").and_then(Value::as_str) else {
        return false;
    };
    if url.trim().is_empty() {
        return false;
    }
    let mut client = Value::Object(object.clone());
    client.as_object_mut().unwrap().remove("url");
    valid_singbox_http_client_options(Some(&client), version)
}

fn valid_singbox_derp_mesh(value: &Value, version: SingBoxVersion) -> bool {
    has_only_keys(
        value,
        &[
            "server",
            "server_port",
            "host",
            "tls",
            "detour",
            "bind_interface",
            "routing_mark",
            "protect_path",
            "netns",
            "inet4_bind_address",
            "inet6_bind_address",
            "bind_address_no_port",
            "reuse_addr",
            "tcp_fast_open",
            "tcp_multi_path",
            "disable_tcp_keep_alive",
            "udp_fragment",
            "connect_timeout",
            "tcp_keep_alive",
            "tcp_keep_alive_interval",
            "fallback_delay",
            "domain_resolver",
            "network_strategy",
            "network_type",
            "fallback_network_type",
            "domain_strategy",
        ],
    ) && value
        .get("server")
        .and_then(Value::as_str)
        .is_some_and(valid_singbox_server)
        && value.get("server_port").is_none_or(|port| {
            port.is_null() || port.as_u64().is_some_and(|port| port <= u16::MAX as u64)
        })
        && optional_string(value.get("host"))
        && valid_singbox_outbound_tls(value.get("tls"), version)
        && valid_singbox_dial_fields_for_version(value, version)
}

fn valid_singbox_derp_service(value: &Value, version: SingBoxVersion) -> bool {
    let mut allowed = vec![
        "type",
        "tag",
        "listen",
        "listen_port",
        "bind_interface",
        "routing_mark",
        "reuse_addr",
        "netns",
        "disable_tcp_keep_alive",
        "tcp_keep_alive",
        "tcp_keep_alive_interval",
        "tcp_fast_open",
        "tcp_multi_path",
        "udp_fragment",
        "udp_timeout",
        "detour",
        "tls",
        "config_path",
        "verify_client_endpoint",
        "verify_client_url",
        "home",
        "mesh_with",
        "mesh_psk",
        "mesh_psk_file",
        "stun",
    ];
    if version == SingBoxVersion::V1_15_0Beta4 {
        allowed.extend(["verify_client_inbound", "verify_client_key"]);
    }
    has_only_keys(value, &allowed)
        && valid_singbox_service_listen_fields(value, version)
        && valid_singbox_service_tls(value, version)
        && value
            .get("config_path")
            .and_then(Value::as_str)
            .is_some_and(|path| !path.trim().is_empty())
        && ["home", "mesh_psk", "mesh_psk_file"]
            .iter()
            .all(|key| optional_string(value.get(*key)))
        && value
            .get("tls")
            .and_then(|tls| tls.get("enabled"))
            .and_then(Value::as_bool)
            == Some(true)
        && [
            "verify_client_endpoint",
            "verify_client_inbound",
            "verify_client_key",
        ]
        .iter()
        .all(|key| valid_singbox_listable_strings(value.get(*key)))
        && value
            .get("verify_client_url")
            .is_none_or(|urls| match urls {
                Value::String(_) => valid_singbox_derp_verify_url(urls, version),
                Value::Array(urls) => urls
                    .iter()
                    .all(|url| valid_singbox_derp_verify_url(url, version)),
                Value::Object(_) => valid_singbox_derp_verify_url(urls, version),
                Value::Null => true,
                _ => false,
            })
        && value.get("mesh_with").is_none_or(|meshes| match meshes {
            Value::String(_) => false,
            Value::Array(meshes) => meshes
                .iter()
                .all(|mesh| valid_singbox_derp_mesh(mesh, version)),
            Value::Null => true,
            _ => valid_singbox_derp_mesh(meshes, version),
        })
        && value.get("stun").is_none_or(|stun| match stun {
            Value::Number(port) => port.as_u64().is_some_and(|port| port <= u16::MAX as u64),
            Value::Object(_) => {
                has_only_keys(
                    stun,
                    &[
                        "enabled",
                        "listen",
                        "listen_port",
                        "bind_interface",
                        "routing_mark",
                        "reuse_addr",
                        "netns",
                        "disable_tcp_keep_alive",
                        "tcp_keep_alive",
                        "tcp_keep_alive_interval",
                        "tcp_fast_open",
                        "tcp_multi_path",
                        "udp_fragment",
                        "udp_timeout",
                        "detour",
                    ],
                ) && optional_bool(stun.get("enabled"))
                    && valid_singbox_listen_options(stun)
            }
            Value::Null => true,
            _ => false,
        })
}

fn valid_singbox_usbip_devices(value: Option<&Value>) -> bool {
    value.is_none_or(|devices| {
        devices.is_null()
            || devices.as_array().is_some_and(|devices| {
                devices.iter().all(|device| {
                    has_only_keys(device, &["bus_id", "vendor_id", "product_id", "serial"])
                        && optional_string(device.get("bus_id"))
                        && optional_string(device.get("serial"))
                        && ["vendor_id", "product_id"].iter().all(|key| {
                            device.get(*key).is_none_or(|id| {
                                id.is_null() || id.as_u64().is_some_and(|id| id <= u16::MAX as u64)
                            })
                        })
                })
            })
    })
}

pub(super) fn valid_singbox_service(value: &Value, version: SingBoxVersion) -> bool {
    let Some(kind) = value.get("type").and_then(Value::as_str) else {
        return false;
    };
    if kind.is_empty()
        || value
            .get("tag")
            .is_some_and(|tag| tag.as_str().is_none_or(str::is_empty))
    {
        return false;
    }
    let listen_keys = [
        "listen",
        "listen_port",
        "bind_interface",
        "routing_mark",
        "reuse_addr",
        "netns",
        "disable_tcp_keep_alive",
        "tcp_keep_alive",
        "tcp_keep_alive_interval",
        "tcp_fast_open",
        "tcp_multi_path",
        "udp_fragment",
        "udp_timeout",
        "detour",
    ];
    match kind {
        "api" => {
            let mut allowed = vec![
                "type",
                "tag",
                "secret",
                "access_control_allow_origin",
                "access_control_allow_private_network",
                "dashboard",
                "tls",
            ];
            allowed.extend(listen_keys);
            has_only_keys(value, &allowed)
                && valid_singbox_service_listen_fields(value, version)
                && optional_string(value.get("secret"))
                && valid_singbox_listable_strings(value.get("access_control_allow_origin"))
                && optional_bool(value.get("access_control_allow_private_network"))
                && valid_singbox_api_dashboard(value.get("dashboard"), version)
                && valid_singbox_service_tls(value, version)
        }
        "resolved" => {
            let mut allowed = vec!["type", "tag"];
            allowed.extend(listen_keys);
            has_only_keys(value, &allowed) && valid_singbox_service_listen_fields(value, version)
        }
        "ssm-api" => {
            let mut allowed = vec!["type", "tag", "servers", "cache_path", "tls"];
            allowed.extend(listen_keys);
            has_only_keys(value, &allowed)
                && valid_singbox_service_listen_fields(value, version)
                && optional_string(value.get("cache_path"))
                && value.get("servers").is_some_and(|servers| {
                    servers.as_object().is_some_and(|servers| {
                        !servers.is_empty()
                            && servers
                                .iter()
                                .all(|(_, tag)| tag.as_str().is_some_and(|tag| !tag.is_empty()))
                    })
                })
                && valid_singbox_service_tls(value, version)
        }
        "hysteria-realm" => {
            let mut allowed = vec![
                "type",
                "tag",
                "tls",
                "idle_timeout",
                "keep_alive_period",
                "stream_receive_window",
                "connection_receive_window",
                "max_concurrent_streams",
                "users",
            ];
            allowed.extend(listen_keys);
            has_only_keys(value, &allowed)
                && valid_singbox_service_listen_fields(value, version)
                && valid_singbox_service_tls(value, version)
                && valid_singbox_http2_inbound_fields(value, false)
                && valid_singbox_service_users(value.get("users"))
        }
        "derp" => valid_singbox_derp_service(value, version),
        "oom-killer" => {
            has_only_keys(
                value,
                &[
                    "type",
                    "tag",
                    "memory_limit",
                    "safety_margin",
                    "min_interval",
                    "max_interval",
                ],
            ) && ["memory_limit", "safety_margin"]
                .iter()
                .all(|key| value.get(*key).is_none_or(valid_singbox_memory_bytes))
                && valid_nonnegative_go_duration(value.get("min_interval"))
                && valid_nonnegative_go_duration(value.get("max_interval"))
                && {
                    let min = value
                        .get("min_interval")
                        .and_then(|interval| singbox_go_duration_nanos(Some(interval)))
                        .filter(|interval| *interval > 0.0)
                        .unwrap_or(100_000_000.0);
                    let max = value
                        .get("max_interval")
                        .and_then(|interval| singbox_go_duration_nanos(Some(interval)))
                        .filter(|interval| *interval > 0.0)
                        .unwrap_or(10_000_000_000.0);
                    max >= min
                }
        }
        "usbip-server" => {
            let mut allowed = vec!["type", "tag", "provider", "devices"];
            allowed.extend(listen_keys);
            has_only_keys(value, &allowed)
                && valid_singbox_service_listen_fields(value, version)
                && value.get("provider").is_none_or(|provider| {
                    provider.is_null() || matches!(provider.as_str(), Some("default" | "dynamic"))
                })
                && valid_singbox_usbip_devices(value.get("devices"))
                && (value.get("provider").and_then(Value::as_str) != Some("dynamic")
                    || value.get("devices").is_none())
        }
        "usbip-client" => {
            let allowed = [
                "type",
                "tag",
                "server",
                "server_port",
                "devices",
                "detour",
                "bind_interface",
                "protect_path",
                "netns",
                "inet4_bind_address",
                "inet6_bind_address",
                "bind_address_no_port",
                "reuse_addr",
                "tcp_fast_open",
                "tcp_multi_path",
                "disable_tcp_keep_alive",
                "udp_fragment",
                "connect_timeout",
                "tcp_keep_alive",
                "tcp_keep_alive_interval",
                "fallback_delay",
                "routing_mark",
                "domain_resolver",
                "network_strategy",
                "network_type",
                "fallback_network_type",
                "domain_strategy",
            ];
            has_only_keys(value, &allowed)
                && value
                    .get("server")
                    .and_then(Value::as_str)
                    .is_some_and(valid_singbox_server)
                && value.get("server_port").is_none_or(|port| {
                    port.is_null() || port.as_u64().is_some_and(|port| port <= u16::MAX as u64)
                })
                && valid_singbox_dial_fields_for_version(value, version)
                && valid_singbox_usbip_devices(value.get("devices"))
        }
        // The removed CCM and OCM registrations are deliberately not admitted.
        _ => false,
    }
}

pub(super) fn valid_singbox_acme_certificate_provider(
    value: &Value,
    version: SingBoxVersion,
) -> bool {
    let allowed = [
        "type",
        "tag",
        "domain",
        "data_directory",
        "default_server_name",
        "email",
        "provider",
        "account_key",
        "disable_http_challenge",
        "disable_tls_alpn_challenge",
        "alternative_http_port",
        "alternative_tls_port",
        "external_account",
        "dns01_challenge",
        "key_type",
        "profile",
        "http_client",
    ];
    let provider = value.get("provider").and_then(Value::as_str);
    let provider_valid = value.get("provider").is_none_or(|provider| {
        provider.is_null()
            || provider.as_str().is_some_and(|provider| {
                provider.is_empty()
                    || matches!(provider, "letsencrypt" | "zerossl")
                    || provider.starts_with("https://")
            })
    });
    let has_external_account_key = value
        .get("external_account")
        .and_then(|account| account.get("key_id"))
        .and_then(Value::as_str)
        .is_some_and(|key_id| !key_id.is_empty());
    let has_account_key = value
        .get("account_key")
        .and_then(Value::as_str)
        .is_some_and(|key| !key.is_empty());
    let has_email = value
        .get("email")
        .and_then(Value::as_str)
        .is_some_and(|email| !email.is_empty());
    let zero_ssl_credentials_valid =
        provider != Some("zerossl") || has_external_account_key || has_account_key || has_email;

    has_only_keys(value, &allowed)
        && value.get("type").and_then(Value::as_str) == Some("acme")
        && value
            .get("tag")
            .is_none_or(|tag| optional_string(Some(tag)))
        && valid_singbox_acme_domains(value.get("domain"))
        && [
            "data_directory",
            "default_server_name",
            "email",
            "provider",
            "account_key",
            "profile",
        ]
        .iter()
        .all(|key| optional_string(value.get(*key)))
        && ["disable_http_challenge", "disable_tls_alpn_challenge"]
            .iter()
            .all(|key| optional_bool(value.get(*key)))
        && ["alternative_http_port", "alternative_tls_port"]
            .iter()
            .all(|key| {
                value.get(*key).is_none_or(|port| {
                    port.is_null() || port.as_u64().is_some_and(|port| port <= u16::MAX as u64)
                })
            })
        && provider_valid
        && zero_ssl_credentials_valid
        && valid_singbox_acme_external_account(value.get("external_account"))
        && valid_singbox_acme_dns01(value.get("dns01_challenge"))
        && value.get("key_type").is_none_or(|key_type| {
            key_type.is_null()
                || key_type.as_str().is_some_and(|key_type| {
                    matches!(
                        key_type.to_ascii_lowercase().as_str(),
                        "" | "ed25519" | "p256" | "p384" | "rsa2048" | "rsa4096"
                    )
                })
        })
        && valid_singbox_http_client_options(value.get("http_client"), version)
}

fn valid_singbox_acme_domains(value: Option<&Value>) -> bool {
    let Some(value) = value else {
        return false;
    };
    let domains: Vec<&str> = match value {
        Value::String(domain) => vec![domain],
        Value::Array(domains) => match domains
            .iter()
            .map(Value::as_str)
            .collect::<Option<Vec<_>>>()
        {
            Some(domains) => domains,
            None => return false,
        },
        _ => return false,
    };
    !domains.is_empty()
        && domains.iter().all(|domain| {
            !domain.trim().is_empty()
                && !domain
                    .chars()
                    .any(|ch| ch.is_whitespace() || ch.is_control())
        })
}

fn valid_singbox_acme_external_account(value: Option<&Value>) -> bool {
    let Some(value) = value else {
        return true;
    };
    if value.is_null() {
        return true;
    }
    has_only_keys(value, &["key_id", "mac_key"])
        && optional_string(value.get("key_id"))
        && optional_string(value.get("mac_key"))
}

fn valid_singbox_acme_dns01(value: Option<&Value>) -> bool {
    let Some(value) = value else {
        return true;
    };
    if value.is_null() {
        return true;
    }
    let provider = value.get("provider").and_then(Value::as_str);
    let common_valid = valid_nonnegative_go_duration(value.get("ttl"))
        && valid_nonnegative_go_duration(value.get("propagation_delay"))
        && value.get("propagation_timeout").is_none_or(|timeout| {
            timeout.is_null()
                || timeout.as_str() == Some("-1")
                || (valid_go_duration(Some(timeout))
                    && singbox_go_duration_nanos(Some(timeout)).is_some_and(|nanos| nanos >= -1.0))
        })
        && valid_singbox_listable_strings(value.get("resolvers"))
        && optional_string(value.get("override_domain"));
    if !common_valid {
        return false;
    }
    match provider {
        Some("alidns") => {
            has_only_keys(
                value,
                &[
                    "provider",
                    "ttl",
                    "propagation_delay",
                    "propagation_timeout",
                    "resolvers",
                    "override_domain",
                    "access_key_id",
                    "access_key_secret",
                    "region_id",
                    "security_token",
                ],
            ) && [
                "access_key_id",
                "access_key_secret",
                "region_id",
                "security_token",
            ]
            .iter()
            .all(|key| optional_string(value.get(*key)))
        }
        Some("cloudflare") => {
            has_only_keys(
                value,
                &[
                    "provider",
                    "ttl",
                    "propagation_delay",
                    "propagation_timeout",
                    "resolvers",
                    "override_domain",
                    "api_token",
                    "zone_token",
                ],
            ) && ["api_token", "zone_token"]
                .iter()
                .all(|key| optional_string(value.get(*key)))
        }
        Some("acmedns") => {
            has_only_keys(
                value,
                &[
                    "provider",
                    "ttl",
                    "propagation_delay",
                    "propagation_timeout",
                    "resolvers",
                    "override_domain",
                    "username",
                    "password",
                    "subdomain",
                    "server_url",
                ],
            ) && ["username", "password", "subdomain", "server_url"]
                .iter()
                .all(|key| optional_string(value.get(*key)))
        }
        _ => false,
    }
}

pub(super) fn valid_singbox_tailscale_certificate_provider(value: &Value) -> bool {
    has_only_keys(value, &["type", "tag", "endpoint"])
        && value.get("type").and_then(Value::as_str) == Some("tailscale")
        && optional_string(value.get("tag"))
        && value
            .get("endpoint")
            .and_then(Value::as_str)
            .is_some_and(|endpoint| !endpoint.trim().is_empty())
}

#[cfg(test)]
mod singbox_tls_schema_tests {
    use super::*;

    #[test]
    fn singbox_server_and_tag_fields_reject_controls_and_invalid_shapes() {
        let base = serde_json::json!({
            "type": "socks",
            "server": "proxy.fixture.invalid",
            "server_port": 1080
        });
        assert!(parse_singbox(&base).is_some());
        for server in [
            "",
            "   ",
            "proxy host.fixture.invalid",
            "proxy\n.fixture.invalid",
        ] {
            let mut invalid = base.clone();
            invalid["server"] = Value::String(server.to_owned());
            assert!(parse_singbox(&invalid).is_none(), "{server:?}");
        }
        let mut invalid_tag = base;
        invalid_tag["tag"] = serde_json::json!(42);
        assert!(parse_singbox(&invalid_tag).is_none());
    }

    #[test]
    fn singbox_tls_version_engine_curve_spoof_and_ech_schemas_are_validated() {
        let base = serde_json::json!({
            "type": "vless",
            "server": "tls-schema.fixture.invalid",
            "server_port": 443,
            "uuid": "synthetic-tls-schema",
            "tls": {
                "enabled": true,
                "insecure": false,
                "disable_sni": false,
                "engine": "go",
                "min_version": "1.2",
                "max_version": "1.3",
                "curve_preferences": ["X25519", "P256"],
                "spoof_method": "wrong-sequence",
                "ech": {
                    "enabled": true,
                    "config": ["-----BEGIN ECH CONFIGS-----", "AQIDBA==", "-----END ECH CONFIGS-----"],
                    "query_server_name": "ech.fixture.invalid"
                },
                "certificate_public_key_sha256": ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="],
                "utls": {"enabled": true, "fingerprint": "chrome"},
                "reality": {"enabled": true, "public_key": "synthetic-reality-public-key", "short_id": "a1b2"}
            }
        });
        let mut no_spoof = base.clone();
        no_spoof["tls"]["spoof"] = Value::String(String::new());
        assert!(
            parse_singbox(&no_spoof).is_some(),
            "empty spoof disables spoofing"
        );
        no_spoof["tls"]["spoof_method"] = Value::String("wrong-checksum".into());
        assert!(
            parse_singbox(&no_spoof).is_some(),
            "spoof_method alone does not enable spoofing"
        );

        let parsed = parse_singbox(&base).expect("valid current TLS schema");
        assert_eq!(parsed.option("fp"), Some(&Value::String("chrome".into())));
        let mut string_pem = base.clone();
        string_pem["tls"]["ech"]["config"] = Value::String(
            "-----BEGIN ECH CONFIGS-----\nAQIDBA==\n-----END ECH CONFIGS-----".into(),
        );
        assert!(
            parse_singbox(&string_pem).is_some(),
            "single-string PEM config"
        );
        for key in [
            "tls_enabled",
            "tls_insecure",
            "tls_disable_sni",
            "tls_utls",
            "tls_reality",
            "tls_engine",
            "tls_min_version",
            "tls_max_version",
            "tls_curve_preferences",
            "tls_spoof_method",
            "tls_ech",
            "tls_certificate_public_key_sha256",
        ] {
            assert!(parsed.option_entries.iter().any(|entry| entry.key == key));
        }

        let mut invalid = Vec::new();
        for (key, value) in [
            ("engine", serde_json::json!("openssl")),
            ("min_version", serde_json::json!("2.0")),
            ("max_version", serde_json::json!(1.3)),
            ("curve_preferences", serde_json::json!(["X25519", "P999"])),
            ("spoof_method", serde_json::json!("unknown")),
            ("ech", serde_json::json!({"enabled": "yes"})),
            ("ech", serde_json::json!({"enabled": true, "unknown": true})),
            (
                "ech",
                serde_json::json!({"enabled": true, "config": ["-----BEGIN ECH CONFIGS-----", "not-base64!", "-----END ECH CONFIGS-----"]}),
            ),
            (
                "ech",
                serde_json::json!({"enabled": true, "config": ["AQIDBA=="]}),
            ),
            (
                "ech",
                serde_json::json!({"enabled": true, "config": ["-----BEGIN CERTIFICATE-----", "AQIDBA==", "-----END CERTIFICATE-----"]}),
            ),
            (
                "ech",
                serde_json::json!({"enabled": true, "config": ["-----BEGIN ECH CONFIGS-----", "AQIDBA==", "-----END ECH CONFIGS-----", "trailing"]}),
            ),
            (
                "ech",
                serde_json::json!({"enabled": true, "config": ["-----BEGIN ECH CONFIGS-----", "AQ==", "-----END ECH CONFIGS-----"], "config_path": "/tmp/ech.json"}),
            ),
            (
                "utls",
                serde_json::json!({"enabled": true, "fingerprint": "unknown"}),
            ),
            (
                "reality",
                serde_json::json!({"enabled": true, "public_key": "key", "short_id": "xyz"}),
            ),
            (
                "reality",
                serde_json::json!({"enabled": true, "short_id": "a1b2"}),
            ),
            ("certificate_public_key_sha256", serde_json::json!([true])),
            ("spoof", serde_json::json!("192.0.2.1")),
            ("spoof", serde_json::json!("2001:db8::1")),
            ("spoof", serde_json::json!("bad name.fixture.invalid")),
            ("spoof", serde_json::json!("bad\nname.fixture.invalid")),
            ("spoof", serde_json::json!("x".repeat(254))),
        ] {
            let mut outbound = base.clone();
            outbound["tls"][key] = value;
            invalid.push(outbound);
        }
        for outbound in invalid {
            assert!(parse_singbox(&outbound).is_none());
        }
    }

    #[test]
    fn singbox_tls_ca_certificate_accepts_line_array_and_preserves_it() {
        let outbound = serde_json::json!({
            "type": "vless",
            "server": "tls-ca-array.fixture.invalid",
            "server_port": 443,
            "uuid": "synthetic-tls-ca-array",
            "tls": {
                "enabled": true,
                "certificate": ["-----BEGIN CERTIFICATE-----", "AQIDBA==", "-----END CERTIFICATE-----"]
            }
        });
        let parsed = parse_singbox(&outbound).expect("listable CA certificate lines");
        assert_eq!(
            parsed.option("tls_certificate"),
            Some(&serde_json::json!([
                "-----BEGIN CERTIFICATE-----",
                "AQIDBA==",
                "-----END CERTIFICATE-----"
            ]))
        );
    }

    #[test]
    fn singbox_tls_empty_default_enums_remain_valid() {
        let outbound = serde_json::json!({
            "type": "vless",
            "server": "tls-empty-defaults.fixture.invalid",
            "server_port": 443,
            "uuid": "synthetic-tls-empty-defaults",
            "tls": {
                "enabled": true,
                "engine": "",
                "min_version": "",
                "max_version": "",
                "spoof": "",
                "spoof_method": ""
            }
        });
        assert!(parse_singbox(&outbound).is_some());
    }

    #[test]
    fn singbox_tls_engine_specific_supported_fields_are_enforced() {
        for engine in ["apple", "windows"] {
            let valid = serde_json::json!({
                "type": "vless",
                "server": "tls-engine.fixture.invalid",
                "server_port": 443,
                "uuid": "synthetic-tls-engine",
                "tls": {
                    "enabled": true,
                    "engine": engine,
                    "server_name": "tls-engine.fixture.invalid",
                    "insecure": false,
                    "alpn": ["h2"],
                    "min_version": "1.2",
                    "max_version": "1.3",
                    "certificate": "synthetic-ca",
                    "certificate_path": "/tmp/synthetic-ca.pem",
                    "handshake_timeout": "10s"
                }
            });
            assert!(parse_singbox(&valid).is_some(), "{engine} supported fields");

            for (key, value) in [
                ("disable_sni", serde_json::json!(true)),
                ("record_fragment", serde_json::json!(true)),
                ("spoof", serde_json::json!("spoof.fixture.invalid")),
                ("spoof_method", serde_json::json!("wrong-checksum")),
                (
                    "certificate_public_key_sha256",
                    serde_json::json!("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="),
                ),
                (
                    "cipher_suites",
                    serde_json::json!(["TLS_AES_128_GCM_SHA256"]),
                ),
                ("curve_preferences", serde_json::json!(["X25519"])),
                (
                    "client_certificate",
                    serde_json::json!("synthetic-client-cert"),
                ),
                (
                    "client_certificate_path",
                    serde_json::json!("/tmp/client.pem"),
                ),
                ("client_key", serde_json::json!("synthetic-client-key")),
                ("client_key_path", serde_json::json!("/tmp/client.key")),
                ("fragment", serde_json::json!(true)),
                ("kernel_tx", serde_json::json!(true)),
                ("kernel_rx", serde_json::json!(true)),
                ("ech", serde_json::json!({"enabled": true})),
                (
                    "utls",
                    serde_json::json!({"enabled": true, "fingerprint": "chrome"}),
                ),
                (
                    "reality",
                    serde_json::json!({"enabled": true, "public_key": "synthetic"}),
                ),
            ] {
                let mut invalid = valid.clone();
                invalid["tls"][key] = value;
                assert!(
                    parse_singbox(&invalid).is_none(),
                    "{engine} must reject unsupported {key}"
                );
            }
        }
    }

    #[test]
    fn singbox_system_tls_engines_accept_inactive_unsupported_options() {
        let outbound = serde_json::json!({
            "type": "vless",
            "server": "tls-engine-inactive.fixture.invalid",
            "server_port": 443,
            "uuid": "synthetic-tls-engine-inactive",
            "tls": {
                "enabled": true,
                "engine": "apple",
                "disable_sni": false,
                "cipher_suites": [],
                "curve_preferences": [],
                "client_certificate": [],
                "client_certificate_path": "",
                "client_key": [],
                "client_key_path": "",
                "fragment": false,
                "record_fragment": false,
                "kernel_tx": false,
                "kernel_rx": false,
                "spoof": "",
                "spoof_method": "",
                "ech": {"enabled": false},
                "utls": {"enabled": false},
                "reality": {"enabled": false}
            }
        });
        assert!(parse_singbox(&outbound).is_some());
    }

    #[test]
    fn singbox_go_duration_fields_accept_compound_values_and_reject_malformed_values() {
        for valid in ["0", "0s", "500ms", "1m30s", "1.5h", "250us", "2µs", "1ns"] {
            assert!(valid_go_duration_text(valid), "{valid}");
        }
        for invalid in [
            "", "15", "1", "s", "1x", "1ss", "1..2s", "1 s", "NaNs", "1e3s",
        ] {
            assert!(!valid_go_duration_text(invalid), "{invalid}");
        }

        let mut outbound = serde_json::json!({
            "type": "vless",
            "server": "duration.fixture.invalid",
            "server_port": 443,
            "uuid": "synthetic-duration",
            "tls": {"enabled": true, "handshake_timeout": "1m30s", "fragment_fallback_delay": "500ms"}
        });
        assert!(parse_singbox(&outbound).is_some());
        for (key, value) in [
            ("handshake_timeout", "15"),
            ("fragment_fallback_delay", "soon"),
        ] {
            outbound["tls"][key] = Value::String(value.into());
            assert!(parse_singbox(&outbound).is_none(), "{key}");
        }
    }

    #[test]
    fn singbox_tls_without_enabled_flag_remains_disabled_and_archived() {
        let outbound = serde_json::json!({
            "type": "vless",
            "server": "tls-default-disabled.fixture.invalid",
            "server_port": 443,
            "uuid": "synthetic-tls-default-disabled",
            "tls": {
                "server_name": "tls-default-disabled.fixture.invalid",
                "insecure": true
            }
        });
        let parsed = parse_singbox(&outbound).expect("TLS options default disabled");
        assert!(parsed.option("security").is_none());
        assert_eq!(
            parsed.option("tls_config"),
            Some(&serde_json::json!({
                "server_name": "tls-default-disabled.fixture.invalid",
                "insecure": true
            }))
        );
    }

    #[test]
    fn singbox_disabled_tls_preserves_typed_source_flags_without_enabling_tls() {
        let outbound = serde_json::json!({
            "type": "vless",
            "server": "tls-disabled.fixture.invalid",
            "server_port": 443,
            "uuid": "synthetic-tls-disabled",
            "tls": {
                "enabled": false,
                "engine": "apple",
                "insecure": true,
                "disable_sni": true,
                "fragment": true,
                "ech": {"enabled": true},
                "utls": {"enabled": false, "fingerprint": "chrome"},
                "reality": {"enabled": false, "public_key": "synthetic-public-key", "short_id": "a1b2"}
            }
        });
        let parsed = parse_singbox(&outbound).expect("disabled TLS remains a valid source shape");
        assert!(parsed.option("security").is_none());
        assert_eq!(parsed.option("tls_enabled"), Some(&Value::Bool(false)));
        assert_eq!(parsed.option("tls_insecure"), Some(&Value::Bool(true)));
        assert_eq!(parsed.option("tls_disable_sni"), Some(&Value::Bool(true)));
        assert_eq!(
            parsed.option("tls_utls"),
            Some(&serde_json::json!({"enabled": false, "fingerprint": "chrome"}))
        );
        assert_eq!(
            parsed.option("tls_reality"),
            Some(
                &serde_json::json!({"enabled": false, "public_key": "synthetic-public-key", "short_id": "a1b2"})
            )
        );

        for invalid_tls in [
            serde_json::json!({"enabled": false, "utls": "invalid"}),
            serde_json::json!({"enabled": false, "reality": {"enabled": true}}),
        ] {
            let mut invalid = outbound.clone();
            invalid["tls"] = invalid_tls;
            assert!(parse_singbox(&invalid).is_none());
        }
    }

    #[test]
    fn singbox_tls_cipher_certificate_fragment_and_kernel_fields_are_validated() {
        let base = serde_json::json!({
            "type": "vless",
            "server": "tls-fields.fixture.invalid",
            "server_port": 443,
            "uuid": "synthetic-tls-fields",
            "tls": {
                "enabled": true,
                "cipher_suites": ["TLS_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"],
                "certificate": "-----BEGIN CERTIFICATE-----\\nsynthetic\\n-----END CERTIFICATE-----",
                "certificate_path": "/tmp/synthetic-ca.pem",
                "client_certificate": ["-----BEGIN CERTIFICATE-----", "synthetic"],
                "client_certificate_path": "/tmp/synthetic-client.pem",
                "client_key": ["-----BEGIN PRIVATE KEY-----", "synthetic"],
                "client_key_path": "/tmp/synthetic-client-key.pem",
                "fragment": true,
                "fragment_fallback_delay": "500ms",
                "record_fragment": false,
                "kernel_tx": true,
                "kernel_rx": false,
                "handshake_timeout": "15s",
                "spoof": "synthetic-spoof"
            }
        });
        let parsed = parse_singbox(&base).expect("valid TLS field schema");
        assert_eq!(
            parsed
                .option_entries
                .iter()
                .find(|entry| entry.key == "tls_fragment")
                .unwrap()
                .value,
            serde_json::Value::Bool(true)
        );
        for key in [
            "tls_cipher_suites",
            "tls_certificate",
            "tls_certificate_path",
            "tls_client_certificate",
            "tls_client_certificate_path",
            "tls_client_key",
            "tls_client_key_path",
            "tls_fragment",
            "tls_fragment_fallback_delay",
            "tls_record_fragment",
            "tls_kernel_tx",
            "tls_kernel_rx",
            "tls_handshake_timeout",
            "tls_spoof",
        ] {
            assert!(
                parsed.option_entries.iter().any(|entry| entry.key == key),
                "missing {key}"
            );
        }

        for (key, invalid) in [
            ("cipher_suites", serde_json::json!(["TLS_UNKNOWN_CIPHER"])),
            ("certificate", serde_json::json!(["not-a-scalar", 7])),
            ("certificate_path", serde_json::json!(false)),
            ("client_certificate", serde_json::json!(["valid", 7])),
            ("client_certificate_path", serde_json::json!([])),
            ("client_key", serde_json::json!([false])),
            ("client_key_path", serde_json::json!(true)),
            ("fragment", serde_json::json!("segment")),
            ("fragment_fallback_delay", serde_json::json!(500)),
            ("record_fragment", serde_json::json!("false")),
            ("kernel_tx", serde_json::json!("true")),
            ("kernel_rx", serde_json::json!(1)),
            ("handshake_timeout", serde_json::json!(15)),
            ("spoof", serde_json::json!(true)),
        ] {
            let mut outbound = base.clone();
            outbound["tls"][key] = invalid;
            assert!(parse_singbox(&outbound).is_none(), "accepted invalid {key}");
        }

        let mut missing_key = base.clone();
        missing_key["tls"]
            .as_object_mut()
            .unwrap()
            .remove("client_key");
        missing_key["tls"]
            .as_object_mut()
            .unwrap()
            .remove("client_key_path");
        assert!(parse_singbox(&missing_key).is_none());

        let mut missing_certificate = base.clone();
        missing_certificate["tls"]
            .as_object_mut()
            .unwrap()
            .remove("client_certificate");
        missing_certificate["tls"]
            .as_object_mut()
            .unwrap()
            .remove("client_certificate_path");
        assert!(parse_singbox(&missing_certificate).is_none());
    }

    #[test]
    fn singbox_tls_certificate_sha256_pins_are_typed_and_preserved() {
        let base = serde_json::json!({
            "type": "vless",
            "server": "tls-pin.fixture.invalid",
            "server_port": 443,
            "uuid": "synthetic-tls-pin",
            "tls": {
                "enabled": true,
                "certificate_sha256": [
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
                ]
            }
        });
        assert!(
            parse_singbox(&base).is_none(),
            "certificate_sha256 is not part of the stable 1.14.10 outbound TLS schema"
        );
        let parsed = parse_singbox_with_version(&base, SingBoxVersion::V1_15_0Beta4)
            .expect("valid 1.15 prerelease certificate pin list");
        assert_eq!(
            parsed.option("tls_certificate_sha256"),
            Some(&serde_json::json!([
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
            ]))
        );

        let mut scalar = base.clone();
        scalar["tls"]["certificate_sha256"] =
            Value::String("AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into());
        let parsed = parse_singbox_with_version(&scalar, SingBoxVersion::V1_15_0Beta4)
            .expect("listable scalar 1.15 certificate pin");
        assert_eq!(
            parsed.option("tls_certificate_sha256"),
            Some(&Value::String(
                "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".into()
            ))
        );

        for invalid in [
            Value::String("YWJj".into()),
            serde_json::json!(["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "short"]),
            Value::Bool(true),
            serde_json::json!(["valid", 7]),
            serde_json::json!({"pin": "invalid-shape"}),
        ] {
            let mut outbound = base.clone();
            outbound["tls"]["certificate_sha256"] = invalid;
            assert!(parse_singbox_with_version(&outbound, SingBoxVersion::V1_15_0Beta4).is_none());
        }
    }

    #[test]
    fn singbox_tls_fragment_schema_is_versioned() {
        let base = serde_json::json!({
            "type": "vless",
            "server": "tls-fragment.fixture.invalid",
            "server_port": 443,
            "uuid": "synthetic-fragment",
            "tls": {"enabled": true}
        });
        for method in ["segment", "disorder", "record"] {
            let mut outbound = base.clone();
            outbound["tls"]["fragment"] = Value::String(method.into());
            assert!(parse_singbox(&outbound).is_none(), "1.14 accepted {method}");
            assert!(
                parse_singbox_with_version(&outbound, SingBoxVersion::V1_15_0Beta4).is_some(),
                "1.15 rejected {method}"
            );
        }
        let mut legacy_bool = base.clone();
        legacy_bool["tls"]["fragment"] = Value::Bool(true);
        assert!(parse_singbox(&legacy_bool).is_some());
        assert!(parse_singbox_with_version(&legacy_bool, SingBoxVersion::V1_15_0Beta4).is_some());

        let mut record_alias = base.clone();
        record_alias["tls"]["record_fragment"] = Value::Bool(true);
        assert!(parse_singbox(&record_alias).is_some());
        assert!(parse_singbox_with_version(&record_alias, SingBoxVersion::V1_15_0Beta4).is_some());
        record_alias["tls"]["fragment"] = Value::String("disorder".into());
        assert!(parse_singbox_with_version(&record_alias, SingBoxVersion::V1_15_0Beta4).is_none());
    }

    #[test]
    fn singbox_quic_transport_requires_tls_and_accepts_only_empty_options() {
        for protocol in ["vless", "vmess"] {
            let valid = serde_json::json!({
                "type": protocol,
                "server": "quic-transport.fixture.invalid",
                "server_port": 443,
                "uuid": "synthetic-quic-transport",
                "tls": {"enabled": true},
                "transport": {"type": "quic"}
            });
            assert!(parse_singbox(&valid).is_some(), "{protocol}");

            let mut missing_tls = valid.clone();
            missing_tls.as_object_mut().unwrap().remove("tls");
            assert!(
                parse_singbox(&missing_tls).is_none(),
                "{protocol} QUIC transport without TLS"
            );

            let mut invalid = valid;
            invalid["transport"]["path"] = Value::String("/extra".into());
            assert!(
                parse_singbox(&invalid).is_none(),
                "{protocol} extra QUIC field"
            );
        }
    }

    #[test]
    fn singbox_websocket_headers_preserve_custom_fields_and_reject_invalid_values() {
        let valid = serde_json::json!({
            "type": "vless",
            "server": "ws.fixture.invalid",
            "server_port": 443,
            "uuid": "11111111-1111-4111-8111-111111111111",
            "transport": {
                "type": "ws",
                "path": "/socket",
                "headers": {
                    "Host": "ws.fixture.invalid",
                    "X-Trace-Id": "synthetic-trace"
                }
            }
        });
        let parsed = parse_singbox(&valid).expect("valid WebSocket headers");
        assert_eq!(
            parsed.option("ws_headers"),
            Some(&serde_json::json!({
                "Host": "ws.fixture.invalid",
                "X-Trace-Id": "synthetic-trace"
            }))
        );
        assert_eq!(
            parsed.option("host"),
            Some(&Value::String("ws.fixture.invalid".into()))
        );

        for headers in [
            serde_json::json!({"X-Trace-Id": 123}),
            serde_json::json!({"X-Trace-Id": "bad\r\nvalue"}),
            serde_json::json!({"": "empty-name"}),
        ] {
            let mut outbound = valid.clone();
            outbound["transport"]["headers"] = headers;
            assert!(parse_singbox(&outbound).is_none());
        }
    }

    #[test]
    fn singbox_http_and_grpc_keepalive_fields_use_duration_syntax() {
        for kind in ["http", "grpc"] {
            let base = serde_json::json!({
                "type": "vless",
                "server": "transport-duration.fixture.invalid",
                "server_port": 443,
                "uuid": "synthetic-transport-duration",
                "transport": {
                    "type": kind,
                    "idle_timeout": "1m30s",
                    "ping_timeout": "500ms"
                }
            });
            assert!(parse_singbox(&base).is_some(), "{kind}");
            for key in ["idle_timeout", "ping_timeout"] {
                let mut invalid = base.clone();
                invalid["transport"][key] = Value::String("15".into());
                assert!(parse_singbox(&invalid).is_none(), "{kind}.{key}");
            }
        }
    }

    #[test]
    fn singbox_websocket_max_early_data_uses_uint32_schema() {
        let base = serde_json::json!({
            "type": "vless",
            "server": "early-data.fixture.invalid",
            "server_port": 443,
            "uuid": "synthetic-early-data",
            "transport": {"type": "ws", "max_early_data": 0}
        });
        assert!(parse_singbox(&base).is_some());
        for invalid in [
            serde_json::json!(-1),
            serde_json::json!(1.5),
            serde_json::json!("1024"),
            serde_json::json!(u64::from(u32::MAX) + 1),
        ] {
            let mut outbound = base.clone();
            outbound["transport"]["max_early_data"] = invalid;
            assert!(parse_singbox(&outbound).is_none());
        }
        let mut maximum = base;
        maximum["transport"]["max_early_data"] = serde_json::json!(u32::MAX);
        let parsed = parse_singbox(&maximum).expect("maximum uint32 early data");
        assert_eq!(
            parsed.option("ws_max_early_data"),
            Some(&serde_json::json!(u32::MAX))
        );
    }

    #[test]
    fn singbox_websocket_headers_accept_listable_values() {
        let valid = serde_json::json!({
            "type": "vless",
            "server": "ws-header-array.fixture.invalid",
            "server_port": 443,
            "uuid": "synthetic-ws-header-array",
            "transport": {
                "type": "ws",
                "headers": {"X-Trace": ["first", "second"]}
            }
        });
        let parsed = parse_singbox(&valid).expect("listable WebSocket header values");
        assert_eq!(
            parsed.option("ws_headers"),
            Some(&serde_json::json!({"X-Trace": ["first", "second"]}))
        );
    }

    #[test]
    fn singbox_http_header_values_accept_listable_string_arrays() {
        let valid = serde_json::json!({
            "type": "vless",
            "server": "header-array.fixture.invalid",
            "server_port": 443,
            "uuid": "synthetic-header-array",
            "transport": {
                "type": "http",
                "headers": {
                    "X-Trace": ["first", "second"],
                    "X-Single": "one"
                }
            }
        });
        let parsed = parse_singbox(&valid).expect("listable HTTP header values");
        assert_eq!(
            parsed.option("http_headers"),
            Some(&serde_json::json!({
                "X-Trace": ["first", "second"],
                "X-Single": "one"
            }))
        );
        for headers in [
            serde_json::json!({"X-Trace": ["valid", 7]}),
            serde_json::json!({"X-Trace": ["bad\r\nvalue"]}),
        ] {
            let mut invalid = valid.clone();
            invalid["transport"]["headers"] = headers;
            assert!(parse_singbox(&invalid).is_none());
        }
    }

    #[test]
    fn singbox_http_and_upgrade_transports_preserve_validated_headers() {
        let http = serde_json::json!({
            "type": "vless",
            "server": "http-transport.fixture.invalid",
            "server_port": 443,
            "uuid": "11111111-1111-4111-8111-111111111111",
            "transport": {
                "type": "http",
                "host": ["front.fixture.invalid", "backup.fixture.invalid"],
                "path": "/tunnel",
                "method": "GET",
                "headers": {"Host": "front.fixture.invalid", "X-Trace": "trace"},
                "idle_timeout": "15s",
                "ping_timeout": "15s"
            }
        });
        let parsed = parse_singbox(&http).expect("valid HTTP transport");
        assert_eq!(
            parsed.option("http_method"),
            Some(&Value::String("GET".into()))
        );
        assert_eq!(
            parsed.option("http_headers"),
            Some(&serde_json::json!({"Host": "front.fixture.invalid", "X-Trace": "trace"}))
        );
        assert_eq!(
            parsed.option("http_idle_timeout"),
            Some(&Value::String("15s".into()))
        );
        assert_eq!(
            parsed.option("http_hosts"),
            Some(&serde_json::json!([
                "front.fixture.invalid",
                "backup.fixture.invalid"
            ]))
        );

        let upgrade = serde_json::json!({
            "type": "vless",
            "server": "upgrade-transport.fixture.invalid",
            "server_port": 443,
            "uuid": "11111111-1111-4111-8111-111111111111",
            "transport": {
                "type": "httpupgrade",
                "host": "upgrade.fixture.invalid",
                "path": "/upgrade",
                "headers": {"X-Upgrade": "enabled"}
            }
        });
        let parsed = parse_singbox(&upgrade).expect("valid HTTPUpgrade transport");
        assert_eq!(
            parsed.option("httpupgrade_headers"),
            Some(&serde_json::json!({"X-Upgrade": "enabled"}))
        );

        let mut invalid = http.clone();
        invalid["transport"]["headers"] = serde_json::json!({"X-Trace": 123});
        assert!(parse_singbox(&invalid).is_none());
        invalid["transport"]["headers"] = serde_json::json!({"X-Trace": "bad\r\nvalue"});
        assert!(parse_singbox(&invalid).is_none());
    }

    #[test]
    fn singbox_grpc_keepalive_options_are_typed_and_preserved() {
        let valid = serde_json::json!({
            "type": "vless",
            "server": "grpc.fixture.invalid",
            "server_port": 443,
            "uuid": "11111111-1111-4111-8111-111111111111",
            "transport": {
                "type": "grpc",
                "service_name": "proxy-service",
                "idle_timeout": "15s",
                "ping_timeout": "10s",
                "permit_without_stream": true
            }
        });
        let parsed = parse_singbox(&valid).expect("valid gRPC transport");
        assert_eq!(
            parsed.option("serviceName"),
            Some(&Value::String("proxy-service".into()))
        );
        assert_eq!(
            parsed.option("grpc_idle_timeout"),
            Some(&Value::String("15s".into()))
        );
        assert_eq!(
            parsed.option("grpc_permit_without_stream"),
            Some(&Value::Bool(true))
        );

        let mut invalid = valid.clone();
        invalid["transport"]["permit_without_stream"] = serde_json::json!("true");
        assert!(parse_singbox(&invalid).is_none());
    }

    #[test]
    fn singbox_dial_fields_are_typed_and_preserved() {
        let valid = serde_json::json!({
            "type": "vless",
            "server": "dial.fixture.invalid",
            "server_port": 443,
            "uuid": "11111111-1111-4111-8111-111111111111",
            "detour": "proxy-upstream",
            "protect_path": "/run/protect.sock",
            "netns": "default",
            "bind_address_no_port": true,
            "routing_mark": "0x1234",
            "reuse_addr": true,
            "connect_timeout": "1.5s",
            "tcp_fast_open": false,
            "tcp_multi_path": false,
            "disable_tcp_keep_alive": false,
            "tcp_keep_alive": "5m",
            "tcp_keep_alive_interval": "75s",
            "udp_fragment": true,
            "domain_resolver": {
                "server": "local-dns",
                "timeout": "2s",
                "strategy": "prefer_ipv4",
                "disable_cache": false,
                "rewrite_ttl": 300
            },
            "network_strategy": "fallback",
            "network_type": ["wifi", "ethernet"],
            "fallback_network_type": "cellular",
            "fallback_delay": "300ms",
            "domain_strategy": "as_is"
        });
        let parsed = parse_singbox(&valid).expect("valid dial fields");
        let mut resolver_string = valid.clone();
        resolver_string["domain_resolver"] = serde_json::json!("local-dns");
        assert!(parse_singbox(&resolver_string).is_some());
        let mut numeric_mark = valid.clone();
        numeric_mark["routing_mark"] = serde_json::json!(1234);
        assert!(parse_singbox(&numeric_mark).is_some());
        for mark in ["1234", "0o2322", "0b10011010010", "012322"] {
            let mut marked = valid.clone();
            marked["routing_mark"] = serde_json::json!(mark);
            assert!(parse_singbox(&marked).is_some(), "{mark}");
        }
        for (key, expected) in [
            ("detour", serde_json::json!("proxy-upstream")),
            ("routing_mark", serde_json::json!("0x1234")),
            ("domain_resolver", valid["domain_resolver"].clone()),
            ("network_strategy", serde_json::json!("fallback")),
            ("network_type", serde_json::json!(["wifi", "ethernet"])),
            ("fallback_network_type", serde_json::json!("cellular")),
            ("fallback_delay", serde_json::json!("300ms")),
        ] {
            assert_eq!(parsed.option(key), Some(&expected), "{key}");
        }

        for (key, invalid_value) in [
            ("routing_mark", serde_json::json!("0x100000000")),
            ("routing_mark", serde_json::json!(-1)),
            ("connect_timeout", serde_json::json!("forever")),
            ("tcp_keep_alive", serde_json::json!(5)),
            ("fallback_delay", serde_json::json!("soon")),
            ("bind_address_no_port", serde_json::json!(1)),
            ("reuse_addr", serde_json::json!("yes")),
            ("tcp_fast_open", serde_json::json!("yes")),
            ("udp_fragment", serde_json::json!(1)),
            ("network_strategy", serde_json::json!("parallel")),
            ("network_type", serde_json::json!(["wifi", "satellite"])),
            ("fallback_network_type", serde_json::json!(true)),
            ("domain_strategy", serde_json::json!("ipv4")),
            ("domain_strategy", serde_json::json!(7)),
            ("network_strategy", serde_json::json!(true)),
            ("domain_resolver", serde_json::json!({"timeout": "1s"})),
            (
                "domain_resolver",
                serde_json::json!({"server": "dns", "strategy": 7}),
            ),
            (
                "domain_resolver",
                serde_json::json!({"server": "dns", "strategy": "ipv4"}),
            ),
        ] {
            let mut invalid = valid.clone();
            invalid[key] = invalid_value;
            assert!(parse_singbox(&invalid).is_none(), "{key}: {}", invalid[key]);
        }

        let mut bound = valid.clone();
        bound
            .as_object_mut()
            .expect("outbound object")
            .remove("network_strategy");
        bound["bind_interface"] = serde_json::json!("eth0");
        let bound = parse_singbox(&bound).expect("interface binding without network strategy");
        assert_eq!(
            bound.option("bind_interface"),
            Some(&serde_json::json!("eth0"))
        );

        let mut conflict = valid.clone();
        conflict["bind_interface"] = serde_json::json!("eth0");
        conflict["network_strategy"] = serde_json::json!("hybrid");
        assert!(parse_singbox(&conflict).is_none());
    }
    #[test]
    fn singbox_dns_transport_schemas_validate_nested_fields() {
        let version = SingBoxVersion::V1_14_10;
        let valid_transports = [
            serde_json::json!({"type":"tcp","tag":"tcp","server":"dns.fixture.invalid","server_port":53}),
            serde_json::json!({"type":"udp","tag":"udp","server":"dns.fixture.invalid","server_port":53}),
            serde_json::json!({"type":"tls","tag":"tls","server":"dns.fixture.invalid","tls":{}}),
            serde_json::json!({"type":"https","tag":"https","server":"dns.fixture.invalid","path":"/dns-query","method":"POST","headers":{"Accept":"application/dns-message"},"tls":{}}),
            serde_json::json!({"type":"hosts","tag":"hosts","path":["/etc/hosts"],"predefined":{"fixture.invalid":["192.0.2.1","2001:db8::1"]}}),
            serde_json::json!({"type":"local","tag":"local","prefer_go":true,"neighbor_domain":["lan"]}),
            serde_json::json!({"type":"mdns","tag":"mdns","interface":["eth0","wlan0"],"neighbor_domain":"local"}),
            serde_json::json!({"type":"fakeip","tag":"fakeip","inet4_range":"198.18.0.0/15","inet6_range":"2001:2::/48"}),
            serde_json::json!({"type":"resolved","tag":"resolved","service":"system-resolved"}),
            serde_json::json!({"type":"quic","tag":"quic","server":"dns.fixture.invalid","tls":{}}),
            serde_json::json!({"type":"h3","tag":"h3","server":"dns.fixture.invalid","path":"/dns-query","headers":{"Accept":"application/dns-message"},"tls":{}}),
            serde_json::json!({"type":"dhcp","tag":"dhcp","interface":"eth0","prefer_go":true}),
            serde_json::json!({"type":"tailscale","tag":"tailscale","endpoint":"ts-client","accept_search_domain":true}),
            serde_json::json!({"type":"openconnect","tag":"openconnect","endpoint":"oc-client"}),
            serde_json::json!({"type":"openvpn","tag":"openvpn","endpoint":"ovpn-client"}),
        ];
        for transport in valid_transports {
            assert!(
                valid_singbox_dns_transport(&transport, version),
                "valid DNS transport rejected: {transport}"
            );
        }

        for kind in ["ikev2", "sstp"] {
            let beta_transport = serde_json::json!({
                "type": kind, "tag": kind, "endpoint": "vpn-client",
                "accept_default_resolvers": true, "accept_search_domain": true
            });
            assert!(!valid_singbox_dns_transport(&beta_transport, version));
            assert!(valid_singbox_dns_transport(
                &beta_transport,
                SingBoxVersion::V1_15_0Beta4
            ));
        }
        assert!(!valid_singbox_dns_transport(
            &serde_json::json!({"type":"resolved","service":""}),
            version
        ));
        assert!(!valid_singbox_dns_transport(
            &serde_json::json!({"type":"h3","server":"dns.fixture.invalid","headers":{"X-Test":true}}),
            version
        ));

        let invalid_transports = [
            serde_json::json!({"type":"tcp","server":"dns.fixture.invalid","unknown":true}),
            serde_json::json!({"type":"udp","server":"dns.fixture.invalid","server_port":65536}),
            serde_json::json!({"type":"tls","server":"dns.fixture.invalid","tls":{"unknown":true}}),
            serde_json::json!({"type":"https","server":"dns.fixture.invalid","headers":{"X-Test":true}}),
            serde_json::json!({"type":"hosts","predefined":{"fixture.invalid":"not-an-ip"}}),
            serde_json::json!({"type":"local","prefer_go":"yes"}),
            serde_json::json!({"type":"mdns","interface":[1]}),
            serde_json::json!({"type":"fakeip","inet4_range":"198.18.0.0/33"}),
        ];
        for transport in invalid_transports {
            assert!(
                !valid_singbox_dns_transport(&transport, version),
                "invalid DNS transport accepted: {transport}"
            );
        }
    }

    #[test]
    fn singbox_dns_server_and_rule_references_are_validated() {
        let v14 = SingBoxVersion::V1_14_10;
        let local = serde_json::json!({"type":"local","tag":"local"});
        let valid = serde_json::json!({
            "servers":[local.clone()],
            "final":"local",
            "rules":[{"domain":"fixture.invalid","server":"local"}]
        });
        assert!(valid_singbox_dns_options(&valid, v14));

        for invalid in [
            serde_json::json!({"servers":[local.clone()],"final":"missing"}),
            serde_json::json!({"servers":[local.clone(),local.clone()]}),
            serde_json::json!({"servers":[{"type":"local","tag":""}]}),
            serde_json::json!({"servers":[{"type":"fakeip","tag":"fake"}]}),
            serde_json::json!({"servers":[local.clone()],"rules":[{"server":"missing"}]}),
            serde_json::json!({"servers":[local.clone()],"rules":[{"domain":"example.org"}]}),
            serde_json::json!({"servers":[local.clone()],"rules":[{"action":"respond"}]}),
            serde_json::json!({"servers":[local.clone()],"rules":[{"action":"evaluate","tag":"missing-server"}]}),
            serde_json::json!({"servers":[local.clone()],"rules":[{"server":"local","match_response":true}]}),
            serde_json::json!({"servers":[local.clone()],"rules":[{"server":"local","ip_cidr":"192.0.2.0/24"}]}),
            serde_json::json!({"servers":[local.clone()],"rules":[
                {"action":"evaluate","server":"local","tag":"same"},
                {"action":"evaluate","server":"local","tag":"same"}
            ]}),
            serde_json::json!({"servers":[{"type":"fakeip","tag":"fake"},{"type":"local","tag":"local"}],
                "final":"local","rules":[{"action":"evaluate","server":"fake"}]}),
            serde_json::json!({"servers":[{"type":"fakeip","tag":"fake"}],"final":"fake"}),
        ] {
            assert!(
                !valid_singbox_dns_options(&invalid, v14),
                "invalid DNS references accepted: {invalid}"
            );
        }

        let tagged_respond = serde_json::json!({
            "servers":[local.clone()],
            "rules":[
                {"action":"evaluate","server":"local","tag":"result"},
                {"action":"respond","match_response":"result"}
            ]
        });
        assert!(valid_singbox_dns_options(&tagged_respond, v14));

        let anonymous_respond = serde_json::json!({
            "servers":[local.clone()],
            "rules":[
                {"action":"evaluate","server":"local","tag":""},
                {"action":"respond"}
            ]
        });
        assert!(valid_singbox_dns_options(&anonymous_respond, v14));

        let response_match = serde_json::json!({
            "servers":[local.clone()],
            "rules":[
                {"action":"evaluate","server":"local"},
                {"server":"local","match_response":true,"ip_cidr":"192.0.2.0/24"}
            ]
        });
        assert!(valid_singbox_dns_options(&response_match, v14));

        let nested_tagged_respond = serde_json::json!({
            "servers":[local.clone()],
            "rules":[
                {"action":"evaluate","server":"local","tag":"result"},
                {"type":"logical","mode":"and","rules":[{"match_response":"result"}],"action":"respond"}
            ]
        });
        assert!(!valid_singbox_dns_options(&nested_tagged_respond, v14));

        let beta_endpoint_transport = serde_json::json!({
            "servers":[{"type":"ikev2","tag":"vpn-dns","endpoint":"vpn-client"}]
        });
        assert!(!valid_singbox_dns_options(&beta_endpoint_transport, v14));
        assert!(valid_singbox_dns_options(
            &beta_endpoint_transport,
            SingBoxVersion::V1_15_0Beta4
        ));

        let beta_map = serde_json::json!({
            "servers":[{"type":"local","tag":"local"}],
            "rules":[{"server":"local","dns_server_address":{"local":["192.0.2.53"]},"dns_search_domain":{"dhcp":"example.org"}}]
        });
        assert!(valid_singbox_dns_options(
            &beta_map,
            SingBoxVersion::V1_15_0Beta4
        ));
        assert!(!valid_singbox_dns_options(
            &serde_json::json!({
                "rules":[{"dns_server_address":{"quic":["192.0.2.53"]}}]
            }),
            SingBoxVersion::V1_15_0Beta4
        ));
    }

    #[test]
    fn singbox_dns_profile_references_validate_endpoints_services_and_rule_sets() {
        let v14 = SingBoxVersion::V1_14_10;
        let v15 = SingBoxVersion::V1_15_0Beta4;

        let http3_with_shared_quic_fields = serde_json::json!({
            "version": 3,
            "idle_timeout": "30s",
            "keep_alive_period": "15s",
            "stream_receive_window": "64 MB",
            "connection_receive_window": "128 MB",
            "max_concurrent_streams": 64,
            "initial_packet_size": 1350,
            "disable_path_mtu_discovery": true
        });
        assert!(valid_singbox_http_client_options(
            Some(&http3_with_shared_quic_fields),
            v14
        ));
        assert!(valid_singbox_http_client_options(
            Some(&http3_with_shared_quic_fields),
            v15
        ));
        let http2_with_quic_fields = serde_json::json!({
            "version": 2,
            "initial_packet_size": 1350
        });
        assert!(!valid_singbox_http_client_options(
            Some(&http2_with_quic_fields),
            v14
        ));
        let http1_with_http2_fields = serde_json::json!({
            "version": 1,
            "idle_timeout": "30s"
        });
        assert!(!valid_singbox_http_client_options(
            Some(&http1_with_http2_fields),
            v15
        ));

        for (dns_type, endpoint_type, tag) in [
            ("tailscale", "tailscale", "ts-endpoint"),
            ("openconnect", "openconnect", "oc-endpoint"),
            ("openvpn", "openvpn-client", "ovpn-endpoint"),
        ] {
            let profile = serde_json::json!({
                "dns":{"servers":[{"type":dns_type,"tag":"dns","endpoint":tag}]},
                "endpoints":[{"type":endpoint_type,"tag":tag}]
            });
            assert!(valid_singbox_dns_profile_references(&profile, v14));
        }

        let wrong_endpoint = serde_json::json!({
            "dns":{"servers":[{"type":"openvpn","tag":"dns","endpoint":"vpn"}]},
            "endpoints":[{"type":"openvpn-server","tag":"vpn"}]
        });
        assert!(!valid_singbox_dns_profile_references(&wrong_endpoint, v14));

        let resolved = serde_json::json!({
            "dns":{"servers":[{"type":"resolved","tag":"dns","service":"system-resolved"}]},
            "services":[{"type":"resolved","tag":"system-resolved"}]
        });
        assert!(valid_singbox_dns_profile_references(&resolved, v14));
        let wrong_service = serde_json::json!({
            "dns":{"servers":[{"type":"resolved","tag":"dns","service":"system-resolved"}]},
            "services":[{"type":"api","tag":"system-resolved"}]
        });
        assert!(!valid_singbox_dns_profile_references(&wrong_service, v14));

        let service_tls_provider_reference = serde_json::json!({
            "certificate_providers":[{"type":"acme","tag":"service-cert"}],
            "services":[{
                "type":"derp","tag":"derp",
                "tls":{"enabled":true,"certificate_provider":"service-cert"}
            }]
        });
        assert!(valid_singbox_dns_profile_references(
            &service_tls_provider_reference,
            v14
        ));
        let missing_service_tls_provider = serde_json::json!({
            "services":[{
                "type":"derp","tag":"derp",
                "tls":{"enabled":true,"certificate_provider":"missing"}
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_service_tls_provider,
            v14
        ));

        let namespace_references = serde_json::json!({
            "network_namespaces":[{"type":"default","tag":"ns","path":"/run/netns/proxy"}],
            "ntp":{"server":"time.fixture.invalid","netns":"ns"},
            "http_clients":[{"tag":"client","engine":"go","netns":"ns"}],
            "services":[{"type":"resolved","tag":"resolved","netns":"ns"}]
        });
        assert!(valid_singbox_dns_profile_references(
            &namespace_references,
            v14
        ));
        let missing_ntp_namespace = serde_json::json!({
            "ntp":{"server":"time.fixture.invalid","netns":"missing"}
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_ntp_namespace,
            v14
        ));
        let missing_http_client_namespace = serde_json::json!({
            "http_clients":[{"tag":"client","engine":"go","netns":"missing"}]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_http_client_namespace,
            v14
        ));
        let missing_service_namespace = serde_json::json!({
            "services":[{"type":"resolved","tag":"resolved","netns":"missing"}]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_service_namespace,
            v14
        ));

        let root_dialer_references = serde_json::json!({
            "outbounds":[{"type":"direct","tag":"direct-out"}],
            "dns":{"servers":[
                {"type":"local","tag":"resolver-dns"},
                {"type":"local","tag":"local-dns","netns":"ns","domain_resolver":{"server":"resolver-dns"}}
            ]},
            "network_namespaces":[{"tag":"ns","path":"/run/netns/proxy"}],
            "ntp":{
                "server":"time.fixture.invalid","detour":"direct-out",
                "domain_resolver":{"server":"local-dns"},"netns":"ns"
            },
            "http_clients":[{
                "tag":"client","engine":"go","detour":"direct-out",
                "domain_resolver":{"server":"local-dns"},"netns":"ns"
            }]
        });
        assert!(valid_singbox_dns_profile_references(
            &root_dialer_references,
            v14
        ));
        let missing_ntp_detour = serde_json::json!({
            "ntp":{"server":"time.fixture.invalid","detour":"missing"}
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_ntp_detour,
            v14
        ));
        let missing_http_client_detour = serde_json::json!({
            "http_clients":[{"tag":"client","engine":"go","detour":"missing"}]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_http_client_detour,
            v14
        ));
        let missing_http_client_resolver = serde_json::json!({
            "http_clients":[{"tag":"client","engine":"go","domain_resolver":{"server":"missing"}}]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_http_client_resolver,
            v14
        ));

        let missing_dns_namespace = serde_json::json!({
            "dns":{"servers":[{"type":"local","tag":"dns","netns":"missing"}]}
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_dns_namespace,
            v14
        ));
        let missing_dns_domain_resolver = serde_json::json!({
            "dns":{"servers":[{
                "type":"local","tag":"dns",
                "domain_resolver":{"server":"missing"}
            }]}
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_dns_domain_resolver,
            v14
        ));

        let dns_domain_resolver_cycle = serde_json::json!({
            "dns":{"servers":[
                {"type":"local","tag":"dns-a","domain_resolver":{"server":"dns-b"}},
                {"type":"local","tag":"dns-b","domain_resolver":{"server":"dns-a"}}
            ]}
        });
        assert!(!valid_singbox_dns_profile_references(
            &dns_domain_resolver_cycle,
            v14
        ));
        let dns_domain_resolver_chain = serde_json::json!({
            "dns":{"servers":[
                {"type":"local","tag":"dns-a","domain_resolver":{"server":"dns-b"}},
                {"type":"local","tag":"dns-b"},
                {"type":"local","tag":"dns-c","domain_resolver":{"server":"dns-a"}}
            ]}
        });
        assert!(valid_singbox_dns_profile_references(
            &dns_domain_resolver_chain,
            v14
        ));
        let service_listener_detour = serde_json::json!({
            "inbounds":[{"type":"http","tag":"listener"}],
            "services":[{"type":"resolved","tag":"resolved","detour":"listener"}]
        });
        assert!(valid_singbox_dns_profile_references(
            &service_listener_detour,
            v14
        ));
        let missing_service_listener_detour = serde_json::json!({
            "services":[{"type":"resolved","tag":"resolved","detour":"missing"}]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_service_listener_detour,
            v14
        ));

        let usbip_client_service_dialer = serde_json::json!({
            "outbounds":[{"type":"direct","tag":"usbip-out"}],
            "dns":{"servers":[{"type":"local","tag":"usbip-dns"}]},
            "network_namespaces":[{"tag":"usbip-ns","path":"/run/netns/usbip"}],
            "services":[{
                "type":"usbip-client","tag":"usbip",
                "server":"usbip.fixture.invalid","server_port":3240,
                "detour":"usbip-out","netns":"usbip-ns",
                "domain_resolver":{"server":"usbip-dns"}
            }]
        });
        assert!(valid_singbox_dns_profile_references(
            &usbip_client_service_dialer,
            v14
        ));
        let missing_usbip_client_detour = serde_json::json!({
            "services":[{
                "type":"usbip-client","tag":"usbip",
                "server":"usbip.fixture.invalid","detour":"missing"
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_usbip_client_detour,
            v14
        ));
        let missing_usbip_client_resolver = serde_json::json!({
            "services":[{
                "type":"usbip-client","tag":"usbip",
                "server":"usbip.fixture.invalid",
                "domain_resolver":{"server":"missing"}
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_usbip_client_resolver,
            v14
        ));

        let derp_stun_listener_references = serde_json::json!({
            "inbounds":[{"type":"http","tag":"stun-detour"}],
            "network_namespaces":[{"tag":"stun-ns","path":"/run/netns/stun"}],
            "services":[{
                "type":"derp","tag":"derp",
                "stun":{
                    "enabled":true,"listen_port":3478,
                    "detour":"stun-detour","netns":"stun-ns"
                }
            }]
        });
        assert!(valid_singbox_dns_profile_references(
            &derp_stun_listener_references,
            v14
        ));
        let missing_derp_stun_namespace = serde_json::json!({
            "services":[{
                "type":"derp","tag":"derp",
                "stun":{"enabled":true,"netns":"missing"}
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_derp_stun_namespace,
            v14
        ));
        let missing_derp_stun_detour = serde_json::json!({
            "services":[{
                "type":"derp","tag":"derp",
                "stun":{"enabled":true,"detour":"missing"}
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_derp_stun_detour,
            v14
        ));

        let derp_mesh_references = serde_json::json!({
            "outbounds":[{"type":"direct","tag":"mesh-out"}],
            "network_namespaces":[{"tag":"mesh-ns","path":"/run/netns/mesh"}],
            "services":[{
                "type":"derp","tag":"derp",
                "mesh_with":[{
                    "server":"mesh.fixture.invalid","server_port":443,
                    "detour":"mesh-out","netns":"mesh-ns"
                }]
            }]
        });
        assert!(valid_singbox_dns_profile_references(
            &derp_mesh_references,
            v14
        ));
        let missing_derp_mesh_detour = serde_json::json!({
            "services":[{
                "type":"derp","tag":"derp",
                "mesh_with":[{
                    "server":"mesh.fixture.invalid","server_port":443,
                    "detour":"missing"
                }]
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_derp_mesh_detour,
            v14
        ));
        let missing_derp_mesh_namespace = serde_json::json!({
            "services":[{
                "type":"derp","tag":"derp",
                "mesh_with":[{
                    "server":"mesh.fixture.invalid","server_port":443,
                    "netns":"missing"
                }]
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_derp_mesh_namespace,
            v14
        ));

        let inline_http_client_references = serde_json::json!({
            "outbounds":[{"type":"direct","tag":"direct-out"}],
            "dns":{"servers":[{"type":"local","tag":"dns"}]},
            "network_namespaces":[{"tag":"ns","path":"/run/netns/proxy"}],
            "certificate_providers":[{
                "type":"acme","tag":"acme",
                "http_client":{
                    "engine":"go","detour":"direct-out","netns":"ns",
                    "domain_resolver":{"server":"dns"}
                }
            }],
            "services":[{
                "type":"api","tag":"api",
                "dashboard":{"enabled":true,"http_client":{
                    "engine":"go","detour":"direct-out","netns":"ns",
                    "domain_resolver":{"server":"dns"}
                }}
            },{
                "type":"derp","tag":"derp",
                "verify_client_url":[{
                    "url":"https://verify.fixture.invalid/",
                    "detour":"direct-out","netns":"ns",
                    "domain_resolver":{"server":"dns"}
                }]
            }]
        });
        assert!(valid_singbox_dns_profile_references(
            &inline_http_client_references,
            v14
        ));
        let missing_inline_http_client_detour = serde_json::json!({
            "certificate_providers":[{
                "type":"acme","tag":"acme",
                "http_client":{"engine":"go","detour":"missing"}
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_inline_http_client_detour,
            v14
        ));
        let missing_inline_http_client_namespace = serde_json::json!({
            "services":[{
                "type":"derp","tag":"derp",
                "verify_client_url":[{
                    "url":"https://verify.fixture.invalid/","netns":"missing"
                }]
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_inline_http_client_namespace,
            v14
        ));
        let missing_inline_http_client_resolver = serde_json::json!({
            "services":[{
                "type":"api","tag":"api",
                "dashboard":{"enabled":true,"http_client":{
                    "engine":"go","domain_resolver":{"server":"missing"}
                }}
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_inline_http_client_resolver,
            v14
        ));
        let missing_hysteria_realm_stun_resolver = serde_json::json!({
            "inbounds":[{
                "type":"hysteria2","tag":"hysteria-in",
                "realm":{
                    "server_url":"https://realm.fixture.invalid/",
                    "realm_id":"fixture",
                    "stun_servers":["stun.fixture.invalid:3478"],
                    "stun_domain_resolver":{"server":"missing"}
                }
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_hysteria_realm_stun_resolver,
            v14
        ));

        let valid_hysteria_realm_stun_resolver = serde_json::json!({
            "outbounds":[{"type":"direct","tag":"direct-out"}],
            "dns":{"servers":[{"type":"local","tag":"dns"}]},
            "inbounds":[{
                "type":"hysteria2","tag":"hysteria-in",
                "realm":{
                    "server_url":"https://realm.fixture.invalid/",
                    "realm_id":"fixture",
                    "stun_servers":["stun.fixture.invalid:3478"],
                    "stun_domain_resolver":{"server":"dns"},
                    "http_client":{"engine":"go","detour":"direct-out"}
                }
            }]
        });
        assert!(valid_singbox_dns_profile_references(
            &valid_hysteria_realm_stun_resolver,
            v14
        ));
        let missing_ntp_domain_resolver = serde_json::json!({
            "ntp":{
                "server":"time.fixture.invalid",
                "domain_resolver":{"server":"missing"}
            }
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_ntp_domain_resolver,
            v14
        ));

        let ssm_api_inbound_reference = serde_json::json!({
            "inbounds":[{"type":"shadowsocks","tag":"ssm-server","managed":true}],
            "services":[{
                "type":"ssm-api","tag":"ssm-api",
                "servers":{"/server":"ssm-server"}
            }]
        });
        assert!(valid_singbox_dns_profile_references(
            &ssm_api_inbound_reference,
            v14
        ));

        let ssm_api_user_inbound_reference = serde_json::json!({
            "inbounds":[{
                "type":"shadowsocks","tag":"ssm-server",
                "users":[{"name":"synthetic-user","password":"synthetic-password"}]
            }],
            "services":[{
                "type":"ssm-api","tag":"ssm-api",
                "servers":{"/server":"ssm-server"}
            }]
        });
        assert!(valid_singbox_dns_profile_references(
            &ssm_api_user_inbound_reference,
            v14
        ));
        let ssm_api_unmanaged_inbound = serde_json::json!({
            "inbounds":[{"type":"shadowsocks","tag":"ssm-server"}],
            "services":[{
                "type":"ssm-api","tag":"ssm-api",
                "servers":{"/server":"ssm-server"}
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &ssm_api_unmanaged_inbound,
            v14
        ));
        let ssm_api_wrong_inbound_type = serde_json::json!({
            "inbounds":[{"type":"http","tag":"ssm-server"}],
            "services":[{
                "type":"ssm-api","tag":"ssm-api",
                "servers":{"/server":"ssm-server"}
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &ssm_api_wrong_inbound_type,
            v14
        ));
        let ssm_api_missing_inbound = serde_json::json!({
            "services":[{
                "type":"ssm-api","tag":"ssm-api",
                "servers":{"/server":"missing"}
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &ssm_api_missing_inbound,
            v14
        ));

        let ikev2 = serde_json::json!({
            "dns":{"servers":[{"type":"ikev2","tag":"dns","endpoint":"ike-client"}]},
            "endpoints":[{"type":"ikev2-client","tag":"ike-client"}]
        });
        assert!(!valid_singbox_dns_profile_references(&ikev2, v14));
        assert!(valid_singbox_dns_profile_references(&ikev2, v15));
        let sstp = serde_json::json!({
            "dns":{"servers":[{"type":"sstp","tag":"dns","endpoint":"sstp-client"}]},
            "endpoints":[{"type":"sstp-client","tag":"sstp-client"}]
        });
        assert!(!valid_singbox_dns_profile_references(&sstp, v14));
        assert!(valid_singbox_dns_profile_references(&sstp, v15));

        let rule_set = serde_json::json!({
            "dns":{"rules":[{"rule_set":["dns-geosite","dns-adblock"],"action":"route-options","disable_cache":true}]},
            "route":{"rule_set":[{"type":"inline","tag":["dns-geosite","dns-adblock"]}]}
        });
        assert!(valid_singbox_dns_profile_references(&rule_set, v14));

        let missing_rule_set = serde_json::json!({
            "dns":{"rules":[{"rule_set":"dns-missing","action":"route-options","disable_cache":true}]},
            "route":{"rule_set":[{"type":"inline","tag":"dns-geosite"}]}
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_rule_set,
            v14
        ));

        let nested_rule_set = serde_json::json!({
            "dns":{"rules":[{"type":"logical","mode":"and","rules":[{"rule_set":"dns-geosite"}],"action":"route-options","disable_cache":true}]},
            "route":{"rule_set":[{"type":"inline","tag":"dns-geosite"}]}
        });
        assert!(valid_singbox_dns_profile_references(&nested_rule_set, v14));

        let route_defaults = serde_json::json!({
            "dns":{"servers":[{"type":"local","tag":"local-dns"}]},
            "http_clients":[{"tag":"route-client","engine":"go"}],
            "route":{
                "default_http_client":"route-client",
                "default_domain_resolver":{"server":"local-dns"}
            }
        });
        let null_route_pointer_defaults = serde_json::json!({
            "route":{
                "default_interface":"eth0",
                "default_network_strategy":null,
                "default_domain_resolver":null,
                "geoip":null,
                "geosite":null
            }
        });
        assert!(valid_singbox_route_options(
            &null_route_pointer_defaults["route"],
            v14
        ));
        assert!(valid_singbox_route_options(
            &null_route_pointer_defaults["route"],
            v15
        ));
        assert!(valid_singbox_dns_profile_references(&route_defaults, v14));
        let missing_route_http_client = serde_json::json!({
            "dns":{"servers":[{"type":"local","tag":"local-dns"}]},
            "route":{"default_http_client":"missing-client"}
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_route_http_client,
            v14
        ));

        let api_dashboard_http_client = serde_json::json!({
            "http_clients":[{"tag":"dashboard-client","engine":"go"}],
            "services":[{
                "type":"api","tag":"api-service",
                "dashboard":{"enabled":true,"http_client":"dashboard-client"}
            }]
        });
        assert!(valid_singbox_dns_profile_references(
            &api_dashboard_http_client,
            v14
        ));
        let missing_api_dashboard_http_client = serde_json::json!({
            "services":[{
                "type":"api","tag":"api-service",
                "dashboard":{"enabled":true,"http_client":"missing-client"}
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_api_dashboard_http_client,
            v14
        ));

        let derp_verify_http_client = serde_json::json!({
            "http_clients":[{"tag":"derp-client","engine":"go"}],
            "services":[{
                "type":"derp","tag":"derp-service",
                "verify_client_url":{
                    "url":"https://verify.fixture.invalid/",
                    "tag":"derp-client"
                }
            }]
        });
        assert!(valid_singbox_dns_profile_references(
            &derp_verify_http_client,
            v14
        ));
        let missing_derp_verify_http_client = serde_json::json!({
            "services":[{
                "type":"derp","tag":"derp-service",
                "verify_client_url":[{
                    "url":"https://verify.fixture.invalid/",
                    "tag":"missing-client"
                }]
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_derp_verify_http_client,
            v14
        ));

        let mixed_derp_http_client_reference = serde_json::json!({
            "http_clients":[{"tag":"derp-client","engine":"go"}],
            "outbounds":[{"type":"direct","tag":"direct-out"}],
            "services":[{
                "type":"derp","tag":"derp-service",
                "verify_client_url":{
                    "url":"https://verify.fixture.invalid/",
                    "tag":"derp-client",
                    "detour":"direct-out"
                }
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &mixed_derp_http_client_reference,
            v14
        ));

        let missing_route_dns_server = serde_json::json!({
            "dns":{"servers":[{"type":"local","tag":"local-dns"}]},
            "route":{"default_domain_resolver":"missing-dns"}
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_route_dns_server,
            v14
        ));

        let preferred_bridge = serde_json::json!({
            "outbounds":[{"type":"bridge","tag":"preferred-bridge"}],
            "dns":{"rules":[{"preferred_by":"preferred-bridge","action":"route-options","disable_cache":true}]}
        });
        assert!(valid_singbox_dns_profile_references(&preferred_bridge, v14));
        let missing_preferred_outbound = serde_json::json!({
            "dns":{"rules":[{"preferred_by":"missing","action":"route-options","disable_cache":true}]}
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_preferred_outbound,
            v14
        ));
        let unsupported_preferred_outbound = serde_json::json!({
            "outbounds":[{"type":"direct","tag":"direct"}],
            "dns":{"rules":[{"preferred_by":"direct","action":"route-options","disable_cache":true}]}
        });
        assert!(!valid_singbox_dns_profile_references(
            &unsupported_preferred_outbound,
            v14
        ));
        let preferred_wireguard_endpoint = serde_json::json!({
            "endpoints":[{"type":"wireguard","tag":"wg"}],
            "dns":{"rules":[{"preferred_by":"wg","action":"route-options","disable_cache":true}]}
        });
        assert!(valid_singbox_dns_profile_references(
            &preferred_wireguard_endpoint,
            v14
        ));
        let preferred_ikev2_endpoint = serde_json::json!({
            "endpoints":[{"type":"ikev2-client","tag":"ike"}],
            "dns":{"rules":[{"preferred_by":"ike","action":"route-options","disable_cache":true}]}
        });
        assert!(!valid_singbox_dns_profile_references(
            &preferred_ikev2_endpoint,
            v14
        ));
        assert!(valid_singbox_dns_profile_references(
            &preferred_ikev2_endpoint,
            v15
        ));

        let remote_http_client = serde_json::json!({
            "http_clients":[{"tag":"rule-set-client","engine":"go"}],
            "route":{"rule_set":[{
                "type":"remote","tag":"remote","url":"https://rules.example/rules.json",
                "http_client":"rule-set-client"
            }]}
        });
        assert!(valid_singbox_dns_profile_references(
            &remote_http_client,
            v14
        ));
        let top_level_http_client_detour = serde_json::json!({
            "outbounds":[{"type":"direct","tag":"direct"}],
            "http_clients":[{"tag":"shared","engine":"go","detour":"direct"}]
        });
        assert!(valid_singbox_dns_profile_references(
            &top_level_http_client_detour,
            v14
        ));
        let missing_top_level_http_client_detour = serde_json::json!({
            "http_clients":[{"tag":"shared","engine":"go","detour":"missing"}]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_top_level_http_client_detour,
            v14
        ));
        let top_level_http_client_resolver = serde_json::json!({
            "dns":{"servers":[{"type":"local","tag":"local-dns"}]},
            "http_clients":[{
                "tag":"shared","engine":"go",
                "domain_resolver":{"server":"local-dns"}
            }]
        });
        assert!(valid_singbox_dns_profile_references(
            &top_level_http_client_resolver,
            v14
        ));
        let missing_top_level_http_client_resolver = serde_json::json!({
            "http_clients":[{
                "tag":"shared","engine":"go",
                "domain_resolver":{"server":"missing"}
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_top_level_http_client_resolver,
            v14
        ));
        let derp_server_string = serde_json::json!({
            "type":"tailcat",
            "server_public_key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
            "server_disco_key":"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
            "derp_servers":"derp.fixture.invalid"
        });
        assert!(valid_singbox_tailcat_outbound(&derp_server_string, v15));

        let inline_http_client = serde_json::json!({
            "type":"tailcat",
            "server_public_key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
            "server_disco_key":"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
            "derp_region":1,
            "http_client":{"version":2,"headers":{"User-Agent":"fixture"}}
        });
        assert!(valid_singbox_tailcat_outbound(&inline_http_client, v15));

        let missing_http_client = serde_json::json!({
            "route":{"rule_set":[{
                "type":"remote","tag":"remote","url":"https://rules.example/rules.json",
                "http_client":"missing-client"
            }]}
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_http_client,
            v14
        ));

        let remote_download_detour = serde_json::json!({
            "outbounds":[{"type":"direct","tag":"proxy"}],
            "route":{"rule_set":[{
                "type":"remote","tag":"remote","url":"https://rules.example/rules.json",
                "download_detour":"proxy"
            }]}
        });
        assert!(valid_singbox_dns_profile_references(
            &remote_download_detour,
            v14
        ));
        assert!(valid_singbox_dns_profile_references(
            &remote_download_detour,
            v15
        ));
        let beta_remote_download_detour = serde_json::json!({
            "outbounds":[{"type":"direct","tag":"proxy"}],
            "route":{"rule_set":[{
                "type":"remote","tag":"remote","url":"https://rules.example/rules.json",
                "download_detour":{"tag":"proxy"}
            }]}
        });
        assert!(valid_singbox_dns_profile_references(
            &beta_remote_download_detour,
            v15
        ));
        assert!(!valid_singbox_dns_profile_references(
            &beta_remote_download_detour,
            v14
        ));
        let beta_string_download_detour = serde_json::json!({
            "outbounds":[{"type":"direct","tag":"proxy"}],
            "route":{"rule_set":[{
                "type":"remote","tag":"remote","url":"https://rules.example/rules.json",
                "download_detour":"proxy"
            }]}
        });
        assert!(valid_singbox_dns_profile_references(
            &beta_string_download_detour,
            v15
        ));
        let missing_download_detour = serde_json::json!({
            "route":{"rule_set":[{
                "type":"remote","tag":"remote","url":"https://rules.example/rules.json",
                "download_detour":"missing-proxy"
            }]}
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_download_detour,
            v14
        ));

        let duplicate_rule_set_tags = serde_json::json!({
            "dns":{"rules":[{"rule_set":"dns-geosite","action":"route-options","disable_cache":true}]},
            "route":{"rule_set":[
                {"type":"inline","tag":"dns-geosite"},
                {"type":"inline","tag":"dns-geosite"}
            ]}
        });
        assert!(!valid_singbox_dns_profile_references(
            &duplicate_rule_set_tags,
            v14
        ));
    }

    #[test]
    fn singbox_experimental_clash_api_detours_resolve_by_schema_version() {
        let v14 = SingBoxVersion::V1_14_10;
        let v15 = SingBoxVersion::V1_15_0Beta4;

        let stable = serde_json::json!({
            "outbounds": [{"type":"direct","tag":"direct"}],
            "experimental": {
                "clash_api": {"external_ui_download_detour":"direct"}
            }
        });
        assert!(valid_singbox_dns_profile_references(&stable, v14));
        assert!(valid_singbox_dns_profile_references(&stable, v15));

        let beta = serde_json::json!({
            "outbounds": [{"type":"direct","tag":"direct"}],
            "experimental": {
                "clash_api": {"external_ui_download_detour":{"tag":"direct"}}
            }
        });
        assert!(valid_singbox_dns_profile_references(&beta, v15));
        assert!(!valid_singbox_dns_profile_references(&beta, v14));

        let missing = serde_json::json!({
            "experimental": {
                "clash_api": {"external_ui_download_detour":"missing"}
            }
        });
        assert!(!valid_singbox_dns_profile_references(&missing, v14));
    }

    #[test]
    fn singbox_rule_set_schemas_validate_headless_rules_and_formats() {
        let v14 = SingBoxVersion::V1_14_10;
        let v15 = SingBoxVersion::V1_15_0Beta4;

        let inline = serde_json::json!({
            "tag":"inline",
            "rules":[{"domain_suffix":"example.org"}]
        });
        assert!(valid_singbox_rule_set(&inline, v14));
        assert!(valid_singbox_rule_set(&inline, v15));
        let null_inline_type = serde_json::json!({
            "type":null,
            "tag":"null-type",
            "rules":[{"type":null,"domain":"example.invalid"}]
        });
        assert!(valid_singbox_rule_set(&null_inline_type, v14));
        assert!(valid_singbox_rule_set(&null_inline_type, v15));
        assert!(!valid_singbox_rule_set(
            &serde_json::json!({
                "type":"inline",
                "tag":["inline-one","inline-two"],
                "rules":[{"domain_suffix":["example.com"]}]
            }),
            v14
        ));
        assert!(!valid_singbox_rule_set(
            &serde_json::json!({
                "type":"inline",
                "tag":["inline-one","inline-two"],
                "rules":[{"domain_suffix":["example.com"]}]
            }),
            v15
        ));

        assert!(valid_singbox_rule_set(
            &serde_json::json!({
                "tag":"null-list-values",
                "rules":[{
                    "domain":"example.invalid",
                    "domain_keyword":[null],
                    "process_name":null,
                    "wifi_ssid":[null]
                }]
            }),
            v14
        ));
        let logical = serde_json::json!({
            "tag":"logical",
            "rules":[{
                "type":"logical",
                "mode":"or",
                "rules":[
                    {"domain":"example.org"},
                    {"network":["tcp","udp"],"query_type":["A","AAAA"]}
                ]
            }]
        });
        assert!(valid_singbox_rule_set(&logical, v14));

        for invalid in [
            serde_json::json!({"tag":"empty","rules":[]}),
            serde_json::json!({"tag":"empty-rule","rules":[{}]}),
            serde_json::json!({"tag":"bad-logical","rules":[{"type":"logical","rules":[{"domain":"example.org"}]}]}),
            serde_json::json!({"tag":"bad-network","rules":[{"network":"icmpv6"}]}),
            serde_json::json!({"tag":"bad-query","rules":[{"query_type":"NOT_A_DNS_TYPE"}]}),
            serde_json::json!({"tag":"bad-cidr","rules":[{"ip_cidr":"192.0.2.0/33"}]}),
            serde_json::json!({"tag":"bad-port","rules":[{"port_range":"443"}]}),
            serde_json::json!({"tag":"bad-map","rules":[{"network_interface_address":{"quic":["192.0.2.1"]}}]}),
            serde_json::json!({"tag":"bad-format","format":"source","rules":[{"domain":"example.org"}]}),
            serde_json::json!({
                "type":"remote","tag":"bad-http-client","url":"https://rules.example/rules.json",
                "http_client":{"tag":"ignored-by-upstream"}
            }),
        ] {
            assert!(
                !valid_singbox_rule_set(&invalid, v14),
                "invalid rule-set accepted: {invalid}"
            );
        }

        let stable_cidr = serde_json::json!({
            "tag":"stable-cidr",
            "rules":[{"source_ip_cidr":"192.0.2.0/24","ip_cidr":"2001:db8::1"}]
        });
        assert!(valid_singbox_rule_set(&stable_cidr, v14));
        assert!(valid_singbox_rule_set(&stable_cidr, v15));

        let beta_cidr = serde_json::json!({
            "tag":"beta-cidr",
            "rules":[{"source_ip_cidr":"192.0.2.1","ip_cidr":"2001:db8::/32"}]
        });
        assert!(valid_singbox_rule_set(&beta_cidr, v15));

        let local_json = serde_json::json!({"type":"local","tag":"local-json","path":"rules.json"});
        let local_binary =
            serde_json::json!({"type":"local","tag":"local-binary","path":"rules.srs"});
        assert!(valid_singbox_rule_set(
            &serde_json::json!({"type":"local","tag":"escaped-dot","path":"rules%2Ejson"}),
            v14
        ));
        assert!(valid_singbox_rule_set(
            &serde_json::json!({
                "type":"remote","tag":"escaped-url",
                "url":"https://rules.example/rules%2Ejson?download=1"
            }),
            v15
        ));
        assert!(valid_singbox_rule_set(&local_json, v14));
        assert!(valid_singbox_rule_set(&local_binary, v14));
        assert!(valid_singbox_rule_set(
            &serde_json::json!({"type":"local","tag":"dotfile","path":".json"}),
            v14
        ));
        assert!(!valid_singbox_rule_set(
            &serde_json::json!({"type":"local","tag":"opaque-url","path":"custom:rules.json"}),
            v14
        ));
        assert!(!valid_singbox_rule_set(
            &serde_json::json!({"type":"local","tag":"windows-path","path":"C:\\rules.json"}),
            v14
        ));
        assert!(!valid_singbox_rule_set(
            &serde_json::json!({"type":"local","tag":"local","path":"rules.txt"}),
            v14
        ));
        assert!(valid_singbox_rule_set(
            &serde_json::json!({"type":"local","tag":"local","path":"rules.txt","format":"source"}),
            v14
        ));
        assert!(valid_singbox_rule_set(
            &serde_json::json!({"type":"local","tag":["one","two"],"path":"rules-{tag}.json"}),
            v14
        ));
        assert!(!valid_singbox_rule_set(
            &serde_json::json!({"type":"local","tag":["one","two"],"path":"rules.json"}),
            v14
        ));
        assert!(!valid_singbox_rule_set(
            &serde_json::json!({"type":"local","tag":["one","two"],"path":"rules.json"}),
            v15
        ));

        let remote_json = serde_json::json!({
            "type":"remote","tag":"remote-json","url":"https://rules.example/rules.json"
        });
        assert!(valid_singbox_rule_set(&remote_json, v14));
        let stable_download_detour = serde_json::json!({
            "type":"remote","tag":"stable-detour",
            "url":"https://rules.example/rules.json","download_detour":"direct"
        });
        assert!(valid_singbox_rule_set(&stable_download_detour, v14));
        assert!(valid_singbox_rule_set(&stable_download_detour, v15));
        let beta_download_detour = serde_json::json!({
            "type":"remote","tag":"beta-detour",
            "url":"https://rules.example/rules.json","download_detour":{"tag":"direct"}
        });
        assert!(!valid_singbox_rule_set(&beta_download_detour, v14));
        assert!(valid_singbox_rule_set(&beta_download_detour, v15));
        assert!(valid_singbox_rule_set(
            &serde_json::json!({
                "type":"remote","tag":["one","two"],
                "url":"https://rules.example/{tag}.srs",
                "initial_path":"cache/{tag}.srs"
            }),
            v14
        ));
        assert!(!valid_singbox_rule_set(
            &serde_json::json!({
                "type":"remote","tag":["one","two"],
                "url":"https://rules.example/{tag}.srs",
                "initial_path":"cache/rules.srs"
            }),
            v14
        ));
        assert!(!valid_singbox_rule_set(
            &serde_json::json!({
                "type":"remote","tag":["one","two"],
                "url":"https://rules.example/rules.json",
                "initial_path":"cache/rules.json"
            }),
            v14
        ));
        assert!(valid_singbox_rule_set(
            &serde_json::json!({
                "type":"remote","tag":["one","two"],
                "url":"https://rules.example/{tag}.srs",
                "initial_path":null
            }),
            v14
        ));
        assert!(valid_singbox_rule_set(
            &serde_json::json!({
                "type":"remote","tag":["one","two"],
                "url":"https://rules.example/{tag}.srs"
            }),
            v14
        ));
        assert!(valid_singbox_rule_set(
            &serde_json::json!({
                "type":"remote","tag":["one","two"],
                "url":"https://rules.example/{tag}.srs"
            }),
            v15
        ));
        assert!(!valid_singbox_rule_set(
            &serde_json::json!({
                "type":"remote","tag":"remote","url":"https://rules.example/rules.json",
                "http_client":"client","download_detour":"proxy"
            }),
            v14
        ));
        assert!(valid_singbox_rule_set(
            &serde_json::json!({
                "type":"remote","tag":"remote-empty-client","url":"https://rules.example/rules.json",
                "http_client":"","download_detour":"proxy"
            }),
            v14
        ));
        for empty_http_client in [
            serde_json::json!({"engine":""}),
            serde_json::json!({"connect_timeout":"0s"}),
            serde_json::json!({"max_concurrent_streams":0}),
            serde_json::json!({"version":0,"max_concurrent_streams":0}),
            serde_json::json!({"version":null,"max_concurrent_streams":null}),
        ] {
            assert!(valid_singbox_rule_set(
                &serde_json::json!({
                    "type":"remote","tag":"remote","url":"https://rules.example/rules.json",
                    "http_client":empty_http_client,"download_detour":"proxy"
                }),
                v14
            ));
        }
        for nonempty_http_client in [
            serde_json::json!({"engine":"go"}),
            serde_json::json!({"headers":{}}),
            serde_json::json!({"stream_receive_window":0}),
        ] {
            assert!(!valid_singbox_rule_set(
                &serde_json::json!({
                    "type":"remote","tag":"remote","url":"https://rules.example/rules.json",
                    "http_client":nonempty_http_client,"download_detour":"proxy"
                }),
                v14
            ));
        }
        assert!(!valid_singbox_rule_set(
            &serde_json::json!({
                "type":"remote","tag":"remote","url":"https://rules.example/rules.json",
                "update_interval":"tomorrow"
            }),
            v14
        ));
        assert!(valid_singbox_rule_set(
            &serde_json::json!({
                "type":"remote","tag":"remote","url":"https://rules.example/rules.json",
                "http_client":"client"
            }),
            v14
        ));
        assert!(valid_singbox_rule_set(
            &serde_json::json!({
                "type":"remote","tag":"remote","url":"https://rules.example/rules.json",
                "update_interval":"1d2h"
            }),
            v14
        ));
        let remote_http_client_day_durations = serde_json::json!({
            "type":"remote","tag":"remote-day-client",
            "url":"https://rules.example/rules.json",
            "http_client": {
                "engine":"go",
                "idle_timeout":"1d",
                "keep_alive_period":"1d",
                "connect_timeout":"1d",
                "tcp_keep_alive":"1d",
                "domain_resolver":{"server":"resolver","timeout":"1d"}
            }
        });
        assert!(valid_singbox_rule_set(
            &remote_http_client_day_durations,
            v14
        ));
        assert!(valid_singbox_rule_set(
            &remote_http_client_day_durations,
            v15
        ));
        assert!(valid_singbox_rule_set(
            &serde_json::json!({
                "type":"remote","tag":"remote-memory-window",
                "url":"https://rules.example/rules.json",
                "http_client":{"engine":"go","stream_receive_window":"2 KB"}
            }),
            v14
        ));
        assert!(!valid_singbox_rule_set(
            &serde_json::json!({
                "type":"remote","tag":"remote-http1-rotation-stable",
                "url":"https://rules.example/rules.json",
                "http_client":{"engine":"go","version":1,"connection_rotation_interval":"0s"}
            }),
            v14
        ));
        assert!(valid_singbox_rule_set(
            &serde_json::json!({
                "type":"remote","tag":"remote-http1-rotation-zero",
                "url":"https://rules.example/rules.json",
                "http_client":{"engine":"go","version":1,"connection_rotation_interval":"0s"}
            }),
            v15
        ));
        assert!(!valid_singbox_rule_set(
            &serde_json::json!({
                "type":"remote","tag":"remote-http1-rotation-nonzero",
                "url":"https://rules.example/rules.json",
                "http_client":{"engine":"go","version":1,"connection_rotation_interval":"1s"}
            }),
            v15
        ));
        let remote_http3_client_day_durations = serde_json::json!({
            "type":"remote","tag":"remote-http3-day",
            "url":"https://rules.example/rules.json",
            "http_client": {
                "engine":"go",
                "version":3,
                "idle_timeout":"1d",
                "keep_alive_period":"1d",
                "stream_receive_window":"2 KB",
                "connection_receive_window":"4 MB",
                "max_concurrent_streams":100,
                "initial_packet_size":1200,
                "disable_path_mtu_discovery":true
            }
        });
        assert!(valid_singbox_rule_set(
            &remote_http3_client_day_durations,
            v14
        ));
        assert!(valid_singbox_rule_set(
            &remote_http3_client_day_durations,
            v15
        ));
        assert!(!valid_singbox_rule_set(
            &serde_json::json!({
                "type":"remote","tag":"remote-invalid-window",
                "url":"https://rules.example/rules.json",
                "http_client":{"engine":"go","stream_receive_window":"2 KiB"}
            }),
            v14
        ));
        assert!(!valid_singbox_rule_set(
            &serde_json::json!({
                "type":"remote","tag":"remote-invalid-window",
                "url":"https://rules.example/rules.json",
                "http_client":{"engine":"go","stream_receive_window":"not-bytes"}
            }),
            v14
        ));
        let remote_http_client_day_tls = serde_json::json!({
            "type":"remote","tag":"remote-day-tls",
            "url":"https://rules.example/rules.json",
            "http_client": {
                "engine":"go",
                "tls": {
                    "enabled":true,
                    "server_name":"rules.fixture.invalid",
                    "handshake_timeout":"1d",
                    "fragment_fallback_delay":"1d"
                }
            }
        });
        assert!(valid_singbox_rule_set(&remote_http_client_day_tls, v14));
        assert!(valid_singbox_rule_set(&remote_http_client_day_tls, v15));
        let beta_rotation_day = serde_json::json!({
            "type":"remote","tag":"remote-rotation-day",
            "url":"https://rules.example/rules.json",
            "http_client":{"engine":"go","connection_rotation_interval":"1d"}
        });
        assert!(!valid_singbox_rule_set(&beta_rotation_day, v14));
        assert!(valid_singbox_rule_set(&beta_rotation_day, v15));
        let apple_rotation_zero = serde_json::json!({
            "type":"remote","tag":"remote-apple-rotation-zero",
            "url":"https://rules.example/rules.json",
            "http_client":{"engine":"apple","connection_rotation_interval":"0s"}
        });
        assert!(valid_singbox_rule_set(&apple_rotation_zero, v15));
        let apple_rotation_nonzero = serde_json::json!({
            "type":"remote","tag":"remote-apple-rotation-nonzero",
            "url":"https://rules.example/rules.json",
            "http_client":{"engine":"apple","connection_rotation_interval":"1s"}
        });
        assert!(!valid_singbox_rule_set(&apple_rotation_nonzero, v15));
        for apple_http_client in [
            serde_json::json!({"engine":"apple","version":2}),
            serde_json::json!({"engine":"apple","version":0,"disable_version_fallback":false}),
            serde_json::json!({"engine":"apple","idle_timeout":"0s","max_concurrent_streams":0}),
        ] {
            assert!(valid_singbox_rule_set(
                &serde_json::json!({
                    "type":"remote","tag":"remote-apple",
                    "url":"https://rules.example/rules.json",
                    "http_client":apple_http_client
                }),
                v14
            ));
        }
        for apple_http_client in [
            serde_json::json!({"engine":"apple","version":1}),
            serde_json::json!({"engine":"apple","version":3}),
            serde_json::json!({"engine":"apple","disable_version_fallback":true}),
            serde_json::json!({"engine":"apple","idle_timeout":"1s"}),
            serde_json::json!({"engine":"apple","stream_receive_window":0}),
            serde_json::json!({"engine":"apple","initial_packet_size":1200}),
            serde_json::json!({"engine":"apple","connection_rotation_interval":"0s"}),
            serde_json::json!({"engine":"apple","connection_rotation_interval":"1s"}),
        ] {
            assert!(!valid_singbox_rule_set(
                &serde_json::json!({
                    "type":"remote","tag":"remote-apple",
                    "url":"https://rules.example/rules.json",
                    "http_client":apple_http_client
                }),
                v14
            ));
        }

        assert!(valid_singbox_route_options(
            &serde_json::json!({"rule_set":[inline.clone(),local_json.clone()]}),
            v14
        ));
        assert!(!valid_singbox_route_options(
            &serde_json::json!({"rule_set":[inline.clone(),inline]}),
            v14
        ));
    }

    #[test]
    fn singbox_route_badoption_durations_accept_day_units() {
        let v14 = SingBoxVersion::V1_14_10;
        let v15 = SingBoxVersion::V1_15_0Beta4;

        let resolver = serde_json::json!({
            "server":"resolver",
            "timeout":"1d"
        });
        assert!(valid_singbox_domain_resolver(Some(&resolver)));

        let route_root = serde_json::json!({"default_fallback_delay":"1d"});
        assert!(valid_singbox_route_options(&route_root, v14));
        assert!(valid_singbox_route_options(&route_root, v15));

        let route_action = serde_json::json!({
            "rules":[{
                "domain":"example.invalid",
                "action":"route-options",
                "fallback_delay":"1d",
                "udp_timeout":"1d",
                "tls_fragment_fallback_delay":"1d"
            }]
        });
        assert!(valid_singbox_route_options(&route_action, v14));
        assert!(valid_singbox_route_options(&route_action, v15));
        let sniff_action = serde_json::json!({
            "rules":[{
                "domain":"example.invalid",
                "action":"sniff",
                "sniffer":["tls"],
                "timeout":"1d"
            }]
        });
        assert!(valid_singbox_route_options(&sniff_action, v14));
        assert!(valid_singbox_route_options(&sniff_action, v15));
        let resolve_action = serde_json::json!({
            "rules":[{
                "domain":"example.invalid",
                "action":"resolve",
                "timeout":"1d"
            }]
        });
        assert!(valid_singbox_route_options(&resolve_action, v14));
        assert!(valid_singbox_route_options(&resolve_action, v15));
    }

    #[test]
    fn singbox_experimental_options_validate_versioned_schemas() {
        let v14 = SingBoxVersion::V1_14_10;
        let v15 = SingBoxVersion::V1_15_0Beta4;

        let legacy_cache = serde_json::json!({
            "enabled": true,
            "path": "cache.db",
            "cache_id": "profile",
            "store_fakeip": true,
            "store_dns": true,
            "store_rdrc": true,
            "rdrc_timeout": "24h"
        });
        assert!(valid_singbox_cache_file(&legacy_cache, v14));
        assert!(valid_singbox_cache_file(&legacy_cache, v15));

        let beta_cache = serde_json::json!({
            "enabled": true,
            "buffer_size": "64 MB",
            "flush_interval": "2s",
            "store_dns": true
        });
        assert!(!valid_singbox_cache_file(&beta_cache, v14));
        assert!(valid_singbox_cache_file(&beta_cache, v15));
        assert!(!valid_singbox_cache_file(
            &serde_json::json!({"buffer_size": "many"}),
            v15
        ));
        assert!(valid_singbox_cache_file(
            &serde_json::json!({"flush_interval": "1d"}),
            v15
        ));
        assert!(!valid_singbox_cache_file(
            &serde_json::json!({"flush_interval": "1x"}),
            v15
        ));
        assert!(valid_singbox_cache_file(
            &serde_json::json!({"rdrc_timeout": "1d2h"}),
            v14
        ));
        assert!(valid_singbox_cache_file(
            &serde_json::json!({"rdrc_timeout": ".5d"}),
            v14
        ));
        assert!(!valid_singbox_cache_file(
            &serde_json::json!({"rdrc_timeout": "1x"}),
            v14
        ));
        assert!(valid_singbox_cache_file(
            &serde_json::json!({"rdrc_timeout": "1h30m"}),
            v14
        ));
        assert!(valid_singbox_cache_file(
            &serde_json::json!({"buffer_size": "2 KB"}),
            v15
        ));
        assert!(!valid_singbox_cache_file(
            &serde_json::json!({"buffer_size": "2 KiB"}),
            v15
        ));

        let valid_clash = serde_json::json!({
            "external_controller": "127.0.0.1:9090",
            "default_mode": "rule",
            "access_control_allow_origin": ["https://dashboard.fixture.invalid"],
            "cache_file": "",
            "cache_id": "",
            "store_mode": false
        });
        assert!(valid_singbox_clash_api(&valid_clash, v14));
        assert!(valid_singbox_clash_api(&valid_clash, v15));
        for invalid in [
            serde_json::json!({"store_mode": true}),
            serde_json::json!({"store_selected": true}),
            serde_json::json!({"store_fakeip": true}),
            serde_json::json!({"cache_file": "legacy.db"}),
            serde_json::json!({"cache_id": "legacy"}),
        ] {
            assert!(!valid_singbox_clash_api(&invalid, v14));
            assert!(!valid_singbox_clash_api(&invalid, v15));
        }
        assert!(valid_singbox_clash_api(
            &serde_json::json!({"external_ui_download_detour": "direct"}),
            v14
        ));
        assert!(!valid_singbox_clash_api(
            &serde_json::json!({"external_ui_download_detour": {"tag": "direct"}}),
            v14
        ));
        assert!(valid_singbox_clash_api(
            &serde_json::json!({"external_ui_download_detour": "direct"}),
            v15
        ));
        assert!(valid_singbox_clash_api(
            &serde_json::json!({"external_ui_download_detour": {"tag": "direct"}}),
            v15
        ));
        assert!(valid_singbox_experimental_options(
            &serde_json::json!({
                "cache_file": beta_cache,
                "clash_api": {"external_ui_download_detour": {"tag": "direct"}},
                "v2ray_api": {
                    "listen": "127.0.0.1:8080",
                    "stats": {"enabled": true, "inbounds": ["in"], "outbounds": ["out"], "users": ["user"]}
                },
                "debug": {"memory_limit": "64 MB", "gc_percent": -1}
            }),
            v15
        ));
        for version in [v14, v15] {
            assert!(valid_singbox_experimental_options(
                &serde_json::json!({"debug": {"oom_killer": null}}),
                version
            ));
            assert!(!valid_singbox_experimental_options(
                &serde_json::json!({"debug": {"oom_killer": false}}),
                version
            ));
            assert!(!valid_singbox_experimental_options(
                &serde_json::json!({"debug": {"oom_killer": true}}),
                version
            ));
            assert!(!valid_singbox_experimental_options(
                &serde_json::json!({"debug": {"oom_killer": "yes"}}),
                version
            ));
        }
        assert!(!valid_singbox_experimental_options(
            &serde_json::json!({"debug": {"memory_limit": "a lot"}}),
            v14
        ));
        assert!(!valid_singbox_experimental_options(
            &serde_json::json!({"debug": {"max_stack": 0}}),
            v14
        ));
        assert!(valid_singbox_experimental_options(
            &serde_json::json!({"debug": {"max_stack": -1}}),
            v14
        ));
        assert!(!valid_singbox_experimental_options(
            &serde_json::json!({"debug": {"max_threads": -1}}),
            v14
        ));
        assert!(valid_singbox_experimental_options(
            &serde_json::json!({"debug": {"max_stack": 1, "max_threads": 1}}),
            v14
        ));
        assert!(valid_singbox_experimental_options(
            &serde_json::json!({
                "debug": {
                    "gc_percent": null,
                    "max_stack": null,
                    "max_threads": null,
                    "memory_limit": null,
                    "oom_killer": null
                }
            }),
            v14
        ));
        assert!(!valid_singbox_experimental_options(
            &serde_json::json!({"v2ray_api": {"stats": {"inbounds": "in"}}}),
            v14
        ));
        assert!(valid_singbox_experimental_options(
            &serde_json::json!({
                "v2ray_api": {
                    "stats": {
                        "enabled":true,
                        "inbounds":[null,"tun-in"],
                        "outbounds":null,
                        "users":[null,"alice"]
                    }
                }
            }),
            v14
        ));
        assert!(valid_singbox_experimental_options(
            &serde_json::json!({
                "cache_file": null,
                "clash_api": null,
                "v2ray_api": {"stats": null},
                "debug": null
            }),
            v14
        ));
    }

    #[test]
    fn singbox_dns_transport_bind_address_uses_selected_schema() {
        let transport = serde_json::json!({
            "type": "udp",
            "server": "dns.fixture.invalid",
            "inet4_bind_address": "192.0.2.10/24"
        });
        assert!(!valid_singbox_dns_transport(
            &transport,
            SingBoxVersion::V1_14_10
        ));
        assert!(valid_singbox_dns_transport(
            &transport,
            SingBoxVersion::V1_15_0Beta4
        ));
    }

    #[test]
    fn singbox_dns_rules_validate_matchers_logical_rules_and_actions() {
        let v14 = SingBoxVersion::V1_14_10;
        let v15 = SingBoxVersion::V1_15_0Beta4;
        assert!(valid_singbox_dns_options(
            &serde_json::json!({"timeout":"1d"}),
            v14
        ));
        assert!(valid_singbox_dns_options(
            &serde_json::json!({"optimistic":{"enabled":true,"timeout":"1d"}}),
            v14
        ));
        let dns_route_action_day_timeout = serde_json::json!({
            "rules":[{
                "domain":"example.invalid",
                "action":"route-options",
                "timeout":"1d",
                "disable_cache":true
            }]
        });
        assert!(valid_singbox_dns_options(
            &dns_route_action_day_timeout,
            v14
        ));
        assert!(valid_singbox_dns_options(
            &dns_route_action_day_timeout,
            v15
        ));

        let inbound_reality_day = serde_json::json!({
            "enabled":false,
            "max_time_difference":"1d"
        });
        assert!(valid_singbox_inbound_reality(
            Some(&inbound_reality_day),
            false,
            v14
        ));
        let base = serde_json::json!({
            "domain_suffix": ["example.org", "fixture.invalid"],
            "query_type": ["A", "AAAA"], "query_dnssec": true,
            "source_ip_cidr": ["192.0.2.0/24"], "ip_cidr": "198.51.100.0/24",
            "match_response": "prior-response", "action": "route", "server": "dns-local",
            "timeout": "2s", "disable_optimistic_cache": true
        });
        assert!(valid_singbox_dns_rule(&base, v14, 0));
        assert!(valid_singbox_dns_rule(&base, v15, 0));
        assert!(valid_singbox_dns_options(
            &serde_json::json!({
                "servers":[{"type":"local","tag":"dns-local"}],
                "rules":[
                    {"action":"evaluate","server":"dns-local","tag":"prior-response"},
                    base.clone()
                ]
            }),
            v14
        ));
        assert!(!valid_singbox_dns_options(
            &serde_json::json!({"rules":[{"action":"invalid"}]}),
            v14
        ));
        assert!(valid_singbox_dns_options(
            &serde_json::json!({"servers":null,"rules":null}),
            v14
        ));
        assert!(valid_singbox_dns_options(
            &serde_json::json!({
                "servers":[{"type":"local","tag":"local"}],
                "rules":[{"server":"local","ip_cidr":[],"ip_is_private":false}]
            }),
            v14
        ));
        assert!(valid_singbox_dns_options(
            &serde_json::json!({"client_subnet":"192.0.2.1","optimistic":true}),
            v14
        ));
        assert!(valid_singbox_dns_options(
            &serde_json::json!({"client_subnet":"2001:db8::/48","optimistic":{"enabled":true,"timeout":"72h"}}),
            v15
        ));
        assert!(!valid_singbox_dns_options(
            &serde_json::json!({"client_subnet":"dns.fixture.invalid"}),
            v14
        ));
        assert!(!valid_singbox_dns_options(
            &serde_json::json!({"optimistic":true,"disable_cache":true}),
            v14
        ));
        assert!(!valid_singbox_dns_options(
            &serde_json::json!({"optimistic":{"enabled":true,"timeout":"72h"},"disable_expire":true}),
            v15
        ));
        let logical = serde_json::json!({
            "type":"logical","mode":"and","rules":[
                {"domain_suffix":"example.org"},{"query_type":"A","ip_version":4}
            ]
        });
        assert!(valid_singbox_dns_rule(&logical, v14, 0));
        for action in [
            serde_json::json!({"action":"route","server":"dns","race":true,"match_response":true}),
            serde_json::json!({"action":"evaluate","server":"dns","tag":"evaluated","speculative":true}),
            serde_json::json!({"action":"respond","race":true,"match_response":true}),
            serde_json::json!({"action":"route-options","disable_cache":true}),
            serde_json::json!({"action":"reject","method":"drop"}),
            serde_json::json!({"action":"predefined","rcode":"NXDOMAIN","answer":"fixture.invalid. 60 IN A 192.0.2.1"}),
        ] {
            let mut rule = serde_json::json!({"domain":"fixture.invalid"});
            for (key, value) in action.as_object().unwrap() {
                rule[key.as_str()] = value.clone();
            }
            assert!(
                valid_singbox_dns_rule(&rule, v14, 0),
                "valid action rejected: {rule}"
            );
        }
        for invalid in [
            serde_json::json!({"type":"logical","mode":"xor","rules":[{"domain":"x"}]}),
            serde_json::json!({"type":"logical","mode":"and","rules":[]}),
            serde_json::json!({"type":"logical","mode":"and","rules":[{}]}),
            serde_json::json!({"type":"logical","mode":"and","rules":[{"invert":true}]}),
            serde_json::json!({"type":"logical","mode":"and","rules":[{"match_response":false}]}),
            serde_json::json!({"action":"unknown"}),
            serde_json::json!({"action":"predefined","answer":""}),
            serde_json::json!({"action":"reject","method":"drop","no_drop":true}),
            serde_json::json!({"action":"reject","method":"reply"}),
            serde_json::json!({"action":"route","race":true,"speculative":true}),
            serde_json::json!({"action":"route","race":true}),
            serde_json::json!({"action":"evaluate","server":"dns","race":true,"match_response":true}),
            serde_json::json!({"action":"route-options","race":true,"disable_cache":true}),
            serde_json::json!({"action":"route-options","strategy":"as_is"}),
            serde_json::json!({"action":"route-options","timeout":"0s"}),
            serde_json::json!({"action":"route","timeout":"tomorrow"}),
            serde_json::json!({"action":"route","client_subnet":"192.0.2.1","remove_client_subnet":true}),
            serde_json::json!({"ip_version":7}),
            serde_json::json!({"port":65536}),
            serde_json::json!({"query_type":"NOT_A_DNS_TYPE"}),
            serde_json::json!({"query_client_subnet":[null]}),
            serde_json::json!({"source_ip_cidr":42}),
            serde_json::json!({"ip_cidr":"192.0.2.0/33"}),
            serde_json::json!({"port_range":"443"}),
            serde_json::json!({"source_port_range":"65536:80"}),
            serde_json::json!({"response_rcode":"BADVERS"}),
            serde_json::json!({"match_response":""}),
        ] {
            assert!(
                !valid_singbox_dns_rule(&invalid, v14, 0),
                "invalid rule accepted: {invalid}"
            );
        }
        let beta_fields = serde_json::json!({
            "gateway_mac_address":"00:11:22:33:44:55",
            "dns_server_address":{"local":["192.0.2.53/32"]},
            "dns_search_domain":{"dhcp":["example.org"]}
        });
        assert!(!valid_singbox_dns_rule(&beta_fields, v14, 0));
        assert!(valid_singbox_dns_rule(&beta_fields, v15, 0));
        let beta_cidr = serde_json::json!({"source_ip_cidr":"192.0.2.0/24"});
        // v1.14 uses badoption.Listable[string], which accepts scalar and array forms.
        assert!(valid_singbox_dns_rule(&beta_cidr, v14, 0));
        assert!(valid_singbox_dns_rule(&beta_cidr, v15, 0));
        assert!(valid_singbox_dns_rule(
            &serde_json::json!({"query_type":[],"source_ip_cidr":[],"user_id":[]}),
            v14,
            0
        ));
        assert!(valid_singbox_dns_rule(
            &serde_json::json!({"user_id":[1000,1001]}),
            v14,
            0
        ));
        assert!(!valid_singbox_dns_rule(
            &serde_json::json!({"user_id":[1000,2147483648i64]}),
            v14,
            0
        ));
        assert!(
            valid_singbox_dns_rule(&serde_json::json!({"source_ip_cidr":"192.0.2.1"}), v14, 0),
            "source_ip_cidr scalar should be valid"
        );
        assert!(
            valid_singbox_dns_rule(
                &serde_json::json!({"ip_cidr":"2001:db8::/32","match_response":true}),
                v14,
                0
            ),
            "ip_cidr scalar should be valid"
        );
        assert!(
            valid_singbox_dns_rule(
                &serde_json::json!({"port_range":["1000:2000",":3000","4000:"]}),
                v14,
                0
            ),
            "open-ended port_range values should be valid"
        );
        assert!(valid_singbox_dns_rule(
            &serde_json::json!({"source_ip_cidr":"192.0.2.1","ip_cidr":"2001:db8::/32","match_response":true,"port_range":["1000:2000",":3000","4000:"]}),
            v14,
            0
        ));
        assert!(valid_singbox_dns_rule(
            &serde_json::json!({"source_ip_cidr":"192.0.2.1","ip_cidr":"2001:db8::1","match_response":true,"source_port_range":"90:80"}),
            v15,
            0
        ));
        assert!(valid_singbox_dns_rule(
            &serde_json::json!({"response_rcode":"DSOTYPENI","match_response":true}),
            v14,
            0
        ));
        assert!(valid_singbox_dns_rule(
            &serde_json::json!({"response_rcode":"NOTIMPL","match_response":true}),
            v14,
            0
        ));
        let beta_protocol = serde_json::json!({"protocol":"wireguard"});
        assert!(!valid_singbox_dns_rule(&beta_protocol, v14, 0));
        assert!(valid_singbox_dns_rule(&beta_protocol, v15, 0));
    }

    #[test]
    fn singbox_route_root_outbound_reference_shapes_are_versioned() {
        let v14 = SingBoxVersion::V1_14_10;
        let v15 = SingBoxVersion::V1_15_0Beta4;

        let string_references = serde_json::json!({
            "final":"proxy",
            "geoip":{"download_detour":"proxy"},
            "geosite":{"download_detour":"proxy"}
        });
        assert!(valid_singbox_route_options(&string_references, v14));
        assert!(valid_singbox_route_options(&string_references, v15));

        let beta_object_references = serde_json::json!({
            "final":{"tag":"proxy"},
            "geoip":{"download_detour":{"tag":"proxy"}},
            "geosite":{"download_detour":{"tag":"proxy"}}
        });
        assert!(!valid_singbox_route_options(&beta_object_references, v14));
        assert!(valid_singbox_route_options(&beta_object_references, v15));

        let null_references = serde_json::json!({
            "final":null,
            "geoip":{"download_detour":null},
            "geosite":{"download_detour":null}
        });
        assert!(valid_singbox_route_options(&null_references, v14));
        assert!(valid_singbox_route_options(&null_references, v15));
    }

    #[test]
    fn singbox_route_rules_validate_matchers_logical_rules_and_actions() {
        let v14 = SingBoxVersion::V1_14_10;
        let v15 = SingBoxVersion::V1_15_0Beta4;

        let default_route = serde_json::json!({
            "domain_suffix": ["example.org"],
            "action": "route",
            "outbound": "proxy"
        });
        assert!(valid_singbox_route_options(
            &serde_json::json!({"rules":[default_route.clone()]}),
            v14
        ));
        assert!(valid_singbox_route_options(
            &serde_json::json!({"rules":[default_route.clone()]}),
            v15
        ));
        let null_discriminators = serde_json::json!({
            "rules":[{
                "type":null,
                "domain":"example.invalid",
                "action":null,
                "outbound":"proxy"
            }]
        });
        assert!(valid_singbox_route_options(&null_discriminators, v14));
        assert!(valid_singbox_route_options(&null_discriminators, v15));

        let logical = serde_json::json!({
            "type":"logical",
            "mode":"and",
            "rules":[
                {"domain":"example.org"},
                {"network":["tcp"],"ip_version":4}
            ],
            "action":"reject",
            "method":"default"
        });
        assert!(valid_singbox_route_options(
            &serde_json::json!({"rules":[logical]}),
            v14
        ));

        let null_list_values = serde_json::json!({
            "rules":[{
                "domain":"example.invalid",
                "domain_keyword":[null],
                "process_name":null,
                "action":"reject"
            }]
        });
        let null_numeric_list_items = serde_json::json!({
            "rules":[{
                "domain":"example.invalid",
                "source_port":[null],
                "port":[null],
                "user_id":[null],
                "action":"reject"
            }]
        });
        assert!(valid_singbox_route_options(&null_numeric_list_items, v14));
        assert!(valid_singbox_route_options(&null_numeric_list_items, v15));
        assert!(valid_singbox_route_options(&null_list_values, v14));
        assert!(valid_singbox_route_options(&null_list_values, v15));

        let semantic_matchers = serde_json::json!({
            "rules":[{
                "domain":"example.org",
                "domain_suffix":["example.net"],
                "source_ip_cidr":["192.0.2.1","10.0.0.0/24"],
                "ip_cidr":"198.51.100.0/24",
                "source_port_range":"5000:6000",
                "port_range":[":3000","4000:"],
                "action":"route",
                "outbound":"proxy"
            }]
        });
        assert!(valid_singbox_route_options(&semantic_matchers, v14));
        assert!(valid_singbox_route_options(&semantic_matchers, v15));

        let route_options = serde_json::json!({
            "domain":"example.org",
            "action":"route-options",
            "override_port":8443,
            "udp_connect":true
        });
        let null_numeric_defaults = serde_json::json!({
            "rules":[{
                "domain":"example.invalid",
                "ip_version":null,
                "action":"route-options",
                "override_port":null,
                "udp_connect":true
            }]
        });
        assert!(valid_singbox_route_options(&null_numeric_defaults, v14));
        assert!(valid_singbox_route_options(&null_numeric_defaults, v15));
        assert!(valid_singbox_route_options(
            &serde_json::json!({"rules":[route_options]}),
            v14
        ));

        for action in [
            serde_json::json!({"action":"bypass"}),
            serde_json::json!({"action":"reject","method":"drop"}),
            serde_json::json!({"action":"hijack-dns"}),
            serde_json::json!({"action":"sniff","sniffer":["tls","http"],"timeout":"2s"}),
            serde_json::json!({"action":"resolve","server":"local-dns","timeout":"3s"}),
        ] {
            let mut rule = serde_json::json!({"domain":"example.org"});
            for (key, value) in action.as_object().unwrap() {
                rule[key.as_str()] = value.clone();
            }
            assert!(
                valid_singbox_route_options(&serde_json::json!({"rules":[rule]}), v14),
                "valid route action rejected: {action}"
            );
        }

        let beta_resolve = serde_json::json!({
            "domain":"example.org",
            "action":"resolve",
            "route_only":true
        });
        assert!(!valid_singbox_route_options(
            &serde_json::json!({"rules":[beta_resolve.clone()]}),
            v14
        ));
        assert!(valid_singbox_route_options(
            &serde_json::json!({"rules":[beta_resolve]}),
            v15
        ));

        let beta_sniff = serde_json::json!({
            "domain":"example.org",
            "action":"sniff",
            "sniffer":"wireguard"
        });
        assert!(!valid_singbox_route_options(
            &serde_json::json!({"rules":[beta_sniff.clone()]}),
            v14
        ));
        assert!(valid_singbox_route_options(
            &serde_json::json!({"rules":[beta_sniff]}),
            v15
        ));

        let stable_fragment = serde_json::json!({
            "domain":"example.org",
            "action":"route-options",
            "tls_fragment":true
        });
        assert!(valid_singbox_route_options(
            &serde_json::json!({"rules":[stable_fragment.clone()]}),
            v14
        ));
        assert!(valid_singbox_route_options(
            &serde_json::json!({"rules":[stable_fragment]}),
            v15
        ));

        let beta_fragment = serde_json::json!({
            "domain":"example.org",
            "action":"route-options",
            "tls_fragment":"segment"
        });
        assert!(!valid_singbox_route_options(
            &serde_json::json!({"rules":[beta_fragment.clone()]}),
            v14
        ));
        assert!(valid_singbox_route_options(
            &serde_json::json!({"rules":[beta_fragment]}),
            v15
        ));

        let legacy_record_fragment = serde_json::json!({
            "domain":"example.org",
            "action":"route-options",
            "tls_record_fragment":true
        });
        assert!(valid_singbox_route_options(
            &serde_json::json!({"rules":[legacy_record_fragment.clone()]}),
            v14
        ));
        assert!(valid_singbox_route_options(
            &serde_json::json!({"rules":[legacy_record_fragment]}),
            v15
        ));

        for (version, fragment) in [
            (v14, serde_json::json!(true)),
            (v15, serde_json::json!("record")),
        ] {
            let conflicting_fragments = serde_json::json!({
                "domain":"example.org",
                "action":"route-options",
                "tls_fragment":fragment,
                "tls_record_fragment":true
            });
            assert!(!valid_singbox_route_options(
                &serde_json::json!({"rules":[conflicting_fragments]}),
                version
            ));
        }

        let reject_drop_no_drop = serde_json::json!({
            "domain":"example.org",
            "action":"reject",
            "method":"drop",
            "no_drop":true
        });
        assert!(!valid_singbox_route_options(
            &serde_json::json!({"rules":[reject_drop_no_drop.clone()]}),
            v14
        ));
        assert!(!valid_singbox_route_options(
            &serde_json::json!({"rules":[reject_drop_no_drop]}),
            v15
        ));

        assert!(!valid_singbox_route_options(
            &serde_json::json!({"rules":[{"domain":"example.org","action":"route-options"}]}),
            v14
        ));
        assert!(!valid_singbox_route_options(
            &serde_json::json!({"rules":[{"domain":"example.org","action":"route-options"}]}),
            v15
        ));
        assert!(valid_singbox_route_options(
            &serde_json::json!({"rules":[{
                "domain":"example.org",
                "action":"route-options",
                "fallback_delay":300000000
            }]}),
            v14
        ));

        let beta_protocol = serde_json::json!({
            "protocol":"wireguard",
            "action":"route",
            "outbound":"proxy"
        });
        assert!(!valid_singbox_route_options(
            &serde_json::json!({"rules":[beta_protocol.clone()]}),
            v14
        ));
        assert!(valid_singbox_route_options(
            &serde_json::json!({"rules":[beta_protocol]}),
            v15
        ));

        let beta_only_matchers = serde_json::json!({
            "rules":[{
                "gateway_mac_address":"00:11:22:33:44:55",
                "dns_server_address":{"local":["192.0.2.53"]},
                "dns_search_domain":{"local":["example.org"]},
                "action":"reject"
            }]
        });
        assert!(!valid_singbox_route_options(&beta_only_matchers, v14));
        assert!(valid_singbox_route_options(&beta_only_matchers, v15));

        let invalid_beta_dns_source = serde_json::json!({
            "rules":[{
                "dns_server_address":{"unknown-source":["192.0.2.53"]},
                "action":"reject"
            }]
        });
        assert!(!valid_singbox_route_options(&invalid_beta_dns_source, v15));

        for version in [v14, v15] {
            let valid_spoof = serde_json::json!({
                "domain":"example.org",
                "action":"route-options",
                "tls_spoof":"spoof.fixture.invalid",
                "tls_spoof_method":"wrong-checksum"
            });
            assert!(valid_singbox_route_options(
                &serde_json::json!({"rules":[valid_spoof]}),
                version
            ));

            for invalid_spoof in [
                serde_json::json!({
                    "domain":"example.org",
                    "action":"route-options",
                    "tls_spoof_method":"wrong-checksum"
                }),
                serde_json::json!({
                    "domain":"example.org",
                    "action":"route",
                    "outbound":"proxy",
                    "tls_spoof_method":"wrong-checksum"
                }),
                serde_json::json!({
                    "domain":"example.org",
                    "action":"bypass",
                    "tls_spoof_method":"wrong-checksum"
                }),
            ] {
                assert!(
                    !valid_singbox_route_options(
                        &serde_json::json!({"rules":[invalid_spoof]}),
                        version
                    ),
                    "tls_spoof_method without tls_spoof accepted for {version:?}: {invalid_spoof}"
                );
            }
        }

        for invalid in [
            serde_json::json!({"domain":"example.org","action":"unknown"}),
            serde_json::json!({"domain":"example.org","action":"route"}),
            serde_json::json!({"domain":"example.org","protocol":"wireguard","action":"route","outbound":"proxy"}),
            serde_json::json!({"domain":"example.org","network":["icmpv6"],"outbound":"proxy"}),
            serde_json::json!({"domain":"example.org","ip_version":7,"outbound":"proxy"}),
            serde_json::json!({"domain":"example.org","port":65536,"outbound":"proxy"}),
            serde_json::json!({"domain":"example.org","action":"sniff","sniffer":["invalid"]}),
            serde_json::json!({"domain":[""],"outbound":"proxy"}),
            serde_json::json!({"domain_suffix":[""],"outbound":"proxy"}),
            serde_json::json!({"source_ip_cidr":["192.0.2.0/33"],"outbound":"proxy"}),
            serde_json::json!({"port_range":"443","outbound":"proxy"}),
            serde_json::json!({"port_range":"70000:80000","outbound":"proxy"}),
            serde_json::json!({"domain":"example.org","action":"resolve","route_only":true}),
            serde_json::json!({
                "type":"logical","mode":"xor","rules":[{"domain":"example.org"}],
                "action":"reject"
            }),
            serde_json::json!({
                "type":"logical","mode":"and","rules":[{"domain":"example.org","action":"reject"}],
                "action":"reject"
            }),
            serde_json::json!({
                "type":"logical","mode":"and","rules":[{"type":"logical","mode":"or","rules":[]}],
                "action":"reject"
            }),
            serde_json::json!({"domain":"example.org","unexpected":true,"outbound":"proxy"}),
        ] {
            assert!(
                !valid_singbox_route_options(&serde_json::json!({"rules":[invalid.clone()]}), v14),
                "invalid route rule accepted: {invalid}"
            );
        }

        assert!(valid_singbox_route_options(
            &serde_json::json!({"rules":null}),
            v14
        ));
        assert!(valid_singbox_route_options(
            &serde_json::json!({"rules":[]}),
            v14
        ));
        assert!(!valid_singbox_route_options(
            &serde_json::json!({"rules":[null]}),
            v14
        ));
        assert!(!valid_singbox_route_options(
            &serde_json::json!({"rules":{}}),
            v14
        ));
    }

    #[test]
    fn singbox_http_and_mixed_inbounds_validate_tls_and_http_versions() {
        let v14 = SingBoxVersion::V1_14_10;
        let v15 = SingBoxVersion::V1_15_0Beta4;
        let tls = serde_json::json!({
            "enabled":true,
            "server_name":"inbound.fixture.invalid",
            "alpn":["h2","http/1.1"],
            "min_version":"1.2",
            "max_version":"1.3",
            "cipher_suites":"TLS_AES_128_GCM_SHA256",
            "curve_preferences":["X25519","P256"],
            "certificate":"synthetic-certificate",
            "key":"synthetic-key",
            "client_authentication":"require-any",
            "client_certificate_public_key_sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "handshake_timeout":"5s"
        });

        assert!(valid_singbox_inbound(
            &serde_json::json!({"type":"http","tls":tls.clone(),"users":[{"username":"u","password":"p"}]}),
            v14
        ));
        assert!(valid_singbox_inbound(
            &serde_json::json!({"type":"mixed","tls":tls.clone(),"set_system_proxy":true}),
            v14
        ));
        assert!(!valid_singbox_inbound(
            &serde_json::json!({"type":"http","version":[1]}),
            v14
        ));
        assert!(!valid_singbox_inbound(
            &serde_json::json!({"type":"mixed","idle_timeout":"5s"}),
            v15
        ));
        assert!(!valid_singbox_inbound(
            &serde_json::json!({"type":"mixed","version":[2]}),
            v15
        ));
        assert!(!valid_singbox_inbound(
            &serde_json::json!({"type":"mixed","stream_receive_window":"4MB"}),
            v15
        ));

        assert!(valid_singbox_inbound(
            &serde_json::json!({"type":"http","version":1}),
            v15
        ));
        assert!(valid_singbox_inbound(
            &serde_json::json!({"type":"http","version":[1,2],"idle_timeout":"30s"}),
            v15
        ));
        assert!(valid_singbox_inbound(
            &serde_json::json!({"type":"http","version":[2],"max_concurrent_streams":100}),
            v15
        ));
        assert!(valid_singbox_inbound(
            &serde_json::json!({
                "type":"http",
                "version":[2],
                "stream_receive_window":"4 MB",
                "connection_receive_window":65536
            }),
            v15
        ));
        assert!(valid_singbox_inbound(
            &serde_json::json!({"type":"http","version":[2],"max_concurrent_streams":null}),
            v15
        ));
        assert!(valid_singbox_inbound(
            &serde_json::json!({
                "type":"http",
                "version":[3],
                "tls":{"enabled":true},
                "initial_packet_size":null
            }),
            v15
        ));
        assert!(!valid_singbox_inbound(
            &serde_json::json!({"type":"http","version":[1],"idle_timeout":"30s"}),
            v15
        ));
        assert!(!valid_singbox_inbound(
            &serde_json::json!({"type":"http","version":[2],"initial_packet_size":1200}),
            v15
        ));
        assert!(!valid_singbox_inbound(
            &serde_json::json!({"type":"http","version":[3]}),
            v15
        ));
        assert!(valid_singbox_inbound(
            &serde_json::json!({
                "type":"http",
                "version":[3],
                "tls":{"enabled":true,"certificate":"synthetic-certificate","key":"synthetic-key"},
                "initial_packet_size":1200,
                "disable_path_mtu_discovery":true,
                "stream_receive_window":"4MB"
            }),
            v15
        ));
        assert!(!valid_singbox_inbound(
            &serde_json::json!({
                "type":"http",
                "version":[3],
                "tls":{"enabled":true},
                "set_system_proxy":true
            }),
            v15
        ));
        assert!(valid_singbox_inbound(
            &serde_json::json!({
                "type":"http",
                "version":[2],
                "set_system_proxy":true,
                "tls":{"enabled":true}
            }),
            v15
        ));

        assert!(!valid_singbox_inbound(
            &serde_json::json!({
                "type":"http",
                "tls":{"enabled":true,"client_certificate_sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
            }),
            v14
        ));
        assert!(valid_singbox_inbound(
            &serde_json::json!({
                "type":"http",
                "tls":{"enabled":true,"client_certificate_sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
            }),
            v15
        ));

        for invalid in [
            serde_json::json!({"type":"http","tls":{"enabled":"yes"}}),
            serde_json::json!({"type":"http","tls":{"client_authentication":"optional"}}),
            serde_json::json!({"type":"http","tls":{"min_version":"2.0"}}),
            serde_json::json!({"type":"http","tls":{"curve_preferences":["P999"]}}),
            serde_json::json!({"type":"http","tls":{"client_certificate_public_key_sha256":"not-base64"}}),
            serde_json::json!({"type":"http","tls":{"unknown":true}}),
            serde_json::json!({"type":"http","version":[4]}),
            serde_json::json!({"type":"http","version":"2"}),
            serde_json::json!({"type":"http","version":[1,2],"initial_packet_size":1200}),
            serde_json::json!({"type":"http","version":[1],"max_concurrent_streams":null}),
            serde_json::json!({"type":"http","version":[2],"stream_receive_window":"4KiB"}),
            serde_json::json!({"type":"http","version":[2],"connection_receive_window":"1.5MB"}),
            serde_json::json!({"type":"http","version":[2],"stream_receive_window":"4"}),
            serde_json::json!({"type":"http","version":[2],"stream_receive_window":-1}),
            serde_json::json!({"type":"http","version":[2],"stream_receive_window":"18446744073709551615EB"}),
        ] {
            assert!(
                !valid_singbox_inbound(&invalid, v15),
                "invalid HTTP inbound accepted: {invalid}"
            );
        }
    }

    #[test]
    fn singbox_v2ray_inbound_transport_options_validate() {
        for valid in [
            serde_json::json!({
                "type":"http",
                "host":["http.fixture.invalid","alt.fixture.invalid"],
                "path":"/transport",
                "method":"GET",
                "headers":{"X-Fixture":["one","two"]},
                "idle_timeout":"30s",
                "ping_timeout":"5s"
            }),
            serde_json::json!({
                "type":"ws",
                "path":"/ws",
                "headers":{"X-Fixture":"value"},
                "max_early_data":2048,
                "early_data_header_name":"Sec-WebSocket-Protocol"
            }),
            serde_json::json!({
                "type":"grpc",
                "service_name":"fixture",
                "idle_timeout":"30s",
                "ping_timeout":"5s",
                "permit_without_stream":true
            }),
            serde_json::json!({
                "type":"httpupgrade",
                "host":"upgrade.fixture.invalid",
                "path":"/upgrade",
                "headers":{"X-Fixture":"value"}
            }),
            serde_json::json!({"type":"quic"}),
        ] {
            assert!(
                valid_singbox_v2ray_transport(Some(&valid)),
                "valid transport rejected: {valid}"
            );
        }
        assert!(valid_singbox_v2ray_transport(None));
        assert!(valid_singbox_v2ray_transport(Some(&Value::Null)));

        for invalid in [
            serde_json::json!({}),
            serde_json::json!({"type":"unknown"}),
            serde_json::json!({"type":"quic","service_name":"not-supported"}),
            serde_json::json!({"type":"ws","max_early_data":4294967296u64}),
            serde_json::json!({"type":"http","headers":{"X-Fixture":123}}),
            serde_json::json!({"type":"grpc","idle_timeout":"not-a-duration"}),
            serde_json::json!({"type":"httpupgrade","unknown":true}),
        ] {
            assert!(
                !valid_singbox_v2ray_transport(Some(&invalid)),
                "invalid transport accepted: {invalid}"
            );
        }
    }

    #[test]
    fn singbox_vmess_inbound_schemas_validate() {
        let v14 = SingBoxVersion::V1_14_10;
        for valid in [
            serde_json::json!({
                "type":"vmess",
                "users":[{"name":"alice","uuid":"11111111-1111-4111-8111-111111111111","alterId":0}]
            }),
            serde_json::json!({
                "type":"vmess",
                "users":[{"uuid":"22222222-2222-4222-8222-222222222222","alterId":8}],
                "tls":{"enabled":true,"certificate":"certificate","key":"key"},
                "multiplex":{"enabled":true,"padding":true},
                "transport":{"type":"ws","path":"/vmess"}
            }),
            serde_json::json!({
                "type":"vmess",
                "users":[{"uuid":"urn:uuid:33333333-3333-4333-8333-333333333333"}],
                "tls":{"enabled":true}
            }),
            serde_json::json!({
                "type":"vmess",
                "users":[{"uuid":"{44444444-4444-4444-8444-444444444444}"}]
            }),
            serde_json::json!({"type":"vmess","users":[{"uuid":"not-a-uuid","alterId":-1}]}),
            serde_json::json!({"type":"vmess","users":[{"uuid":""}]}),
            serde_json::json!({
                "type":"vmess",
                "users":[
                    {"uuid":"urn:uuid:{12345678-1234-4234-8234-123456789abc}"},
                    {"uuid":"87654321-4321-4321-8321-cba987654321"}
                ]
            }),
        ] {
            assert!(
                valid_singbox_inbound(&valid, v14),
                "valid VMess rejected: {valid}"
            );
        }

        let v15 = SingBoxVersion::V1_15_0Beta4;
        assert!(valid_singbox_inbound(
            &serde_json::json!({
                "type":"vmess",
                "users":[{"uuid":"77777777-7777-4777-8777-777777777777","alterId":1}],
                "transport":{"type":"ws","path":"/beta"}
            }),
            v15
        ));
        assert!(valid_singbox_inbound(
            &serde_json::json!({"type":"vmess","users":[{"uuid":"invalid"}]}),
            v15
        ));

        for invalid in [
            serde_json::json!({"type":"vmess"}),
            serde_json::json!({"type":"vmess","users":null}),
            serde_json::json!({"type":"vmess","users":[]}),
            serde_json::json!({"type":"vmess","users":[{"name":"alice"}]}),
            serde_json::json!({"type":"vmess","users":[{"uuid":123}]}),
            serde_json::json!({"type":"vmess","users":[{"uuid":"uuid","alterId":"not-an-int"}]}),
            serde_json::json!({
                "type":"vmess",
                "users":[
                    {"uuid":"66666666-6666-4666-8666-666666666666"},
                    {"uuid":"66666666666646668666666666666666"}
                ]
            }),
            serde_json::json!({
                "type":"vmess",
                "users":[{"uuid":"same-invalid-id"},{"uuid":"same-invalid-id"}]
            }),
            serde_json::json!({"type":"vmess","tls":{"unknown":true}}),
            serde_json::json!({"type":"vmess","tls":{"tls":{"enabled":true}}}),
            serde_json::json!({"type":"vmess","transport":{"type":"unknown"}}),
            serde_json::json!({"type":"vmess","multiplex":{"unknown":true}}),
            serde_json::json!({"type":"vmess","unknown":true}),
        ] {
            assert!(
                !valid_singbox_inbound(&invalid, v14),
                "invalid VMess accepted: {invalid}"
            );
        }
    }

    #[test]
    fn singbox_trojan_inbound_schemas_validate() {
        let v14 = SingBoxVersion::V1_14_10;
        for valid in [
            serde_json::json!({
                "type":"trojan",
                "users":[{"name":"alice","password":"trojan-password"}]
            }),
            serde_json::json!({
                "type":"trojan",
                "users":[{"password":"trojan-password"}],
                "tls":{"enabled":true,"certificate":"certificate","key":"key"},
                "multiplex":{"enabled":true},
                "transport":{"type":"grpc","service_name":"trojan"}
            }),
            // The upstream authenticator groups password lists by username;
            // the same password may be shared by different users.
            serde_json::json!({
                "type":"trojan",
                "users":[
                    {"name":"first","password":"same-password"},
                    {"name":"second","password":"same-password"}
                ]
            }),
            // Multiple passwords for one username are also retained upstream.
            serde_json::json!({
                "type":"trojan",
                "users":[
                    {"name":"shared","password":"first-password"},
                    {"name":"shared","password":"second-password"}
                ]
            }),
            serde_json::json!({
                "type":"trojan",
                "users":[{"password":"fallback-user"}],
                "fallback":{"server":"fallback.fixture.invalid","server_port":443}
            }),
            serde_json::json!({
                "type":"trojan",
                "users":[{"password":"alpn-user"}],
                "tls":{"enabled":true,"certificate":"certificate","key":"key"},
                "fallback_for_alpn":{
                    "h2":{"server":"h2.fixture.invalid","server_port":443},
                    "http/1.1":{"server":"http.fixture.invalid","server_port":8443}
                }
            }),
            serde_json::json!({"type":"trojan","users":[{"password":"empty-fallback"}],"fallback":{}}),
        ] {
            assert!(
                valid_singbox_inbound(&valid, v14),
                "valid Trojan rejected: {valid}"
            );
        }

        let v15 = SingBoxVersion::V1_15_0Beta4;
        assert!(valid_singbox_inbound(
            &serde_json::json!({
                "type":"trojan",
                "users":[{"name":"beta-user","password":"beta-password"}],
                "tls":{"enabled":true},
                "fallback_for_alpn":{"h2":{"server":"h2.fixture.invalid","server_port":443}}
            }),
            v15
        ));
        assert!(!valid_singbox_inbound(
            &serde_json::json!({
                "type":"trojan",
                "users":[{"name":"beta-user","password":"beta-password"}],
                "fallback_for_alpn":{"h2":{"server":"h2.fixture.invalid","server_port":443}}
            }),
            v15
        ));

        for invalid in [
            serde_json::json!({"type":"trojan"}),
            serde_json::json!({"type":"trojan","users":null}),
            serde_json::json!({"type":"trojan","users":[]}),
            serde_json::json!({"type":"trojan","users":[{"name":"missing-password"}]}),
            serde_json::json!({"type":"trojan","users":[{"name":"null-password","password":null}]}),
            serde_json::json!({
                "type":"trojan",
                "fallback_for_alpn":{"h2":{"server":"h2.fixture.invalid","server_port":443}}
            }),
            serde_json::json!({
                "type":"trojan",
                "tls":{"enabled":true,"certificate":"certificate","key":"key"},
                "fallback_for_alpn":{"h2":null}
            }),
            serde_json::json!({
                "type":"trojan",
                "fallback":{"server":"fallback.fixture.invalid","server_port":0}
            }),
            serde_json::json!({
                "type":"trojan",
                "fallback":{"server":"","server_port":443}
            }),
            serde_json::json!({"type":"trojan","tls":{"unknown":true}}),
            serde_json::json!({"type":"trojan","transport":{"type":"unknown"}}),
            serde_json::json!({"type":"trojan","multiplex":{"unknown":true}}),
            serde_json::json!({"type":"trojan","unknown":true}),
        ] {
            assert!(
                !valid_singbox_inbound(&invalid, v14),
                "invalid Trojan accepted: {invalid}"
            );
        }
    }

    #[test]
    fn singbox_hysteria2_inbound_obfs_masquerade_and_realm_validate() {
        let v14 = SingBoxVersion::V1_14_10;
        let v15 = SingBoxVersion::V1_15_0Beta4;

        let realm_with_string_detour = serde_json::json!({
            "type":"hysteria2",
            "tls":{"enabled":true},
            "realm":{
                "server_url":"https://realm.fixture.invalid",
                "realm_id":"fixture-realm",
                "stun_servers":["stun.fixture.invalid:3478"],
                "http_client":{"version":2,"detour":"upstream"}
            }
        });
        assert!(valid_singbox_inbound(&realm_with_string_detour, v14));
        assert!(valid_singbox_inbound(&realm_with_string_detour, v15));

        let realm_with_object_detour = serde_json::json!({
            "type":"hysteria2",
            "tls":{"enabled":true},
            "realm":{
                "server_url":"https://realm.fixture.invalid",
                "realm_id":"fixture-realm",
                "stun_servers":["stun.fixture.invalid:3478"],
                "http_client":{"version":2,"detour":{"tag":"upstream"}}
            }
        });
        assert!(!valid_singbox_inbound(&realm_with_object_detour, v14));
        assert!(valid_singbox_inbound(&realm_with_object_detour, v15));

        for valid in [
            serde_json::json!({
                "type":"hysteria2",
                "listen":"0.0.0.0",
                "up_mbps":100,
                "down_mbps":50,
                "users":[
                    {"name":"alice","password":"hysteria2-secret"},
                    {"name":"bob","password":"other-secret"}
                ],
                "obfs":{"type":"salamander","password":"obfs-secret"},
                "ignore_client_bandwidth":false,
                "tls":{"enabled":true},
                "idle_timeout":"30s",
                "keep_alive_period":"10s",
                "stream_receive_window":"4 MB",
                "connection_receive_window":65536,
                "max_concurrent_streams":100,
                "initial_packet_size":1200,
                "disable_path_mtu_discovery":true,
                "masquerade":"https://masquerade.fixture.invalid",
                "bbr_profile":"aggressive",
                "brutal_debug":true
            }),
            serde_json::json!({
                "type":"hysteria2",
                "tls":{"enabled":true},
                "obfs":{"type":"gecko","password":"gecko-secret","min_packet_size":128,"max_packet_size":1200},
                "masquerade":{
                    "type":"string",
                    "status_code":204,
                    "headers":{"X-Test":["one","two"]},
                    "content":"OK"
                }
            }),
            serde_json::json!({
                "type":"hysteria2",
                "tls":{"enabled":true},
                "masquerade":{"type":"file","directory":"/srv/www"}
            }),
            serde_json::json!({
                "type":"hysteria2",
                "tls":{"enabled":true},
                "masquerade":{"type":"proxy","url":"https://origin.fixture.invalid/path","rewrite_host":true}
            }),
            serde_json::json!({
                "type":"hysteria2",
                "listen":"0.0.0.0",
                "tls":{"enabled":true},
                "realm":{
                    "server_url":"https://realm.fixture.invalid",
                    "realm_id":"fixture-realm",
                    "stun_servers":["stun.l.google.com:19302","192.0.2.1:3478"],
                    "ip_version":4,
                    "port_mapping":{"enabled":true,"timeout":"30s","lifetime":"5m"},
                    "stun_domain_resolver":"resolver-tag"
                }
            }),
            serde_json::json!({
                "type":"hysteria2",
                "tls":{"enabled":true},
                "realm":{
                    "server_url":"https://realm.fixture.invalid",
                    "realm_id":"fixture-realm",
                    "stun_servers":"[2001:db8::1]:3478",
                    "ip_version":6
                }
            }),
        ] {
            assert!(
                valid_singbox_inbound(&valid, v14),
                "valid Hysteria2 rejected: {valid}"
            );
            assert!(
                valid_singbox_inbound(&valid, v15),
                "valid Hysteria2 rejected on beta track: {valid}"
            );
        }

        for invalid in [
            serde_json::json!({"type":"hysteria2"}),
            serde_json::json!({"type":"hysteria2","tls":{"enabled":false}}),
            serde_json::json!({"type":"hysteria2","tls":{"enabled":true},"up_mbps":-1}),
            serde_json::json!({"type":"hysteria2","tls":{"enabled":true},"down_mbps":-1}),
            serde_json::json!({"type":"hysteria2","tls":{"enabled":true},"users":[{"password":"same"},{"name":"duplicate","password":"same"}]}),
            serde_json::json!({"type":"hysteria2","tls":{"enabled":true},"obfs":{"type":"salamander","password":""}}),
            serde_json::json!({"type":"hysteria2","tls":{"enabled":true},"obfs":{"type":"unknown","password":"secret"}}),
            serde_json::json!({"type":"hysteria2","tls":{"enabled":true},"obfs":{"type":"salamander","password":"secret","min_packet_size":100}}),
            serde_json::json!({"type":"hysteria2","tls":{"enabled":true},"masquerade":"ftp://masquerade.fixture.invalid"}),
            serde_json::json!({"type":"hysteria2","tls":{"enabled":true},"masquerade":{"type":"file"}}),
            serde_json::json!({"type":"hysteria2","tls":{"enabled":true},"masquerade":{"type":"proxy","url":"not-a-url"}}),
            serde_json::json!({"type":"hysteria2","tls":{"enabled":true},"masquerade":{"type":"string","content":"bad","status_code":9999}}),
            serde_json::json!({"type":"hysteria2","tls":{"enabled":true},"masquerade":{"type":"string","content":"bad","headers":{"X-Test":"bad\r\nheader"}}}),
            serde_json::json!({
                "type":"hysteria2",
                "tls":{"enabled":true},
                "realm":{"server_url":"https://realm.fixture.invalid","realm_id":"fixture-realm","stun_servers":[]}
            }),
            serde_json::json!({
                "type":"hysteria2",
                "tls":{"enabled":true},
                "realm":{"server_url":"not-a-url","realm_id":"fixture-realm","stun_servers":["stun.fixture.invalid:3478"]}
            }),
            serde_json::json!({
                "type":"hysteria2",
                "tls":{"enabled":true},
                "realm":{
                    "server_url":"https://realm.fixture.invalid",
                    "realm_id":"fixture-realm",
                    "stun_servers":["stun.fixture.invalid:3478"],
                    "ip_version":7
                }
            }),
            serde_json::json!({
                "type":"hysteria2",
                "listen":"0.0.0.0",
                "tls":{"enabled":true},
                "realm":{
                    "server_url":"https://realm.fixture.invalid",
                    "realm_id":"fixture-realm",
                    "stun_servers":["stun.fixture.invalid:3478"],
                    "ip_version":6
                }
            }),
            serde_json::json!({
                "type":"hysteria2",
                "tls":{"enabled":true},
                "realm":{
                    "server_url":"https://realm.fixture.invalid",
                    "realm_id":"fixture-realm",
                    "stun_servers":["stun.fixture.invalid:3478"],
                    "ip_version":6,
                    "port_mapping":{"enabled":true}
                }
            }),
        ] {
            assert!(
                !valid_singbox_inbound(&invalid, v14),
                "invalid Hysteria2 accepted: {invalid}"
            );
            assert!(
                !valid_singbox_inbound(&invalid, v15),
                "invalid Hysteria2 accepted on beta track: {invalid}"
            );
        }
    }

    #[test]
    fn singbox_hysteria_and_tuic_inbound_schemas_validate() {
        let v14 = SingBoxVersion::V1_14_10;
        let v15 = SingBoxVersion::V1_15_0Beta4;

        for valid in [
            serde_json::json!({
                "type":"hysteria",
                "up":"100 Mbps",
                "down":"50 Mbps",
                "up_mbps":100,
                "down_mbps":50,
                "obfs":"obfuscation-secret",
                "users":[
                    {"name":"primary","auth_str":"secret","auth":"c2VjcmV0"},
                    {"name":"secondary","auth":"c2Vjb25k"}
                ],
                "tls":{"enabled":true},
                "idle_timeout":"30s",
                "keep_alive_period":"10s",
                "stream_receive_window":"4 MB",
                "connection_receive_window":65536,
                "max_concurrent_streams":100,
                "initial_packet_size":1200,
                "disable_path_mtu_discovery":true,
                "recv_window_conn":1048576,
                "recv_window_client":2097152,
                "max_conn_client":100,
                "disable_mtu_discovery":false
            }),
            serde_json::json!({
                "type":"hysteria",
                "tls":{"enabled":true},
                "users":[{"name":"base64","auth":"cGFzcw=="}]
            }),
            serde_json::json!({
                "type":"hysteria",
                "tls":{"enabled":true},
                "users":[]
            }),
        ] {
            assert!(
                valid_singbox_inbound(&valid, v14),
                "valid Hysteria rejected: {valid}"
            );
            assert!(
                valid_singbox_inbound(&valid, v15),
                "valid Hysteria rejected on beta track: {valid}"
            );
        }

        for invalid in [
            serde_json::json!({"type":"hysteria"}),
            serde_json::json!({"type":"hysteria","tls":{"enabled":false}}),
            serde_json::json!({"type":"hysteria","tls":{"enabled":true},"up":"100"}),
            serde_json::json!({"type":"hysteria","tls":{"enabled":true},"down":"1.5 Mbps"}),
            serde_json::json!({"type":"hysteria","tls":{"enabled":true},"up_mbps":-1}),
            serde_json::json!({"type":"hysteria","tls":{"enabled":true},"users":[{"auth":"not-base64"}]}),
            serde_json::json!({
                "type":"hysteria",
                "tls":{"enabled":true},
                "users":[{"auth_str":"same"},{"auth":"c2FtZQ=="}]
            }),
            serde_json::json!({"type":"hysteria","tls":{"enabled":true},"recv_window_conn":-1}),
            serde_json::json!({"type":"hysteria","tls":{"enabled":true},"disable_mtu_discovery":"no"}),
            serde_json::json!({"type":"hysteria","tls":{"enabled":true},"unknown":true}),
        ] {
            assert!(
                !valid_singbox_inbound(&invalid, v14),
                "invalid Hysteria accepted: {invalid}"
            );
            assert!(
                !valid_singbox_inbound(&invalid, v15),
                "invalid Hysteria accepted on beta track: {invalid}"
            );
        }

        for valid in [
            serde_json::json!({
                "type":"tuic",
                "users":[
                    {"name":"alice","uuid":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","password":"secret"},
                    {"name":"bob","uuid":"{bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb}"}
                ],
                "congestion_control":"new_reno",
                "auth_timeout":"3s",
                "zero_rtt_handshake":false,
                "heartbeat":"10s",
                "tls":{"enabled":true},
                "idle_timeout":"30s",
                "keep_alive_period":"10s",
                "stream_receive_window":"4 MB",
                "connection_receive_window":65536,
                "max_concurrent_streams":100,
                "initial_packet_size":1200,
                "disable_path_mtu_discovery":true
            }),
            serde_json::json!({
                "type":"tuic",
                "users":[{"uuid":"cccccccccccc4ccc8ccccccccccccccc","password":""}],
                "tls":{"enabled":true}
            }),
            serde_json::json!({"type":"tuic","tls":{"enabled":true}}),
        ] {
            assert!(
                valid_singbox_inbound(&valid, v14),
                "valid TUIC rejected: {valid}"
            );
            assert!(
                valid_singbox_inbound(&valid, v15),
                "valid TUIC rejected on beta track: {valid}"
            );
        }

        for invalid in [
            serde_json::json!({"type":"tuic"}),
            serde_json::json!({"type":"tuic","tls":{"enabled":false}}),
            serde_json::json!({"type":"tuic","tls":{"enabled":true},"users":[{"name":"missing-uuid"}]}),
            serde_json::json!({"type":"tuic","tls":{"enabled":true},"users":[{"uuid":"not-a-uuid"}]}),
            serde_json::json!({
                "type":"tuic",
                "tls":{"enabled":true},
                "users":[
                    {"uuid":"dddddddd-dddd-4ddd-8ddd-dddddddddddd"},
                    {"uuid":"dddddddddddd4ddd8ddddddddddddddd"}
                ]
            }),
            serde_json::json!({"type":"tuic","tls":{"enabled":true},"congestion_control":"reno"}),
            serde_json::json!({"type":"tuic","tls":{"enabled":true},"auth_timeout":"not-a-duration"}),
            serde_json::json!({"type":"tuic","tls":{"enabled":true},"auth_timeout":"-1s"}),
            serde_json::json!({"type":"tuic","tls":{"enabled":true},"heartbeat":"-1s"}),
            serde_json::json!({"type":"tuic","tls":{"enabled":true},"heartbeat":true}),
            serde_json::json!({"type":"tuic","tls":{"enabled":true},"unknown":true}),
        ] {
            assert!(
                !valid_singbox_inbound(&invalid, v14),
                "invalid TUIC accepted: {invalid}"
            );
            assert!(
                !valid_singbox_inbound(&invalid, v15),
                "invalid TUIC accepted on beta track: {invalid}"
            );
        }
    }

    #[test]
    fn singbox_shadowtls_inbound_versions_and_handshakes_validate() {
        let v14 = SingBoxVersion::V1_14_10;
        let v15 = SingBoxVersion::V1_15_0Beta4;

        assert!(valid_singbox_inbound(
            &serde_json::json!({
                "type":"shadowtls",
                "handshake":{
                    "server":"handshake.fixture.invalid",
                    "server_port":443,
                    "detour":"upstream"
                }
            }),
            v14
        ));
        assert!(!valid_singbox_inbound(
            &serde_json::json!({
                "type":"shadowtls",
                "handshake":{
                    "server":"handshake.fixture.invalid",
                    "server_port":443,
                    "detour":{"tag":"upstream"}
                }
            }),
            v14
        ));
        assert!(valid_singbox_inbound(
            &serde_json::json!({
                "type":"shadowtls",
                "handshake":{
                    "server":"handshake.fixture.invalid",
                    "server_port":443,
                    "detour":{"tag":"upstream"}
                }
            }),
            v15
        ));
        assert!(!valid_singbox_inbound(
            &serde_json::json!({
                "type":"shadowtls",
                "handshake":{
                    "server":"handshake.fixture.invalid",
                    "server_port":443,
                    "detour":{"other":"upstream"}
                }
            }),
            v15
        ));

        for valid in [
            serde_json::json!({
                "type":"shadowtls",
                "handshake":{"server":"handshake.fixture.invalid","server_port":443}
            }),
            serde_json::json!({
                "type":"shadowtls",
                "version":2,
                "password":"shadowtls-v2-secret",
                "handshake":{"server":"handshake.fixture.invalid","server_port":443},
                "handshake_for_server_name":{
                    "example.fixture.invalid":{"server":"sni.fixture.invalid","server_port":443}
                }
            }),
            serde_json::json!({
                "type":"shadowtls",
                "version":2,
                "handshake":{"server":"handshake.fixture.invalid","server_port":443}
            }),
            serde_json::json!({
                "type":"shadowtls",
                "version":2,
                "password":"",
                "handshake":{"server":"handshake.fixture.invalid","server_port":443}
            }),
            serde_json::json!({
                "type":"shadowtls",
                "version":3,
                "users":[{"name":"alice","password":"shadowtls-v3-secret"}],
                "handshake":{"server":"handshake.fixture.invalid","server_port":443},
                "strict_mode":true,
                "wildcard_sni":"authed"
            }),
            serde_json::json!({
                "type":"shadowtls",
                "version":3,
                "users":[{"name":"alice"}],
                "handshake":{"server":"handshake.fixture.invalid","server_port":443}
            }),
            serde_json::json!({
                "type":"shadowtls",
                "version":3,
                "users":[{"name":"wildcard","password":"secret"}],
                "handshake":{"server_port":443},
                "wildcard_sni":"all"
            }),
        ] {
            assert!(
                valid_singbox_inbound(&valid, v14),
                "valid ShadowTLS rejected: {valid}"
            );
            assert!(
                valid_singbox_inbound(&valid, v15),
                "valid ShadowTLS rejected on beta track: {valid}"
            );
        }

        for invalid in [
            serde_json::json!({"type":"shadowtls"}),
            serde_json::json!({"type":"shadowtls","version":0,"handshake":{"server":"host.invalid","server_port":443}}),
            serde_json::json!({"type":"shadowtls","version":4,"handshake":{"server":"host.invalid","server_port":443}}),
            serde_json::json!({
                "type":"shadowtls",
                "version":1,
                "password":"not-available-in-v1",
                "handshake":{"server":"host.invalid","server_port":443}
            }),
            serde_json::json!({
                "type":"shadowtls",
                "version":2,
                "password":"v2-secret",
                "users":[{"name":"not-v2","password":"secret"}],
                "handshake":{"server":"host.invalid","server_port":443}
            }),
            serde_json::json!({
                "type":"shadowtls",
                "version":3,
                "users":[],
                "handshake":{"server":"host.invalid","server_port":443}
            }),
            serde_json::json!({
                "type":"shadowtls",
                "version":3,
                "users":[{"name":"alice","password":123}],
                "handshake":{"server":"host.invalid","server_port":443}
            }),
            serde_json::json!({
                "type":"shadowtls",
                "version":3,
                "password":"not-available-in-v3",
                "users":[{"name":"alice","password":"secret"}],
                "handshake":{"server":"host.invalid","server_port":443}
            }),
            serde_json::json!({
                "type":"shadowtls",
                "version":3,
                "users":[{"name":"alice","password":"secret"}],
                "handshake":{"server":"host.invalid","server_port":443},
                "wildcard_sni":"invalid"
            }),
            serde_json::json!({
                "type":"shadowtls",
                "version":3,
                "users":[{"name":"alice","password":"secret"}],
                "handshake":{"server":"host.invalid","server_port":443},
                "strict_mode":"yes"
            }),
            serde_json::json!({
                "type":"shadowtls",
                "version":3,
                "users":[{"name":"alice","password":"secret"}],
                "handshake":{"server":"host.invalid","server_port":0}
            }),
            serde_json::json!({
                "type":"shadowtls",
                "version":2,
                "password":"v2-secret",
                "handshake":{"server":"host.invalid","server_port":443},
                "handshake_for_server_name":{
                    "example.fixture.invalid":{"server":"missing-port.fixture.invalid"}
                }
            }),
            serde_json::json!({
                "type":"shadowtls",
                "version":1,
                "handshake":{"server":"host.invalid","server_port":443},
                "strict_mode":true
            }),
        ] {
            assert!(
                !valid_singbox_inbound(&invalid, v14),
                "invalid ShadowTLS accepted: {invalid}"
            );
            assert!(
                !valid_singbox_inbound(&invalid, v15),
                "invalid ShadowTLS accepted on beta track: {invalid}"
            );
        }
    }

    #[test]
    fn singbox_vless_anytls_and_naive_inbound_schemas_validate() {
        let v14 = SingBoxVersion::V1_14_10;
        let v15 = SingBoxVersion::V1_15_0Beta4;

        for valid in [
            serde_json::json!({
                "type":"vless",
                "users":[{"name":"vision","uuid":"88888888-8888-4888-8888-888888888888","flow":"xtls-rprx-vision"}],
                "tls":{"enabled":true}
            }),
            serde_json::json!({
                "type":"vless",
                "users":[{"uuid":"99999999999949999999999999999999"}],
                "transport":{"type":"ws","path":"/vless"}
            }),
            // sing-vmess derives UUIDv5 for non-UUID strings.
            serde_json::json!({"type":"vless","users":[{"uuid":"not-a-uuid"}]}),
            serde_json::json!({"type":"vless","users":[{"uuid":""}]}),
            serde_json::json!({
                "type":"vless",
                "users":[
                    {"uuid":"urn:uuid:{abcdefab-cdef-4abc-8def-abcdefabcdef}"},
                    {"uuid":"12345678-1234-4234-8234-123456789abc"}
                ]
            }),
        ] {
            assert!(
                valid_singbox_inbound(&valid, v14),
                "valid VLESS rejected: {valid}"
            );
            assert!(
                valid_singbox_inbound(&valid, v15),
                "valid VLESS rejected on beta track: {valid}"
            );
        }

        for invalid in [
            serde_json::json!({"type":"vless"}),
            serde_json::json!({"type":"vless","users":[]}),
            serde_json::json!({"type":"vless","users":[{"uuid":"same-invalid-id"},{"uuid":"same-invalid-id"}]}),
            serde_json::json!({
                "type":"vless",
                "users":[
                    {"uuid":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
                    {"uuid":"aaaaaaaaaaaa4aaa8aaaaaaaaaaaaaaa"}
                ]
            }),
            serde_json::json!({"type":"vless","users":[{"uuid":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","flow":"xtls-rprx-vision"}]}),
            serde_json::json!({
                "type":"vless",
                "users":[{"uuid":"cccccccc-cccc-4ccc-8ccc-cccccccccccc","flow":"xtls-rprx-vision"}],
                "tls":{"enabled":true},
                "transport":{"type":"ws"}
            }),
            serde_json::json!({"type":"vless","users":[{"uuid":"dddddddd-dddd-4ddd-8ddd-dddddddddddd","flow":"unknown-flow"}]}),
        ] {
            assert!(
                !valid_singbox_inbound(&invalid, v14),
                "invalid VLESS accepted: {invalid}"
            );
            assert!(
                !valid_singbox_inbound(&invalid, v15),
                "invalid VLESS accepted on beta track: {invalid}"
            );
        }

        assert!(!valid_singbox_inbound(
            &serde_json::json!({
                "type":"anytls",
                "users":[{"name":"empty-scheme","password":"secret"}],
                "padding_scheme":[""]
            }),
            v14
        ));
        assert!(valid_singbox_inbound(
            &serde_json::json!({
                "type":"anytls",
                "users":[{"name":"empty-scheme","password":"secret"}],
                "padding_scheme":[""]
            }),
            v15
        ));

        for valid in [
            serde_json::json!({
                "type":"anytls",
                "users":[{"name":"primary","password":"anytls-secret"}],
                "padding_scheme":["stop=8","0=30-30"]
            }),
            serde_json::json!({
                "type":"anytls",
                "users":[{"name":"empty-padding","password":"secret"}],
                "padding_scheme":[]
            }),
            serde_json::json!({
                "type":"anytls",
                "users":[{"name":"tls","password":"secret"}],
                "tls":{"enabled":true}
            }),
        ] {
            assert!(
                valid_singbox_inbound(&valid, v14),
                "valid AnyTLS rejected: {valid}"
            );
            assert!(
                valid_singbox_inbound(&valid, v15),
                "valid AnyTLS rejected on beta track: {valid}"
            );
        }

        for invalid in [
            serde_json::json!({"type":"anytls"}),
            serde_json::json!({"type":"anytls","users":[]}),
            serde_json::json!({
                "type":"anytls",
                "users":[
                    {"name":"first","password":"same-password"},
                    {"name":"second","password":"same-password"}
                ]
            }),
            serde_json::json!({"type":"anytls","users":[{"password":"secret"}],"padding_scheme":["not-a-setting"]}),
            serde_json::json!({"type":"anytls","users":[{"password":"secret"}],"padding_scheme":["stop=invalid"]}),
            serde_json::json!({"type":"anytls","users":[{"password":"secret"}],"padding_scheme":[1]}),
        ] {
            assert!(
                !valid_singbox_inbound(&invalid, v14),
                "invalid AnyTLS accepted: {invalid}"
            );
            assert!(
                !valid_singbox_inbound(&invalid, v15),
                "invalid AnyTLS accepted on beta track: {invalid}"
            );
        }

        for valid in [
            serde_json::json!({
                "type":"naive",
                "users":[{"username":"proxy","password":"secret"}],
                "network":"tcp"
            }),
            serde_json::json!({
                "type":"naive",
                "users":[{"username":"proxy","password":"secret"}],
                "network":["tcp"]
            }),
            serde_json::json!({
                "type":"naive",
                "users":[{"username":"proxy","password":"secret"}],
                "network":["tcp","udp"],
                "tls":{"enabled":true}
            }),
            serde_json::json!({
                "type":"naive",
                "users":[{"username":"proxy","password":"secret"}],
                "network":"udp",
                "tls":{"enabled":true},
                "quic_congestion_control":"bbr"
            }),
            serde_json::json!({
                "type":"naive",
                "users":[{"username":"proxy","password":"secret"}],
                "tls":{"enabled":true}
            }),
            serde_json::json!({
                "type":"naive",
                "users":[
                    {"username":"shared","password":"first"},
                    {"username":"shared","password":"second"}
                ],
                "network":"tcp"
            }),
        ] {
            assert!(
                valid_singbox_inbound(&valid, v14),
                "valid Naive rejected: {valid}"
            );
            assert!(
                valid_singbox_inbound(&valid, v15),
                "valid Naive rejected on beta track: {valid}"
            );
        }

        for invalid in [
            serde_json::json!({"type":"naive","users":[],"network":"tcp"}),
            serde_json::json!({"type":"naive","users":[{"password":"secret"}],"network":"tcp"}),
            serde_json::json!({"type":"naive","users":[{"username":"proxy"}],"network":"tcp"}),
            serde_json::json!({"type":"naive","users":[{"username":null,"password":"secret"}],"network":"tcp"}),
            serde_json::json!({"type":"naive","users":[{"username":"proxy","password":"secret"}],"network":["quic"]}),
            serde_json::json!({
                "type":"naive",
                "users":[{"username":"proxy","password":"secret"}],
                "network":"udp"
            }),
            serde_json::json!({
                "type":"naive",
                "users":[{"username":"proxy","password":"secret"}],
                "network":"tcp",
                "quic_congestion_control":"copa"
            }),
        ] {
            assert!(
                !valid_singbox_inbound(&invalid, v14),
                "invalid Naive accepted: {invalid}"
            );
            assert!(
                !valid_singbox_inbound(&invalid, v15),
                "invalid Naive accepted on beta track: {invalid}"
            );
        }
    }

    #[test]
    fn singbox_shadowsocks_inbound_schemas_validate() {
        let v14 = SingBoxVersion::V1_14_10;
        for valid in [
            serde_json::json!({
                "type":"shadowsocks",
                "listen":"127.0.0.1",
                "method":"aes-256-gcm",
                "password":"single-password",
                "network":["tcp","udp"],
                "multiplex":{
                    "enabled":true,
                    "padding":true,
                    "brutal":{"enabled":true,"up_mbps":20,"down_mbps":10}
                }
            }),
            serde_json::json!({"type":"shadowsocks","method":"none"}),
            serde_json::json!({"type":"shadowsocks","method":"none","password":"ignored"}),
            serde_json::json!({
                "type":"shadowsocks",
                "method":"2022-blake3-chacha20-poly1305",
                "password":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            }),
            serde_json::json!({
                "type":"shadowsocks",
                "method":"aes-128-gcm",
                "users":[{"name":"alice","password":"user-password"}]
            }),
            // AEAD multi-user mode takes each user's password; the top-level
            // password remains accepted by the options struct and is ignored.
            serde_json::json!({
                "type":"shadowsocks",
                "method":"aes-128-gcm",
                "password":"ignored",
                "users":[{"name":"alice","password":"user-password"}]
            }),
            // User names are labels, not identity keys; upstream indexes users by
            // array position and does not require names to be unique.
            serde_json::json!({
                "type":"shadowsocks",
                "method":"aes-128-gcm",
                "users":[
                    {"name":"shared-label","password":"first"},
                    {"name":"shared-label","password":"second"}
                ]
            }),
            serde_json::json!({
                "type":"shadowsocks",
                "method":"2022-blake3-aes-128-gcm",
                "password":"AAAAAAAAAAAAAAAAAAAAAA==",
                "users":[{"name":"alice","password":"AAAAAAAAAAAAAAAAAAAAAA=="}]
            }),
            serde_json::json!({
                "type":"shadowsocks",
                "method":"2022-blake3-aes-256-gcm",
                "password":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "destinations":[{
                    "name":"relay",
                    "password":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "server":"relay.fixture.invalid",
                    "server_port":8388
                }]
            }),
            serde_json::json!({
                "type":"shadowsocks",
                "method":"2022-blake3-aes-128-gcm",
                "password":"AAAAAAAAAAAAAAAAAAAAAA==",
                "destinations":[
                    {"name":"shared-label","password":"AAAAAAAAAAAAAAAAAAAAAA==","server":"relay-one.fixture.invalid","server_port":8388},
                    {"name":"shared-label","password":"AQEBAQEBAQEBAQEBAQEBAQ==","server":"relay-two.fixture.invalid","server_port":8389}
                ]
            }),
            serde_json::json!({
                "type":"shadowsocks",
                "method":"aes-256-gcm",
                "password":"ignored",
                "managed":true
            }),
        ] {
            assert!(
                valid_singbox_inbound(&valid, v14),
                "valid Shadowsocks rejected: {valid}"
            );
        }

        for invalid in [
            serde_json::json!({"type":"shadowsocks","method":"unknown","password":"p"}),
            serde_json::json!({"type":"shadowsocks","method":"2022-blake3-aes-128-gcm","password":"not-base64"}),
            serde_json::json!({"type":"shadowsocks","method":"2022-blake3-aes-128-gcm","password":"AA=="}),
            serde_json::json!({
                "type":"shadowsocks",
                "method":"2022-blake3-chacha20-poly1305",
                "password":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "users":[{"password":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]
            }),
            serde_json::json!({
                "type":"shadowsocks",
                "method":"2022-blake3-chacha20-poly1305",
                "password":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "destinations":[{
                    "password":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "server":"relay.fixture.invalid",
                    "server_port":8388
                }]
            }),
            serde_json::json!({"type":"shadowsocks","method":"aes-256-gcm"}),
            serde_json::json!({
                "type":"shadowsocks","method":"none",
                "users":[{"password":"user-password"}]
            }),
            serde_json::json!({
                "type":"shadowsocks","method":"aes-256-gcm",
                "users":[{"password":"user-password"}],
                "destinations":[{"password":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","server":"relay.fixture.invalid","server_port":8388}]
            }),
            serde_json::json!({
                "type":"shadowsocks","method":"aes-256-gcm",
                "managed":true,"users":[{"password":"user-password"}]
            }),
            serde_json::json!({
                "type":"shadowsocks","method":"aes-256-gcm",
                "destinations":[{"password":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","server":"relay.fixture.invalid","server_port":8388}]
            }),
            serde_json::json!({
                "type":"shadowsocks","method":"2022-blake3-aes-128-gcm",
                "password":"AAAAAAAAAAAAAAAAAAAAAA==",
                "users":[{"name":"alice"}]
            }),
            serde_json::json!({
                "type":"shadowsocks","method":"2022-blake3-aes-128-gcm",
                "password":"AAAAAAAAAAAAAAAAAAAAAA==",
                "users":[{"password":"AA=="}]
            }),
            serde_json::json!({
                "type":"shadowsocks","method":"2022-blake3-aes-128-gcm",
                "password":"AAAAAAAAAAAAAAAAAAAAAA==",
                "destinations":[{"name":"relay","server":"relay.fixture.invalid","server_port":8388}]
            }),
            serde_json::json!({
                "type":"shadowsocks","method":"2022-blake3-aes-128-gcm",
                "password":"AAAAAAAAAAAAAAAAAAAAAA==",
                "destinations":[{"password":"AAAAAAAAAAAAAAAAAAAAAA==","server":"relay.fixture.invalid"}]
            }),
            serde_json::json!({"type":"shadowsocks","method":"aes-256-gcm","password":"p","network":["icmp"]}),
            serde_json::json!({"type":"shadowsocks","method":"aes-256-gcm","password":"p","multiplex":{"unknown":true}}),
            serde_json::json!({"type":"shadowsocks","method":"aes-256-gcm","password":"p","unknown":true}),
        ] {
            assert!(
                !valid_singbox_inbound(&invalid, v14),
                "invalid Shadowsocks accepted: {invalid}"
            );
        }
    }

    #[test]
    fn singbox_snell_inbound_versions_and_options_validate() {
        let v14 = SingBoxVersion::V1_14_10;
        for valid in [
            serde_json::json!({"type":"snell","version":5,"psk":"server-psk"}),
            serde_json::json!({
                "type":"snell",
                "version":5,
                "psk":"server-psk",
                "obfs_mode":"http",
                "users":[{"name":"alice","userkey":"user-key"}]
            }),
            serde_json::json!({
                "type":"snell",
                "version":5,
                "psk":"server-psk",
                "users":[
                    {"name":"shared-label","userkey":"user-key-one"},
                    {"name":"shared-label","userkey":"user-key-two"}
                ]
            }),
            serde_json::json!({
                "type":"snell",
                "version":6,
                "psk":"server-psk-12",
                "mode":"unsafe-raw",
                "users":[{"name":"alice","userkey":"user-key"}]
            }),
            serde_json::json!({
                "type":"snell",
                "version":6,
                "psk":"server-psk-12",
                "mode":"default"
            }),
        ] {
            assert!(
                valid_singbox_inbound(&valid, v14),
                "valid Snell rejected: {valid}"
            );
        }

        for invalid in [
            serde_json::json!({"type":"snell","psk":"server-psk"}),
            serde_json::json!({"type":"snell","version":4,"psk":"server-psk"}),
            serde_json::json!({"type":"snell","version":5,"psk":""}),
            serde_json::json!({"type":"snell","version":5,"psk":"server-psk","obfs_mode":"invalid"}),
            serde_json::json!({"type":"snell","version":5,"psk":"server-psk","mode":"unsafe-raw"}),
            serde_json::json!({"type":"snell","version":6,"psk":"server-psk-12","obfs_mode":"tls"}),
            serde_json::json!({"type":"snell","version":6,"psk":"server-psk-12","mode":"invalid"}),
            serde_json::json!({"type":"snell","version":5,"psk":"server-psk","users":[{"name":"alice"}]}),
            serde_json::json!({"type":"snell","version":5,"psk":"server-psk","unknown":true}),
            serde_json::json!({"type":"snell","version":5,"psk":"server-psk","obfs_options":{"obfs_mode":"http"}}),
            serde_json::json!({"type":"snell","version":6,"psk":"server-psk"}),
            serde_json::json!({
                "type":"snell","version":5,"psk":"server-psk",
                "users":[{"userkey":"duplicate"},{"userkey":"duplicate"}]
            }),
            serde_json::json!({
                "type":"snell","version":5,"psk":"server-psk",
                "users":[{"userkey":""}]
            }),
        ] {
            assert!(
                !valid_singbox_inbound(&invalid, v14),
                "invalid Snell accepted: {invalid}"
            );
        }
    }

    #[test]
    fn singbox_dialer_network_and_bind_address_fields_validate() {
        assert!(valid_singbox_dial_fields(&serde_json::json!({
            "network_strategy":"fallback",
            "network_type":["wifi","cellular"],
            "fallback_network_type":"ethernet",
        })));
        assert!(valid_singbox_dial_fields(&serde_json::json!({
            "network_strategy":null,
            "network_type":null,
            "fallback_network_type":null,
            "inet4_bind_address":null,
            "inet6_bind_address":null,
            "domain_resolver":null
        })));
        assert!(valid_singbox_dial_fields(&serde_json::json!({
            "inet6_bind_address":"fe80::1%wlan0"
        })));
        assert!(!valid_singbox_dial_fields(
            &serde_json::json!({"network_strategy":"parallel"})
        ));
        assert!(!valid_singbox_dial_fields(
            &serde_json::json!({"network_type":["wifi","satellite"]})
        ));
        assert!(!valid_singbox_dial_fields(
            &serde_json::json!({"inet4_bind_address":"2001:db8::10"})
        ));
        assert!(!valid_singbox_dial_fields(
            &serde_json::json!({"inet6_bind_address":"192.0.2.10"})
        ));
    }

    #[test]
    fn singbox_inbound_tls_nested_options_and_cross_constraints_validate() {
        let v14 = SingBoxVersion::V1_14_10;
        let certificate_and_key = serde_json::json!({
            "enabled":true,
            "certificate":"synthetic-certificate",
            "key":"synthetic-key"
        });
        assert!(valid_singbox_inbound_tls(Some(&certificate_and_key), v14));
        // The upstream InboundTLSOptions struct does not enforce certificate/key
        // presence during JSON decoding; runtime material loading is separate.
        assert!(valid_singbox_inbound_tls(
            Some(&serde_json::json!({"enabled":true})),
            v14
        ));
        assert!(valid_singbox_inbound_tls(
            Some(&serde_json::json!({"enabled":true,"certificate":"certificate"})),
            v14
        ));
        assert!(valid_singbox_inbound_tls(
            Some(&serde_json::json!({"enabled":true,"insecure":true})),
            v14
        ));

        let inline_acme = serde_json::json!({
            "enabled":true,
            "acme":{
                "domain":["example.org"],
                "provider":"zerossl",
                "external_account":{"key_id":"eab-id","mac_key":"eab-secret"},
                "dns01_challenge":{"provider":"cloudflare","api_token":"dns-token"}
            }
        });
        assert!(valid_singbox_inbound_tls(Some(&inline_acme), v14));
        assert!(!valid_singbox_inbound_tls(
            Some(&serde_json::json!({
                "enabled":true,
                "acme":{"domain":["example.org"],"provider":"http://ca.fixture.invalid"}
            })),
            v14
        ));
        assert!(!valid_singbox_inbound_tls(
            Some(&serde_json::json!({
                "enabled":true,
                "acme":{"domain":["example.org"],"dns01_challenge":{"provider":"unknown"}}
            })),
            v14
        ));
        assert!(!valid_singbox_inbound_tls(
            Some(&serde_json::json!({
                "enabled":true,
                "acme":{"domain":["example.org"],"unknown":true}
            })),
            v14
        ));

        for provider in [
            serde_json::json!({"type":"acme","domain":"example.org"}),
            serde_json::json!({"type":"tailscale","endpoint":"https://tailscale.fixture.invalid"}),
            serde_json::json!({
                "type":"cloudflare-origin-ca",
                "domain":"example.org",
                "api_token":"cloudflare-token",
                "requested_validity":365
            }),
        ] {
            assert!(valid_singbox_inbound_tls(
                Some(&serde_json::json!({"enabled":true,"certificate_provider":provider})),
                v14
            ));
        }
        assert!(!valid_singbox_inbound_tls(
            Some(&serde_json::json!({"enabled":true,"certificate_provider":{"type":"tailscale"}})),
            v14
        ));

        assert!(!valid_singbox_inbound_tls(
            Some(&serde_json::json!({
                "enabled":true,
                "certificate_provider":{"type":"acme","tag":"not-inline","domain":"example.org"}
            })),
            v14
        ));
        assert!(!valid_singbox_inbound_tls(
            Some(&serde_json::json!({
                "enabled":true,
                "certificate_provider":{"type":"unknown"}
            })),
            v14
        ));
        assert!(!valid_singbox_inbound_tls(
            Some(&serde_json::json!({
                "enabled":true,
                "certificate_provider":{"type":"acme","domain":"example.org"},
                "acme":{"domain":["example.org"]}
            })),
            v14
        ));
        assert!(!valid_singbox_inbound_tls(
            Some(&serde_json::json!({
                "enabled":true,
                "insecure":true,
                "certificate_provider":{"type":"tailscale","endpoint":"https://tailscale.fixture.invalid"}
            })),
            v14
        ));

        assert!(valid_singbox_inbound_tls(
            Some(&serde_json::json!({
                "enabled":true,
                "certificate":"certificate",
                "key":"key",
                "ech":{"enabled":true,"key":"synthetic-ech-key"}
            })),
            v14
        ));
        assert!(!valid_singbox_inbound_tls(
            Some(&serde_json::json!({
                "enabled":true,
                "certificate":"certificate",
                "key":"key",
                "ech":{"enabled":true}
            })),
            v14
        ));
        assert!(!valid_singbox_inbound_tls(
            Some(&serde_json::json!({
                "enabled":true,
                "certificate":"certificate",
                "key":"key",
                "ech":{"enabled":false}
            })),
            v14
        ));
        assert!(valid_singbox_inbound_tls(
            Some(&serde_json::json!({
                "enabled":false,
                "ech":{"enabled":false}
            })),
            v14
        ));
        assert!(!valid_singbox_inbound_tls(
            Some(&serde_json::json!({
                "enabled":true,
                "certificate":"certificate",
                "key":"key",
                "ech":{"enabled":true,"key":"key","pq_signature_schemes_enabled":true}
            })),
            v14
        ));

        let reality = serde_json::json!({
            "enabled":true,
            "reality":{
                "enabled":true,
                "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "short_id":["a1b2",""],
                "handshake":{"server":"reality.fixture.invalid","server_port":443}
            }
        });
        assert!(valid_singbox_inbound_tls(Some(&reality), v14));
        assert!(valid_singbox_inbound_tls(
            Some(&serde_json::json!({
                "enabled":true,
                "reality":{
                    "enabled":true,
                    "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                },
                "ech":{"enabled":false}
            })),
            v14
        ));
        assert!(valid_singbox_inbound_tls(
            Some(&serde_json::json!({
                "enabled":true,
                "reality":{
                    "enabled":true,
                    "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                }
            })),
            v14
        ));
        assert!(!valid_singbox_inbound_tls(
            Some(&serde_json::json!({
                "enabled":true,
                "reality":{"enabled":true,"handshake":{"server":"reality.fixture.invalid","server_port":443}}
            })),
            v14
        ));
        assert!(!valid_singbox_inbound_tls(
            Some(&serde_json::json!({
                "enabled":true,
                "reality":{
                    "enabled":true,
                    "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "short_id":"a1b",
                    "handshake":{"server":"reality.fixture.invalid","server_port":443}
                }
            })),
            v14
        ));
        assert!(valid_singbox_inbound_tls(
            Some(&serde_json::json!({
                "enabled":true,
                "reality":{
                    "enabled":true,
                    "private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "short_id":["a1b2","not-used-by-upstream"]
                }
            })),
            v14
        ));
        for conflict in [
            serde_json::json!({"certificate":"certificate"}),
            serde_json::json!({"key":"key"}),
            serde_json::json!({"client_authentication":"require-any"}),
            serde_json::json!({"certificate_provider":"shared"}),
            serde_json::json!({"ech":{"enabled":true,"key":"ech-key"}}),
            serde_json::json!({"acme":{"domain":["example.org"]}}),
        ] {
            let mut tls = reality.clone();
            for (key, value) in conflict.as_object().unwrap() {
                tls[key.as_str()] = value.clone();
            }
            assert!(
                !valid_singbox_inbound_tls(Some(&tls), v14),
                "Reality conflict accepted: {conflict}"
            );
        }

        assert!(!valid_singbox_inbound_tls(
            Some(&serde_json::json!({
                "enabled":true,
                "client_authentication":"require-and-verify"
            })),
            v14
        ));
        assert!(valid_singbox_inbound_tls(
            Some(&serde_json::json!({
                "enabled":true,
                "certificate":"certificate",
                "key":"key",
                "client_authentication":"require-and-verify",
                "client_certificate":"client-ca"
            })),
            v14
        ));
        assert!(!valid_singbox_inbound_tls(
            Some(&serde_json::json!({
                "enabled":true,
                "certificate":"certificate",
                "key":"key",
                "client_certificate":"client-ca",
                "client_certificate_public_key_sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            })),
            v14
        ));
    }

    #[test]
    fn singbox_inbound_tls_certificate_and_reality_references_are_checked() {
        let v14 = SingBoxVersion::V1_14_10;
        let shared_provider = serde_json::json!({
            "certificate_providers":[
                {"type":"tailscale","tag":"shared-tls","endpoint":"https://tailscale.fixture.invalid"}
            ],
            "inbounds":[{"type":"http","tag":"http-in","tls":{"certificate_provider":"shared-tls"}}]
        });
        assert!(valid_singbox_dns_profile_references(&shared_provider, v14));

        let missing_provider = serde_json::json!({
            "inbounds":[{"type":"http","tag":"http-in","tls":{"certificate_provider":"missing"}}]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_provider,
            v14
        ));

        let reality_references = serde_json::json!({
            "outbounds":[{"type":"direct","tag":"direct-out"}],
            "dns":{"servers":[{"type":"local","tag":"local-dns"}]},
            "inbounds":[{
                "type":"http","tag":"http-in",
                "tls":{"reality":{"handshake":{
                    "detour":"direct-out",
                    "domain_resolver":{"server":"local-dns"}
                }}}
            }]
        });
        assert!(valid_singbox_dns_profile_references(
            &reality_references,
            v14
        ));

        let inline_provider_http_client = serde_json::json!({
            "http_clients":[{"type":"http","tag":"acme-client","server":"client.fixture.invalid","server_port":443}],
            "inbounds":[{
                "type":"http","tag":"http-in",
                "tls":{"certificate_provider":{
                    "type":"acme","domain":"example.org","http_client":"acme-client"
                }}
            }]
        });
        assert!(valid_singbox_dns_profile_references(
            &inline_provider_http_client,
            v14
        ));

        let missing_provider_http_client = serde_json::json!({
            "inbounds":[{
                "type":"http","tag":"http-in",
                "tls":{"certificate_provider":{
                    "type":"acme","domain":"example.org","http_client":"missing"
                }}
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_provider_http_client,
            v14
        ));

        let root_provider_http_client = serde_json::json!({
            "http_clients":[{"type":"http","tag":"acme-client","server":"client.fixture.invalid","server_port":443}],
            "certificate_providers":[{
                "type":"acme","tag":"shared-acme","domain":"example.org","http_client":"acme-client"
            }]
        });
        assert!(valid_singbox_dns_profile_references(
            &root_provider_http_client,
            v14
        ));

        let default_provider_tag = serde_json::json!({
            "certificate_providers":[{"type":"tailscale"}],
            "inbounds":[{"type":"http","tag":"http-in","tls":{"certificate_provider":"0"}}]
        });
        assert!(valid_singbox_dns_profile_references(
            &default_provider_tag,
            v14
        ));

        let missing_reality_resolver = serde_json::json!({
            "inbounds":[{
                "type":"http","tag":"http-in",
                "tls":{"reality":{"handshake":{"domain_resolver":"missing"}}}
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_reality_resolver,
            v14
        ));

        let nested_tls_references = serde_json::json!({
            "outbounds":[{"type":"direct","tag":"direct-out"}],
            "dns":{"servers":[{"type":"local","tag":"local-dns"}]},
            "certificate_providers":[{"type":"tailscale","tag":"shared-tls"}],
            "inbounds":[{
                "type":"vmess","tag":"vmess-in",
                "tls":{
                    "certificate_provider":"shared-tls",
                    "reality":{"handshake":{
                        "detour":"direct-out",
                        "domain_resolver":{"server":"local-dns"}
                    }}
                }
            }]
        });
        assert!(valid_singbox_dns_profile_references(
            &nested_tls_references,
            v14
        ));

        let nested_tls_http_client_reference = serde_json::json!({
            "http_clients":[{"type":"http","tag":"acme-client","server":"client.fixture.invalid","server_port":443}],
            "inbounds":[{
                "type":"trojan","tag":"trojan-in",
                "tls":{"certificate_provider":{
                    "type":"acme","domain":"example.org","http_client":"acme-client"
                }}
            }]
        });
        assert!(valid_singbox_dns_profile_references(
            &nested_tls_http_client_reference,
            v14
        ));

        let missing_nested_tls_provider = serde_json::json!({
            "inbounds":[{
                "type":"vmess","tag":"vmess-in",
                "tls":{"certificate_provider":"missing"}
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_nested_tls_provider,
            v14
        ));

        let missing_reality_detour = serde_json::json!({
            "inbounds":[{
                "type":"http","tag":"http-in",
                "tls":{"reality":{"handshake":{"detour":"missing"}}}
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_reality_detour,
            v14
        ));
    }

    #[test]
    fn singbox_inbound_detour_and_domain_resolver_references_are_checked() {
        let v14 = SingBoxVersion::V1_14_10;
        let valid = serde_json::json!({
            "inbounds":[
                {"type":"socks","tag":"socks-in","domain_resolver":"local-dns"},
                {"type":"direct","tag":"direct-in","detour":"socks-in"}
            ],
            "dns":{"servers":[{"type":"local","tag":"local-dns"}]}
        });
        assert!(valid_singbox_dns_profile_references(&valid, v14));

        let missing_detour = serde_json::json!({
            "inbounds":[{"type":"direct","tag":"direct-in","detour":"missing"}]
        });
        assert!(!valid_singbox_dns_profile_references(&missing_detour, v14));

        let missing_resolver = serde_json::json!({
            "inbounds":[{"type":"socks","tag":"socks-in","domain_resolver":"missing"}]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_resolver,
            v14
        ));

        let object_resolver = serde_json::json!({
            "inbounds":[{
                "type":"socks","tag":"socks-in",
                "domain_resolver":{"server":"local-dns","strategy":"prefer_ipv4"}
            }],
            "dns":{"servers":[{"type":"local","tag":"local-dns"}]}
        });
        assert!(valid_singbox_dns_profile_references(&object_resolver, v14));
    }

    #[test]
    fn singbox_simple_inbounds_validate_common_and_type_specific_options() {
        let v14 = SingBoxVersion::V1_14_10;
        let v15 = SingBoxVersion::V1_15_0Beta4;

        assert!(valid_singbox_inbound(
            &serde_json::json!({
                "type":"direct",
                "tag":"direct-in",
                "listen":"127.0.0.1",
                "listen_port":1080,
                "network":"tcp",
                "override_address":"127.0.0.1",
                "override_port":443,
                "routing_mark":"0x45bc5b54"
            }),
            v14
        ));
        assert!(valid_singbox_inbound(
            &serde_json::json!({"type":"direct","listen":"fe80::1%wlan0"}),
            v14
        ));
        assert!(valid_singbox_inbound(
            &serde_json::json!({"type":"redirect"}),
            v14
        ));
        assert!(valid_singbox_inbound(
            &serde_json::json!({"type":"direct","listen_port":null}),
            v14
        ));
        assert!(valid_singbox_inbound(
            &serde_json::json!({
                "type":"tproxy",
                "network":["tcp","udp"],
                "udp_mapping":"address_dependent",
                "udp_filtering":"address_and_port_dependent",
                "udp_nat_max":4096,
                "udp_timeout":"30s"
            }),
            v14
        ));
        assert!(valid_singbox_inbound(
            &serde_json::json!({
                "type":"socks",
                "users":[{"username":"user","password":"secret"}],
                "domain_resolver":{
                    "server":"local-dns",
                    "strategy":"prefer_ipv4",
                    "timeout":"2s",
                    "rewrite_ttl":30,
                    "client_subnet":"192.0.2.0/24"
                }
            }),
            v14
        ));
        assert!(valid_singbox_inbound(
            &serde_json::json!({
                "type":"socks",
                "domain_resolver":"local-dns",
                "sniff":false,
                "sniff_timeout":"0s",
                "domain_strategy":"as_is"
            }),
            v15
        ));

        for invalid in [
            serde_json::json!({"type":"unknown"}),
            serde_json::json!({"type":"shadowsocksr"}),
            serde_json::json!({"type":"direct","unexpected":true}),
            serde_json::json!({"type":"direct","network":"icmp"}),
            serde_json::json!({"type":"direct","listen_port":65536}),
            serde_json::json!({"type":"direct","proxy_protocol":true}),
            serde_json::json!({"type":"direct","proxy_protocol_accept_no_header":true}),
            serde_json::json!({"type":"direct","override_port":65536}),
            serde_json::json!({"type":"direct","listen":123}),
            serde_json::json!({"type":"direct","listen":"localhost"}),
            serde_json::json!({"type":"direct","listen":"192.0.2.1/24"}),
            serde_json::json!({"type":"direct","sniff_timeout":null}),
            serde_json::json!({"type":"direct","routing_mark":"0x100000000"}),
            serde_json::json!({"type":"direct","tcp_keep_alive":"not-a-duration"}),
            serde_json::json!({"type":"direct","udp_timeout":1.5}),
            serde_json::json!({"type":"direct","sniff":true}),
            serde_json::json!({"type":"direct","sniff_timeout":"1s"}),
            serde_json::json!({"type":"tproxy","udp_mapping":"invalid"}),
            serde_json::json!({"type":"tproxy","udp_nat_max":4294967296u64}),
            serde_json::json!({"type":"socks","users":[{"username":"u","password":"p","extra":true}]}),
            serde_json::json!({"type":"socks","domain_resolver":{}}),
            serde_json::json!({"type":"socks","tag":1}),
        ] {
            assert!(
                !valid_singbox_inbound(&invalid, v14),
                "invalid inbound accepted: {invalid}"
            );
        }

        assert!(!valid_singbox_inbound(
            &serde_json::json!({"type":"tailcat","private_key":"key"}),
            v14
        ));
        assert!(valid_singbox_inbound(
            &serde_json::json!({
                "type":"tailcat",
                "private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "derp_region":1
            }),
            v15
        ));
    }

    #[test]
    fn singbox_special_inbounds_validate_tun_cloudflared_and_tailcat_schemas() {
        const CLOUDFLARED_TOKEN: &str = concat!(
            "eyJhIjoic3ludGhldGljLWFjY291bnQiLCJzIjoiQXdNREF3TURBd01EQXdN",
            "REF3TURBd01EQXdNREF3TURBd01EQXdNREF3TT0iLCJ0IjoiNTUwZTg0MDAt",
            "ZTI5Yi00MWQ0LWE3MTYtNDQ2NjU1NDQwMDAwIn0=",
        );
        const CLOUDFLARED_TOKEN_WITH_ENDPOINT: &str = concat!(
            "eyJhIjoic3ludGhldGljLWFjY291bnQiLCJzIjoiQXdNREF3TURBd01EQXdN",
            "REF3TURBd01EQXdNREF3TURBd01EQXdNREF3TT0iLCJ0IjoiNTUwZTg0MDAt",
            "ZTI5Yi00MWQ0LWE3MTYtNDQ2NjU1NDQwMDAwIiwiZSI6InN5bnRoZXRpYy1l",
            "bmRwb2ludCJ9",
        );
        const TAILCAT_PRIVATE_KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let v14 = SingBoxVersion::V1_14_10;
        let v15 = SingBoxVersion::V1_15_0Beta4;

        let tun = serde_json::json!({
            "type":"tun",
            "interface_name":"proxy0",
            "mtu":1500,
            "address":["172.19.0.1/30","fdfe:dcba::1/126"],
            "dns_mode":"hijack",
            "dns_address":["1.1.1.1","2606:4700:4700::1111"],
            "auto_route":true,
            "auto_redirect":true,
            "auto_redirect_input_mark":"0x100",
            "route_address":["0.0.0.0/0","::/0"],
            "include_uid":[1000,1001],
            "include_uid_range":"1000:2000",
            "exclude_uid_range":"0x3e8:+0x7d0",
            "include_mac_address":["00:11:22:33:44:55"],
            "exclude_mac_address":"00-11-22-33-44-66",
            "udp_timeout":30,
            "udp_mapping":"address_dependent",
            "platform":{"http_proxy":{"enabled":true,"server":"127.0.0.1","server_port":8080}}
        });
        assert!(valid_singbox_inbound(&tun, v14));
        assert!(valid_singbox_inbound(
            &serde_json::json!({"type":"tun","multi_queue":true,"stack":"go"}),
            v15
        ));
        assert!(!valid_singbox_inbound(
            &serde_json::json!({"type":"tun","multi_queue":true}),
            v14
        ));
        assert!(!valid_singbox_inbound(
            &serde_json::json!({"type":"tun","multi_queue":true,"stack":"gvisor"}),
            v15
        ));
        for invalid in [
            serde_json::json!({"type":"tun","address":"192.0.2.1/33"}),
            serde_json::json!({"type":"tun","dns_mode":"invalid"}),
            serde_json::json!({"type":"tun","auto_redirect":true}),
            serde_json::json!({"type":"tun","auto_redirect_input_mark":"0x100000000"}),
            serde_json::json!({"type":"tun","include_uid":"not-a-number"}),
            serde_json::json!({"type":"tun","include_uid_range":"1000-2000"}),
            serde_json::json!({"type":"tun","exclude_uid_range":"1000:"}),
            serde_json::json!({"type":"tun","include_mac_address":"not-a-mac"}),
            serde_json::json!({"type":"tun","gso":true}),
            serde_json::json!({"type":"tun","domain_strategy":"as_is"}),
            serde_json::json!({"type":"tun","unknown":true}),
            serde_json::json!({"type":"tun","multi_queue":true,"stack":"gvisor"}),
            serde_json::json!({"type":"tun","udp_timeout":4294967296u64}),
        ] {
            assert!(
                !valid_singbox_inbound(&invalid, v14),
                "invalid TUN accepted: {invalid}"
            );
        }

        let cloudflared = serde_json::json!({
            "type":"cloudflared",
            "token":CLOUDFLARED_TOKEN,
            "ha_connections":4,
            "protocol":"quic",
            "post_quantum":true,
            "edge_ip_version":4,
            "datagram_version":"v3",
            "grace_period":"30s",
            "region":"us",
            "control_dialer":{"detour":"direct","connect_timeout":"5s"},
            "tunnel_dialer":{"bind_interface":"eth0"}
        });
        assert!(valid_singbox_inbound(&cloudflared, v14));
        assert!(valid_singbox_inbound(&cloudflared, v15));
        assert!(!valid_singbox_inbound(
            &serde_json::json!({"type":"cloudflared","token":"synthetic-token"}),
            v14
        ));
        assert!(!valid_singbox_inbound(
            &serde_json::json!({
                "type":"cloudflared",
                "token":CLOUDFLARED_TOKEN_WITH_ENDPOINT,
                "region":"us"
            }),
            v14
        ));
        let cloudflared_beta_detour = serde_json::json!({
            "type":"cloudflared",
            "token":CLOUDFLARED_TOKEN,
            "control_dialer":{"detour":{"tag":"direct"}}
        });
        assert!(!valid_singbox_inbound(&cloudflared_beta_detour, v14));
        assert!(valid_singbox_inbound(&cloudflared_beta_detour, v15));
        for invalid in [
            serde_json::json!({"type":"cloudflared","token":CLOUDFLARED_TOKEN,"protocol":"wireguard"}),
            serde_json::json!({"type":"cloudflared","token":CLOUDFLARED_TOKEN,"edge_ip_version":5}),
            serde_json::json!({"type":"cloudflared","token":CLOUDFLARED_TOKEN,"grace_period":"not-a-duration"}),
            serde_json::json!({"type":"cloudflared","token":CLOUDFLARED_TOKEN,"control_dialer":{"unexpected":true}}),
        ] {
            assert!(
                !valid_singbox_inbound(&invalid, v14),
                "invalid Cloudflared accepted: {invalid}"
            );
        }

        let tailcat = serde_json::json!({
            "type":"tailcat",
            "private_key":TAILCAT_PRIVATE_KEY,
            "pre_shared_key":"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
            "users":[{"name":"peer","public_key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="}],
            "derp_region":1,
            "derp_map_url":"https://derp.example.invalid/map"
        });
        assert!(!valid_singbox_inbound(&tailcat, v14));
        assert!(valid_singbox_inbound(&tailcat, v15));
        assert!(valid_singbox_inbound(
            &serde_json::json!({
                "type":"tailcat",
                "private_key":TAILCAT_PRIVATE_KEY,
                "derp_servers":"derp.example.invalid"
            }),
            v15
        ));
        assert!(valid_singbox_inbound(
            &serde_json::json!({
                "type":"tailcat",
                "private_key":TAILCAT_PRIVATE_KEY,
                "detour":{"tag":"direct"},
                "derp_servers":[
                    "derp-one.example.invalid",
                    {
                        "server":"derp-two.example.invalid",
                        "stun_port":3478,
                        "tls":{"enabled":true,"server_name":"derp-two.example.invalid"}
                    }
                ]
            }),
            v15
        ));
        for invalid in [
            serde_json::json!({"type":"tailcat","private_key":"key","derp_region":1}),
            serde_json::json!({"type":"tailcat","private_key":TAILCAT_PRIVATE_KEY}),
            serde_json::json!({"type":"tailcat","private_key":TAILCAT_PRIVATE_KEY,"derp_region":0}),
            serde_json::json!({"type":"tailcat","private_key":TAILCAT_PRIVATE_KEY,"derp_region":1,"derp_servers":[{"server":"derp.example.invalid"}]}),
            serde_json::json!({"type":"tailcat","private_key":TAILCAT_PRIVATE_KEY,"derp_map_url":"file:///tmp/derp","derp_region":1}),
            serde_json::json!({"type":"tailcat","private_key":TAILCAT_PRIVATE_KEY,"derp_region":1,"users":[{"public_key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="},{"public_key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="}]}),
        ] {
            assert!(
                !valid_singbox_inbound(&invalid, v15),
                "invalid Tailcat accepted: {invalid}"
            );
        }
    }

    #[test]
    fn singbox_special_inbound_profile_references_resolve_correct_managers() {
        let v14 = SingBoxVersion::V1_14_10;
        let v15 = SingBoxVersion::V1_15_0Beta4;
        let valid = serde_json::json!({
            "inbounds":[
                {"type":"tun","tag":"tun-in","netns":"fixture-ns","route_address_set":["geo-rules"]},
                {
                    "type":"cloudflared","tag":"cloud-in",
                    "control_dialer":{"detour":{"tag":"proxy-out"},"domain_resolver":"local-dns","netns":"fixture-ns"},
                    "tunnel_dialer":{"detour":"proxy-out"}
                },
                {
                    "type":"tailcat","tag":"tail-in",
                    "private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                    "detour":{"tag":"proxy-out"},
                    "domain_resolver":"local-dns",
                    "netns":"fixture-ns",
                    "http_client":"derp-http",
                    "derp_region":1
                }
            ],
            "outbounds":[
                {"type":"direct","tag":"proxy-out"}
            ],
            "dns":{"servers":[{"type":"local","tag":"local-dns"}]},
            "http_clients":[{"tag":"derp-http"}],
            "network_namespaces":[{"tag":"fixture-ns"}],
            "route":{"rule_set":[{"type":"inline","tag":"geo-rules","rules":[{"domain":"example.org"}]}]}
        });
        assert!(valid_singbox_dns_profile_references(&valid, v15));

        let duplicate_network_namespaces = serde_json::json!({
            "network_namespaces":[{"tag":"same"},{"tag":"same"}]
        });
        assert!(!valid_singbox_dns_profile_references(
            &duplicate_network_namespaces,
            v15
        ));

        let missing_network_namespace = serde_json::json!({
            "inbounds":[{"type":"tun","netns":"missing"}]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_network_namespace,
            v15
        ));

        let missing_tun_rule_set = serde_json::json!({
            "inbounds":[{"type":"tun","route_exclude_address_set":"missing"}]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_tun_rule_set,
            v14
        ));

        let missing_cloudflared_detour = serde_json::json!({
            "inbounds":[{"type":"cloudflared","control_dialer":{"detour":"missing"}}]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_cloudflared_detour,
            v14
        ));

        let missing_cloudflared_dns = serde_json::json!({
            "inbounds":[{"type":"cloudflared","tunnel_dialer":{"domain_resolver":"missing"}}]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_cloudflared_dns,
            v14
        ));

        let missing_tailcat_detour = serde_json::json!({
            "inbounds":[{
                "type":"tailcat",
                "private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "detour":"missing",
                "derp_region":1
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_tailcat_detour,
            v15
        ));

        let missing_tailcat_http_client = serde_json::json!({
            "inbounds":[{
                "type":"tailcat",
                "private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "http_client":"missing",
                "derp_region":1
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_tailcat_http_client,
            v15
        ));
    }

    #[test]
    fn singbox_empty_regex_lists_match_native_non_null_slice_semantics() {
        let v14 = SingBoxVersion::V1_14_10;
        let v15 = SingBoxVersion::V1_15_0Beta4;
        for version in [v14, v15] {
            let route = serde_json::json!({
                "rules": [{
                    "domain_regex": [],
                    "process_path_regex": [],
                    "package_name_regex": [],
                    "action": "reject"
                }]
            });
            assert!(valid_singbox_route_options(&route, version));

            let headless = serde_json::json!({
                "domain_regex": [],
                "process_path_regex": [],
                "package_name_regex": []
            });
            assert!(valid_singbox_headless_rule(&headless, version, 0));

            let dns = serde_json::json!({
                "domain_regex": [],
                "process_path_regex": [],
                "package_name_regex": [],
                "server": "local-dns"
            });
            assert!(valid_singbox_dns_rule(&dns, version, 0));
        }
    }

    #[test]
    fn singbox_domain_matchers_reject_empty_values_across_rule_families() {
        let v14 = SingBoxVersion::V1_14_10;
        for (empty, dns_rule) in [
            (
                serde_json::json!({"domain":[""]}),
                serde_json::json!({"domain":[""],"server":"local-dns"}),
            ),
            (
                serde_json::json!({"domain_suffix":[""]}),
                serde_json::json!({"domain_suffix":[""],"server":"local-dns"}),
            ),
        ] {
            assert!(!valid_singbox_route_match_fields(&empty, v14));
            assert!(!valid_singbox_headless_rule(&empty, v14, 0));
            assert!(!valid_singbox_dns_rule(&dns_rule, v14, 0));
        }
    }

    #[test]
    fn singbox_core_proxy_outbound_schemas_are_strict() {
        let v14 = SingBoxVersion::V1_14_10;
        let v15 = SingBoxVersion::V1_15_0Beta4;

        let vless = serde_json::json!({
            "type":"vless","tag":"vless","server":"edge.fixture.invalid","server_port":443,
            "uuid":"synthetic-vless","flow":"xtls-rprx-vision","network":["tcp","udp"],
            "tls":{"enabled":true,"server_name":"edge.fixture.invalid"},
            "packet_encoding":"xudp"
        });
        assert!(valid_singbox_core_proxy_outbound(&vless, v14));
        assert!(valid_singbox_core_proxy_outbound(&vless, v15));

        let empty_uuid_vless = serde_json::json!({
            "type":"vless","server":"edge.fixture.invalid","server_port":443,"uuid":""
        });
        let empty_uuid_vmess = serde_json::json!({
            "type":"vmess","server":"edge.fixture.invalid","server_port":443,"uuid":""
        });
        assert!(valid_singbox_core_proxy_outbound(&empty_uuid_vless, v14));
        assert!(valid_singbox_core_proxy_outbound(&empty_uuid_vmess, v14));

        let vmess = serde_json::json!({
            "type":"vmess","tag":"vmess","server":"edge.fixture.invalid","server_port":443,
            "uuid":"synthetic-vmess","security":"auto","alter_id":0,
            "global_padding":true,"authenticated_length":true,"network":"tcp",
            "tls":{"enabled":true},
            "packet_encoding":"packetaddr",
            "multiplex":{
                "enabled":true,"protocol":"h2mux","max_connections":4,
                "min_streams":8,"max_streams":32,"padding":true,
                "brutal":{"enabled":true,"up_mbps":10,"down_mbps":10}
            },
            "transport":{"type":"ws","path":"/vmess","max_early_data":2048,
                         "early_data_header_name":"Sec-WebSocket-Protocol"}
        });
        assert!(valid_singbox_core_proxy_outbound(&vmess, v14));
        assert!(valid_singbox_core_proxy_outbound(&vmess, v15));

        let trojan = serde_json::json!({
            "type":"trojan","tag":"trojan","server":"edge.fixture.invalid","server_port":443,
            "password":"","network":["tcp","udp"],"tls":{"enabled":true},
            "transport":{"type":"grpc","service_name":"fixture"},
            "multiplex":{"enabled":true,"protocol":"smux"}
        });
        assert!(valid_singbox_core_proxy_outbound(&trojan, v14));
        assert!(valid_singbox_core_proxy_outbound(&trojan, v15));

        let shadowsocks = serde_json::json!({
            "type":"shadowsocks","tag":"ss","server":"edge.fixture.invalid","server_port":8388,
            "method":"aes-256-gcm","password":"fixture-password",
            "plugin":"obfs-local","plugin_opts":"obfs=http",
            "network":"udp","udp_over_tcp":{"enabled":true,"version":2},
            "multiplex":{"enabled":true}
        });
        assert!(valid_singbox_core_proxy_outbound(&shadowsocks, v14));
        assert!(valid_singbox_core_proxy_outbound(&shadowsocks, v15));

        let shadowsocks_uot_disables_multiplex = serde_json::json!({
            "type":"shadowsocks","server":"edge.fixture.invalid","server_port":8388,
            "method":"aes-256-gcm","password":"fixture-password",
            "udp_over_tcp":true,
            "multiplex":{"enabled":true,"brutal":{"enabled":true,"up_mbps":0,"down_mbps":0}}
        });
        assert!(valid_singbox_core_proxy_outbound(
            &shadowsocks_uot_disables_multiplex,
            v14
        ));

        let shadowsocks_2022 = serde_json::json!({
            "type":"shadowsocks","server":"edge.fixture.invalid","server_port":8388,
            "method":"2022-blake3-aes-128-gcm","password":"AQEBAQEBAQEBAQEBAQEBAQ=="
        });
        assert!(valid_singbox_core_proxy_outbound(&shadowsocks_2022, v14));

        let shadowsocks_2022_multiple_keys = serde_json::json!({
            "type":"shadowsocks","server":"edge.fixture.invalid","server_port":8388,
            "method":"2022-blake3-aes-128-gcm",
            "password":"AQEBAQEBAQEBAQEBAQEBAQ==:AgICAgICAgICAgICAgICAg=="
        });
        assert!(valid_singbox_core_proxy_outbound(
            &shadowsocks_2022_multiple_keys,
            v14
        ));

        let disabled_mux_ignores_brutal_runtime_speeds = serde_json::json!({
            "type":"vmess","server":"edge.fixture.invalid","server_port":443,
            "uuid":"vmess","multiplex":{
                "enabled":false,
                "brutal":{"enabled":true,"up_mbps":0,"down_mbps":0}
            }
        });
        assert!(valid_singbox_core_proxy_outbound(
            &disabled_mux_ignores_brutal_runtime_speeds,
            v14
        ));

        let shadowsocks_none = serde_json::json!({
            "type":"shadowsocks","server":"edge.fixture.invalid","server_port":8388,
            "method":"none"
        });
        assert!(valid_singbox_core_proxy_outbound(&shadowsocks_none, v14));
    }

    #[test]
    fn singbox_core_proxy_outbound_invalid_fields_and_constructor_constraints_are_rejected() {
        let v14 = SingBoxVersion::V1_14_10;
        let v15 = SingBoxVersion::V1_15_0Beta4;

        for value in [
            serde_json::json!({
                "type":"vless","server":"edge.fixture.invalid","server_port":443,
                "uuid":"vless","unknown":true
            }),
            serde_json::json!({
                "type":"vless","server":"edge.fixture.invalid","server_port":443,
                "uuid":"vless","flow":"unknown"
            }),
            serde_json::json!({
                "type":"vless","server":"edge.fixture.invalid","server_port":443,
                "uuid":"vless","flow":"xtls-rprx-vision"
            }),
            serde_json::json!({
                "type":"vless","server":"edge.fixture.invalid","server_port":443,
                "uuid":"vless","flow":"xtls-rprx-vision","tls":{"enabled":true},
                "transport":{"type":"ws"}
            }),
            serde_json::json!({
                "type":"vless","server":"edge.fixture.invalid","server_port":443,
                "uuid":"vless","packet_encoding":"unknown"
            }),
            serde_json::json!({
                "type":"vless","server":"edge.fixture.invalid","server_port":443,
                "uuid":"vless","transport":{"type":"quic"}
            }),
            serde_json::json!({
                "type":"vmess","server":"edge.fixture.invalid","server_port":443,
                "uuid":"vmess","security":"unknown"
            }),
            serde_json::json!({
                "type":"vmess","server":"edge.fixture.invalid","server_port":443,
                "uuid":"vmess","alter_id":"1"
            }),
            serde_json::json!({
                "type":"vmess","server":"edge.fixture.invalid","server_port":443,
                "uuid":"vmess","authenticated_length":"true"
            }),
            serde_json::json!({
                "type":"vmess","server":"edge.fixture.invalid","server_port":443,
                "uuid":"vmess","packet_encoding":"unknown"
            }),
            serde_json::json!({
                "type":"trojan","server":"edge.fixture.invalid","server_port":443,
                "password":1
            }),
            serde_json::json!({
                "type":"trojan","server":"edge.fixture.invalid","server_port":0,
                "password":"secret"
            }),
            serde_json::json!({
                "type":"shadowsocks","server":"edge.fixture.invalid","server_port":8388,
                "method":"unknown","password":"secret"
            }),
            serde_json::json!({
                "type":"shadowsocks","server":"edge.fixture.invalid","server_port":8388,
                "method":"aes-256-gcm"
            }),
            serde_json::json!({
                "type":"shadowsocks","server":"edge.fixture.invalid","server_port":8388,
                "method":"2022-blake3-aes-128-gcm","password":"short"
            }),
            serde_json::json!({
                "type":"shadowsocks","server":"edge.fixture.invalid","server_port":8388,
                "method":"aes-256-gcm","password":"secret",
                "udp_over_tcp":{"enabled":true,"version":3}
            }),
            serde_json::json!({
                "type":"shadowsocks","server":"edge.fixture.invalid","server_port":8388,
                "method":"aes-256-gcm","password":"secret",
                "multiplex":{"enabled":true,"unknown":true}
            }),
            serde_json::json!({
                "type":"vmess","server":"edge.fixture.invalid","server_port":443,
                "uuid":"vmess","multiplex":{"enabled":true,
                    "brutal":{"enabled":true,"up_mbps":0,"down_mbps":10}}
            }),
        ] {
            assert!(
                !valid_singbox_core_proxy_outbound(&value, v14),
                "invalid outbound accepted: {value}"
            );
        }

        let chacha_2022_multiple_keys = serde_json::json!({
            "type":"shadowsocks","server":"edge.fixture.invalid","server_port":8388,
            "method":"2022-blake3-chacha20-poly1305",
            "password":"AQEBAQEBAQEBAQEBAQEBAQ==:AgICAgICAgICAgICAgICAg=="
        });
        assert!(!valid_singbox_core_proxy_outbound(
            &chacha_2022_multiple_keys,
            v14
        ));

        let quic_without_tls = serde_json::json!({
            "type":"vmess","server":"edge.fixture.invalid","server_port":443,
            "uuid":"vmess","transport":{"type":"quic"}
        });
        assert!(!valid_singbox_core_proxy_outbound(&quic_without_tls, v14));

        let beta_certificate_pin = serde_json::json!({
            "type":"vless","server":"edge.fixture.invalid","server_port":443,
            "uuid":"vless","tls":{
                "enabled":true,
                "certificate_sha256":["AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="]
            }
        });
        assert!(!valid_singbox_core_proxy_outbound(
            &beta_certificate_pin,
            v14
        ));
        assert!(valid_singbox_core_proxy_outbound(
            &beta_certificate_pin,
            v15
        ));
    }

    #[test]
    fn singbox_secondary_proxy_outbound_schemas_are_strict() {
        let v14 = SingBoxVersion::V1_14_10;
        let v15 = SingBoxVersion::V1_15_0Beta4;

        let snell_v4 = serde_json::json!({
            "type":"snell","server":"snell.fixture.invalid","server_port":443,
            "version":4,"psk":"synthetic-psk","obfs_mode":"http","obfs_host":"front.fixture.invalid"
        });
        let snell_v6 = serde_json::json!({
            "type":"snell","server":"snell.fixture.invalid","server_port":443,
            "version":6,"psk":"synthetic-psk","mode":"unsafe-raw"
        });
        assert!(valid_singbox_extended_proxy_outbound(&snell_v4, v14));
        assert!(valid_singbox_extended_proxy_outbound(&snell_v6, v15));
        assert!(parse_singbox_with_version(&snell_v4, v14).is_some());
        assert!(parse_singbox_with_version(&snell_v6, v15).is_some());
        for invalid in [
            serde_json::json!({"type":"snell","server":"snell.fixture.invalid","server_port":443,"psk":"secret"}),
            serde_json::json!({"type":"snell","server":"snell.fixture.invalid","server_port":443,"version":5,"psk":"secret"}),
            serde_json::json!({"type":"snell","server":"snell.fixture.invalid","server_port":443,"version":4,"psk":""}),
            serde_json::json!({"type":"snell","server":"snell.fixture.invalid","server_port":443,"version":4,"psk":"secret","obfs_mode":"unknown"}),
            serde_json::json!({"type":"snell","server":"snell.fixture.invalid","server_port":443,"version":4,"psk":"secret","mode":"default"}),
            serde_json::json!({"type":"snell","server":"snell.fixture.invalid","server_port":443,"version":6,"psk":"secret","obfs_mode":"http"}),
            serde_json::json!({"type":"snell","server":"snell.fixture.invalid","server_port":443,"version":6,"psk":"secret","mode":"unknown"}),
        ] {
            assert!(
                !valid_singbox_extended_proxy_outbound(&invalid, v14),
                "invalid Snell accepted: {invalid}"
            );
        }

        let ssh = serde_json::json!({
            "type":"ssh","server":"ssh.fixture.invalid","user":"fixture-user",
            "private_key":["-----BEGIN OPENSSH PRIVATE KEY-----","synthetic-redacted-key"],
            "host_key":["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGZpeHR1cmU="],
            "host_key_algorithms":["ssh-ed25519"],"cipher":"aes128-ctr","mac":["hmac-sha2-256"],
            "kex_algorithm":"curve25519-sha256"
        });
        assert!(valid_singbox_extended_proxy_outbound(&ssh, v14));
        assert!(parse_singbox_with_version(&ssh, v14).is_some());
        for invalid in [
            serde_json::json!({"type":"ssh","server":7}),
            serde_json::json!({"type":"ssh","server":"ssh.fixture.invalid","server_port":65536}),
            serde_json::json!({"type":"ssh","server":"ssh.fixture.invalid","private_key":7}),
            serde_json::json!({"type":"ssh","server":"ssh.fixture.invalid","host_key_algorithms":[1]}),
            serde_json::json!({"type":"ssh","server":"ssh.fixture.invalid","private_key":"synthetic-key","private_key_path":"/tmp/key"}),
            serde_json::json!({"type":"ssh","server":"ssh.fixture.invalid","private_key_passphrase":"orphan-passphrase"}),
            serde_json::json!({"type":"ssh","server":"ssh.fixture.invalid","unexpected":true}),
        ] {
            assert!(
                !valid_singbox_extended_proxy_outbound(&invalid, v14),
                "invalid SSH accepted: {invalid}"
            );
        }

        let socks = serde_json::json!({
            "type":"socks","server":"socks.fixture.invalid","server_port":1080,
            "version":"4a","username":"fixture-user","password":"fixture-password",
            "network":["tcp","udp"],"udp_over_tcp":{"enabled":true,"version":2}
        });
        assert!(valid_singbox_extended_proxy_outbound(&socks, v14));
        assert!(parse_singbox_with_version(&socks, v14).is_some());
        for invalid in [
            serde_json::json!({"type":"socks","server":"socks.fixture.invalid","server_port":1080,"version":"6"}),
            serde_json::json!({"type":"socks","server":"socks.fixture.invalid","server_port":1080,"username":false}),
            serde_json::json!({"type":"socks","server":"socks.fixture.invalid","server_port":1080,"network":["icmp"]}),
            serde_json::json!({"type":"socks","server":"socks.fixture.invalid","server_port":1080,"udp_over_tcp":{"enabled":true,"version":3}}),
            serde_json::json!({"type":"socks","server":"socks.fixture.invalid","server_port":1080,"unexpected":true}),
        ] {
            assert!(
                !valid_singbox_extended_proxy_outbound(&invalid, v14),
                "invalid SOCKS accepted: {invalid}"
            );
        }

        let http1 = serde_json::json!({
            "type":"http","server":"http.fixture.invalid","server_port":8080,
            "username":"fixture-user","password":"fixture-password",
            "path":"/proxy","headers":{"Host":"front.fixture.invalid","X-Trace":["one","two"]}
        });
        assert!(valid_singbox_extended_proxy_outbound(&http1, v14));
        assert!(parse_singbox_with_version(&http1, v14).is_some());
        let http2 = serde_json::json!({
            "type":"http","server":"http.fixture.invalid","server_port":443,
            "tls":{"enabled":true,"server_name":"http.fixture.invalid"},
            "version":2,"stream_receive_window":"4mb","connection_receive_window":1048576,
            "idle_timeout":"30s","keep_alive_period":"15s","max_concurrent_streams":100
        });
        assert!(valid_singbox_extended_proxy_outbound(&http2, v15));
        let http3 = serde_json::json!({
            "type":"http","server":"http.fixture.invalid","server_port":443,
            "tls":{"enabled":true,"server_name":"http.fixture.invalid"},
            "version":3,"initial_packet_size":1200,"disable_path_mtu_discovery":true
        });
        assert!(valid_singbox_extended_proxy_outbound(&http3, v15));
        for invalid in [
            serde_json::json!({"type":"http","server":"http.fixture.invalid","server_port":8080,"version":2,"disable_version_fallback":true}),
            serde_json::json!({"type":"http","server":"http.fixture.invalid","server_port":443,"version":4}),
            serde_json::json!({"type":"http","server":"http.fixture.invalid","server_port":443,"version":3}),
            serde_json::json!({"type":"http","server":"http.fixture.invalid","server_port":443,"version":2,"path":"/not-http2"}),
            serde_json::json!({"type":"http","server":"http.fixture.invalid","server_port":443,"version":1,"connection_rotation_interval":"1m"}),
            serde_json::json!({"type":"http","server":"http.fixture.invalid","server_port":443,"headers":{"Host":false}}),
            serde_json::json!({"type":"http","server":"http.fixture.invalid","server_port":443,"unexpected":true}),
        ] {
            assert!(
                !valid_singbox_extended_proxy_outbound(&invalid, v15),
                "invalid HTTP accepted: {invalid}"
            );
        }
        assert!(!valid_singbox_extended_proxy_outbound(&http2, v14));

        let shadowtls_v1 = serde_json::json!({
            "type":"shadowtls","server":"shadowtls.fixture.invalid","server_port":443,
            "tls":{"enabled":true,"server_name":"front.fixture.invalid"}
        });
        let shadowtls_v2 = serde_json::json!({
            "type":"shadowtls","server":"shadowtls.fixture.invalid","server_port":443,
            "version":2,"password":"synthetic-password",
            "tls":{"enabled":true,"ech":{"enabled":true}}
        });
        let shadowtls_v3 = serde_json::json!({
            "type":"shadowtls","server":"shadowtls.fixture.invalid","server_port":443,
            "version":3,"password":"synthetic-password","tls":{"enabled":true}
        });
        assert!(valid_singbox_extended_proxy_outbound(&shadowtls_v1, v14));
        assert!(valid_singbox_extended_proxy_outbound(&shadowtls_v2, v15));
        assert!(valid_singbox_extended_proxy_outbound(&shadowtls_v3, v14));
        for invalid in [
            serde_json::json!({"type":"shadowtls","server":"shadowtls.fixture.invalid","server_port":443}),
            serde_json::json!({"type":"shadowtls","server":"shadowtls.fixture.invalid","server_port":443,"version":4,"tls":{"enabled":true}}),
            serde_json::json!({"type":"shadowtls","server":"shadowtls.fixture.invalid","server_port":443,"version":3,"tls":{"enabled":true,"ech":{"enabled":true}}}),
            serde_json::json!({"type":"shadowtls","server":"shadowtls.fixture.invalid","server_port":443,"version":1,"tls":{"enabled":true,"min_version":"1.3"}}),
            serde_json::json!({"type":"shadowtls","server":"shadowtls.fixture.invalid","server_port":443,"version":2,"tls":{"enabled":false}}),
            serde_json::json!({"type":"shadowtls","server":"shadowtls.fixture.invalid","server_port":443,"version":2,"tls":{"enabled":true},"unexpected":true}),
        ] {
            assert!(
                !valid_singbox_extended_proxy_outbound(&invalid, v14),
                "invalid ShadowTLS accepted: {invalid}"
            );
        }

        let anytls = serde_json::json!({
            "type":"anytls","server":"anytls.fixture.invalid","server_port":443,
            "password":"synthetic-password","idle_session_check_interval":"30s",
            "idle_session_timeout":"1m","min_idle_session":2,"client_metadata":"fixture",
            "tls":{"enabled":true,"server_name":"anytls.fixture.invalid"}
        });
        assert!(valid_singbox_extended_proxy_outbound(&anytls, v14));
        assert!(parse_singbox_with_version(&anytls, v14).is_some());
        for invalid in [
            serde_json::json!({"type":"anytls","server":"anytls.fixture.invalid","server_port":443,"tls":{"enabled":true},"tcp_fast_open":true}),
            serde_json::json!({"type":"anytls","server":"anytls.fixture.invalid","server_port":443}),
            serde_json::json!({"type":"anytls","server":"anytls.fixture.invalid","server_port":443,"tls":{"enabled":true},"idle_session_timeout":false}),
            serde_json::json!({"type":"anytls","server":"anytls.fixture.invalid","server_port":443,"tls":{"enabled":true},"min_idle_session":"two"}),
            serde_json::json!({"type":"anytls","server":"anytls.fixture.invalid","server_port":443,"tls":{"enabled":true},"unexpected":true}),
        ] {
            assert!(
                !valid_singbox_extended_proxy_outbound(&invalid, v14),
                "invalid AnyTLS accepted: {invalid}"
            );
        }

        let naive = serde_json::json!({
            "type":"naive","server":"naive.fixture.invalid","server_port":443,
            "username":"fixture-user","password":"fixture-password","insecure_concurrency":2,
            "extra_headers":{"X-Trace":"fixture"},
            "stream_receive_window":"8mb","quic":true,"quic_congestion_control":"bbr",
            "quic_session_receive_window":"4mb",
            "tls":{"enabled":true,"server_name":"naive.fixture.invalid","ech":{"enabled":true}}
        });
        assert!(valid_singbox_extended_proxy_outbound(&naive, v14));
        assert!(parse_singbox_with_version(&naive, v14).is_some());
        let naive_beta = serde_json::json!({
            "type":"naive","server":"naive.fixture.invalid","server_port":443,
            "tls":{"enabled":true},"connection_receive_window":"8mb",
            "connection_rotation_interval":"30s"
        });
        assert!(valid_singbox_extended_proxy_outbound(&naive_beta, v15));
        assert!(!valid_singbox_extended_proxy_outbound(&naive_beta, v14));
        for invalid in [
            serde_json::json!({"type":"naive","server":"naive.fixture.invalid","server_port":443}),
            serde_json::json!({"type":"naive","server":"naive.fixture.invalid","server_port":443,"tls":{"enabled":true,"insecure":true}}),
            serde_json::json!({"type":"naive","server":"naive.fixture.invalid","server_port":443,"tls":{"enabled":true,"alpn":["h2"]}}),
            serde_json::json!({"type":"naive","server":"naive.fixture.invalid","server_port":443,"tls":{"enabled":true,"fragment":true}}),
            serde_json::json!({"type":"naive","server":"naive.fixture.invalid","server_port":443,"tls":{"enabled":true,"client_certificate":["synthetic"]}}),
            serde_json::json!({"type":"naive","server":"naive.fixture.invalid","server_port":443,"tls":{"enabled":true,"certificate":["synthetic-cert"],"certificate_path":"/tmp/cert"}}),
            serde_json::json!({"type":"naive","server":"naive.fixture.invalid","server_port":443,"tls":{"enabled":true,"ech":{"enabled":true,"config":["synthetic"],"config_path":"/tmp/ech"}}}),
            serde_json::json!({"type":"naive","server":"naive.fixture.invalid","server_port":443,"tls":{"enabled":true,"ech":{"enabled":true,"pq_signature_schemes_enabled":true}}}),
            serde_json::json!({"type":"naive","server":"naive.fixture.invalid","server_port":443,"extra_headers":{"X-Trace":["first","second"]},"tls":{"enabled":true}}),
            serde_json::json!({"type":"naive","server":"naive.fixture.invalid","server_port":443,"tls":{"enabled":true,"utls":{"enabled":true}}}),
            serde_json::json!({"type":"naive","server":"naive.fixture.invalid","server_port":443,"tls":{"enabled":true},"stream_receive_window":"-1mb"}),
            serde_json::json!({"type":"naive","server":"naive.fixture.invalid","server_port":443,"tls":{"enabled":true},"quic_congestion_control":"unknown"}),
            serde_json::json!({"type":"naive","server":"naive.fixture.invalid","server_port":443,"tls":{"enabled":true},"unexpected":true}),
        ] {
            assert!(
                !valid_singbox_extended_proxy_outbound(&invalid, v15),
                "invalid Naive accepted: {invalid}"
            );
        }

        let valid_profile = serde_json::json!({
            "outbounds":[
                {"type":"snell","tag":"snell","server":"snell.fixture.invalid","server_port":443,"version":4,"psk":"synthetic-psk"},
                {"type":"direct","tag":"direct"}
            ]
        });
        assert!(valid_singbox_dns_profile_references(&valid_profile, v14));
        let invalid_profile = serde_json::json!({
            "outbounds":[
                {"type":"socks","tag":"socks","server":"socks.fixture.invalid","server_port":1080,"version":"6"}
            ]
        });
        assert!(!valid_singbox_dns_profile_references(&invalid_profile, v14));
        let invalid_core_profile = serde_json::json!({
            "outbounds":[
                {"type":"vless","tag":"vless","server":"vless.fixture.invalid","server_port":443,"uuid":"id","unexpected":true}
            ]
        });
        assert!(!valid_singbox_dns_profile_references(
            &invalid_core_profile,
            v15
        ));
    }

    #[test]
    fn singbox_hysteria_hysteria2_and_tuic_outbound_schemas_are_strict() {
        let v14 = SingBoxVersion::V1_14_10;
        let v15 = SingBoxVersion::V1_15_0Beta4;

        let hysteria = serde_json::json!({
            "type":"hysteria","server":"hysteria.fixture.invalid","server_port":443,
            "up_mbps":1,"down_mbps":2,"auth":"c2VjcmV0",
            "tls":{"enabled":true,"server_name":"hysteria.fixture.invalid"}
        });
        assert!(valid_singbox_quic_proxy_outbound(&hysteria, v14));
        assert!(parse_singbox_with_version(&hysteria, v14).is_some());
        let hysteria_both_rate_forms = serde_json::json!({
            "type":"hysteria","server":"hysteria.fixture.invalid","server_port":443,
            "up":"100 Mbps","up_mbps":100,"down":"100 Mbps","down_mbps":100,
            "tls":{"enabled":true}
        });
        assert!(valid_singbox_quic_proxy_outbound(
            &hysteria_both_rate_forms,
            v14
        ));
        assert!(parse_singbox_with_version(&hysteria_both_rate_forms, v14).is_some());
        let hysteria_byte_rate_precedence = serde_json::json!({
            "type":"hysteria","server":"hysteria.fixture.invalid","server_port":443,
            "up":"2MBps","up_mbps":-1,"down":"1Mbps","down_mbps":-1,
            "tls":{"enabled":true}
        });
        assert!(valid_singbox_quic_proxy_outbound(
            &hysteria_byte_rate_precedence,
            v14
        ));
        let hysteria_both_auth_forms = serde_json::json!({
            "type":"hysteria","server":"hysteria.fixture.invalid","server_port":443,
            "up_mbps":1,"down_mbps":1,"auth":"c2VjcmV0","auth_str":"preferred-auth",
            "tls":{"enabled":true}
        });
        assert!(valid_singbox_quic_proxy_outbound(
            &hysteria_both_auth_forms,
            v14
        ));
        assert!(parse_singbox_with_version(&hysteria_both_auth_forms, v14).is_some());
        let hysteria_inactive_hopping = serde_json::json!({
            "type":"hysteria","server":"hysteria.fixture.invalid","server_port":443,
            "hop_interval":"5s","up_mbps":1,"down_mbps":1,"tls":{"enabled":true}
        });
        assert!(valid_singbox_quic_proxy_outbound(
            &hysteria_inactive_hopping,
            v14
        ));
        let hysteria_inactive_negative_hopping = serde_json::json!({
            "type":"hysteria","server":"hysteria.fixture.invalid","server_port":443,
            "hop_interval":"-5s","up_mbps":1,"down_mbps":1,"tls":{"enabled":true}
        });
        assert!(valid_singbox_quic_proxy_outbound(
            &hysteria_inactive_negative_hopping,
            v14
        ));
        let hysteria_legacy_quic_fields = serde_json::json!({
            "type":"hysteria","server":"hysteria.fixture.invalid","server_port":443,
            "up_mbps":1,"down_mbps":1,
            "recv_window_conn":1048576,"recv_window":2097152,
            "disable_mtu_discovery":true,
            "tls":{"enabled":true}
        });
        assert!(valid_singbox_quic_proxy_outbound(
            &hysteria_legacy_quic_fields,
            v14
        ));
        let hysteria_bytes = serde_json::json!({
            "type":"hysteria","server":"hysteria.fixture.invalid","server_port":443,
            "up":"2MBps","down":"1Mbps","auth_str":"fixture-auth",
            "tls":{"enabled":true}
        });
        assert!(valid_singbox_quic_proxy_outbound(&hysteria_bytes, v15));
        let hysteria_hopping = serde_json::json!({
            "type":"hysteria","server":"hysteria.fixture.invalid","server_port":0,
            "server_ports":["2000:3000","4000:4000"],"hop_interval":"5s",
            "up_mbps":1,"down_mbps":1,"tls":{"enabled":true}
        });
        assert!(valid_singbox_quic_proxy_outbound(&hysteria_hopping, v14));
        assert!(parse_singbox_with_version(&hysteria_hopping, v14).is_none());
        for invalid in [
            serde_json::json!({"type":"hysteria","server":"hysteria.fixture.invalid","server_port":443,"down_mbps":1,"tls":{"enabled":true}}),
            serde_json::json!({"type":"hysteria","server":"hysteria.fixture.invalid","server_port":443,"up_mbps":1,"tls":{"enabled":true}}),
            serde_json::json!({"type":"hysteria","server":"hysteria.fixture.invalid","server_port":443,"up_mbps":0,"down_mbps":1,"tls":{"enabled":true}}),
            serde_json::json!({"type":"hysteria","server":"hysteria.fixture.invalid","server_port":443,"up":"1Kbps","down_mbps":1,"tls":{"enabled":true}}),
            serde_json::json!({"type":"hysteria","server":"hysteria.fixture.invalid","server_port":443,"up_mbps":-1,"down_mbps":1,"tls":{"enabled":true}}),
            serde_json::json!({"type":"hysteria","server":"hysteria.fixture.invalid","server_port":443,"up_mbps":1,"down_mbps":1,"auth":"not-base64","tls":{"enabled":true}}),
            serde_json::json!({"type":"hysteria","server":"hysteria.fixture.invalid","server_port":443,"server_ports":["2000:3000"],"hop_interval":"5s","up_mbps":1,"down_mbps":1,"tls":{"enabled":true}}),
            serde_json::json!({"type":"hysteria","server":"hysteria.fixture.invalid","server_port":443,"server_ports":["2000:3000"],"hop_interval":"4s","up_mbps":1,"down_mbps":1,"tls":{"enabled":true}}),
            serde_json::json!({"type":"hysteria","server":"hysteria.fixture.invalid","server_port":0,"server_ports":["bad-range"],"up_mbps":1,"down_mbps":1,"tls":{"enabled":true}}),
            serde_json::json!({"type":"hysteria","server":"hysteria.fixture.invalid","server_port":443,"up_mbps":1,"down_mbps":1,"recv_window":"invalid","tls":{"enabled":true}}),
            serde_json::json!({"type":"hysteria","server":"hysteria.fixture.invalid","server_port":443,"up_mbps":1,"down_mbps":1,"disable_mtu_discovery":"true","tls":{"enabled":true}}),
            serde_json::json!({"type":"hysteria","server":"hysteria.fixture.invalid","server_port":443,"up_mbps":1,"down_mbps":1,"idle_timeout":"-1s","tls":{"enabled":true}}),
            serde_json::json!({"type":"hysteria","server":"hysteria.fixture.invalid","server_port":443,"up_mbps":1,"down_mbps":1,"initial_packet_size":65536,"tls":{"enabled":true}}),
            serde_json::json!({"type":"hysteria","server":"hysteria.fixture.invalid","server_port":443,"up_mbps":1,"down_mbps":1,"tls":{"enabled":false}}),
            serde_json::json!({"type":"hysteria","server":"hysteria.fixture.invalid","server_port":443,"up_mbps":1,"down_mbps":1,"unexpected":true,"tls":{"enabled":true}}),
        ] {
            assert!(
                !valid_singbox_quic_proxy_outbound(&invalid, v14),
                "invalid Hysteria accepted: {invalid}"
            );
        }

        let hysteria2 = serde_json::json!({
            "type":"hysteria2","server":"hysteria2.fixture.invalid","server_port":443,
            "password":"fixture-password","up_mbps":10,"down_mbps":20,
            "obfs":{"type":"salamander","password":"obfs-secret"},
            "network":["tcp","udp"],"bbr_profile":"conservative",
            "tls":{"enabled":true,"server_name":"hysteria2.fixture.invalid"}
        });
        assert!(valid_singbox_quic_proxy_outbound(&hysteria2, v14));
        assert!(parse_singbox_with_version(&hysteria2, v14).is_some());
        let hysteria2_inactive_hopping = serde_json::json!({
            "type":"hysteria2","server":"hysteria2.fixture.invalid","server_port":443,
            "hop_interval":"5s","hop_interval_max":"10s","tls":{"enabled":true}
        });
        assert!(valid_singbox_quic_proxy_outbound(
            &hysteria2_inactive_hopping,
            v14
        ));
        let hysteria2_inactive_negative_hopping = serde_json::json!({
            "type":"hysteria2","server":"hysteria2.fixture.invalid","server_port":443,
            "hop_interval":"-5s","hop_interval_max":"-10s","tls":{"enabled":true}
        });
        assert!(valid_singbox_quic_proxy_outbound(
            &hysteria2_inactive_negative_hopping,
            v14
        ));
        let hysteria2_gecko = serde_json::json!({
            "type":"hysteria2","server":"hysteria2.fixture.invalid","server_port":443,
            "obfs":{"type":"gecko","password":"gecko-secret","min_packet_size":512,"max_packet_size":1200},
            "tls":{"enabled":true}
        });
        assert!(valid_singbox_quic_proxy_outbound(&hysteria2_gecko, v15));
        let hysteria2_hopping = serde_json::json!({
            "type":"hysteria2","server":"hysteria2.fixture.invalid","server_port":0,
            "server_ports":"2000:3000","hop_interval":"5s","hop_interval_max":"10s",
            "tls":{"enabled":true}
        });
        assert!(valid_singbox_quic_proxy_outbound(&hysteria2_hopping, v14));
        assert!(parse_singbox_with_version(&hysteria2_hopping, v14).is_none());
        let hysteria2_realm = serde_json::json!({
            "type":"hysteria2",
            "realm":{
                "server_url":"https://realm.fixture.invalid/api",
                "realm_id":"fixture-realm",
                "token":"fixture-token",
                "stun_servers":["stun.fixture.invalid:3478","192.0.2.10:3478"],
                "ip_version":4,
                "port_mapping":{"enabled":true,"timeout":"10s","lifetime":"10m"},
                "http_client":"realm-http"
            },
            "tls":{"enabled":true,"server_name":"realm.fixture.invalid"}
        });
        assert!(valid_singbox_quic_proxy_outbound(&hysteria2_realm, v14));
        for stun_server in ["stun.fixture.invalid", "192.0.2.1", "2001:db8::1"] {
            let realm_without_stun_port = serde_json::json!({
                "type":"hysteria2",
                "realm":{
                    "server_url":"https://realm.fixture.invalid",
                    "realm_id":"fixture-realm",
                    "stun_servers":[stun_server]
                },
                "tls":{"enabled":true}
            });
            assert!(valid_singbox_quic_proxy_outbound(
                &realm_without_stun_port,
                v14
            ));
        }
        for (ip_version, stun_server) in [(4, "2001:db8::1"), (6, "192.0.2.1")] {
            let incompatible_stun_family = serde_json::json!({
                "type":"hysteria2",
                "realm":{
                    "server_url":"https://realm.fixture.invalid",
                    "realm_id":"fixture-realm",
                    "stun_servers":[stun_server],
                    "ip_version":ip_version
                },
                "tls":{"enabled":true}
            });
            assert!(!valid_singbox_quic_proxy_outbound(
                &incompatible_stun_family,
                v14
            ));
        }
        for stun_server in [
            "stun.fixture.invalid:invalid",
            "[2001:db8::1]:invalid",
            "[2001:db8::1]",
        ] {
            let invalid_stun_server = serde_json::json!({
                "type":"hysteria2",
                "realm":{
                    "server_url":"https://realm.fixture.invalid",
                    "realm_id":"fixture-realm",
                    "stun_servers":[stun_server]
                },
                "tls":{"enabled":true}
            });
            assert!(!valid_singbox_quic_proxy_outbound(
                &invalid_stun_server,
                v14
            ));
        }
        // Realm has no concrete server/port and cannot be flattened into a
        // standalone ProxyNode; the profile parser retains it as profile data.
        assert!(parse_singbox_with_version(&hysteria2_realm, v14).is_none());
        let realm_http_client_profile = serde_json::json!({
            "http_clients":[{"tag":"realm-http"}],
            "outbounds":[{
                "type":"hysteria2",
                "realm":{
                    "server_url":"https://realm.fixture.invalid/api",
                    "realm_id":"fixture-realm",
                    "stun_servers":["stun.fixture.invalid:3478"],
                    "http_client":"realm-http"
                },
                "tls":{"enabled":true}
            }]
        });
        assert!(valid_singbox_dns_profile_references(
            &realm_http_client_profile,
            v14
        ));
        let missing_realm_http_client_profile = serde_json::json!({
            "outbounds":[{
                "type":"hysteria2",
                "realm":{
                    "server_url":"https://realm.fixture.invalid/api",
                    "realm_id":"fixture-realm",
                    "stun_servers":["stun.fixture.invalid:3478"],
                    "http_client":"missing-http"
                },
                "tls":{"enabled":true}
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_realm_http_client_profile,
            v14
        ));
        for invalid in [
            serde_json::json!({"type":"hysteria2","server":"hysteria2.fixture.invalid","server_port":443}),
            serde_json::json!({"type":"hysteria2","server":"hysteria2.fixture.invalid","server_port":443,"tls":{"enabled":true},"obfs":{"type":"unknown","password":"secret"}}),
            serde_json::json!({"type":"hysteria2","server":"hysteria2.fixture.invalid","server_port":443,"tls":{"enabled":true},"obfs":{"type":"salamander","password":""}}),
            serde_json::json!({"type":"hysteria2","server":"hysteria2.fixture.invalid","server_port":443,"tls":{"enabled":true},"obfs":{"type":"gecko","password":"secret","min_packet_size":1201,"max_packet_size":1200}}),
            serde_json::json!({"type":"hysteria2","server":"hysteria2.fixture.invalid","server_port":443,"tls":{"enabled":true},"obfs":{"type":"gecko","password":"secret","max_packet_size":2049}}),
            serde_json::json!({"type":"hysteria2","server":"hysteria2.fixture.invalid","server_port":443,"tls":{"enabled":true},"obfs":{"type":"gecko","password":"secret","min_packet_size":-1}}),
            serde_json::json!({"type":"hysteria2","server":"hysteria2.fixture.invalid","server_port":443,"server_ports":["bad"],"tls":{"enabled":true}}),
            serde_json::json!({"type":"hysteria2","server":"hysteria2.fixture.invalid","server_port":443,"server_ports":["2000:3000"],"hop_interval":"10s","tls":{"enabled":true}}),
            serde_json::json!({"type":"hysteria2","server":"hysteria2.fixture.invalid","server_port":443,"server_ports":["2000:3000"],"hop_interval":"4s","tls":{"enabled":true}}),
            serde_json::json!({"type":"hysteria2","server":"hysteria2.fixture.invalid","server_port":443,"server_ports":["2000:3000"],"hop_interval":"10s","hop_interval_max":"5s","tls":{"enabled":true}}),
            serde_json::json!({"type":"hysteria2","server":"hysteria2.fixture.invalid","server_port":443,"up_mbps":-1,"tls":{"enabled":true}}),
            serde_json::json!({"type":"hysteria2","server":"hysteria2.fixture.invalid","server_port":443,"tls":{"enabled":true},"idle_timeout":"-1s"}),
            serde_json::json!({"type":"hysteria2","server":"hysteria2.fixture.invalid","server_port":443,"tls":{"enabled":true},"max_concurrent_streams":-1}),
            serde_json::json!({"type":"hysteria2","server":"hysteria2.fixture.invalid","server_port":443,"tls":{"enabled":true},"initial_packet_size":65536}),
            serde_json::json!({"type":"hysteria2","server":"hysteria2.fixture.invalid","server_port":443,"tls":{"enabled":true},"bbr_profile":"unknown"}),
            serde_json::json!({"type":"hysteria2","server":"hysteria2.fixture.invalid","server_port":443,"realm":{"server_url":"https://realm.fixture.invalid","realm_id":"realm","stun_servers":["stun.fixture.invalid:3478"]},"tls":{"enabled":true}}),
            serde_json::json!({"type":"hysteria2","server_ports":["2000:3000"],"realm":{"server_url":"https://realm.fixture.invalid","realm_id":"realm","stun_servers":["stun.fixture.invalid:3478"]},"tls":{"enabled":true}}),
            serde_json::json!({"type":"hysteria2","realm":{"server_url":"https://realm.fixture.invalid","realm_id":"realm","stun_servers":["stun.fixture.invalid:not-a-port"]},"tls":{"enabled":true}}),
            serde_json::json!({"type":"hysteria2","realm":{"server_url":"https://realm.fixture.invalid","realm_id":"realm","stun_servers":["stun.fixture.invalid:3478"],"ip_version":7},"tls":{"enabled":true}}),
            serde_json::json!({"type":"hysteria2","realm":{"server_url":"https://realm.fixture.invalid","realm_id":"realm","stun_servers":["stun.fixture.invalid:3478"],"ip_version":6,"port_mapping":{"enabled":true}},"tls":{"enabled":true}}),
            serde_json::json!({"type":"hysteria2","realm":{"server_url":"https://realm.fixture.invalid","realm_id":"realm","stun_servers":["stun.fixture.invalid:3478"],"port_mapping":{"enabled":false,"timeout":"not-a-duration"}},"tls":{"enabled":true}}),
            serde_json::json!({"type":"hysteria2","realm":{"server_url":"https://realm.fixture.invalid","realm_id":"realm","stun_servers":["stun.fixture.invalid:3478"],"stun_domain_resolver":"local-dns"},"tls":{"enabled":true}}),
            serde_json::json!({"type":"hysteria2","realm":{"server_url":"https://realm.fixture.invalid","realm_id":"realm","stun_servers":["stun.fixture.invalid:3478"]},"tls":{"enabled":false}}),
        ] {
            assert!(
                !valid_singbox_quic_proxy_outbound(&invalid, v15),
                "invalid Hysteria2 accepted: {invalid}"
            );
        }
        assert!(valid_singbox_quic_proxy_outbound(&hysteria2_realm, v15));
        let hysteria2_realm_ipv6_disabled_mapping = serde_json::json!({
            "type":"hysteria2",
            "realm":{
                "server_url":"https://realm.fixture.invalid",
                "realm_id":"fixture-realm",
                "stun_servers":["stun.fixture.invalid:3478"],
                "ip_version":6,
                "port_mapping":{"enabled":false,"timeout":"10s","lifetime":"10m"}
            },
            "tls":{"enabled":true}
        });
        assert!(valid_singbox_quic_proxy_outbound(
            &hysteria2_realm_ipv6_disabled_mapping,
            v14
        ));
        let hysteria2_realm_default_mapping_timers = serde_json::json!({
            "type":"hysteria2",
            "realm":{
                "server_url":"https://realm.fixture.invalid",
                "realm_id":"fixture-realm",
                "stun_servers":["stun.fixture.invalid:3478"],
                "port_mapping":{"enabled":true,"timeout":"-1s","lifetime":"0s"}
            },
            "tls":{"enabled":true}
        });
        assert!(valid_singbox_quic_proxy_outbound(
            &hysteria2_realm_default_mapping_timers,
            v14
        ));

        let tuic = serde_json::json!({
            "type":"tuic","server":"tuic.fixture.invalid","server_port":443,
            "uuid":"12345678-1234-4234-8234-123456789abc","password":"fixture-password",
            "congestion_control":"new_reno","udp_relay_mode":"quic",
            "heartbeat":"10s","zero_rtt_handshake":true,
            "tls":{"enabled":true,"server_name":"tuic.fixture.invalid"}
        });
        assert!(valid_singbox_quic_proxy_outbound(&tuic, v14));
        assert!(parse_singbox_with_version(&tuic, v14).is_some());
        let tuic_stream = serde_json::json!({
            "type":"tuic","server":"tuic.fixture.invalid","server_port":443,
            "uuid":"{12345678-1234-4234-8234-123456789abc}",
            "udp_over_stream":true,"tls":{"enabled":true}
        });
        assert!(valid_singbox_quic_proxy_outbound(&tuic_stream, v15));
        for invalid in [
            serde_json::json!({"type":"tuic","server":"tuic.fixture.invalid","server_port":443,"tls":{"enabled":true}}),
            serde_json::json!({"type":"tuic","server":"tuic.fixture.invalid","server_port":443,"uuid":"not-a-uuid","tls":{"enabled":true}}),
            serde_json::json!({"type":"tuic","server":"tuic.fixture.invalid","server_port":443,"uuid":"12345678-1234-4234-8234-123456789abc","congestion_control":"invalid","tls":{"enabled":true}}),
            serde_json::json!({"type":"tuic","server":"tuic.fixture.invalid","server_port":443,"uuid":"12345678-1234-4234-8234-123456789abc","udp_relay_mode":"invalid","tls":{"enabled":true}}),
            serde_json::json!({"type":"tuic","server":"tuic.fixture.invalid","server_port":443,"uuid":"12345678-1234-4234-8234-123456789abc","udp_over_stream":true,"udp_relay_mode":"native","tls":{"enabled":true}}),
            serde_json::json!({"type":"tuic","server":"tuic.fixture.invalid","server_port":443,"uuid":"12345678-1234-4234-8234-123456789abc","heartbeat":"-1s","tls":{"enabled":true}}),
            serde_json::json!({"type":"tuic","server":"tuic.fixture.invalid","server_port":443,"uuid":"12345678-1234-4234-8234-123456789abc","heartbeat":"1d","tls":{"enabled":true}}),
            serde_json::json!({"type":"tuic","server":"tuic.fixture.invalid","server_port":443,"uuid":"12345678-1234-4234-8234-123456789abc","idle_timeout":"-1s","tls":{"enabled":true}}),
            serde_json::json!({"type":"tuic","server":"tuic.fixture.invalid","server_port":443,"uuid":"12345678-1234-4234-8234-123456789abc","initial_packet_size":65536,"tls":{"enabled":true}}),
            serde_json::json!({"type":"tuic","server":"tuic.fixture.invalid","server_port":443,"uuid":"12345678-1234-4234-8234-123456789abc","tls":{"enabled":false}}),
            serde_json::json!({"type":"tuic","server":"tuic.fixture.invalid","server_port":443,"uuid":"12345678-1234-4234-8234-123456789abc","unexpected":true,"tls":{"enabled":true}}),
        ] {
            assert!(
                !valid_singbox_quic_proxy_outbound(&invalid, v14),
                "invalid TUIC accepted: {invalid}"
            );
        }

        let valid_profile = serde_json::json!({
            "outbounds":[
                {"type":"tuic","tag":"tuic","server":"tuic.fixture.invalid","server_port":443,"uuid":"12345678-1234-4234-8234-123456789abc","tls":{"enabled":true}},
                {"type":"direct","tag":"direct"}
            ]
        });
        assert!(valid_singbox_dns_profile_references(&valid_profile, v14));
        let invalid_profile = serde_json::json!({
            "outbounds":[
                {"type":"hysteria","tag":"hysteria","server":"hysteria.fixture.invalid","server_port":443,"up_mbps":1,"tls":{"enabled":true}}
            ]
        });
        assert!(!valid_singbox_dns_profile_references(&invalid_profile, v15));
    }

    #[test]
    fn singbox_outbound_groups_and_common_dialer_references_are_validated() {
        let v14 = SingBoxVersion::V1_14_10;
        let v15 = SingBoxVersion::V1_15_0Beta4;

        let selector = serde_json::json!({
            "outbounds":[
                {"type":"selector","tag":"select","outbounds":["proxy","direct"],"default":"proxy"},
                {"type":"vless","tag":"proxy","server":"proxy.fixture.invalid","server_port":443,"uuid":"synthetic"},
                {"type":"direct","tag":"direct"}
            ]
        });
        assert!(valid_singbox_dns_profile_references(&selector, v14));

        let missing_group_member = serde_json::json!({
            "outbounds":[{"type":"selector","tag":"select","outbounds":["missing"]}]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_group_member,
            v14
        ));

        let self_referencing_group = serde_json::json!({
            "outbounds":[{"type":"selector","tag":"select","outbounds":["select"]}]
        });
        assert!(!valid_singbox_dns_profile_references(
            &self_referencing_group,
            v14
        ));

        let empty_default = serde_json::json!({
            "outbounds":[
                {"type":"selector","tag":"select","outbounds":["direct"],"default":""},
                {"type":"direct","tag":"direct"}
            ]
        });
        assert!(valid_singbox_dns_profile_references(&empty_default, v14));

        let duplicate_group_member = serde_json::json!({
            "outbounds":[
                {"type":"selector","tag":"select","outbounds":["direct","direct"]},
                {"type":"direct","tag":"direct"}
            ]
        });
        assert!(!valid_singbox_dns_profile_references(
            &duplicate_group_member,
            v14
        ));

        let default_not_in_group = serde_json::json!({
            "outbounds":[
                {"type":"selector","tag":"select","outbounds":["direct"],"default":"other"},
                {"type":"direct","tag":"direct"},
                {"type":"block","tag":"other"}
            ]
        });
        assert!(!valid_singbox_dns_profile_references(
            &default_not_in_group,
            v14
        ));

        let invalid_urltest = serde_json::json!({
            "outbounds":[
                {"type":"urltest","tag":"test","outbounds":["direct"],"interval":false},
                {"type":"direct","tag":"direct"}
            ]
        });
        assert!(!valid_singbox_dns_profile_references(&invalid_urltest, v14));

        for invalid_urltest in [
            serde_json::json!({
                "outbounds":[
                    {"type":"urltest","tag":"test","outbounds":["direct"],"interval":"-1s"},
                    {"type":"direct","tag":"direct"}
                ]
            }),
            serde_json::json!({
                "outbounds":[
                    {"type":"urltest","tag":"test","outbounds":["direct"],"interval":"1d"},
                    {"type":"direct","tag":"direct"}
                ]
            }),
            serde_json::json!({
                "outbounds":[
                    {"type":"urltest","tag":"test","outbounds":["direct"],"interval":"31m","idle_timeout":"30m"},
                    {"type":"direct","tag":"direct"}
                ]
            }),
        ] {
            assert!(!valid_singbox_dns_profile_references(&invalid_urltest, v14));
        }
        let default_urltest_durations = serde_json::json!({
            "outbounds":[
                {"type":"urltest","tag":"test","outbounds":["direct"],"interval":"0s","idle_timeout":"0s"},
                {"type":"direct","tag":"direct"}
            ]
        });
        assert!(valid_singbox_dns_profile_references(
            &default_urltest_durations,
            v14
        ));
        // connect_timeout uses sing-box badoption.Duration, which supports day units.
        let badoption_duration_day = serde_json::json!({
            "outbounds":[{"type":"direct","tag":"direct","connect_timeout":"1d"}]
        });
        assert!(valid_singbox_dns_profile_references(
            &badoption_duration_day,
            v14
        ));

        let missing_detour = serde_json::json!({
            "outbounds":[{
                "type":"vless","tag":"proxy","server":"proxy.fixture.invalid",
                "server_port":443,"uuid":"synthetic","detour":"missing"
            }]
        });
        assert!(!valid_singbox_dns_profile_references(&missing_detour, v14));

        let self_detour = serde_json::json!({
            "outbounds":[{
                "type":"vless","tag":"proxy","server":"proxy.fixture.invalid",
                "server_port":443,"uuid":"synthetic","detour":"proxy"
            }]
        });
        assert!(!valid_singbox_dns_profile_references(&self_detour, v14));

        let direct_detour = serde_json::json!({
            "outbounds":[
                {"type":"direct","tag":"direct","detour":"proxy"},
                {"type":"block","tag":"proxy"}
            ]
        });
        assert!(!valid_singbox_dns_profile_references(&direct_detour, v14));

        let missing_outbound_resolver = serde_json::json!({
            "outbounds":[{
                "type":"vless","tag":"proxy","server":"proxy.fixture.invalid",
                "server_port":443,"uuid":"synthetic","domain_resolver":"missing"
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_outbound_resolver,
            v14
        ));

        let valid_resolver_and_netns = serde_json::json!({
            "network_namespaces":[{"tag":"ns"}],
            "dns":{"servers":[{"type":"local","tag":"dns"}]},
            "outbounds":[{
                "type":"vless","tag":"proxy","server":"proxy.fixture.invalid",
                "server_port":443,"uuid":"synthetic","domain_resolver":"dns","netns":"ns"
            }]
        });
        assert!(valid_singbox_dns_profile_references(
            &valid_resolver_and_netns,
            v14
        ));

        let missing_netns = serde_json::json!({
            "outbounds":[{
                "type":"vless","tag":"proxy","server":"proxy.fixture.invalid",
                "server_port":443,"uuid":"synthetic","netns":"missing"
            }]
        });
        assert!(!valid_singbox_dns_profile_references(&missing_netns, v14));

        let beta_object_reference = serde_json::json!({
            "outbounds":[
                {"type":"selector","tag":"select","outbounds":[{"tag":"direct","network":"tcp"}]},
                {"type":"direct","tag":"direct"}
            ]
        });
        assert!(!valid_singbox_dns_profile_references(
            &beta_object_reference,
            v14
        ));
        assert!(!valid_singbox_dns_profile_references(
            &beta_object_reference,
            v15
        ));

        let empty_detour = serde_json::json!({
            "outbounds":[{
                "type":"vless","tag":"proxy","server":"proxy.fixture.invalid",
                "server_port":443,"uuid":"synthetic","detour":""
            }]
        });
        assert!(valid_singbox_dns_profile_references(&empty_detour, v14));

        let beta_proxy = serde_json::json!({
            "type":"vless","tag":"proxy","server":"proxy.fixture.invalid",
            "server_port":443,"uuid":"synthetic",
            "detour":{"tag":"direct","network":"tcp"}
        });
        assert!(parse_singbox_with_version(&beta_proxy, v15).is_some());
        assert!(parse_singbox_with_version(&beta_proxy, v14).is_none());

        let beta_object_detour = serde_json::json!({
            "outbounds":[
                {"type":"vless","tag":"proxy","server":"proxy.fixture.invalid",
                 "server_port":443,"uuid":"synthetic","detour":{"tag":"direct","network":"tcp"}},
                {"type":"direct","tag":"direct"}
            ]
        });
        assert!(!valid_singbox_dns_profile_references(
            &beta_object_detour,
            v14
        ));
        assert!(!valid_singbox_dns_profile_references(
            &beta_object_detour,
            v15
        ));
    }

    #[test]
    fn singbox_beta_tailcat_outbound_schema_and_references_are_validated() {
        let v14 = SingBoxVersion::V1_14_10;
        let v15 = SingBoxVersion::V1_15_0Beta4;
        let valid = serde_json::json!({
            "outbounds":[
                {
                    "type":"tailcat","tag":"tailcat-out",
                    "server_public_key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                    "server_disco_key":"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
                    "private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                    "derp_region":1,
                    "detour":"direct","domain_resolver":"dns","netns":"ns",
                    "http_client":"tailcat-http"
                },
                {"type":"direct","tag":"direct"}
            ],
            "dns":{"servers":[{"type":"local","tag":"dns"}]},
            "network_namespaces":[{"tag":"ns"}],
            "http_clients":[{"tag":"tailcat-http"}]
        });
        assert!(valid_singbox_dns_profile_references(&valid, v15));

        let missing_http_client = serde_json::json!({
            "outbounds":[{
                "type":"tailcat","tag":"tailcat-out",
                "server_public_key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                "server_disco_key":"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
                "derp_region":1,"http_client":"missing"
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_http_client,
            v15
        ));

        for invalid in [
            serde_json::json!({
                "type":"tailcat","server_public_key":"short",
                "server_disco_key":"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
                "derp_region":1
            }),
            serde_json::json!({
                "type":"tailcat",
                "server_public_key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                "server_disco_key":"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
                "derp_region":0
            }),
            serde_json::json!({
                "type":"tailcat",
                "server_public_key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                "server_disco_key":"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
                "derp_region":1,"derp_servers":[{"server":"derp.fixture.invalid"}]
            }),
            serde_json::json!({
                "type":"tailcat",
                "server_public_key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                "server_disco_key":"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
                "derp_servers":[{"server":"derp.fixture.invalid"}],
                "derp_map_url":"https://derp.fixture.invalid/map"
            }),
            serde_json::json!({
                "type":"tailcat",
                "server_public_key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                "server_disco_key":"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
                "derp_servers":""
            }),
            serde_json::json!({
                "type":"tailcat",
                "server_public_key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                "server_disco_key":"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
                "derp_region":1,"unexpected":true
            }),
        ] {
            assert!(
                !valid_singbox_tailcat_outbound(&invalid, v15),
                "invalid Tailcat outbound accepted: {invalid}"
            );
        }
        assert!(!valid_singbox_tailcat_outbound(&valid["outbounds"][0], v14));
    }

    #[test]
    fn singbox_non_node_outbound_options_are_strict() {
        let v14 = SingBoxVersion::V1_14_10;
        assert!(valid_singbox_dns_profile_references(
            &serde_json::json!({"outbounds":[
                {"type":"direct","tag":"direct"},
                {"type":"block","tag":"block"},
                {"type":"bridge","tag":"bridge","interface":"br0","bridge_name":"br0",
                 "iproute2_table_index":100,"iproute2_rule_index":200},
                {"type":"tor","tag":"tor","executable_path":"/usr/bin/tor",
                 "extra_args":["--quiet"],"torrc":{"SocksPort":"0"}}
            ]}),
            v14
        ));
        assert!(!valid_singbox_dns_profile_references(
            &serde_json::json!({"outbounds":[{"type":"block","tag":"block","unexpected":true}]}),
            v14
        ));
        assert!(!valid_singbox_dns_profile_references(
            &serde_json::json!({"outbounds":[{"type":"bridge","tag":"bridge","iproute2_table_index":"100"}]}),
            v14
        ));
        assert!(!valid_singbox_dns_profile_references(
            &serde_json::json!({"outbounds":[{"type":"bridge","tag":"bridge","iproute2_table_index":-1}]}),
            v14
        ));
        assert!(!valid_singbox_dns_profile_references(
            &serde_json::json!({"outbounds":[{"type":"bridge","tag":"bridge","iproute2_rule_index":4294967296_u64}]}),
            v14
        ));
        assert!(!valid_singbox_dns_profile_references(
            &serde_json::json!({"outbounds":[{"type":"direct","tag":"direct","override_address":"192.0.2.1"}]}),
            v14
        ));
        assert!(!valid_singbox_dns_profile_references(
            &serde_json::json!({"outbounds":[{"type":"direct","tag":"direct","inet4_bind_address":"192.0.2.10","network_strategy":"default"}]}),
            v14
        ));
        assert!(!valid_singbox_dns_profile_references(
            &serde_json::json!({"outbounds":[{"type":"direct","tag":"direct","tcp_fast_open":true,"network_type":["wifi"]}]}),
            v14
        ));
        assert!(valid_singbox_dns_profile_references(
            &serde_json::json!({"outbounds":[{"type":"direct","tag":"direct","tcp_fast_open":true,"network_type":["wifi"],"fallback_network_type":[]}]}),
            v14
        ));
        assert!(valid_singbox_dns_profile_references(
            &serde_json::json!({"outbounds":[{"type":"direct","tag":"direct","bind_interface":"eth0","network_type":["wifi"],"fallback_delay":"1s"}]}),
            v14
        ));
        assert!(!valid_singbox_dns_profile_references(
            &serde_json::json!({"outbounds":[{"type":"tor","tag":"tor","torrc":{"SocksPort":1080}}]}),
            v14
        ));
    }

    #[test]
    fn singbox_route_profile_references_resolve_declared_targets() {
        let v14 = SingBoxVersion::V1_14_10;
        let valid = serde_json::json!({
            "inbounds":[{"type":"tun","tag":"tun-in"}],
            "outbounds":[
                {"type":"direct","tag":"direct"},
                {"type":"bridge","tag":"bridge"}
            ],
            "dns":{"servers":[{"type":"local","tag":"local-dns"}]},
            "route":{
                "final":"direct",
                "geoip":{"download_detour":"direct"},
                "rules":[
                    {"inbound":"tun-in","domain":"example.org","action":"route","outbound":"direct"},
                    {"type":"logical","mode":"and","rules":[
                        {"rule_set":"geo","preferred_by":"bridge"}
                    ],"action":"resolve","server":"local-dns"}
                ],
                "rule_set":[{"type":"inline","tag":"geo","rules":[{"domain":"example.org"}]}]
            }
        });
        assert!(valid_singbox_dns_profile_references(&valid, v14));

        let beta = SingBoxVersion::V1_15_0Beta4;
        let beta_action_reference = serde_json::json!({
            "outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{
                "domain":"example.org",
                "action":"route",
                "outbound":{"tag":"direct"}
            }]}
        });
        assert!(valid_singbox_dns_profile_references(
            &beta_action_reference,
            beta
        ));

        let beta_root_references = serde_json::json!({
            "outbounds":[{"type":"direct","tag":"direct"}],
            "route":{
                "final":{"tag":"direct"},
                "geoip":{"download_detour":{"tag":"direct"}},
                "geosite":{"download_detour":{"tag":"direct"}}
            }
        });
        assert!(valid_singbox_dns_profile_references(
            &beta_root_references,
            beta
        ));

        let stable_object_final = serde_json::json!({
            "outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"final":{"tag":"direct"}}
        });
        assert!(!valid_singbox_dns_profile_references(
            &stable_object_final,
            v14
        ));

        let missing_outbound = serde_json::json!({
            "route":{"rules":[{"domain":"example.org","action":"route","outbound":"missing"}]}
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_outbound,
            v14
        ));

        let selector_to_endpoint = serde_json::json!({
            "endpoints":[{"type":"wireguard","tag":"wg-endpoint"}],
            "outbounds":[
                {"type":"selector","tag":"selector","outbounds":["wg-endpoint"]}
            ],
            "route":{"final":"wg-endpoint"}
        });
        assert!(valid_singbox_dns_profile_references(
            &selector_to_endpoint,
            v14
        ));
        let outbound_detours_to_endpoint = serde_json::json!({
            "endpoints":[{"type":"wireguard","tag":"wg-endpoint"}],
            "outbounds":[
                {"type":"socks","tag":"socks","server":"socks.fixture.invalid","server_port":1080,"detour":"wg-endpoint"}
            ]
        });
        assert!(valid_singbox_dns_profile_references(
            &outbound_detours_to_endpoint,
            v14
        ));

        let endpoint_only_cycle = serde_json::json!({
            "endpoints":[
                {"type":"wireguard","tag":"wg-a","detour":"wg-b"},
                {"type":"wireguard","tag":"wg-b","detour":"wg-a"}
            ]
        });
        assert!(!valid_singbox_dns_profile_references(
            &endpoint_only_cycle,
            v14
        ));

        let endpoint_group_cycle = serde_json::json!({
            "endpoints":[{"type":"wireguard","tag":"wg-endpoint","detour":"selector"}],
            "outbounds":[
                {"type":"selector","tag":"selector","outbounds":["wg-endpoint"]}
            ]
        });
        assert!(!valid_singbox_dns_profile_references(
            &endpoint_group_cycle,
            v14
        ));

        let cyclic_groups = serde_json::json!({
            "outbounds":[
                {"type":"selector","tag":"selector-a","outbounds":["urltest-b"]},
                {"type":"urltest","tag":"urltest-b","outbounds":["selector-a"]}
            ]
        });
        assert!(!valid_singbox_dns_profile_references(&cyclic_groups, v14));

        let cyclic_detours = serde_json::json!({
            "outbounds":[
                {"type":"socks","tag":"socks-a","server":"a.fixture.invalid","server_port":1080,"detour":"socks-b"},
                {"type":"socks","tag":"socks-b","server":"b.fixture.invalid","server_port":1080,"detour":"socks-a"}
            ]
        });
        assert!(!valid_singbox_dns_profile_references(&cyclic_detours, v14));

        let self_detour = serde_json::json!({
            "type":"socks","tag":"self","server":"socks.fixture.invalid","server_port":1080,"detour":"self"
        });
        assert!(parse_singbox_with_version(&self_detour, v14).is_none());
        assert!(!valid_singbox_dns_profile_references(
            &serde_json::json!({"outbounds":[self_detour]}),
            v14
        ));
        let beta_self_detour = serde_json::json!({
            "type":"socks","tag":"self","server":"socks.fixture.invalid","server_port":1080,
            "detour":{"tag":"self"}
        });
        assert!(
            parse_singbox_with_version(&beta_self_detour, SingBoxVersion::V1_15_0Beta4).is_none()
        );
        let beta_detour_with_parameters = serde_json::json!({
            "type":"socks","tag":"source","server":"socks.fixture.invalid","server_port":1080,
            "detour":{"tag":"target","custom_parameter":{"enabled":true}}
        });
        assert!(
            parse_singbox_with_version(&beta_detour_with_parameters, SingBoxVersion::V1_15_0Beta4)
                .is_some()
        );

        let beta_group_with_parameters = serde_json::json!({
            "outbounds":[
                {"type":"selector","tag":"selector","outbounds":[{"tag":"proxy","custom_parameter":"value"}]},
                {"type":"socks","tag":"proxy","server":"socks.fixture.invalid","server_port":1080}
            ]
        });
        assert!(!valid_singbox_dns_profile_references(
            &beta_group_with_parameters,
            SingBoxVersion::V1_15_0Beta4
        ));

        let missing_final = serde_json::json!({
            "route":{"final":"missing"}
        });
        assert!(!valid_singbox_dns_profile_references(&missing_final, v14));

        let missing_detour = serde_json::json!({
            "route":{"geosite":{"download_detour":"missing"}}
        });
        assert!(!valid_singbox_dns_profile_references(&missing_detour, v14));

        let missing_inbound = serde_json::json!({
            "route":{"rules":[{"inbound":"missing","domain":"example.org","outbound":"direct"}]},
            "outbounds":[{"type":"direct","tag":"direct"}]
        });
        assert!(!valid_singbox_dns_profile_references(&missing_inbound, v14));

        let missing_dns_server = serde_json::json!({
            "route":{"rules":[{"domain":"example.org","action":"resolve","server":"missing"}]}
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_dns_server,
            v14
        ));

        let missing_rule_set = serde_json::json!({
            "route":{
                "rules":[{"domain":"example.org","rule_set":"missing","outbound":"direct"}],
                "rule_set":[{"type":"inline","tag":"declared","rules":[{"domain":"example.org"}]}]
            },
            "outbounds":[{"type":"direct","tag":"direct"}]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_rule_set,
            v14
        ));

        let unsupported_preferred_by = serde_json::json!({
            "outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"rules":[{"domain":"example.org","preferred_by":"direct","outbound":"direct"}]}
        });
        assert!(!valid_singbox_dns_profile_references(
            &unsupported_preferred_by,
            v14
        ));

        let missing_preferred_by = serde_json::json!({
            "route":{"rules":[{"domain":"example.org","preferred_by":"missing","outbound":"direct"}]},
            "outbounds":[{"type":"direct","tag":"direct"}]
        });
        assert!(!valid_singbox_dns_profile_references(
            &missing_preferred_by,
            v14
        ));

        let missing_bypass = serde_json::json!({
            "route":{"rules":[{"domain":"example.org","action":"bypass","outbound":"missing"}]}
        });
        assert!(!valid_singbox_dns_profile_references(&missing_bypass, v14));

        let duplicate_inbound_tags = serde_json::json!({
            "inbounds":[{"type":"tun","tag":"same"},{"type":"mixed","tag":"same"}],
            "route":{"rules":[{"inbound":"same","domain":"example.org","outbound":"direct"}]},
            "outbounds":[{"type":"direct","tag":"direct"}]
        });
        assert!(!valid_singbox_dns_profile_references(
            &duplicate_inbound_tags,
            v14
        ));
    }
    #[test]
    fn singbox_beta_parameterized_endpoint_references_validate() {
        let beta = SingBoxVersion::V1_15_0Beta4;
        let stable = SingBoxVersion::V1_14_10;
        let key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let wireguard = serde_json::json!({
            "type":"wireguard",
            "tag":"wg",
            "private_key":key,
            "address":["10.0.0.1/32"],
            "peers":[
                {"tag":"peer-a","public_key":key},
                {"tag":"peer-b","public_key":key}
            ]
        });
        assert!(valid_singbox_wireguard_endpoint(&wireguard, beta));
        assert!(!valid_singbox_wireguard_endpoint(&wireguard, stable));
        let wireguard_reserved_base64 = serde_json::json!({
            "type":"wireguard","tag":"wg-reserved","private_key":key,
            "address":["10.0.0.1/32"],
            "peers":[{"public_key":key,"reserved":"AQID"}]
        });
        assert!(valid_singbox_wireguard_endpoint(
            &wireguard_reserved_base64,
            beta
        ));
        let wireguard_reserved_invalid = serde_json::json!({
            "type":"wireguard","tag":"wg-reserved-invalid","private_key":key,
            "address":["10.0.0.1/32"],
            "peers":[{"public_key":key,"reserved":"AQI="}]
        });
        assert!(!valid_singbox_wireguard_endpoint(
            &wireguard_reserved_invalid,
            beta
        ));
        let null_allowed_ips = serde_json::json!({
            "type":"wireguard","tag":"wg-null","private_key":key,
            "address":["10.0.0.1/32"],
            "peers":[{"tag":"peer-a","public_key":key,"allowed_ips":null}]
        });
        assert!(
            !valid_singbox_wireguard_endpoint(&null_allowed_ips, beta),
            "an explicit null is not equivalent to an omitted allowed_ips field"
        );
        let legacy_wireguard = serde_json::json!({
            "type":"wireguard","tag":"wg-legacy","private_key":key,
            "address":["10.0.0.1/32"],
            "peers":[{"public_key":key,"allowed_ips":["0.0.0.0/0"]}]
        });
        assert!(valid_singbox_wireguard_endpoint(&legacy_wireguard, stable));
        assert!(valid_singbox_wireguard_endpoint(&legacy_wireguard, beta));
        let mixed_peer_mode = serde_json::json!({
            "type":"wireguard","tag":"wg-mixed","private_key":key,
            "address":["10.0.0.1/32"],
            "peers":[{"tag":"peer-a","public_key":key,"allowed_ips":["0.0.0.0/0"]}]
        });
        assert!(!valid_singbox_wireguard_endpoint(&mixed_peer_mode, beta));

        let parameterized_group = serde_json::json!({
            "endpoints":[wireguard.clone()],
            "outbounds":[{
                "type":"selector",
                "tag":"selector",
                "outbounds":[
                    {"tag":"wg","peer":"peer-a"},
                    {"tag":"wg","peer":"peer-b"}
                ],
                "default":"wg[peer=peer-b]"
            }]
        });
        assert!(valid_singbox_dns_profile_references(
            &parameterized_group,
            beta
        ));
        let parameterized_object_default = serde_json::json!({
            "endpoints":[wireguard.clone()],
            "outbounds":[{
                "type":"selector","tag":"selector",
                "outbounds":[
                    {"tag":"wg","peer":"peer-a"},
                    {"tag":"wg","peer":"peer-b"}
                ],
                "default":{"tag":"wg","peer":"peer-b"}
            }]
        });
        assert!(valid_singbox_dns_profile_references(
            &parameterized_object_default,
            beta
        ));
        assert!(!valid_singbox_dns_profile_references(
            &parameterized_object_default,
            stable
        ));
        let duplicate_resolved_peer = serde_json::json!({
            "endpoints":[wireguard.clone()],
            "outbounds":[{
                "type":"selector","tag":"selector",
                "outbounds":["wg",{"tag":"wg","peer":"peer-a"}]
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &duplicate_resolved_peer,
            beta
        ));
        let derived_tag_collision = serde_json::json!({
            "endpoints":[wireguard.clone()],
            "outbounds":[{
                "type":"selector","tag":"wg[peer=peer-b]",
                "outbounds":[{"tag":"wg","peer":"peer-b"}]
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &derived_tag_collision,
            beta
        ));

        let parameterized_detour = serde_json::json!({
            "endpoints":[wireguard.clone()],
            "outbounds":[{
                "type":"socks","tag":"socks","server":"socks.fixture.invalid",
                "server_port":1080,"detour":{"tag":"wg","peer":"peer-b"}
            }]
        });
        assert!(valid_singbox_dns_profile_references(
            &parameterized_detour,
            beta
        ));
        let direct_parameterized_detour = serde_json::json!({
            "endpoints":[wireguard.clone()],
            "outbounds":[{
                "type":"direct","tag":"direct",
                "detour":{"tag":"wg","peer":"peer-b"}
            }]
        });
        assert!(valid_singbox_dns_profile_references(
            &direct_parameterized_detour,
            beta
        ));
        let direct_endpoint_cycle = serde_json::json!({
            "endpoints":[{
                "type":"wireguard","tag":"wg","private_key":key,
                "address":["10.0.0.1/32"],
                "peers":[{"tag":"peer-a","public_key":key}],
                "detour":"direct"
            }],
            "outbounds":[{"type":"direct","tag":"direct","detour":"wg"}]
        });
        assert!(!valid_singbox_dns_profile_references(
            &direct_endpoint_cycle,
            beta
        ));
        let parameterized_route = serde_json::json!({
            "endpoints":[wireguard.clone()],
            "route":{
                "final":{"tag":"wg","peer":"peer-b"},
                "rules":[{
                    "action":"route",
                    "outbound":{"tag":"wg","peer":"peer-a"}
                }],
                "rule_set":[{
                    "type":"remote","tag":"rs","format":"source",
                    "url":"https://rules.fixture.invalid/rules.json",
                    "download_detour":{"tag":"wg","peer":"peer-b"}
                }]
            }
        });
        assert!(valid_singbox_dns_profile_references(
            &parameterized_route,
            beta
        ));
        assert!(valid_singbox_route_options(
            &parameterized_route["route"],
            beta
        ));
        assert!(!valid_singbox_route_options(
            &parameterized_route["route"],
            stable
        ));
        let parameterized_dns = serde_json::json!({
            "dns":{
                "servers":[{
                    "type":"tcp","tag":"dns","server":"192.0.2.53","server_port":53,
                    "detour":{"tag":"wg","peer":"peer-b"}
                }]
            },
            "endpoints":[wireguard.clone()]
        });
        assert!(valid_singbox_dns_options(&parameterized_dns["dns"], beta));
        assert!(valid_singbox_dns_profile_references(
            &parameterized_dns,
            beta
        ));
        assert!(!valid_singbox_dns_options(
            &parameterized_dns["dns"],
            stable
        ));
        let parameterized_reality_handshake = serde_json::json!({
            "enabled":true,
            "private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
            "handshake":{
                "server":"handshake.fixture.invalid","server_port":443,
                "detour":{"tag":"wg","peer":"peer-b"}
            }
        });
        assert!(valid_singbox_inbound_reality(
            Some(&parameterized_reality_handshake),
            true,
            beta
        ));
        assert!(!valid_singbox_inbound_reality(
            Some(&parameterized_reality_handshake),
            true,
            stable
        ));
        let reality_inbound_profile = serde_json::json!({
            "endpoints":[wireguard.clone()],
            "inbounds":[{
                "type":"vless","tag":"in",
                "tls":{
                    "enabled":true,
                    "reality":parameterized_reality_handshake
                }
            }]
        });
        assert!(valid_singbox_dns_profile_references(
            &reality_inbound_profile,
            beta
        ));
        assert!(!valid_singbox_dns_profile_references(
            &reality_inbound_profile,
            stable
        ));

        let missing_peer = serde_json::json!({
            "endpoints":[wireguard.clone()],
            "outbounds":[{
                "type":"selector","tag":"selector",
                "outbounds":[{"tag":"wg","peer":"missing-peer"}]
            }]
        });
        assert!(!valid_singbox_dns_profile_references(&missing_peer, beta));

        let parameterized_legacy_wireguard = serde_json::json!({
            "endpoints":[{
                "type":"wireguard","tag":"wg","private_key":key,
                "address":["10.0.0.1/32"],
                "peers":[{
                    "tag":"peer-a","public_key":key,"allowed_ips":["0.0.0.0/0"]
                }]
            }],
            "outbounds":[{
                "type":"selector","tag":"selector",
                "outbounds":[{"tag":"wg","peer":"peer-a"}]
            }]
        });
        assert!(!valid_singbox_dns_profile_references(
            &parameterized_legacy_wireguard,
            beta
        ));

        let parameterized_group_target = serde_json::json!({
            "outbounds":[
                {"type":"selector","tag":"outer","outbounds":[{"tag":"inner","peer":"x"}]},
                {"type":"selector","tag":"inner","outbounds":["direct"]},
                {"type":"direct","tag":"direct"}
            ]
        });
        assert!(!valid_singbox_dns_profile_references(
            &parameterized_group_target,
            beta
        ));

        let tailscale = serde_json::json!({
            "endpoints":[{"type":"tailscale","tag":"ts"}],
            "outbounds":[{
                "type":"selector","tag":"selector",
                "outbounds":[{"tag":"ts","exit_node":"exit.fixture.invalid"}]
            }]
        });
        assert!(valid_singbox_dns_profile_references(&tailscale, beta));

        let unsupported_target = serde_json::json!({
            "outbounds":[
                {"type":"selector","tag":"selector","outbounds":[{"tag":"socks","peer":"peer-a"}]},
                {"type":"socks","tag":"socks","server":"socks.fixture.invalid","server_port":1080}
            ]
        });
        assert!(!valid_singbox_dns_profile_references(
            &unsupported_target,
            beta
        ));
        assert!(!valid_singbox_dns_profile_references(
            &parameterized_group,
            stable
        ));
    }
}
