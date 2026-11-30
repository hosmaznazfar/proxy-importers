# Cargo feature selection

The `proxy-import` facade has no requirement to compile every format. Disable defaults and select only the importers needed by the consuming application.

## OpenVPN only

```toml
[dependencies]
proxy-import = { version = "0.1", default-features = false, features = ["ovpn"] }
```

Equivalent local workspace check:

```sh
cargo check -p proxy-import --no-default-features --features ovpn
```

## Selected formats

```toml
proxy-import = { version = "0.1", default-features = false, features = [
  "share-link",
  "sing-box",
  "mihomo",
  "ovpn",
] }
```

## Available facade features

| Feature | Import capability |
|---|---|
| `share-link` | URI links and Base64-wrapped text subscriptions |
| `sing-box` | sing-box JSON outbounds |
| `xray` | Xray JSON outbounds |
| `sip008` | SIP008 Shadowsocks JSON |
| `mihomo` | Mihomo/Clash YAML |
| `ovpn` | OpenVPN `.ovpn` profiles |
| `structured` | Convenience alias for `sing-box`, `xray`, and `sip008` |

Base64 subscription decoding is enabled only when a text/structured subscription importer is selected. The OpenVPN-only build does not need the Base64 subscription dependency.

## Direct crate use

Applications may depend on an individual importer crate and register it using `ImporterRegistry`. The facade is optional; it is not a required runtime.
