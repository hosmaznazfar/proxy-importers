# Cargo feature selection

The `proxy-import` facade allows format selection at compile time. Consumers can disable defaults and select formats they need. Its default feature set includes all importer families, including WireGuard, AmneziaWG and mobile import. NapsternetV NPVO1, the documented three-chunk NPVT1 legacy container, creator-passphrase NPVS Gen-1/Gen-2, unlocked HTTP Injector EHI Xray/V2Ray exports, and HTTP Custom HC Xray/V2Ray exports are implemented with explicit generation and lock limits; NPVTSUB1, remaining proprietary mobile formats and alternate NPVS unlock methods are explicitly partial; unsupported known encrypted families receive format-specific diagnostics rather than generic unknown-format errors.

| Feature | Format |
|---|---|
| `share-link` | URI links and Base64 text subscriptions |
| `sing-box` | sing-box JSON |
| `xray` | Xray JSON, including the representable TCP HTTP header subset |
| `sip008` | SIP008 JSON |
| `mihomo` | Mihomo / Clash YAML |
| `ovpn` | OpenVPN client profiles |
| `wireguard` | WireGuard and standard syntax-compatible WGTunnel .conf |
| `amneziawg` | AmneziaWG .conf |
| `mobile-cleartext` | Mobile cleartext URI/JSON/Base64 and NapsternetV NPVO1/NPVT1/NPVS |
| `mobile-http-injector` | HTTP Injector EHI unlocked Xray/V2Ray exports |
| `mobile-http-custom` | HTTP Custom HC modern/legacy Xray/V2Ray exports and manual-key legacy SSH profiles |
| `mobile-ha-tunnel` | HA Tunnel Plus .hat/.ha user-passphrase Xray/V2Ray/share-link exports |

The share-link importer recognizes the schemes advertised by the installed Throne and v2rayN clients, including VLESS, VMess, Trojan, Shadowsocks, Hysteria/Hysteria2, TUIC, AnyTLS, SOCKS, HTTP/HTTPS, WireGuard, Naive, SSH, Mieru, Snell and ShadowTLS. It also recognizes common aliases such as `hy2`, `wg`, SOCKS4/4a/5h and Naive HTTPS/QUIC variants. Protocols without a dedicated normalized converter are retained as generic URL fields and produce a human-readable compatibility warning plus a developer detail; recognition is not a promise that every target core can run the node.

## Examples

OpenVPN only:

```toml
proxy-import = { version = "1.0.0", default-features = false, features = ["ovpn"] }
```

WireGuard only:

```toml
proxy-import = { version = "1.0.0", default-features = false, features = ["wireguard"] }
```

AmneziaWG only:

```toml
proxy-import = { version = "1.0.0", default-features = false, features = ["amneziawg"] }
```

Cleartext mobile payloads only:

```toml
proxy-import = { version = "1.0.0", default-features = false, features = ["mobile-cleartext"] }
```

Multiple formats:

```toml
proxy-import = { version = "1.0.0", default-features = false, features = ["share-link", "sing-box", "mihomo", "ovpn", "wireguard", "amneziawg", "mobile-cleartext"] }
```

## WireGuard-family scope

- Parses exactly one `[Interface]` and bounded `[Peer]` sections (up to 128); unknown sections and duplicate keys are rejected rather than ignored or resolved ambiguously.
- Requires PrivateKey, Address, PublicKey and Endpoint fields; endpoint hosts and non-zero ports are validated.
- Preserves address/DNS and peer settings.
- AWG-specific configurations are detected separately; standard WG does not silently treat AWG as ordinary WireGuard.
- Rejects hook directives including PostUp, PostDown, PreUp, PreDown, SaveConfig.
- WGTunnel application-specific encrypted bundles are not supported.

## Mobile cleartext scope

The `mobile-cleartext` importer accepts supported URI strings in clear text, JSON string values, or one Base64-encoded UTF-8 subscription layer inside selected mobile config extensions. It decodes NapsternetV NPVO1 open JSON exports and maps VLESS, VMess, Trojan and Shadowsocks profiles only when every non-empty setting has a verified mapping. Creator-passphrase NPVS Gen-1/Gen-2 envelopes use authenticated decryption. The documented three-chunk NPVT1 legacy container is also decoded, with strict structural validation and explicit warnings that its custom counter-mode encryption has no authentication tag and that preserved lockConfig restrictions are not enforced. NPVTSUB1, NPVS AppKey/recipient-key unlock, and other proprietary encrypted, password-locked or device-locked exports remain unsupported. Extension matching alone is never reported as a successful import.

## Registry dispatch

Detection ranks content-aware matches ahead of extension-only candidates. If the best confidence is tied across multiple importers, dispatch fails as unrecognized instead of guessing. A single `Possible` candidate may validate its own payload so that recognized encrypted containers can return `PasswordRequired` while malformed content remains rejected.

## Security

Input is bounded. Importers do not execute commands, scripts or embedded payloads. Secret-bearing values must be redacted from errors, warning details and debug output. See `docs/SECURITY.md` and `docs/FORMAT_STATUS.md`.
