# Cargo feature selection

The `proxy-import` facade allows format selection at compile time. Consumers can disable defaults and select formats they need. Its default feature set includes all importer families, including WireGuard, AmneziaWG and mobile import. Common NapsternetV and HTTP Custom inputs—including `.nvpm`, `.nvpt` and `.hc`—have broad practical import coverage. User testing reports approximately 90% success across the tested mobile-format cases and approximately 95% across the broader tested importer-file set. These are observed sample results, not universal guarantees or formal compatibility benchmarks. Less common generations, protected/device-bound profiles, alternate unlock methods and some app-specific settings remain known limitations; unsupported known encrypted families receive format-specific diagnostics rather than generic unknown-format errors.

Feature availability means that the importer is compiled into the consumer; it does not mean every export generation has been decoded or validated against a real device-produced fixture. In particular, NPVS/NPVT variants and individual real-world files remain under compatibility hardening, and OpenVPN needs broader end-to-end real-world verification.

| Feature | Format |
|---|---|
| `share-link` | URI links and Base64 text subscriptions |
| `sing-box-core` | Shared sing-box importer implementation; does not select or auto-register a schema version. Enable at least one version track to parse sing-box profiles. |
| `sing-box` | Backwards-compatible facade for the stable 1.14 schema track (currently pinned to 1.14.11) and legacy structured importer registration |
| `sing-box-1-14` | Explicit sing-box 1.14 stable schema track (currently pinned to 1.14.11) |
| `sing-box-1-15` | Explicit sing-box 1.15.0-beta.5 prerelease schema track |
| `xray` | Xray JSON, including the representable TCP HTTP header subset |
| `sip008` | SIP008 JSON |
| `mihomo` | Mihomo / Clash YAML |
| `ovpn` | OpenVPN client profiles |
| `wireguard` | WireGuard and standard syntax-compatible WGTunnel .conf |
| `amneziawg` | AmneziaWG .conf |
| `mobile-cleartext` | Mobile URI/JSON/Base64 payloads and NapsternetV variants, including `.nvpm` and `.nvpt` |
| `mobile-http-injector` | HTTP Injector EHI unlocked Xray/V2Ray exports |
| `mobile-http-custom` | HTTP Custom HC modern/legacy Xray/V2Ray exports and manual-key legacy SSH profiles |
| `mobile-ha-tunnel` | HA Tunnel Plus .hat/.ha user-passphrase Xray/V2Ray/share-link exports |

The share-link importer recognizes the schemes advertised by the installed Throne and v2rayN clients, including VLESS, VMess, Trojan, Shadowsocks, Hysteria/Hysteria2, TUIC, AnyTLS, SOCKS, HTTP/HTTPS, WireGuard, Naive, SSH, Mieru, Snell and ShadowTLS. It also recognizes common aliases such as `hy2`, `wg`, SOCKS4/4a/5h and Naive HTTPS/QUIC variants. Protocols without a dedicated normalized converter are retained as generic URL fields and produce a human-readable compatibility warning plus a developer detail; recognition is not a promise that every target core can run the node.

## Planned future capabilities — intentionally deferred

The following are roadmap candidates, not current importer guarantees. They are separated from the present single-proxy-node import contract so that profile semantics, multi-endpoint data, filesystem access, external assets and runtime behavior are not silently approximated.

1. **Full Xray profile import:** model and preserve inbounds, routing, DNS, policy, API/metrics, services and other root sections as profile-level data. Define consumer persistence/export semantics before treating these sections as executable configuration.
2. **WireGuard device/tunnel import:** add a dedicated interface/tunnel model for private keys, assigned addresses, peer sets, allowed IPs, reserved values and tunnel options. Do not flatten a device into one `ProxyNode`.
3. **Multi-server and multi-user expansion:** define deterministic one-to-many expansion, server/user association, stable generated names/tags, grouping/fallback semantics and loss diagnostics before expanding one source outbound into multiple nodes.
4. **Certificate file loading and cryptographic validation:** design a separate, opt-in certificate component with bounded file access, path/permission policy, supported formats, trust-chain and hostname/expiry checks. Parsing a path must not implicitly read it.
5. **Lua and GeoIP/GeoSite asset support:** define a controlled asset lifecycle and version/provenance model. Lua compilation/execution and external database loading must remain outside ordinary parsing unless an explicitly sandboxed, separately tested facility is approved.
6. **Advanced runtime activation:** implement in Proxyctl's per-core adapters, not in this importer crate. Translate retained XHTTP, Hysteria, MASQUE, socket and FinalMask settings into native runtime configuration only when the target core/version advertises the capability; validate and report unsupported settings before activation.

Each candidate requires a separate design, acceptance criteria, fixtures and security review. Items 1–5 are importer/model or auxiliary-component work; item 6 belongs to Proxyctl runtime integration. None should weaken the current rule against silent loss or imply support merely because source data is retained.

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

For explicit sing-box schema selection, enable `sing-box-1-14` and/or `sing-box-1-15`, then register `proxy_import::structured::SingBoxJsonImporter::new(SingBoxVersion::V1_14_10)` or `SingBoxJsonImporter::new(SingBoxVersion::V1_15_0Beta4)`. The public enum variant names are retained for source compatibility; they identify the 1.14 and 1.15 schema tracks, not patch-level releases. The current audit pins are stable v1.14.11 and prerelease v1.15.0-beta.5. These versioned importer instances have distinct registry IDs and can coexist in one registry. The lower-level `parse_profile_detailed_with_singbox_version` API is also available. Version-only features do not add a guessed sing-box importer to `default_registry()`; the application must register the version matching its target core. The legacy `sing-box` feature retains stable 1.14 schema defaults and its historical automatic registration. The legacy structured importer defaults to the 1.14 track when both tracks are enabled and to the 1.15 track when only 1.15 is compiled; version-only builds do not auto-register that defaulting importer. A 1.15-only field must never be accepted under 1.14.

## WireGuard-family scope

- Parses exactly one `[Interface]` and bounded `[Peer]` sections (up to 128); unknown sections and duplicate keys are rejected rather than ignored or resolved ambiguously.
- Requires PrivateKey, Address, PublicKey and Endpoint fields; endpoint hosts and non-zero ports are validated.
- Preserves address/DNS and peer settings.
- AWG-specific configurations are detected separately; standard WG does not silently treat AWG as ordinary WireGuard.
- Rejects hook directives including PostUp, PostDown, PreUp, PreDown, SaveConfig.
- WGTunnel application-specific encrypted bundles are not supported.

## Mobile cleartext scope

The mobile importer family handles supported mobile URI/JSON/Base64 payloads and NapsternetV variants, including `.nvpm`, `.nvpt`, `.npvs` and `.npvt` recognition with generation-specific implementations and limitations. Common `.nvpm`, `.nvpt` and `.hc` cases have broad practical coverage, while some NPVS/NPVT generations, protected/device-bound exports, alternate unlock methods and app-specific settings remain unsupported or only partially mapped. The importer validates decoded content and reports skipped entries or conversion warnings; extension matching alone is never reported as a successful import.

## Registry dispatch

Detection ranks content-aware matches ahead of extension-only candidates. If the best confidence is tied across multiple importers, dispatch fails as unrecognized instead of guessing. A single `Possible` candidate may validate its own payload so that recognized encrypted containers can return `PasswordRequired` while malformed content remains rejected.

## Security

Input is bounded. Importers do not execute commands, scripts or embedded payloads. Secret-bearing values must be redacted from errors, warning details and debug output. See `docs/SECURITY.md` and `docs/FORMAT_STATUS.md`.
